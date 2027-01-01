// Publish OpenCodeReview JSON findings as a native GitHub PR Review and update
// the associated GitHub Check Run. Follows official OpenCodeReview defaults
// (no custom severity rubric, no artificial nit caps or round-based suppression,
// no post-hoc path dropping). Supports silent logging mode for private
// repositories executed on a public GitHub Actions runner.

import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_API = 'https://api.github.com';
export const MARKER = '<!-- ocr-summary -->';
export const CHECKPOINT_PREFIX = '<!-- ocr-checkpoint:';
export const SKIP_TEXT = 'No reviewable code changes';
const MAX_DETAILS = 10;
const BATCH_SIZE = 50;
export const MAX_ANALYSIS_CHARS = 24000;
const RULE_FILE_EXTS = new Set(['.md', '.txt', '.markdown']);
const MAX_RULE_FILE_BYTES = 512 * 1024;

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };

export const BACKGROUND_LIMIT = 2000;

export function buildBackground({ title, body } = {}, limit = BACKGROUND_LIMIT) {
  const text = [title, body]
    .map((value) => String(value || '').trim())
    .filter(Boolean)
    .join('\n\n');
  if (text.length <= limit) return text;
  const cut = text.slice(0, limit - 1);
  const lineBreak = cut.lastIndexOf('\n');
  const boundary = lineBreak > limit * 0.6 ? lineBreak : cut.lastIndexOf(' ');
  return `${(boundary > 0 ? cut.slice(0, boundary) : cut).trimEnd()}…`;
}

export function looksLikeRuleFilePath(value) {
  if (typeof value !== 'string') return false;
  if (!value.trim() || value.includes('\n') || value.includes('\r') || value.includes(' ')) {
    return false;
  }
  return RULE_FILE_EXTS.has(path.extname(value).toLowerCase());
}

const readConfinedRuleFile = (relOrAbsPath, workdir) => {
  if (!workdir || !fs.existsSync(workdir) || path.isAbsolute(relOrAbsPath)) return '';
  try {
    const realRoot = fs.realpathSync(workdir);
    const candidate = path.resolve(realRoot, relOrAbsPath);
    if (!candidate.startsWith(realRoot + path.sep)) return '';
    const resolved = fs.realpathSync(candidate);
    if (!resolved.startsWith(realRoot + path.sep)) return '';
    if (!RULE_FILE_EXTS.has(path.extname(resolved).toLowerCase())) return '';
    const stat = fs.statSync(resolved);
    if (!stat.isFile() || stat.size > MAX_RULE_FILE_BYTES) return '';
    return fs.readFileSync(resolved, 'utf8').replace(/\n+$/, '');
  } catch {
    return '';
  }
};

// Build an override rule file ONLY when a per-comment `/tsuki-review <instruction>`
// or explicit global `OCR_INCLUDE` / `OCR_EXCLUDE` override is supplied.
// Otherwise returns null so `ocr review` natively resolves `.opencodereview/rule.json`
// (and any `.opencodereview/rules/*.md` files) and its built-in language rules untouched.
// When an overlay IS written outside `workdir`, relative `.md`/`.txt`/`.markdown` rule
// references are resolved inline against `workdir` first so `--rule` preserves them.
export function prepareRuleOverlay({ baseRule = null, workdir = '', env = process.env, outPath } = {}) {
  const instruction = String(env.OCR_INSTRUCTION || '').trim();
  const patterns = (name) => String(env[name] || '')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  const include = patterns('OCR_INCLUDE');
  const exclude = patterns('OCR_EXCLUDE');

  if (!instruction && include.length === 0 && exclude.length === 0) {
    return null;
  }

  const base = baseRule && typeof baseRule === 'object' ? baseRule : { rules: [] };
  const rules = (Array.isArray(base.rules) ? base.rules : []).map((entry) => {
    if (!entry || typeof entry !== 'object') return entry;
    const rawRule = typeof entry.rule === 'string' && workdir && looksLikeRuleFilePath(entry.rule)
      ? readConfinedRuleFile(entry.rule, workdir)
      : entry.rule;
    if (!instruction) {
      return rawRule === entry.rule ? entry : { ...entry, rule: rawRule };
    }
    return { ...entry, rule: [rawRule, instruction].filter(Boolean).join('\n\n') };
  });
  if (instruction) {
    rules.push({ path: '**/*', merge_system_rule: true, rule: instruction });
  }
  const merged = { ...base, rules };
  if (include.length > 0) {
    merged.include = [...new Set([...(Array.isArray(base.include) ? base.include : []), ...include])];
  }
  if (exclude.length > 0) {
    merged.exclude = [...new Set([...(Array.isArray(base.exclude) ? base.exclude : []), ...exclude])];
  }
  if (outPath) {
    fs.writeFileSync(outPath, JSON.stringify(merged));
  }
  return merged;
}

export function readSourceAtHead(filePath, { workdir } = {}) {
  if (!filePath || typeof filePath !== 'string' || !workdir || !fs.existsSync(workdir)) {
    return undefined;
  }
  try {
    const realRoot = fs.realpathSync(workdir);
    const candidate = path.resolve(realRoot, filePath);
    if (!candidate.startsWith(realRoot + path.sep)) return undefined;
    const stat = fs.lstatSync(candidate);
    if (!stat.isFile() || stat.size > 4194304) return undefined;
    if (fs.realpathSync(candidate) !== candidate) return undefined;
    return fs.readFileSync(candidate, 'utf8');
  } catch {
    return undefined;
  }
}

export const severityRank = (severity) =>
  SEVERITY_RANK[String(severity || '').toLowerCase()] ?? 0;

export const formatBadge = (finding) => {
  const sev = String(finding.severity || '').trim().toLowerCase();
  const cat = String(finding.category || '').trim().toLowerCase();
  const tags = [sev, cat].filter(Boolean);
  return tags.length > 0 ? `**[${tags.join(' · ')}]** ` : '';
};

export const partitionFindings = (
  findings,
  {
    routeSeverityBelow = '',
    routeCategories = [],
  } = {},
) => {
  const valid = (Array.isArray(findings) ? findings : [])
    .filter((finding) => finding && finding.path)
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity));

  const threshold = severityRank(routeSeverityBelow);
  const categories = new Set(
    (routeCategories || []).map((value) => String(value).trim().toLowerCase()).filter(Boolean),
  );
  const isRouted = (finding) => {
    const rank = severityRank(finding.severity);
    if (threshold > 0 && rank > 0 && rank <= threshold) return true;
    return categories.has(String(finding.category || '').trim().toLowerCase());
  };

  const inline = [];
  const summaryOnly = [];
  for (const finding of valid) {
    const hasLine = Number(finding.start_line) >= 1 || Number(finding.end_line) >= 1;
    if (!hasLine || isRouted(finding)) {
      summaryOnly.push(finding);
    } else {
      inline.push(finding);
    }
  }
  return { inline, summaryOnly };
};

export const commentBody = (finding) => {
  const text = `${formatBadge(finding)}${String(
    finding.content || finding.message || '',
  ).trim()}`;
  const suggestion = finding.suggestion_code
    ? `\n\n\`\`\`suggestion\n${finding.suggestion_code}\n\`\`\``
    : '';
  return text + suggestion;
};

export const toInlineComments = (findings) => {
  const comments = [];
  for (const finding of findings) {
    if (!finding.path) continue;
    const end = Number(finding.end_line ?? finding.start_line);
    const start = Number(finding.start_line ?? finding.end_line);
    if (!Number.isFinite(end) || end <= 0) continue;
    const body = commentBody(finding);
    if (!body) continue;
    const comment = { path: finding.path, line: end, side: 'RIGHT', body };
    if (Number.isFinite(start) && start > 0 && start < end) {
      comment.start_line = start;
      comment.start_side = 'RIGHT';
    }
    comments.push(comment);
  }
  return comments;
};

const interval = (comment) => {
  const start = Number(comment.start_line ?? comment.line);
  const end = Number(comment.line ?? comment.start_line);
  return [Math.min(start, end), Math.max(start, end)];
};

export const overlaps = (a, b) => {
  if (a.path !== b.path) return false;
  const [as, ae] = interval(a);
  const [bs, be] = interval(b);
  if (!Number.isFinite(as) || !Number.isFinite(bs) || as <= 0 || bs <= 0) return false;
  return as <= be && bs <= ae;
};

export const filterIncremental = (comments, existing) =>
  comments.filter((comment) => !existing.some((previous) => overlaps(comment, previous)));

export function clipAnalysis(markdown, limit = MAX_ANALYSIS_CHARS) {
  const text = typeof markdown === 'string' ? markdown.trim() : '';
  if (!text) return '';
  if (text.length <= limit) return text;
  const cut = text.slice(0, limit);
  const lineBreak = cut.lastIndexOf('\n');
  const clipped = (lineBreak > limit * 0.6 ? cut.slice(0, lineBreak) : cut).trimEnd();
  return `${clipped}\n\n…*(truncated)*`;
}

export const buildSummary = ({
  data, posted, total, unplaced, summaryOnly, checkpoint,
}) => {
  const summary = data.summary || {};
  const model = data.llm?.model || '';
  const skipped = /no items were selected/i.test(String(data.message || ''));
  const analysis = clipAnalysis(data.analysis);
  const analysisTokens = Number(data.analysis_meta?.usage?.total_tokens || 0);
  const lines = [
    MARKER,
    '### 🌙 Tsuki Review',
    '',
  ];
  if (skipped) {
    lines.push(
      `${SKIP_TEXT} — this PR only touches files outside the configured review selection.`,
    );
  } else if (data.message && total === 0) {
    lines.push(String(data.message));
  } else {
    lines.push(
      `Reviewed ${summary.files_reviewed ?? '?'} file(s): **${total}** finding(s)`
      + ` (${posted} inline`
      + `${unplaced.length ? `, ${unplaced.length} could not be anchored inline` : ''}`
      + `${summaryOnly.length ? `, ${summaryOnly.length} in summary` : ''}).`,
    );
  }
  if (model && (!skipped || analysis)) {
    const cached = Number(summary.cache_read_tokens || 0);
    const tokenPart = analysisTokens > 0
      ? `${summary.total_tokens ?? 0} review${cached ? ` (${cached} cached)` : ''} + ${analysisTokens} analysis tokens`
      : `${summary.total_tokens ?? '?'} tokens${cached ? ` (${cached} cached)` : ''}`;
    lines.push(
      '',
      `<sub>model \`${model}\` · ${tokenPart} · ${summary.elapsed ?? '?'}</sub>`,
    );
  }
  if (analysis) {
    const analysisPartial = data.analysis_meta?.declared_completion === 'partial'
      || data.analysis_meta?.status === 'partial';
    lines.push(
      '',
      `<details open><summary>Architecture & Behavior Impact${analysisPartial ? ' (partial)' : ''}</summary>`,
      '',
      analysis,
      '',
      '</details>',
    );
  }
  const incomplete = Array.isArray(data.manifest?.coverage?.failed)
    ? data.manifest.coverage.failed
    : [];
  if (incomplete.length > 0) {
    lines.push('', '<details><summary>Not reviewed</summary>', '');
    for (const item of incomplete.slice(0, MAX_DETAILS)) {
      const why = [item.classification, item.reason].filter(Boolean).join(': ');
      lines.push(`- \`${item.path}\`${why ? ` — ${why}` : ''}`);
    }
    if (incomplete.length > MAX_DETAILS) {
      lines.push(`- …and ${incomplete.length - MAX_DETAILS} more`);
    }
    lines.push('', '</details>');
  }
  const warnings = Array.isArray(data.warnings) ? data.warnings : [];
  if (warnings.length > 0) {
    lines.push('', '<details><summary>Reviewer warnings</summary>', '');
    for (const warning of warnings.slice(0, MAX_DETAILS)) {
      const where = warning.file ? `\`${warning.file}\` — ` : '';
      lines.push(`- ${where}${warning.message || 'unknown warning'}`);
    }
    if (warnings.length > MAX_DETAILS) {
      lines.push(`- …and ${warnings.length - MAX_DETAILS} more`);
    }
    lines.push('', '</details>');
  }
  if (unplaced.length > 0) {
    lines.push('', '<details><summary>Findings outside diff lines</summary>', '');
    for (const item of unplaced) {
      lines.push(`- \`${item.path}:${item.line}\` — ${item.body.split('\n')[0]}`);
    }
    lines.push('', '</details>');
  }
  if (summaryOnly.length > 0) {
    lines.push('', '<details><summary>Summary findings</summary>', '');
    for (const finding of summaryOnly) {
      const loc = finding.start_line ? `:${finding.start_line}` : '';
      lines.push(
        `- \`${finding.path}${loc}\` — ${formatBadge(finding)}${String(finding.content || finding.message || '').trim()}`,
      );
    }
    lines.push('', '</details>');
  }
  if (checkpoint?.head && checkpoint?.base) {
    lines.push('', `${CHECKPOINT_PREFIX} ${checkpoint.head} base=${checkpoint.base} -->`);
  }
  return lines.join('\n');
};

const isTransientTransportError = (err) => {
  const code = err?.cause?.code || err?.code || '';
  if (['UND_ERR_SOCKET', 'ECONNRESET', 'ETIMEDOUT', 'EPIPE', 'EAI_AGAIN'].includes(code)) {
    return true;
  }
  return err?.name === 'TypeError' && /fetch failed/i.test(String(err?.message || ''));
};

export const apiRequest = async (api, token, reqPath, opts = {}) => {
  const method = (opts.method || 'GET').toUpperCase();
  const maxAttempts = opts.retries ?? (['GET', 'HEAD', 'PATCH', 'PUT'].includes(method) ? 3 : 2);
  let lastErr;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const res = await fetch(`${api}${reqPath}`, {
        ...opts,
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          ...(opts.headers || {}),
        },
      });
      if ([502, 503, 504].includes(res.status) && attempt < maxAttempts && method !== 'POST') {
        await new Promise((resolve) => setTimeout(resolve, 250 * attempt));
        continue;
      }
      if (!res.ok) {
        throw Object.assign(new Error(`GitHub request failed: ${res.status}`), { status: res.status });
      }
      return res.status === 204 ? null : res.json();
    } catch (err) {
      lastErr = err;
      if (attempt < maxAttempts && isTransientTransportError(err)) {
        await new Promise((resolve) => setTimeout(resolve, 150 * attempt));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
};

const existingComments = async (api, token, repo, pr) => {
  const list = await apiRequest(api, token, `/repos/${repo}/pulls/${pr}/comments?per_page=100`);
  return (list || []).filter((comment) => comment.user?.login === 'tsukiassistant[bot]');
};

export const checkpointFrom = (data, { reviewedHead, baseSha, enabled = true } = {}) => {
  const coverage = data?.manifest?.coverage;
  const failed = Array.isArray(coverage?.failed) ? coverage.failed : [];
  const status = String(data?.status || '');
  const complete = Boolean(coverage) && failed.length === 0 && status !== 'partial' && status !== 'failed';
  if (!complete || !enabled || !reviewedHead || !baseSha) return null;
  return { head: reviewedHead, base: baseSha };
};

export function safeFix(finding, source) {
  const start = Number(finding.start_line ?? finding.end_line);
  const end = Number(finding.end_line ?? finding.start_line);
  const replacement = finding.suggestion_code;
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 1 || end < start
      || end - start >= 20 || typeof replacement !== 'string' || !replacement.trim()
      || replacement.includes('```') || replacement.split('\n').length > 20
      || typeof finding.existing_code !== 'string' || typeof source !== 'string') return '';
  const lines = source.replace(/\r\n/g, '\n').split('\n');
  const original = lines.slice(start - 1, end).join('\n');
  const clean = (text) => text.replace(/\r\n/g, '\n').replace(/\n$/, '');
  if (end > lines.length || !original.trim() || clean(finding.existing_code) !== original
      || clean(replacement) === original) return '';
  return clean(replacement);
}

export async function publish({ api, token, repo, pr, sha, inline, summary }) {
  const prPath = `/repos/${repo}/pulls/${pr}`;
  const current = await apiRequest(api, token, prPath);
  if (current.head.sha !== sha || current.state !== 'open') {
    throw Error('PR closed or head changed');
  }

  const batches = [];
  for (let i = 0; i < inline.length; i += BATCH_SIZE) {
    batches.push(inline.slice(i, i + BATCH_SIZE));
  }

  if (batches.length === 0) {
    await apiRequest(api, token, `${prPath}/reviews`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        commit_id: sha,
        event: 'COMMENT',
        body: summary(0, []),
        comments: [],
      }),
    });
    return 0;
  }

  // Post additional overflow batches (>50 inline comments) first, and attach
  // the summary body to the final review batch so the count reflects exact
  // inline placement.
  let posted = 0;
  const unplaced = [];
  for (let idx = 0; idx < batches.length; idx++) {
    const batch = batches[idx];
    const isLast = idx === batches.length - 1;
    try {
      await apiRequest(api, token, `${prPath}/reviews`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          commit_id: sha,
          event: 'COMMENT',
          body: isLast ? summary(posted + batch.length, unplaced) : '',
          comments: batch,
        }),
      });
      posted += batch.length;
    } catch (err) {
      if (err.status !== 422) throw err;
      unplaced.push(...batch);
      if (isLast) {
        await apiRequest(api, token, `${prPath}/reviews`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            commit_id: sha,
            event: 'COMMENT',
            body: summary(posted, unplaced),
            comments: [],
          }),
        });
      }
    }
  }
  return posted;
}

export async function ensureCheckRun({
  api = DEFAULT_API, token, repo, head, checkRunId, checkName = 'Tsuki Review', detailsUrl, silent = false,
}) {
  if (!token || !repo || !head) return checkRunId || null;
  try {
    if (checkRunId) {
      const body = {
        status: 'in_progress',
        output: {
          title: 'Reviewing pull request',
          summary: 'OpenCodeReview is analyzing changes on GitHub Actions.',
        },
      };
      if (detailsUrl) body.details_url = detailsUrl;
      await apiRequest(api, token, `/repos/${repo}/check-runs/${checkRunId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      return String(checkRunId);
    }
    const body = {
      name: checkName,
      head_sha: head,
      status: 'in_progress',
      started_at: new Date().toISOString(),
      output: {
        title: 'Reviewing pull request',
        summary: 'OpenCodeReview is analyzing changes on GitHub Actions.',
      },
    };
    if (detailsUrl) body.details_url = detailsUrl;
    const created = await apiRequest(api, token, `/repos/${repo}/check-runs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    return created?.id ? String(created.id) : null;
  } catch (err) {
    if (!silent) console.error(`check-run start skipped (${err.message})`);
    return checkRunId || null;
  }
}

export async function completeCheckRun({
  api = DEFAULT_API, token, repo, checkRunId, conclusion = 'success', title = 'Tsuki Review', summary = '', silent = false,
}) {
  if (!token || !repo || !checkRunId) return false;
  try {
    await apiRequest(api, token, `/repos/${repo}/check-runs/${checkRunId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        status: 'completed',
        completed_at: new Date().toISOString(),
        conclusion,
        output: {
          title: String(title || 'Tsuki Review').slice(0, 255),
          summary: String(summary || '').slice(0, 65000),
        },
      }),
    });
    return true;
  } catch (err) {
    if (!silent) console.error(`check-run completion failed (${err.message})`);
    return false;
  }
}

const flag = (env, name, fallback = true) => {
  const value = String(env[name] ?? '').trim().toLowerCase();
  if (!value) return fallback;
  return value !== 'false' && value !== '0' && value !== 'no';
};

export async function publishReviewResult({
  api = DEFAULT_API, token, repo, pr, sha, baseSha, reviewedHead, workdir,
  data, checkRunId, env = process.env, silent = false,
}) {
  const findings = Array.isArray(data.comments) ? data.comments : [];
  const skipped = /no items were selected/i.test(String(data.message || ''));

  const { inline: selected, summaryOnly } = partitionFindings(findings, {
    routeSeverityBelow: env.OCR_ROUTE_SEVERITY_BELOW || '',
    routeCategories: String(env.OCR_ROUTE_CATEGORIES || '')
      .split(',')
      .map((v) => v.trim())
      .filter(Boolean),
  });

  if ((reviewedHead || sha) !== sha || !/^[a-f0-9]{40}$/.test(sha)) {
    throw Error('Review head mismatch');
  }

  const validatedInline = selected.map((finding) => {
    const source = finding.suggestion_code && finding.path
      ? readSourceAtHead(finding.path, { workdir })
      : undefined;
    return { ...finding, suggestion_code: safeFix(finding, source) };
  });

  let inline = toInlineComments(validatedInline);
  if (flag(env, 'OCR_INCREMENTAL', true)) {
    try {
      const botComments = await existingComments(api, token, repo, pr);
      inline = filterIncremental(inline, botComments);
    } catch (err) {
      if (!silent) console.error(`incremental lookup failed (${err.message})`);
    }
  }

  const checkpoint = checkpointFrom(data, {
    reviewedHead: reviewedHead || sha,
    baseSha,
    enabled: flag(env, 'OCR_CHECKPOINT', true),
  });

  let renderedSummary = '';
  const posted = await publish({
    api,
    token,
    repo,
    pr,
    sha,
    inline,
    summary: (count, unplaced = []) => {
      renderedSummary = buildSummary({
        data,
        posted: count,
        total: findings.length,
        unplaced,
        summaryOnly,
        checkpoint,
      });
      return renderedSummary;
    },
  });

  const hasAnalysis = Boolean(typeof data.analysis === 'string' && data.analysis.trim());
  await completeCheckRun({
    api,
    token,
    repo,
    checkRunId,
    conclusion: skipped && !hasAnalysis ? 'skipped' : 'success',
    title: skipped
      ? (hasAnalysis ? 'Architecture & behavior impact reviewed' : SKIP_TEXT)
      : `Reviewed ${data.summary?.files_reviewed ?? '?'} file(s): ${findings.length} finding(s) (${posted} inline)`,
    summary: renderedSummary,
    silent,
  });

  return { posted, total: findings.length, skipped: skipped && !hasAnalysis };
}
