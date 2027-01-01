// Publish OpenCodeReview JSON findings as a native GitHub PR Review and update
// the associated GitHub Check Run. Supports silent logging mode for private
// repositories executed on a public GitHub Actions runner.

import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_API = 'https://api.github.com';
export const MARKER = '<!-- ocr-summary -->';
export const CHECKPOINT_PREFIX = '<!-- ocr-checkpoint:';
const CHECKPOINT_LINE_RE = /^<!--\s*ocr-checkpoint:[^>]*-->\s*$/gm;
export const ROUND_RE = /<!--\s*ocr-round:\s*(\d+)\s*-->/;
const CARRIED_MARKER = '<!-- ocr-carried -->';
const CARRIED_LINE_RE = /^<!-- ocr-carried -->.*$\n?/gm;
export const SKIP_TEXT = 'No reviewable code changes';
const MAX_DETAILS = 10;

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const DEFAULT_SKIP = [
  String.raw`(^|/)(node_modules|vendor|dist|build|out|target|\.venv|venv|__pycache__)/`,
  String.raw`(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|Pipfile\.lock|go\.sum|Cargo\.lock|composer\.lock|Gemfile\.lock)$`,
  String.raw`\.(min\.js|min\.css|map|pb\.go|generated\.(go|ts|js))$`,
  String.raw`(^|/)\.?generated/`,
];

const DEFAULT_RUBRIC = [
  'Severity rubric (applies to every finding).',
  'Use severity high or critical only for a defect you can demonstrate: name the concrete input, state or call sequence that triggers it, state the wrong result it produces (a wrong value, crash, hang, data loss or security exposure), and quote the code path that produces it in backticks.',
  'A finding that lacks any of the three is severity medium or low. So are style, naming, duplication, comments and documentation, test structure, missing tests, and risks phrased as could, might or consider.',
  'When unsure, choose medium.',
].join(' ');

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

export function prepareRuleFile({ baseRule = { rules: [] }, env = process.env, outPath } = {}) {
  const base = baseRule && typeof baseRule === 'object' ? baseRule : { rules: [] };
  const rubricSetting = String(env.OCR_SEVERITY_RUBRIC ?? 'true').trim();
  const rubric = /^(false|0|no)$/i.test(rubricSetting)
    ? ''
    : (/^(true|1|yes)$/i.test(rubricSetting) ? DEFAULT_RUBRIC : rubricSetting);
  const shared = [rubric, String(env.OCR_INSTRUCTION || '').trim()].filter(Boolean).join('\n\n');
  const rules = (Array.isArray(base.rules) ? base.rules : []).map((entry) => (
    shared && entry && typeof entry === 'object'
      ? { ...entry, rule: [entry.rule, shared].filter(Boolean).join('\n\n') }
      : entry
  ));
  if (shared) {
    rules.push({ path: '**', merge_system_rule: true, rule: shared });
  }
  const patterns = (name) => String(env[name] || '')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  const include = patterns('OCR_INCLUDE');
  const exclude = patterns('OCR_EXCLUDE');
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

export const severityPrefix = (severity) => {
  const rank = severityRank(severity);
  if (rank >= 3) return 'Important — ';
  if (rank >= 1) return 'Nit — ';
  return '';
};

export const shouldSkipPath = (filePath, patterns = DEFAULT_SKIP) =>
  patterns.some((pattern) => new RegExp(pattern).test(String(filePath)));

const findingKey = (finding) =>
  `${finding.path}|${finding.category || ''}|${String(
    finding.existing_code || finding.content || '',
  ).trim().slice(0, 120)}`;

export const dedupeFindings = (findings) => {
  const seen = new Map();
  for (const finding of findings) {
    const key = findingKey(finding);
    const previous = seen.get(key);
    if (!previous || severityRank(finding.severity) > severityRank(previous.severity)) {
      seen.set(key, finding);
    }
  }
  return [...seen.values()];
};

export const quotesCode = (finding) =>
  /`[^`\n]+`/.test(String(finding?.content || finding?.message || ''));

export const demoteUnquoted = (findings) => findings.map((finding) => (
  finding && severityRank(finding.severity) >= 3 && !quotesCode(finding)
    ? { ...finding, severity: 'medium', demoted_from: finding.severity }
    : finding
));

export const normalizeFindings = (
  findings,
  {
    maxNits = 3,
    skipPatterns = DEFAULT_SKIP,
    routeSeverityBelow = '',
    routeCategories = [],
    demote = false,
  } = {},
) => {
  const relevant = (demote ? demoteUnquoted(findings) : findings).filter(
    (finding) => finding && finding.path && !shouldSkipPath(finding.path, skipPatterns),
  );
  const unique = dedupeFindings(relevant).sort(
    (a, b) => severityRank(b.severity) - severityRank(a.severity),
  );
  const threshold = severityRank(routeSeverityBelow);
  const categories = new Set(
    (routeCategories || []).map((value) => String(value).trim().toLowerCase()).filter(Boolean),
  );
  const routed = (finding) => {
    const rank = severityRank(finding.severity);
    if (threshold > 0 && rank > 0 && rank <= threshold) return true;
    return categories.has(String(finding.category || '').trim().toLowerCase());
  };
  const keepInline = unique.filter((finding) => !routed(finding));
  const important = keepInline.filter((finding) => severityRank(finding.severity) >= 3);
  const nits = keepInline.filter((finding) => severityRank(finding.severity) < 3);
  return {
    inline: [...important, ...nits.slice(0, maxNits)],
    deferred: [...nits.slice(maxNits), ...unique.filter(routed)],
  };
};

export const commentBody = (finding) => {
  const text = `${severityPrefix(finding.severity)}${String(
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

export const previousRound = (body) => {
  const text = String(body || '');
  if (!text.includes(MARKER)) return 0;
  const match = ROUND_RE.exec(text);
  if (match) return Number(match[1]);
  return text.includes(SKIP_TEXT) ? 0 : 1;
};

export const buildSummary = ({
  data, posted, total, failed, deferred, checkpoint, round = 0, nitsSummaryOnly = false,
}) => {
  const summary = data.summary || {};
  const model = data.llm?.model || '';
  const skipped = /no items were selected/i.test(String(data.message || ''));
  const lines = [
    MARKER,
    '### 🌙 Tsuki Review',
    '',
  ];
  if (skipped) {
    lines.push(
      `${SKIP_TEXT} — this PR only touches docs, generated files, `
      + 'or file types Tsuki does not review.',
    );
  } else if (data.message) {
    lines.push(String(data.message));
  } else {
    lines.push(
      `Reviewed ${summary.files_reviewed ?? '?'} file(s): **${total}** finding(s)`
      + ` (${posted} inline${failed.length ? `, ${failed.length} in this summary` : ''}`
      + `${deferred.length ? `, ${deferred.length} additional in this summary` : ''}).`,
    );
  }
  if (model && !skipped) {
    const cached = Number(summary.cache_read_tokens || 0);
    lines.push(
      '',
      `<sub>model \`${model}\` · ${summary.total_tokens ?? '?'} tokens`
      + `${cached ? ` (${cached} cached)` : ''} · ${summary.elapsed ?? '?'}</sub>`,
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
  if (failed.length > 0) {
    lines.push('', '<details><summary>Findings the reviewer could not place inline</summary>', '');
    for (const item of failed) {
      lines.push(`- \`${item.path}:${item.line}\` — ${item.body.split('\n')[0]}`);
    }
    lines.push('', '</details>');
  }
  if (deferred.length > 0) {
    const title = nitsSummaryOnly
      ? 'Nits (listed here only: inline threads are opened for nits on the first review)'
      : 'Additional findings';
    lines.push('', `<details><summary>${title}</summary>`, '');
    for (const finding of deferred) {
      lines.push(
        `- \`${finding.path}\` — ${String(finding.content || finding.message || '').trim()}`,
      );
    }
    lines.push('', '</details>');
  }
  if (round > 0) lines.push('', `<!-- ocr-round: ${round} -->`);
  if (checkpoint?.head && checkpoint?.base) {
    lines.push('', `${CHECKPOINT_PREFIX} ${checkpoint.head} base=${checkpoint.base} -->`);
  }
  return lines.join('\n');
};

export const carryForwardSummary = (body, { head, base, previousHead }) => {
  const short = (sha) => String(sha || '').slice(0, 7);
  const note = `${CARRIED_MARKER} _Rebased, patch unchanged; previous review carried forward_`
    + ` (\`${short(previousHead)}\` → \`${short(head)}\`, base \`${short(base)}\`).`;
  const lines = String(body || '')
    .replace(CHECKPOINT_LINE_RE, '')
    .replace(CARRIED_LINE_RE, '')
    .replace(/\n{3,}/g, '\n\n')
    .trimEnd()
    .split('\n');
  const header = lines.findIndex((line) => line.startsWith('### '));
  lines.splice(header >= 0 ? header + 1 : lines.length, 0, '', note);
  return `${lines.join('\n').replace(/\n{3,}/g, '\n\n')}\n\n${CHECKPOINT_PREFIX} ${head} base=${base} -->`;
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

export const findSticky = async (api, token, repo, pr) => {
  let latest = null;
  for (let page = 1; ; page++) {
    const reviews = await apiRequest(api, token, `/repos/${repo}/pulls/${pr}/reviews?per_page=100&page=${page}`);
    for (const review of reviews) {
      if (review.user?.login === 'tsukiassistant[bot]' && review.body?.startsWith(MARKER)) {
        latest = review;
      }
    }
    if (reviews.length < 100) return latest;
  }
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
  const post = (comments) => apiRequest(api, token, `${prPath}/reviews`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      commit_id: sha,
      event: 'COMMENT',
      body: summary(comments.length),
      comments,
    }),
  });
  try {
    await post(inline);
    return inline.length;
  } catch (err) {
    if (err.status !== 422 || !inline.length) throw err;
    await post([]);
    return 0;
  }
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

export async function publishCarryForward({
  api = DEFAULT_API, token, repo, pr, head, base, previousHead, checkRunId, silent = false,
}) {
  const sticky = await findSticky(api, token, repo, pr);
  if (!sticky) return false;
  const carriedBody = carryForwardSummary(sticky.body, { head, base, previousHead });
  await publish({
    api,
    token,
    repo,
    pr,
    sha: head,
    inline: [],
    summary: () => carriedBody,
  });
  await completeCheckRun({
    api,
    token,
    repo,
    checkRunId,
    conclusion: 'success',
    title: 'Previous review carried forward (unchanged rebase)',
    summary: carriedBody,
    silent,
  });
  return true;
}

export async function publishReviewResult({
  api = DEFAULT_API, token, repo, pr, sha, baseSha, reviewedHead, workdir,
  data, checkRunId, env = process.env, silent = false,
}) {
  const findings = Array.isArray(data.comments) ? data.comments : [];
  let sticky = null;
  try {
    sticky = await findSticky(api, token, repo, pr);
  } catch (err) {
    if (!silent) console.error(`sticky lookup failed (${err.message})`);
  }
  const prior = previousRound(sticky?.body);
  const skipped = /no items were selected/i.test(String(data.message || ''));
  const round = skipped ? prior : prior + 1;
  const nitsSummaryOnly = prior >= 1 && flag(env, 'OCR_NITS_FIRST_ROUND_ONLY', true);

  const { inline: selected, deferred } = normalizeFindings(findings, {
    maxNits: nitsSummaryOnly ? 0 : Number(env.OCR_MAX_NITS || 3),
    demote: flag(env, 'OCR_DEMOTE_UNQUOTED_IMPORTANT', false),
    routeSeverityBelow: env.OCR_ROUTE_SEVERITY_BELOW || '',
    routeCategories: String(env.OCR_ROUTE_CATEGORIES || '')
      .split(',')
      .map((v) => v.trim())
      .filter(Boolean),
  });

  if ((reviewedHead || sha) !== sha || !/^[a-f0-9]{40}$/.test(sha)) {
    throw Error('Review head mismatch');
  }

  const candidates = [];
  for (const finding of [...selected, ...deferred]) {
    const source = finding.suggestion_code && finding.path
      ? readSourceAtHead(finding.path, { workdir })
      : undefined;
    const fix = safeFix(finding, source);
    if (fix && deferred.includes(finding)) {
      deferred.splice(deferred.indexOf(finding), 1);
      selected.push(finding);
    }
    if (selected.includes(finding)) {
      candidates.push({ ...finding, suggestion_code: fix });
    }
  }

  let inline = toInlineComments(candidates);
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
    inline: inline.slice(0, 50),
    summary: (count) => {
      renderedSummary = buildSummary({
        data,
        posted: count,
        total: findings.length,
        failed: inline.slice(count),
        deferred,
        checkpoint,
        round,
        nitsSummaryOnly,
      });
      return renderedSummary;
    },
  });

  await completeCheckRun({
    api,
    token,
    repo,
    checkRunId,
    conclusion: skipped ? 'skipped' : 'success',
    title: skipped
      ? SKIP_TEXT
      : `Reviewed ${data.summary?.files_reviewed ?? '?'} file(s): ${findings.length} finding(s) (${posted} inline)`,
    summary: renderedSummary,
    silent,
  });

  return { posted, total: findings.length, skipped };
}
