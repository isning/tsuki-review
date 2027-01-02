// GitHub Actions runner entrypoint for Tsuki Review.
//
// Decrypts the AES-256-GCM dispatch envelope, mints a single-repository
// TsukiAssistant installation token, clones the target PR on GitHub's runner,
// executes official OpenCodeReview through a local SSE-to-JSON streaming
// adapter, and publishes the native PR Review + Check Run. When the target
// repository is private, all sensitive identifiers are masked and console
// output is silenced so public Actions logs reveal zero private repository
// names, paths, diffs, or review comments.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { deriveEnvelopeKey, openEnvelope } from './envelope.mjs';
import { startLlmStreamProxy } from './llm-stream-proxy.mjs';
import {
  DEFAULT_API,
  apiRequest,
  buildBackground,
  completeCheckRun,
  ensureCheckRun,
  prepareRuleOverlay,
  publishReviewResult,
} from './post-review.mjs';

const b64url = (input) => Buffer.from(input).toString('base64url');

const appJwt = (appId, privateKeyPem) => {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = b64url(JSON.stringify({ iat: now - 60, exp: now + 540, iss: appId }));
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(`${header}.${payload}`);
  return `${header}.${payload}.${signer.sign(privateKeyPem, 'base64url')}`;
};

export async function mintRepoToken({ api = DEFAULT_API, appId, privateKeyPem, repo }) {
  if (!/^isning\/[a-z0-9_.-]+$/i.test(repo)) {
    throw new Error('Unexpected target repository');
  }
  const jwt = appJwt(appId, privateKeyPem);
  const installation = await apiRequest(api, jwt, `/repos/${repo}/installation`);
  const result = await apiRequest(api, jwt, `/app/installations/${installation.id}/access_tokens`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repositories: [repo.split('/')[1]] }),
  });
  return result.token;
}

const emitMask = (out, value) => {
  if (!out || typeof value !== 'string') return;
  for (const line of value.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.length >= 4) {
      out(`::add-mask::${trimmed}`);
    }
  }
};

const redactSecrets = (text, secrets) => {
  let out = String(text || '');
  for (const secret of secrets) {
    if (secret && secret.length >= 4) {
      out = out.split(secret).join('[REDACTED]');
    }
  }
  return out;
};

const runGit = (cwd, args, secrets = []) => {
  try {
    return execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    const stderr = redactSecrets(err?.stderr?.toString?.() || err?.message || 'git command failed', secrets);
    throw new Error(`git ${args[0]} failed: ${stderr.trim()}`);
  }
};

const TOKEN_REFRESH_AGE_MS = 40 * 60 * 1000;

const runProcessAsync = (cmd, args, { cwd, env, signal, maxBytes = 16 * 1024 * 1024 }) =>
  new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const errChunks = [];
    let errBytes = 0;
    let abortedSignal = null;
    const onAbort = () => {
      abortedSignal = signal?.reason || 'SIGTERM';
      child.kill('SIGTERM');
    };
    if (signal) {
      if (signal.aborted) {
        onAbort();
      } else {
        signal.addEventListener('abort', onAbort, { once: true });
      }
    }
    child.stdout.resume();
    child.stderr.on('data', (chunk) => {
      if (errBytes < maxBytes) {
        const slice = chunk.subarray(0, maxBytes - errBytes);
        errChunks.push(slice);
        errBytes += slice.length;
      }
    });
    child.on('error', (err) => {
      if (signal) signal.removeEventListener('abort', onAbort);
      reject(err);
    });
    child.on('close', (status, termSignal) => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve({
        status,
        signal: abortedSignal || termSignal || null,
        stderr: Buffer.concat(errChunks).toString('utf8'),
      });
    });
  });

const removeWorktreeEntry = (targetPath) => {
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isDirectory()) {
      fs.rmSync(targetPath, { recursive: true });
    } else {
      fs.unlinkSync(targetPath);
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
};

const isTruthyFlag = (value) => {
  const normalized = String(value ?? '').trim().toLowerCase();
  return normalized === 'true' || normalized === '1' || normalized === 'yes';
};

// Ensure the entire `.opencodereview/` tree (both `rule.json` and any referenced
// `.md`/`.txt`/`.markdown` rule files) in the checked-out PR worktree always
// matches the trusted `base` branch — never untrusted PR head edits or symlinks.
export const pinTrustedBaseRule = (workdir, baseRef) => {
  const repoRuleDir = path.join(workdir, '.opencodereview');
  removeWorktreeEntry(repoRuleDir);

  const lsTree = spawnSync('git', ['ls-tree', '-r', '-z', `origin/${baseRef}`, '--', '.opencodereview'], {
    cwd: workdir,
    encoding: 'utf8',
    maxBuffer: 4 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  if (lsTree.status === 0 && lsTree.stdout) {
    const realWorkdir = fs.realpathSync(workdir);
    for (const record of lsTree.stdout.split('\0')) {
      if (!record) continue;
      const tabIdx = record.indexOf('\t');
      if (tabIdx < 0) continue;
      const meta = record.slice(0, tabIdx).trim().split(/\s+/);
      const relPath = record.slice(tabIdx + 1);
      const [mode, type, oid] = meta;
      if (type !== 'blob' || (mode !== '100644' && mode !== '100755')) continue;
      if (!relPath.startsWith('.opencodereview/') || relPath.split('/').includes('..')) continue;
      const dest = path.resolve(realWorkdir, relPath);
      if (!dest.startsWith(realWorkdir + path.sep)) continue;

      const blob = spawnSync('git', ['cat-file', 'blob', oid], {
        cwd: workdir,
        maxBuffer: 8 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      if (blob.status === 0 && blob.stdout) {
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, blob.stdout);
      }
    }
  }

  const repoRulePath = path.join(repoRuleDir, 'rule.json');
  if (fs.existsSync(repoRulePath)) {
    try {
      return JSON.parse(fs.readFileSync(repoRulePath, 'utf8'));
    } catch {
      return null;
    }
  }
  return null;
};

export async function runDispatch({
  env = process.env,
  log = (msg) => console.error(msg),
  maskOut = (line) => console.log(line),
  nowMs = () => Date.now(),
  signal,
} = {}) {
  const api = env.GITHUB_API_URL || DEFAULT_API;
  const gitBaseUrl = (env.GIT_BASE_URL || 'https://github.com').replace(/\/$/, '');
  const appId = env.TSUKI_APP_ID;
  const privateKeyPem = env.TSUKI_APP_PRIVATE_KEY;
  const llmToken = env.OCR_LLM_TOKEN;
  const llmModel = env.OCR_LLM_MODEL || 'group/code-review';
  const llmUrl = env.OCR_LLM_URL;
  const ocrBin = env.OCR_BIN || path.join(os.homedir(), '.cache', 'tsuki-ocr-cli', 'ocr');

  if (!env.TSUKI_ENVELOPE || !appId || !privateKeyPem || !llmUrl || !llmToken || !llmModel) {
    throw new Error('Missing required Tsuki runner secrets/variables (TSUKI_ENVELOPE, TSUKI_APP_ID, TSUKI_APP_PRIVATE_KEY, OCR_LLM_URL, OCR_LLM_API_KEY, OCR_LLM_MODEL)');
  }

  emitMask(maskOut, llmToken);
  emitMask(maskOut, llmUrl);
  try {
    emitMask(maskOut, new URL(llmUrl).host);
  } catch { /* ignore invalid URL before proxy validation */ }

  const key = deriveEnvelopeKey(privateKeyPem);
  const payload = openEnvelope(env.TSUKI_ENVELOPE, key);
  const { repo, pr, base, head, instruction, checkpoint } = payload;
  if (!/^isning\/[a-z0-9_.-]+$/i.test(repo) || !Number.isInteger(Number(pr)) || !base || !/^[a-f0-9]{40}$/i.test(head)) {
    throw new Error('Invalid target PR fields in dispatch envelope');
  }

  let silent = Boolean(payload.isPrivate);
  if (silent && env.GITHUB_ACTIONS === 'true') {
    emitMask(maskOut, repo);
    emitMask(maskOut, repo.split('/')[1]);
    emitMask(maskOut, head);
    if (instruction) emitMask(maskOut, instruction);
  }

  let token = await mintRepoToken({ api, appId, privateKeyPem, repo });
  let tokenMintedAt = nowMs();
  const knownSecrets = [token, llmToken, llmUrl];
  emitMask(maskOut, token);

  const ensureFreshToken = async () => {
    if (nowMs() - tokenMintedAt < TOKEN_REFRESH_AGE_MS) {
      return token;
    }
    const refreshed = await mintRepoToken({ api, appId, privateKeyPem, repo });
    token = refreshed;
    tokenMintedAt = nowMs();
    knownSecrets.push(refreshed);
    emitMask(maskOut, refreshed);
    return token;
  };

  const procAbort = new AbortController();
  const forwardCancel = (sigName) => {
    if (!procAbort.signal.aborted) procAbort.abort(sigName);
  };
  const onSigInt = () => forwardCancel('SIGINT');
  const onSigTerm = () => forwardCancel('SIGTERM');
  process.once('SIGINT', onSigInt);
  process.once('SIGTERM', onSigTerm);
  if (signal) {
    if (signal.aborted) forwardCancel(signal.reason || 'ABORT');
    else signal.addEventListener('abort', () => forwardCancel(signal.reason || 'ABORT'), { once: true });
  }

  let activeCheckId = payload.checkRunId ? String(payload.checkRunId) : null;
  const scratchRoot = fs.mkdtempSync(path.join(env.RUNNER_TEMP || os.tmpdir(), 'tsuki-run-'));
  const streamProxy = env.OCR_STREAM_PROXY === 'false'
    ? null
    : await startLlmStreamProxy({ upstreamUrl: llmUrl });

  try {
    const prData = await apiRequest(api, token, `/repos/${repo}/pulls/${pr}`);
    if (prData.base?.repo?.private && !silent) {
      silent = true;
      if (env.GITHUB_ACTIONS === 'true') {
        emitMask(maskOut, repo);
        emitMask(maskOut, repo.split('/')[1]);
        emitMask(maskOut, head);
        if (instruction) emitMask(maskOut, instruction);
      }
    }
    if (silent && env.GITHUB_ACTIONS === 'true') {
      emitMask(maskOut, prData.title || '');
    }

    const say = (publicMsg, detailMsg = publicMsg) => {
      log(silent ? publicMsg : detailMsg);
    };

    if (prData.state !== 'open' || prData.head?.sha !== head) {
      await completeCheckRun({
        api,
        token,
        repo,
        checkRunId: activeCheckId,
        conclusion: 'cancelled',
        title: 'PR closed or head commit updated before review started',
        summary: 'A newer commit was pushed or the pull request was closed.',
        silent,
      });
      say('[tsuki] skipped stale delivery');
      return { status: 'cancelled' };
    }

    const detailsUrl = env.GITHUB_SERVER_URL && env.GITHUB_REPOSITORY && env.GITHUB_RUN_ID
      ? `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}`
      : undefined;

    activeCheckId = await ensureCheckRun({
      api,
      token,
      repo,
      head,
      checkRunId: activeCheckId,
      checkName: env.OCR_CHECK_NAME || 'Tsuki Review',
      detailsUrl,
      silent,
    });

    say('[tsuki] stage=checkout', `[tsuki] checking out ${repo}#${pr} (${head.slice(0, 7)})`);
    const workdir = path.join(scratchRoot, 'repo');
    fs.mkdirSync(workdir, { recursive: true });
    runGit(workdir, ['init', '-q'], [token]);

    const authedRemote = gitBaseUrl.startsWith('file://')
      ? `${gitBaseUrl}/${repo}.git`
      : `${gitBaseUrl.replace('://', `://x-access-token:${token}@`)}/${repo}.git`;
    const cleanRemote = `${gitBaseUrl}/${repo}.git`;

    runGit(workdir, ['remote', 'add', 'origin', authedRemote], [token]);
    const depth = Number(env.OCR_GIT_FETCH_DEPTH || 50);
    const depthArgs = depth > 0 ? [`--depth=${depth}`] : [];
    runGit(workdir, ['fetch', '-q', '--no-tags', ...depthArgs, 'origin', `+refs/heads/${base}:refs/remotes/origin/${base}`], [token]);
    runGit(workdir, ['fetch', '-q', '--no-tags', ...depthArgs, 'origin', `+refs/pull/${pr}/head:refs/remotes/origin/pr-${pr}`], [token]);

    const hasMergeBase = () => {
      const res = spawnSync('git', ['merge-base', `origin/${base}`, `refs/remotes/origin/pr-${pr}`], {
        cwd: workdir,
        stdio: 'ignore',
      });
      return res.status === 0;
    };
    if (depthArgs.length > 0 && !hasMergeBase()) {
      try {
        runGit(workdir, [
          'fetch', '-q', '--no-tags', '--deepen=200', 'origin',
          `+refs/heads/${base}:refs/remotes/origin/${base}`,
          `+refs/pull/${pr}/head:refs/remotes/origin/pr-${pr}`,
        ], [token]);
      } catch { /* fallback to unshallow below */ }
      if (!hasMergeBase()) {
        runGit(workdir, ['fetch', '-q', '--no-tags', '--unshallow', 'origin'], [token]);
      }
    }

    const ensureCommit = (sha) => {
      if (!sha || !/^[a-f0-9]{7,40}$/i.test(sha)) return false;
      if (spawnSync('git', ['cat-file', '-e', `${sha}^{commit}`], { cwd: workdir, stdio: 'ignore' }).status === 0) {
        return true;
      }
      try {
        runGit(workdir, ['fetch', '-q', '--no-tags', '--depth=50', 'origin', sha], [token]);
      } catch { /* ignore */ }
      return spawnSync('git', ['cat-file', '-e', `${sha}^{commit}`], { cwd: workdir, stdio: 'ignore' }).status === 0;
    };
    if (checkpoint?.head) ensureCommit(checkpoint.head);
    if (checkpoint?.base) ensureCommit(checkpoint.base);

    // Wipe repository credentials from .git/config before executing the LLM CLI.
    runGit(workdir, ['remote', 'set-url', 'origin', cleanRemote], [token]);
    runGit(workdir, ['checkout', '-q', `refs/remotes/origin/pr-${pr}`], [token]);

    const baseSha = runGit(workdir, ['rev-parse', `origin/${base}`], [token]).trim();
    const reviewedHead = runGit(workdir, ['rev-parse', `refs/remotes/origin/pr-${pr}`], [token]).trim();

    let fromRef = `origin/${base}`;
    if (checkpoint?.head && checkpoint?.base && baseSha === checkpoint.base && reviewedHead === head) {
      const isAncestor = spawnSync('git', ['merge-base', '--is-ancestor', checkpoint.head, reviewedHead], {
        cwd: workdir,
        stdio: 'ignore',
      }).status === 0;
      if (isAncestor) fromRef = checkpoint.head;
    }

    const baseRule = pinTrustedBaseRule(workdir, base);
    const ruleOverlayPath = path.join(scratchRoot, 'rule-overlay.json');
    const ruleOverlay = prepareRuleOverlay({
      baseRule,
      workdir,
      env: { ...env, OCR_INSTRUCTION: instruction || '' },
      outPath: ruleOverlayPath,
    });

    const ocrHome = path.join(scratchRoot, 'ocr-home');
    fs.mkdirSync(path.join(ocrHome, '.opencodereview'), { recursive: true });
    const ocrEnv = {
      ...env,
      HOME: ocrHome,
      OCR_LLM_TOKEN: llmToken,
      OCR_NO_UPDATE: '1',
    };
    delete ocrEnv.TSUKI_APP_PRIVATE_KEY;
    delete ocrEnv.TSUKI_ENVELOPE;
    delete ocrEnv.OCR_LLM_URL;

    const ocrConfig = (k, v) => {
      const res = spawnSync(ocrBin, ['config', 'set', k, v], {
        cwd: workdir,
        env: ocrEnv,
        stdio: ['ignore', 'ignore', 'pipe'],
      });
      if (res.status !== 0) {
        throw new Error(`ocr config set ${k} failed`);
      }
    };
    ocrConfig('llm.url', streamProxy ? streamProxy.url : llmUrl);
    ocrConfig('llm.model', llmModel);
    ocrConfig('llm.use_anthropic', env.OCR_USE_ANTHROPIC || 'false');
    ocrConfig('llm.protocol', env.OCR_LLM_PROTOCOL || 'openai');
    ocrConfig('llm.auth_header', env.OCR_LLM_AUTH_HEADER || 'Authorization');
    ocrConfig('llm.auth_token_cmd', 'printf "%s" "$OCR_LLM_TOKEN"');
    ocrConfig('language', env.OCR_LANGUAGE || 'Chinese');
    if (env.OCR_LLM_EXTRA_BODY) ocrConfig('llm.extra_body', env.OCR_LLM_EXTRA_BODY);

    const resultPath = path.join(scratchRoot, 'result.json');
    const reviewArgs = [
      'review',
      '--from', fromRef,
      '--to', `origin/pr-${pr}`,
      '--format', 'json',
      '--audience', 'agent',
      '--output', resultPath,
      '--concurrency', String(env.OCR_CONCURRENCY || '2'),
    ];
    if (ruleOverlay) reviewArgs.push('--rule', ruleOverlayPath);
    const background = buildBackground({ title: prData.title, body: prData.body });
    if (background) reviewArgs.push('--background', background);
    if (env.OCR_EFFORT) reviewArgs.push('--effort', env.OCR_EFFORT);
    if (isTruthyFlag(env.OCR_ANALYSIS)) {
      reviewArgs.push('--analysis');
      if (env.OCR_ANALYSIS_MAX_TOKENS_BUDGET && Number(env.OCR_ANALYSIS_MAX_TOKENS_BUDGET) > 0) {
        reviewArgs.push('--analysis-max-tokens-budget', String(Number(env.OCR_ANALYSIS_MAX_TOKENS_BUDGET)));
      }
    }
    if (env.OCR_TASK_TIMEOUT !== undefined && String(env.OCR_TASK_TIMEOUT).trim() !== '') {
      reviewArgs.push('--timeout', String(env.OCR_TASK_TIMEOUT).trim());
    }
    if (env.OCR_MAX_TOKENS_BUDGET && Number(env.OCR_MAX_TOKENS_BUDGET) > 0) {
      reviewArgs.push('--max-tokens-budget', String(Number(env.OCR_MAX_TOKENS_BUDGET)));
    }
    if (env.OCR_MAX_TOKENS) reviewArgs.push('--max-tokens', String(env.OCR_MAX_TOKENS));
    if (env.OCR_MAX_TOOLS) reviewArgs.push('--max-tools', String(env.OCR_MAX_TOOLS));

    say('[tsuki] stage=review', `[tsuki] running OpenCodeReview on ${repo}#${pr}`);
    let runRes = await runProcessAsync(ocrBin, reviewArgs, {
      cwd: workdir,
      env: ocrEnv,
      signal: procAbort.signal,
    });
    if (procAbort.signal.aborted) {
      throw new Error(`Review workflow cancelled (${procAbort.signal.reason || runRes.signal || 'signal'})`);
    }
    if ((runRes.status !== 0 || !fs.existsSync(resultPath) || fs.statSync(resultPath).size === 0)
        && env.OCR_LLM_FALLBACK_MODEL) {
      ocrConfig('llm.model', env.OCR_LLM_FALLBACK_MODEL);
      runRes = await runProcessAsync(ocrBin, reviewArgs, {
        cwd: workdir,
        env: ocrEnv,
        signal: procAbort.signal,
      });
      if (procAbort.signal.aborted) {
        throw new Error(`Review workflow cancelled (${procAbort.signal.reason || runRes.signal || 'signal'})`);
      }
    }

    if (!fs.existsSync(resultPath) || fs.statSync(resultPath).size === 0) {
      const stderrTail = redactSecrets(runRes.stderr || '', knownSecrets)
        .trim()
        .split('\n')
        .slice(-12)
        .join('\n');
      throw new Error(`OpenCodeReview produced no result JSON (rc=${runRes.status ?? 1})${stderrTail ? `:\n${stderrTail}` : ''}`);
    }

    // Installation tokens expire after 60 minutes; mint a fresh token if this run exceeded 40m.
    const publishToken = await ensureFreshToken();
    say('[tsuki] stage=publish', `[tsuki] publishing review to ${repo}#${pr}`);
    const data = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
    const published = await publishReviewResult({
      api,
      token: publishToken,
      repo,
      pr,
      sha: head,
      baseSha,
      reviewedHead,
      workdir,
      data,
      checkRunId: activeCheckId,
      env,
      silent,
    });

    say('[tsuki] completed', `[tsuki] published review for ${repo}#${pr} (${published.posted} inline / ${published.total} total)`);
    return { status: published.skipped ? 'skipped' : 'success', ...published };
  } catch (err) {
    const cleanErr = redactSecrets(err?.message || String(err), knownSecrets);
    const cancelled = /closed or head changed|workflow cancelled/i.test(cleanErr);
    let checkToken = token;
    try {
      checkToken = await ensureFreshToken();
    } catch { /* best-effort token refresh during error cleanup */ }
    await completeCheckRun({
      api,
      token: checkToken,
      repo,
      checkRunId: activeCheckId,
      conclusion: cancelled ? 'cancelled' : 'failure',
      title: cancelled ? 'Tsuki Review cancelled or PR updated' : 'Tsuki Review failed',
      summary: `\`\`\`text\n${cleanErr.slice(0, 8000)}\n\`\`\``,
      silent,
    });
    if (silent) {
      log('[tsuki] review failed (diagnostic details written to target PR check run)');
      throw new Error('Tsuki Review failed (details written to target PR check run)');
    }
    log(`[tsuki] review failed: ${cleanErr}`);
    throw err;
  } finally {
    process.removeListener('SIGINT', onSigInt);
    process.removeListener('SIGTERM', onSigTerm);
    if (streamProxy) await streamProxy.close().catch(() => {});
    fs.rmSync(scratchRoot, { recursive: true });
  }
}

const isMain = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  runDispatch().catch((err) => {
    console.error(err?.message || String(err));
    process.exit(1);
  });
}
