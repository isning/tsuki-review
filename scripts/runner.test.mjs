import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { deriveEnvelopeKey, openEnvelope, sealEnvelope } from './envelope.mjs';
import { startLlmStreamProxy } from './llm-stream-proxy.mjs';
import {
  apiRequest,
  buildSummary,
  partitionFindings,
  prepareRuleOverlay,
  publish,
  readSourceAtHead,
  safeFix,
  toInlineComments,
} from './post-review.mjs';
import { pinTrustedBaseRule, runDispatch } from './run-dispatch.mjs';

test('envelope key derivation is format-independent and rejects expired or tampered payloads', () => {
  const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pkcs1 = pair.privateKey.export({ type: 'pkcs1', format: 'pem' });
  const pkcs8CrLf = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).replace(/\n/g, '\r\n');
  const k1 = deriveEnvelopeKey(pkcs1);
  const k2 = deriveEnvelopeKey(pkcs8CrLf);
  assert.deepEqual(k1, k2);

  const nowSec = 1_800_000_000;
  const sealed = sealEnvelope({ iat: nowSec, repo: 'isning/secret-repo', pr: 12 }, k1);
  assert.ok(!sealed.includes('secret-repo'));
  assert.equal(openEnvelope(sealed, k2, { nowSec }).repo, 'isning/secret-repo');
  assert.throws(() => openEnvelope(sealed, k2, { nowSec: nowSec + 9000, maxAgeSec: 7200 }), /expired/);
  assert.throws(() => openEnvelope(`${sealed.slice(0, -2)}zz`, k2, { nowSec }));
});

test('local SSE-to-JSON proxy forces stream=true, reassembles tool_calls/reasoning, and rejects premature EOF', async () => {
  let mode = 'tool_stream';
  const receivedBodies = [];

  const upstream = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedBodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      if (mode === 'premature_eof') {
        res.write('data: {"id":"c1","choices":[{"index":0,"delta":{"content":"partial"}}]}\n\n');
        res.end();
        return;
      }
      res.write(': keep-alive\n\n');
      res.write('data: {"id":"chatcmpl-9","created":123,"model":"group/code-review","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"step 1... "}}]}\n\n');
      res.write('data: {"id":"chatcmpl-9","choices":[{"index":0,"delta":{"reasoning_content":"step 2","tool_calls":[{"index":0,"id":"call_1","type":"function","thought_signature":"sig_abc","function":{"name":"git_","arguments":"{\\"path\\":\\""}}]}}');
      res.write(']}\n\n');
      res.write('data: {"id":"chatcmpl-9","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"grep","arguments":"src/a.js\\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":20,"total_tokens":30}}\n\n');
      res.write('data: [DONE]\n\n');
      res.end();
    });
  });
  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const upstreamUrl = `http://127.0.0.1:${upstream.address().port}/v1`;
  const proxy = await startLlmStreamProxy({ upstreamUrl });

  try {
    const okRes = await fetch(`${proxy.url}/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer secret' },
      body: JSON.stringify({ model: 'group/code-review', messages: [{ role: 'user', content: 'hi' }] }),
    });
    assert.equal(okRes.status, 200);
    assert.equal(receivedBodies[0].stream, true);
    assert.deepEqual(receivedBodies[0].stream_options, { include_usage: true });

    const json = await okRes.json();
    assert.equal(json.id, 'chatcmpl-9');
    assert.equal(json.model, 'group/code-review');
    assert.equal(json.choices[0].finish_reason, 'tool_calls');
    assert.equal(json.choices[0].message.reasoning_content, 'step 1... step 2');
    assert.equal(json.choices[0].message.content, null);
    assert.equal(json.choices[0].message.tool_calls[0].thought_signature, 'sig_abc');
    assert.equal(json.choices[0].message.tool_calls[0].function.name, 'git_grep');
    assert.equal(json.choices[0].message.tool_calls[0].function.arguments, '{"path":"src/a.js"}');
    assert.equal(json.usage.total_tokens, 30);

    mode = 'premature_eof';
    const eofRes = await fetch(`${proxy.url}/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'group/code-review', messages: [] }),
    });
    assert.equal(eofRes.status, 502);
  } finally {
    await proxy.close();
    await new Promise((resolve) => upstream.close(resolve));
  }
});

test('prepareRuleOverlay resolves external .md rule references, and buildSummary renders analysis reports', () => {
  assert.equal(prepareRuleOverlay({ env: {} }), null);
  const withInstruction = prepareRuleOverlay({
    baseRule: { rules: [{ path: 'src/**', rule: 'Project rule', merge_system_rule: true }] },
    env: { OCR_INSTRUCTION: 'Check concurrency' },
  });
  assert.equal(withInstruction.rules.length, 2);
  assert.equal(withInstruction.rules[0].rule, 'Project rule\n\nCheck concurrency');

  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'tsuki-rule-md-'));
  try {
    fs.mkdirSync(path.join(tmpRepo, '.opencodereview', 'rules'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpRepo, '.opencodereview', 'rules', 'arch.md'),
      'Verify module boundaries and callers.\n',
    );
    const mdOverlay = prepareRuleOverlay({
      baseRule: {
        rules: [{ path: 'src/**', rule: '.opencodereview/rules/arch.md', merge_system_rule: true }],
      },
      workdir: tmpRepo,
      env: { OCR_INSTRUCTION: 'Focus on lock ordering' },
    });
    assert.equal(
      mdOverlay.rules[0].rule,
      'Verify module boundaries and callers.\n\nFocus on lock ordering',
    );
  } finally {
    fs.rmSync(tmpRepo, { recursive: true });
  }

  const summaryMd = buildSummary({
    data: {
      llm: { model: 'group/code-review' },
      summary: { files_reviewed: 2, total_tokens: 1200, cache_read_tokens: 400, elapsed: '12s' },
      analysis: '### Pre-merge maintainer decisions\n\n- Verify caller `syncState()` preserves retry order.',
      analysis_meta: { status: 'completed', declared_completion: 'complete', usage: { total_tokens: 650 } },
    },
    posted: 1,
    total: 1,
    unplaced: [],
    summaryOnly: [],
    checkpoint: { head: 'b'.repeat(40), base: 'c'.repeat(40) },
  });
  assert.match(summaryMd, /1200 review \(400 cached\) \+ 650 analysis tokens/);
  assert.match(summaryMd, /<details open><summary>Architecture & Behavior Impact<\/summary>/);
  assert.match(summaryMd, /Pre-merge maintainer decisions/);

  const items = [
    { path: 'a.js', start_line: 1, severity: 'low', category: 'test', content: 'low1' },
    { path: 'b.js', start_line: 2, severity: 'low', category: 'maintainability', content: 'low2' },
    { path: 'c.js', start_line: 3, severity: 'medium', category: 'style', content: 'med1' },
    { path: 'd.js', start_line: 4, severity: 'medium', category: 'bug', content: 'med2' },
    { path: 'e.js', severity: 'high', content: 'no-line' },
  ];
  const { inline, summaryOnly } = partitionFindings(items);
  assert.equal(inline.length, 4);
  assert.equal(summaryOnly.length, 1);
  assert.equal(summaryOnly[0].path, 'e.js');
});

test('readSourceAtHead confines file reads and blocks traversal and symlinks', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tsuki-src-'));
  const work = path.join(dir, 'repo');
  fs.mkdirSync(path.join(work, 'src'), { recursive: true });
  fs.writeFileSync(path.join(work, 'src', 'a.js'), 'let x = 1;\n');
  fs.writeFileSync(path.join(dir, 'outside.txt'), 'secret\n');
  fs.symlinkSync(path.join(dir, 'outside.txt'), path.join(work, 'src', 'sym.js'));

  assert.equal(readSourceAtHead('src/a.js', { workdir: work }), 'let x = 1;\n');
  assert.equal(readSourceAtHead('../outside.txt', { workdir: work }), undefined);
  assert.equal(readSourceAtHead('src/sym.js', { workdir: work }), undefined);
  fs.rmSync(dir, { recursive: true });
});

test('safeFix validates exact line match, publish falls back on HTTP 422, and apiRequest retries stale sockets', async (t) => {
  const f = {
    path: 'lib.js',
    start_line: 2,
    end_line: 3,
    severity: 'high',
    category: 'maintainability',
    existing_code: '  old\n  value',
    suggestion_code: '  newValue',
    content: 'Replace `old`',
  };
  assert.equal(safeFix(f, 'first\n old\n  value'), '');
  const fix = safeFix(f, 'first\n  old\n  value\n');
  assert.equal(fix, '  newValue');

  const [comment] = toInlineComments([{ ...f, suggestion_code: fix }]);
  assert.match(comment.body, /^\*\*\[high · maintainability\]\*\* Replace `old`/);

  const sha = 'a'.repeat(40);
  const writes = [];
  t.mock.method(globalThis, 'fetch', async (_url, opts) => {
    if (!opts?.method) return Response.json({ state: 'open', head: { sha } });
    writes.push(JSON.parse(opts.body));
    if (writes.length === 1) return new Response('', { status: 422 });
    return Response.json({ id: 1 });
  });
  const count = await publish({
    api: 'https://api.github.com',
    token: 'tok',
    repo: 'isning/demo',
    pr: 1,
    sha,
    inline: [comment],
    summary: (n, unplaced) => `Summary ${n} unplaced=${unplaced.length}`,
  });
  assert.equal(count, 0);
  assert.equal(writes.length, 2);
  assert.equal(writes[1].body, 'Summary 0 unplaced=1');
  assert.deepEqual(writes[1].comments, []);

  let attempts = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    attempts += 1;
    if (attempts === 1) {
      throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'UND_ERR_SOCKET' } });
    }
    return Response.json([{ id: 7 }]);
  });
  const recovered = await apiRequest('https://api.github.com', 'tok', '/repos/isning/demo/pulls/1/reviews');
  assert.equal(attempts, 2);
  assert.deepEqual(recovered, [{ id: 7 }]);
});

test('runDispatch reviews a private repo natively with trusted base rule.json and zero metadata leaked', async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'tsuki-runner-e2e-'));
  const bare = path.join(root, 'isning', 'ultra-secret-repo.git');
  const seed = path.join(root, 'seed');
  fs.mkdirSync(bare, { recursive: true });
  fs.mkdirSync(seed, { recursive: true });

  execFileSync('git', ['init', '--bare', '-q', '-b', 'main', bare]);
  execFileSync('git', ['-C', seed, 'init', '-q', '-b', 'main']);
  execFileSync('git', ['-C', seed, 'config', 'user.email', 'test@example.com']);
  execFileSync('git', ['-C', seed, 'config', 'user.name', 'Test']);
  fs.mkdirSync(path.join(seed, '.opencodereview', 'rules'), { recursive: true });
  fs.writeFileSync(
    path.join(seed, '.opencodereview', 'rule.json'),
    '{"rules":[{"path":"**/*","rule":".opencodereview/rules/arch.md","merge_system_rule":true}]}\n',
  );
  fs.writeFileSync(
    path.join(seed, '.opencodereview', 'rules', 'arch.md'),
    'trusted-base-arch-rule\n',
  );
  fs.writeFileSync(path.join(seed, 'confidential-auth.js'), 'header\n  badTokenCheck()\n  done()\n');
  execFileSync('git', ['-C', seed, 'add', '.']);
  execFileSync('git', ['-C', seed, 'commit', '-q', '-m', 'base']);
  execFileSync('git', ['-C', seed, 'push', '-q', bare, 'main:refs/heads/main']);

  execFileSync('git', ['-C', seed, 'checkout', '-q', '-b', 'pr']);
  // Attempt to tamper with rule.json, referenced .md rule, and add an extra file in the PR branch.
  fs.writeFileSync(path.join(seed, '.opencodereview', 'rule.json'), '{"rules":[]}\n');
  fs.writeFileSync(path.join(seed, '.opencodereview', 'rules', 'arch.md'), 'pwned-by-pr\n');
  fs.writeFileSync(path.join(seed, '.opencodereview', 'rules', 'untrusted.md'), 'untrusted\n');
  fs.writeFileSync(path.join(seed, 'confidential-auth.js'), 'header\n  badTokenCheck()\n  done()\n// update\n');
  execFileSync('git', ['-C', seed, 'commit', '-q', '-am', 'secret feature']);
  const prHead = execFileSync('git', ['-C', seed, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  execFileSync('git', ['-C', seed, 'push', '-q', bare, 'HEAD:refs/pull/42/head']);

  const mockOcr = path.join(root, 'mock-ocr');
  fs.writeFileSync(mockOcr, `#!/usr/bin/env bash
set -euo pipefail
if [ "\${1:-}" = "config" ]; then
  if [ "\${3:-}" = "llm.url" ]; then
    case "\${4:-}" in
      http://127.0.0.1:*) ;;
      *) echo "Expected loopback proxy URL, got \${4:-}" >&2; exit 3 ;;
    esac
  fi
  exit 0
fi
if ! grep -q "arch.md" .opencodereview/rule.json; then
  echo "Untrusted PR rule.json was not restored to base branch version" >&2
  exit 5
fi
if ! grep -q "trusted-base-arch-rule" .opencodereview/rules/arch.md; then
  echo "Untrusted PR rules/arch.md was not restored to base branch version" >&2
  exit 7
fi
if [ -e .opencodereview/rules/untrusted.md ]; then
  echo "Untrusted PR rules/untrusted.md was not purged" >&2
  exit 8
fi
saw_analysis=0
saw_high_effort=0
saw_zero_timeout=0
prev=""
for arg in "$@"; do
  if [ "$arg" = "--rule" ]; then
    echo "Expected native .opencodereview/rule.json resolution without --rule when no instruction override is set" >&2
    exit 6
  fi
  if [ "$arg" = "--analysis" ]; then
    saw_analysis=1
  fi
  if [ "$prev" = "--effort" ] && [ "$arg" = "high" ]; then
    saw_high_effort=1
  fi
  if [ "$prev" = "--timeout" ] && [ "$arg" = "0" ]; then
    saw_zero_timeout=1
  fi
  prev="$arg"
done
if [ "$saw_analysis" -ne 1 ] || [ "$saw_high_effort" -ne 1 ] || [ "$saw_zero_timeout" -ne 1 ]; then
  echo "Expected --analysis, --effort high, and --timeout 0 flags, got: $*" >&2
  exit 9
fi
if [ -n "\${OCR_LLM_URL:-}" ]; then
  echo "Upstream OCR_LLM_URL leaked into OCR child env" >&2
  exit 4
fi
if grep -q "ghs_ephemeral_secret" .git/config; then
  echo "Token leaked into .git/config" >&2
  exit 2
fi
echo "DEBUG confidential-auth.js internal snippet" >&2
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--output" ]; then out="$2"; shift 2; else shift; fi
done
cat > "$out" <<'JSON'
{
  "schema_version": "ocr.review-with-analysis/v2",
  "status": "success",
  "llm": { "model": "group/code-review" },
  "summary": { "files_reviewed": 1, "total_tokens": 512, "elapsed": "4s" },
  "analysis": "### Behavior Impact\\n\\n- Verified callers remain compatible.",
  "analysis_meta": { "status": "completed", "usage": { "total_tokens": 256 } },
  "manifest": { "coverage": { "failed": [] } },
  "comments": [
    {
      "path": "confidential-auth.js",
      "severity": "low",
      "category": "test",
      "start_line": 2,
      "end_line": 3,
      "existing_code": "  badTokenCheck()\\n  done()",
      "suggestion_code": "  goodTokenCheck()\\n  done()",
      "content": "Fix \`badTokenCheck()\` in confidential module"
    }
  ]
}
JSON
`);
  fs.chmodSync(mockOcr, 0o755);

  const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const keyPem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const envelope = sealEnvelope({
    v: 1,
    iat: Math.floor(Date.now() / 1000),
    repo: 'isning/ultra-secret-repo',
    pr: 42,
    base: 'main',
    head: prHead,
    isPrivate: true,
    checkRunId: '888',
  }, deriveEnvelopeKey(keyPem));

  const publicLogs = [];
  const maskLines = [];
  const postedReviews = [];
  const checkPatches = [];

  let tokenMintCount = 0;
  let fakeClockMs = 1_000_000;

  t.mock.method(globalThis, 'fetch', async (url, opts = {}) => {
    if (url.endsWith('/repos/isning/ultra-secret-repo/installation')) return Response.json({ id: 99 });
    if (url.endsWith('/app/installations/99/access_tokens')) {
      tokenMintCount += 1;
      return Response.json({ token: `ghs_ephemeral_secret_token_${tokenMintCount}` });
    }
    if (url.endsWith('/repos/isning/ultra-secret-repo/pulls/42') && !opts.method) {
      return Response.json({
        state: 'open',
        title: 'Private Title Internal',
        body: 'Private Body Details',
        head: { sha: prHead },
        base: { repo: { private: true } },
      });
    }
    if (url.includes('/pulls/42/comments?')) return Response.json([]);
    if (url.endsWith('/pulls/42/reviews') && opts.method === 'POST') {
      postedReviews.push(JSON.parse(opts.body));
      return Response.json({ id: 12 });
    }
    if (url.endsWith('/check-runs/888') && opts.method === 'PATCH') {
      const body = JSON.parse(opts.body);
      checkPatches.push(body);
      if (body.status === 'in_progress') {
        // Simulate >45m elapsed while OpenCodeReview runs so publish refreshes the 1h installation token.
        fakeClockMs += 45 * 60 * 1000;
      }
      return Response.json({ id: 888 });
    }
    throw new Error(`Unexpected fetch: ${opts.method || 'GET'} ${url}`);
  });

  try {
    const res = await runDispatch({
      env: {
        PATH: process.env.PATH,
        GITHUB_ACTIONS: 'true',
        GITHUB_SERVER_URL: 'https://github.com',
        GITHUB_REPOSITORY: 'isning/tsuki-review',
        GITHUB_RUN_ID: '123456',
        GIT_BASE_URL: `file://${root}`,
        RUNNER_TEMP: root,
        TSUKI_ENVELOPE: envelope,
        TSUKI_APP_ID: '77',
        TSUKI_APP_PRIVATE_KEY: keyPem,
        OCR_LLM_TOKEN: 'upstream_gateway_secret_token',
        OCR_LLM_MODEL: 'group/code-review',
        OCR_LLM_URL: 'https://private-llm-gateway.example.invalid/v1',
        OCR_EFFORT: 'high',
        OCR_ANALYSIS: 'true',
        OCR_TASK_TIMEOUT: '0',
        OCR_BIN: mockOcr,
      },
      log: (line) => publicLogs.push(line),
      maskOut: (line) => maskLines.push(line),
      nowMs: () => fakeClockMs,
    });

    assert.equal(res.status, 'success');
    assert.equal(res.posted, 1);
    assert.equal(tokenMintCount, 2);

    // Even a `low` severity test finding is posted inline with its suggestion (not hidden in summary).
    assert.equal(postedReviews.length, 1);
    assert.match(postedReviews[0].body, /Architecture & Behavior Impact/);
    assert.match(postedReviews[0].body, /512 review \+ 256 analysis tokens/);
    assert.match(postedReviews[0].comments[0].body, /^\*\*\[low · test\]\*\*/);
    assert.match(postedReviews[0].comments[0].body, /```suggestion\n  goodTokenCheck\(\)\n  done\(\)\n```/);
    assert.equal(checkPatches.length, 2);
    assert.equal(checkPatches[1].conclusion, 'success');

    const joinedPublicLog = publicLogs.join('\n');
    for (const forbidden of [
      'ultra-secret-repo',
      'confidential-auth.js',
      'Private Title Internal',
      'Private Body Details',
      'badTokenCheck',
      'goodTokenCheck',
      prHead,
      prHead.slice(0, 7),
      'ghs_ephemeral_secret_token_1',
      'ghs_ephemeral_secret_token_2',
      'upstream_gateway_secret_token',
      'private-llm-gateway.example.invalid',
    ]) {
      assert.ok(!joinedPublicLog.includes(forbidden), `Leaked "${forbidden}" into public log: ${joinedPublicLog}`);
    }
  } finally {
    fs.rmSync(root, { recursive: true });
  }
});
