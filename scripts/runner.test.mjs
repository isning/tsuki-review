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
import { apiRequest, prepareRuleFile, publish, readSourceAtHead, safeFix, toInlineComments } from './post-review.mjs';
import { runDispatch } from './run-dispatch.mjs';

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
      // Deliberately split an SSE frame across two writes to test TCP chunk buffering.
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
    existing_code: '  old\n  value',
    suggestion_code: '  newValue',
    content: 'Replace `old`',
  };
  assert.equal(safeFix(f, 'first\n old\n  value'), '');
  const fix = safeFix(f, 'first\n  old\n  value\n');
  assert.equal(fix, '  newValue');
  assert.equal(prepareRuleFile({ env: { OCR_INCLUDE: '*.nix' } }).include[0], '*.nix');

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
    inline: toInlineComments([{ ...f, suggestion_code: fix }]),
    summary: (n) => `Summary ${n}`,
  });
  assert.equal(count, 0);
  assert.equal(writes.length, 2);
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

test('runDispatch reviews a private repo via local loopback proxy with zero private or endpoint metadata leaked', async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'tsuki-runner-e2e-'));
  const bare = path.join(root, 'isning', 'ultra-secret-repo.git');
  const seed = path.join(root, 'seed');
  fs.mkdirSync(bare, { recursive: true });
  fs.mkdirSync(seed, { recursive: true });

  execFileSync('git', ['init', '--bare', '-q', '-b', 'main', bare]);
  execFileSync('git', ['-C', seed, 'init', '-q', '-b', 'main']);
  execFileSync('git', ['-C', seed, 'config', 'user.email', 'test@example.com']);
  execFileSync('git', ['-C', seed, 'config', 'user.name', 'Test']);
  fs.writeFileSync(path.join(seed, 'confidential-auth.js'), 'header\n  badTokenCheck()\n  done()\n');
  execFileSync('git', ['-C', seed, 'add', 'confidential-auth.js']);
  execFileSync('git', ['-C', seed, 'commit', '-q', '-m', 'base']);
  execFileSync('git', ['-C', seed, 'push', '-q', bare, 'main:refs/heads/main']);

  execFileSync('git', ['-C', seed, 'checkout', '-q', '-b', 'pr']);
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
  "status": "success",
  "llm": { "model": "group/code-review" },
  "summary": { "files_reviewed": 1, "total_tokens": 512, "elapsed": "4s" },
  "manifest": { "coverage": { "failed": [] } },
  "comments": [
    {
      "path": "confidential-auth.js",
      "severity": "high",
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
    manual: true,
    instruction: 'check secret internal auth flow',
    checkRunId: '888',
  }, deriveEnvelopeKey(keyPem));

  const publicLogs = [];
  const maskLines = [];
  const postedReviews = [];
  const checkPatches = [];

  t.mock.method(globalThis, 'fetch', async (url, opts = {}) => {
    if (url.endsWith('/repos/isning/ultra-secret-repo/installation')) return Response.json({ id: 99 });
    if (url.endsWith('/app/installations/99/access_tokens')) {
      return Response.json({ token: 'ghs_ephemeral_secret_token' });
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
    if (url.includes('/pulls/42/reviews?')) return Response.json([]);
    if (url.includes('/pulls/42/comments?')) return Response.json([]);
    if (url.endsWith('/pulls/42/reviews') && opts.method === 'POST') {
      postedReviews.push(JSON.parse(opts.body));
      return Response.json({ id: 12 });
    }
    if (url.endsWith('/check-runs/888') && opts.method === 'PATCH') {
      checkPatches.push(JSON.parse(opts.body));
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
        OCR_BIN: mockOcr,
      },
      log: (line) => publicLogs.push(line),
      maskOut: (line) => maskLines.push(line),
    });

    assert.equal(res.status, 'success');
    assert.equal(res.posted, 1);

    assert.equal(postedReviews.length, 1);
    assert.match(postedReviews[0].comments[0].body, /```suggestion\n  goodTokenCheck\(\)\n  done\(\)\n```/);
    assert.equal(checkPatches.length, 2);
    assert.equal(checkPatches[0].status, 'in_progress');
    assert.equal(checkPatches[1].status, 'completed');
    assert.equal(checkPatches[1].conclusion, 'success');

    const joinedPublicLog = publicLogs.join('\n');
    for (const forbidden of [
      'ultra-secret-repo',
      'confidential-auth.js',
      'Private Title Internal',
      'Private Body Details',
      'badTokenCheck',
      'goodTokenCheck',
      'check secret internal auth flow',
      prHead,
      prHead.slice(0, 7),
      'ghs_ephemeral_secret_token',
      'upstream_gateway_secret_token',
      'private-llm-gateway.example.invalid',
    ]) {
      assert.ok(!joinedPublicLog.includes(forbidden), `Leaked "${forbidden}" into public log: ${joinedPublicLog}`);
    }

    assert.ok(maskLines.includes('::add-mask::ghs_ephemeral_secret_token'));
    assert.ok(maskLines.includes('::add-mask::isning/ultra-secret-repo'));
    assert.ok(maskLines.includes('::add-mask::private-llm-gateway.example.invalid'));
  } finally {
    fs.rmSync(root, { recursive: true });
  }
});
