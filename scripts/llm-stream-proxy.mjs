// Local loopback HTTP proxy (`127.0.0.1:<ephemeral>`) that converts non-streaming
// OpenAI `/chat/completions` requests from OpenCodeReview into streaming SSE
// (`stream: true`) requests upstream, then reassembles the SSE deltas back into
// a standard non-streaming JSON response.
//
// This prevents CDN / reverse-proxy idle first-byte timeouts (such as HTTP 524
// -> upstream 499 after ~120s) during long high-effort reasoning turns, while
// keeping the real upstream endpoint URL completely hidden from the OCR CLI.

import crypto from 'node:crypto';
import http from 'node:http';

const HOP_BY_HOP = new Set([
  'connection',
  'content-length',
  'host',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

export function parseSseEvents(rawChunk, carry = '') {
  const combined = carry + rawChunk;
  const lines = combined.split(/\r?\n/);
  const remainder = lines.pop() ?? '';
  const dataLines = [];
  return { lines, remainder, dataLines };
}

export async function consumeChatCompletionSse(stream, fallbackModel = '') {
  const decoder = new TextDecoder('utf-8');
  let buffer = '';
  let dataBuf = [];

  let id = '';
  let created = Math.floor(Date.now() / 1000);
  let model = fallbackModel;
  let systemFingerprint;
  let usage = null;
  let sawDone = false;
  let streamError = null;
  const choices = new Map();

  const ensureChoice = (index = 0) => {
    if (!choices.has(index)) {
      choices.set(index, {
        role: 'assistant',
        contentParts: [],
        reasoningParts: [],
        toolCalls: new Map(),
        finish_reason: null,
        extra: {},
      });
    }
    return choices.get(index);
  };

  const handlePayload = (payloadText) => {
    const trimmed = payloadText.trim();
    if (!trimmed) return;
    if (trimmed === '[DONE]') {
      sawDone = true;
      return;
    }
    let chunk;
    try {
      chunk = JSON.parse(trimmed);
    } catch {
      return;
    }
    if (chunk?.error) {
      streamError = chunk.error;
      return;
    }
    if (chunk.id) id = chunk.id;
    if (Number.isFinite(chunk.created)) created = chunk.created;
    if (chunk.model) model = chunk.model;
    if (chunk.system_fingerprint) systemFingerprint = chunk.system_fingerprint;
    if (chunk.usage && typeof chunk.usage === 'object') usage = chunk.usage;

    for (const item of chunk.choices || []) {
      const idx = Number.isInteger(item.index) ? item.index : 0;
      const acc = ensureChoice(idx);
      const delta = item.delta || item.message || {};

      if (delta.role) acc.role = delta.role;
      if (typeof delta.content === 'string' && delta.content.length > 0) {
        acc.contentParts.push(delta.content);
      }
      const reasoning = delta.reasoning_content ?? delta.reasoning;
      if (typeof reasoning === 'string' && reasoning.length > 0) {
        acc.reasoningParts.push(reasoning);
      }
      for (const extraKey of ['thought_signature', 'extra_content', 'annotations']) {
        if (delta[extraKey] !== undefined) {
          acc.extra[extraKey] = delta[extraKey];
        }
      }

      if (Array.isArray(delta.tool_calls)) {
        for (const tc of delta.tool_calls) {
          const tcIdx = Number.isInteger(tc.index) ? tc.index : 0;
          if (!acc.toolCalls.has(tcIdx)) {
            acc.toolCalls.set(tcIdx, {
              id: '',
              type: 'function',
              function: { name: '', arguments: '' },
              extra: {},
              functionExtra: {},
            });
          }
          const tcAcc = acc.toolCalls.get(tcIdx);
          if (tc.id) tcAcc.id = tc.id;
          if (tc.type) tcAcc.type = tc.type;
          for (const [k, v] of Object.entries(tc)) {
            if (!['index', 'id', 'type', 'function'].includes(k) && v !== undefined) {
              tcAcc.extra[k] = v;
            }
          }
          if (tc.function && typeof tc.function === 'object') {
            if (typeof tc.function.name === 'string') {
              tcAcc.function.name += tc.function.name;
            }
            if (typeof tc.function.arguments === 'string') {
              tcAcc.function.arguments += tc.function.arguments;
            }
            for (const [k, v] of Object.entries(tc.function)) {
              if (!['name', 'arguments'].includes(k) && v !== undefined) {
                tcAcc.functionExtra[k] = v;
              }
            }
          }
        }
      }

      if (item.finish_reason) {
        acc.finish_reason = item.finish_reason;
      }
    }
  };

  const processText = (text, flush = false) => {
    buffer += text;
    const lines = buffer.split(/\r?\n/);
    buffer = flush ? '' : (lines.pop() ?? '');
    for (const line of lines) {
      if (line === '') {
        if (dataBuf.length > 0) {
          handlePayload(dataBuf.join('\n'));
          dataBuf = [];
        }
      } else if (line.startsWith(':')) {
        // SSE comment / heartbeat keep-alive
      } else if (line.startsWith('data:')) {
        dataBuf.push(line.slice(5).trimStart());
      }
    }
    if (flush && dataBuf.length > 0) {
      handlePayload(dataBuf.join('\n'));
      dataBuf = [];
    }
  };

  for await (const chunk of stream) {
    processText(decoder.decode(chunk, { stream: true }), false);
    if (streamError) break;
  }
  processText(decoder.decode(), true);

  if (streamError) {
    return {
      ok: false,
      status: 502,
      body: { error: streamError },
    };
  }

  const anyFinished = [...choices.values()].some((c) => Boolean(c.finish_reason));
  if (!sawDone && !anyFinished) {
    return {
      ok: false,
      status: 502,
      body: {
        error: {
          message: 'Upstream SSE stream closed prematurely before completion',
          type: 'upstream_stream_eof',
        },
      },
    };
  }

  if (choices.size === 0) {
    ensureChoice(0).finish_reason = 'stop';
  }

  const assembledChoices = [...choices.entries()]
    .sort(([a], [b]) => a - b)
    .map(([index, c]) => {
      const hasTools = c.toolCalls.size > 0;
      const message = {
        ...c.extra,
        role: c.role || 'assistant',
        content: c.contentParts.length > 0 ? c.contentParts.join('') : (hasTools ? null : ''),
      };
      if (c.reasoningParts.length > 0) {
        message.reasoning_content = c.reasoningParts.join('');
      }
      if (hasTools) {
        message.tool_calls = [...c.toolCalls.entries()]
          .sort(([a], [b]) => a - b)
          .map(([tcIdx, tc]) => ({
            ...tc.extra,
            id: tc.id || `call_${tcIdx}`,
            type: tc.type || 'function',
            function: {
              ...tc.functionExtra,
              name: tc.function.name,
              arguments: tc.function.arguments,
            },
          }));
      }
      return {
        index,
        message,
        finish_reason: c.finish_reason || (hasTools ? 'tool_calls' : 'stop'),
      };
    });

  const completion = {
    id: id || `chatcmpl-${crypto.randomUUID()}`,
    object: 'chat.completion',
    created,
    model,
    ...(systemFingerprint ? { system_fingerprint: systemFingerprint } : {}),
    choices: assembledChoices,
    ...(usage ? { usage } : {}),
  };

  return { ok: true, status: 200, body: completion };
}

export async function startLlmStreamProxy({ upstreamUrl }) {
  const parsedUpstream = new URL(upstreamUrl);
  const basePath = parsedUpstream.pathname.replace(/\/+$/, '');
  const upstreamOrigin = parsedUpstream.origin;

  const sanitizeError = (err) => {
    const raw = String(err?.message || err || 'upstream request failed');
    return raw
      .split(upstreamOrigin).join('[LLM_ENDPOINT]')
      .split(parsedUpstream.host).join('[LLM_HOST]');
  };

  const server = http.createServer(async (req, res) => {
    const abort = new AbortController();
    res.on('close', () => {
      if (!res.writableEnded) abort.abort();
    });

    try {
      const reqChunks = [];
      for await (const chunk of req) reqChunks.push(chunk);
      const rawBody = Buffer.concat(reqChunks);

      const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
      let subPath = reqUrl.pathname;
      if (basePath && subPath.startsWith(`${basePath}/`)) {
        subPath = subPath.slice(basePath.length);
      } else if (basePath && subPath === basePath) {
        subPath = '';
      }
      const targetUrl = `${upstreamOrigin}${basePath}${subPath}${reqUrl.search}`;

      const headers = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (!HOP_BY_HOP.has(k.toLowerCase()) && v !== undefined) {
          headers[k] = Array.isArray(v) ? v.join(', ') : v;
        }
      }

      const isChatCompletions = req.method === 'POST' && /\/chat\/completions\/?$/.test(subPath);
      let parsedReq = null;
      if (isChatCompletions && rawBody.length > 0) {
        try {
          parsedReq = JSON.parse(rawBody.toString('utf8'));
        } catch {
          parsedReq = null;
        }
      }

      if (isChatCompletions && parsedReq && parsedReq.stream !== true) {
        const streamReq = {
          ...parsedReq,
          stream: true,
          stream_options: {
            ...(parsedReq.stream_options && typeof parsedReq.stream_options === 'object'
              ? parsedReq.stream_options
              : {}),
            include_usage: true,
          },
        };
        headers['accept'] = 'text/event-stream, application/json';

        const upstreamRes = await fetch(targetUrl, {
          method: 'POST',
          headers,
          body: JSON.stringify(streamReq),
          signal: abort.signal,
        });

        const contentType = String(upstreamRes.headers.get('content-type') || '').toLowerCase();
        if (!upstreamRes.ok || !contentType.includes('text/event-stream') || !upstreamRes.body) {
          const buf = Buffer.from(await upstreamRes.arrayBuffer());
          res.writeHead(upstreamRes.status, {
            'Content-Type': upstreamRes.headers.get('content-type') || 'application/json',
          });
          res.end(buf);
          return;
        }

        const assembled = await consumeChatCompletionSse(upstreamRes.body, parsedReq.model || '');
        res.writeHead(assembled.status, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(assembled.body));
        return;
      }

      const upstreamRes = await fetch(targetUrl, {
        method: req.method || 'GET',
        headers,
        body: ['GET', 'HEAD'].includes((req.method || 'GET').toUpperCase()) ? undefined : rawBody,
        signal: abort.signal,
      });
      const buf = Buffer.from(await upstreamRes.arrayBuffer());
      res.writeHead(upstreamRes.status, {
        'Content-Type': upstreamRes.headers.get('content-type') || 'application/octet-stream',
      });
      res.end(buf);
    } catch (err) {
      if (res.writableEnded) return;
      const status = abort.signal.aborted ? 499 : 502;
      res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({
        error: {
          message: sanitizeError(err),
          type: 'proxy_transport_error',
        },
      }));
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });

  const addr = server.address();
  const localUrl = `http://127.0.0.1:${addr.port}${basePath || '/v1'}`;
  return {
    url: localUrl,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}
