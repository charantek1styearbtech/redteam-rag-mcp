/**
 * HTTP MCP + REST search tests against the shipped prebuilt index.
 * Boots the real server (no auth required) and exercises /health, /mcp
 * (initialize, tools/list, tools/call), and /rag/search.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const path = require('node:path');

const PORT = 18791;
const base = `http://127.0.0.1:${PORT}`;
let child = null;
let childLog = '';

async function waitForHealth() {
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(`${base}/health`);
      if (r.ok) return r.json();
    } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`server did not start:\n${childLog}`);
}

test.before(async () => {
  child = spawn(process.execPath, ['server.js'], {
    cwd: path.join(__dirname, '..'),
    env: {
      ...process.env,
      PORT: String(PORT),
      HOST: '127.0.0.1',
      RAG_DATA_DIR: path.join(__dirname, '..', 'data'),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (d) => { childLog += d; });
  child.stderr.on('data', (d) => { childLog += d; });
  const health = await waitForHealth();
  assert.equal(health.ok, true);
  assert.ok(health.chunks > 9000, `expected >9000 chunks, got ${health.chunks}`);
});

test.after(() => { if (child) child.kill(); });

async function rpc(method, params, id = 1) {
  const res = await fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
  });
  assert.equal(res.status, 200);
  return res.json();
}

test('MCP initialize + tools/list exposes read-only search tools without auth', async () => {
  const init = await rpc('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '0' } });
  assert.equal(init.result.serverInfo.name, 'redteam-rag-mcp');

  const list = await rpc('tools/list', {}, 2);
  const names = list.result.tools.map((t) => t.name);
  for (const expected of ['search_security_knowledge', 'search_payloads', 'search_vulnerability_reports', 'search_cve', 'get_security_methodology', 'get_knowledge_stats']) {
    assert.ok(names.includes(expected), `missing tool ${expected}`);
  }
  // No write tools on a public unauthenticated endpoint.
  assert.ok(!names.includes('ingest_document'));
});

test('MCP tools/call search_security_knowledge returns JWT kid chunk', async () => {
  const out = await rpc('tools/call', {
    name: 'search_security_knowledge',
    arguments: { query: 'JWT kid injection payload' },
  }, 3);
  const text = out.result.content[0].text;
  assert.match(text, /kid/i);
  assert.match(text, /score:/);
});

test('REST /rag/search returns ranked results', async () => {
  const res = await fetch(`${base}/rag/search`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: 'JWT kid injection alg none', topK: 3 }),
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.ok(body.results.length >= 1);
  assert.ok(body.results[0].score > 0.5, `top score ${body.results[0].score}`);
  assert.match(body.results[0].heading + body.results[0].content, /JWT|kid/i);
});

test('unknown tool returns JSON-RPC error', async () => {
  const out = await rpc('tools/call', { name: 'does_not_exist', arguments: {} }, 4);
  assert.ok(out.error, JSON.stringify(out));
});
