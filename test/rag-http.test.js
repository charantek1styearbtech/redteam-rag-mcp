/**
 * HTTP MCP + REST search tests against the shipped prebuilt index.
 * Boots the real server (no auth required) and exercises /health, /mcp
 * (initialize, tools/list, tools/call) and /rag/search — including the
 * header-list search format and whole-document reading
 * (list_documents -> read_document pagination, read_chunk by id).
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
  assert.ok(health.documents > 100, `expected >100 documents, got ${health.documents}`);
});

test.after(() => { if (child) child.kill(); });

let rpcId = 0;
async function rpc(method, params) {
  rpcId += 1;
  const res = await fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: rpcId, method, params }),
  });
  assert.equal(res.status, 200);
  return res.json();
}

async function callTool(name, args) {
  const out = await rpc('tools/call', { name, arguments: args });
  assert.ok(out.result, JSON.stringify(out));
  return out.result.content[0].text;
}

test('MCP initialize + tools/list exposes read-only tools incl. document readers', async () => {
  const init = await rpc('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '0' } });
  assert.equal(init.result.serverInfo.name, 'redteam-rag-mcp');

  const list = await rpc('tools/list', {});
  const names = list.result.tools.map((t) => t.name);
  for (const expected of [
    'search_security_knowledge', 'search_payloads', 'search_vulnerability_reports',
    'search_cve', 'get_security_methodology', 'get_knowledge_stats',
    'list_documents', 'read_document', 'read_chunk',
  ]) {
    assert.ok(names.includes(expected), `missing tool ${expected}`);
  }
  assert.ok(!names.includes('ingest_document'));
});

test('search returns a header list with snippet + chunk/document refs (not full dumps)', async () => {
  const text = await callTool('search_security_knowledge', { query: 'JWT kid injection payload' });
  assert.match(text, /result\(s\) — use read_chunk/);
  assert.match(text, /\[1\].*\(score:/);
  assert.match(text, /chunk_id: chk_/);
  assert.match(text, /document_id: /);
  assert.match(text, /Snippet:/);
});

test('list_documents -> read_document reads whole content (paginated)', async () => {
  const listing = await callTool('list_documents', { query: 'JSON Web Token', limit: 5 });
  assert.match(listing, /\[doc 1\]/);
  assert.match(listing, /id: /);

  const docId = listing.split('\n').find((l) => l.startsWith('[doc 1]')) ? null : null;
  const idMatch = listing.match(/id: (.+)/);
  assert.ok(idMatch, `no document id in listing:\n${listing}`);
  const firstId = idMatch[1].trim();

  const page1 = await callTool('read_document', { document_id: firstId, max_chars: 2000 });
  assert.match(page1, /Document:/);
  assert.match(page1, /Showing chars 0\.\./);
  assert.match(page1, /Call again with start_index=2000 to continue\.|End of document\./);

  const page2 = await callTool('read_document', { document_id: firstId, start_index: 2000, max_chars: 2000 });
  assert.match(page2, /Showing chars 2000\.\./);
  assert.notEqual(page2.slice(-500), page1.slice(-500));
});

test('read_document by filePath and by query window', async () => {
  const byPath = await callTool('read_document', { document_path: 'JSON Web Token/README.md', max_chars: 800 });
  assert.match(byPath, /Showing chars 0\.\./);

  const windowed = await callTool('read_document', { document_path: 'JSON Web Token/README.md', query: 'kid', max_chars: 800 });
  assert.match(windowed, /Showing chars [1-9]\d*\.\./);
});

test('read_chunk by chunk_id returns the full chunk', async () => {
  const searchText = await callTool('search_security_knowledge', { query: 'JWT kid injection payload' });
  const m = searchText.match(/chunk_id: (chk_\S+)/);
  assert.ok(m, `no chunk_id in search output:\n${searchText.slice(0, 400)}`);
  const chunkText = await callTool('read_chunk', { chunk_id: m[1] });
  assert.match(chunkText, /Chunk: chk_/);
  assert.match(chunkText, /Source:/);
  assert.ok(chunkText.length > 200, 'full chunk should be longer than a snippet');
});

test('REST /rag/search returns ranked results with refs', async () => {
  const res = await fetch(`${base}/rag/search`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: 'JWT kid injection alg none', topK: 3 }),
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.ok(body.results.length >= 1);
  assert.ok(body.results[0].score > 0.5, `top score ${body.results[0].score}`);
  assert.ok(body.results[0].chunk_id, 'chunk_id present');
  assert.ok(body.results[0].document_id, 'document_id present');
  assert.equal(typeof body.results[0].snippet, 'string');
});

test('unknown tool returns JSON-RPC error', async () => {
  const out = await rpc('tools/call', { name: 'does_not_exist', arguments: {} });
  assert.ok(out.error, JSON.stringify(out));
});
