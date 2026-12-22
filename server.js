#!/usr/bin/env node
/**
 * redteam-rag-mcp — read-only red-team knowledge MCP server over HTTP.
 *
 * Serves a prebuilt local index (data/) with hybrid vector+BM25 search:
 * PayloadsAllTheThings (tricks), Offensive-Security-Playbook (methods),
 * HackerOne disclosed reports (past reports) + starter methodology pack.
 *
 * Endpoints (no authentication, by design — read-only public knowledge):
 *   POST /mcp          MCP JSON-RPC (initialize / tools/list / tools/call / ping)
 *   GET  /mcp          SSE stream (streamable-HTTP companion)
 *   POST /rag/search   REST search { query, topK?, category?, technology? }
 *   GET  /health       { ok, chunks, sources, documents, tools }
 *
 * Search tools return a header list (heading, categories, source URL,
 * chunk_id/document_id refs, short snippet); agents then read full content
 * with read_chunk or paginated read_document (list_documents to browse).
 *
 * Index is baked into the deployment image (see scripts/build-index.js to
 * rebuild). Runtime needs ~200 MB RAM for ~10k chunks.
 */
const http = require('http');
const path = require('path');
const { LocalVectorStore } = require('./vectorStore');

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '0.0.0.0';
const DATA_DIR = process.env.RAG_DATA_DIR || path.join(__dirname, 'data');
const BODY_LIMIT = 1024 * 1024;

const store = new LocalVectorStore({ ragDir: DATA_DIR });

// --------------------------------------------------------------------- tools
const READONLY_TOOLS = [
  {
    name: 'search_security_knowledge',
    description: 'Search the local Bug Bounty vector knowledge base for methodologies, vulnerabilities, and technical references.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Security research query' },
        category: { type: 'string', description: 'Optional vulnerability category filter (e.g. IDOR / BOLA, GraphQL, JWT)' },
        technology: { type: 'string', description: 'Optional technology filter (e.g. GraphQL, Spring, AWS)' },
      },
      required: ['query'],
    },
  },
  {
    name: 'search_vulnerability_reports',
    description: 'Search disclosed bug bounty reports and writeups matching a vulnerability type or pattern.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Search terms' },
        vulnerability_type: { type: 'string', description: 'Vulnerability type (e.g. IDOR, SSRF, XSS)' },
      },
      required: ['query'],
    },
  },
  {
    name: 'search_payloads',
    description: 'Search bug bounty payloads, bypass techniques, and test probes for a given context.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Payload query (e.g. SSTI Jinja2, SSRF IPv6 bypass)' },
        context: { type: 'string', description: 'Optional injection or WAF context' },
      },
      required: ['query'],
    },
  },
  {
    name: 'search_cve',
    description: 'Search indexed CVE / CISA KEV intelligence and exploit conditions.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Search terms' },
      },
      required: ['query'],
    },
  },
  {
    name: 'get_security_methodology',
    description: 'Retrieve structured testing methodology and checklist for a specific vulnerability class.',
    inputSchema: {
      type: 'object',
      properties: {
        vulnerability_type: { type: 'string', description: 'Vulnerability class (e.g. IDOR / BOLA, OAuth, Request Smuggling)' },
      },
      required: ['vulnerability_type'],
    },
  },
  {
    name: 'get_knowledge_stats',
    description: 'Get statistics about indexed sources, chunks, vectors, and categories in the local vector DB.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'list_documents',
    description: 'List indexed documents/sources with chunk counts, file paths, categories, and source URLs. Use this to discover what can be read in full with read_document.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Optional filter matched against document name/path/source' },
        limit: { type: 'integer', description: 'Max documents to return (default 50, max 200)' },
      },
    },
  },
  {
    name: 'read_document',
    description: 'Read the WHOLE content of one indexed document, or a window of it. Provide document_id (from list_documents/search results), or document_path (stored filePath), or source_url. Returns chunkIndex-ordered text with start_index/max_chars pagination so large documents can be read in slices.',
    inputSchema: {
      type: 'object',
      properties: {
        document_id: { type: 'string', description: 'Stable id like doc-000123 (from list_documents or search headers)' },
        document_path: { type: 'string', description: 'Stored filePath of the document (e.g. README.md, XSS/README.md)' },
        source_url: { type: 'string', description: 'Source URL of the document (exact or substring)' },
        query: { type: 'string', description: 'Substring filter matched against chunk content (optional, for targeted windows)' },
        start_index: { type: 'integer', description: '0-based character offset into the document text (default 0)' },
        max_chars: { type: 'integer', description: 'Max characters to return (default 20000, max 60000)' },
      },
    },
  },
  {
    name: 'read_chunk',
    description: 'Read the full content of one search hit by its chunk id (from search result headers), or by document_id + chunk_index.',
    inputSchema: {
      type: 'object',
      properties: {
        chunk_id: { type: 'string', description: 'Chunk id from a search result header (chk_...)' },
        document_id: { type: 'string', description: 'Document id (doc-...), used together with chunk_index' },
        chunk_index: { type: 'integer', description: '0-based chunk index within the document' },
      },
    },
  },
];

const SNIPPET_MAX_CHARS = 700;

function documentRefOf(ch) {
  if (ch.documentId) return ch.documentId;
  return `${ch.sourceId || 'src'}|${ch.filePath || ch.documentName || ''}`;
}

function snippetOf(content) {
  const flat = String(content || '').replace(/\s+/g, ' ').trim();
  if (flat.length <= SNIPPET_MAX_CHARS) return flat;
  return `${flat.slice(0, SNIPPET_MAX_CHARS).trim()} …`;
}

function formatSearchResults(results) {
  if (!results || results.length === 0) return 'No matching security knowledge found in the local vector DB.';
  const header = `${results.length} result(s) — use read_chunk (chunk_id) or read_document (document_id/header ref) to read full content.`;
  const items = results.map((r, i) => {
    const ch = r.chunk;
    return [
      `[${i + 1}] ${ch.heading || ch.documentName} (score: ${r.score})`,
      `Categories: ${(ch.categories || []).join(', ') || '-'}`,
      `Source: ${ch.documentName} | ${ch.repoName || 'Local'} | ${ch.sourceUrl || 'local'}`,
      `chunk_id: ${ch.id || '-'} | document_id: ${documentRefOf(ch)} | filePath: ${ch.filePath || '-'} | chunkIndex: ${ch.chunkIndex ?? '-'}`,
      `Snippet: ${snippetOf(ch.content)}`,
    ].join('\n');
  });
  return `${header}\n\n---\n\n${items.join('\n\n---\n\n')}`;
}

function buildDocumentIndex() {
  const docs = new Map();
  for (const ch of store.chunks || []) {
    const ref = documentRefOf(ch);
    let doc = docs.get(ref);
    if (!doc) {
      doc = {
        id: ref,
        documentName: ch.documentName || '',
        filePath: ch.filePath || '',
        repoName: ch.repoName || '',
        sourceUrl: ch.sourceUrl || '',
        categories: [...new Set(ch.categories || [])],
        chunks: [],
      };
      docs.set(ref, doc);
    }
    doc.chunks.push(ch);
  }
  for (const doc of docs.values()) {
    doc.chunks.sort((a, b) => (a.chunkIndex ?? 0) - (b.chunkIndex ?? 0));
    const cats = new Set();
    for (const c of doc.chunks) for (const cat of c.categories || []) cats.add(cat);
    doc.categories = [...cats];
    doc.fullText = doc.chunks.map((c) => String(c.content || '')).join('\n\n');
  }
  return docs;
}

let documentIndexCache = null;
function getDocumentIndex() {
  if (!documentIndexCache) documentIndexCache = buildDocumentIndex();
  return documentIndexCache;
}

function chunkOf(item) {
  return item && typeof item === 'object' && 'chunk' in item ? item.chunk : item;
}

function findChunkById(chunkId) {
  const chunks = store.chunks || [];
  const found = chunks.find((c) => c.id === chunkId);
  if (found) return found;
  const idx = Number.isInteger(Number(chunkId)) ? Number(chunkId) : -1;
  return idx >= 0 && idx < chunks.length ? chunks[idx] : null;
}

function listDocuments({ query = '', limit = 50 } = {}) {
  const q = String(query || '').trim().toLowerCase();
  const max = Math.min(Math.max(Number(limit) || 50, 1), 200);
  const docs = [...getDocumentIndex().values()]
    .filter((d) => !q || `${d.documentName} ${d.filePath} ${d.sourceUrl} ${d.repoName}`.toLowerCase().includes(q))
    .slice(0, max);
  if (!docs.length) return 'No documents match that filter.';
  return docs.map((d, i) => [
    `[doc ${i + 1}] id: ${d.id}`,
    `${d.documentName}${d.filePath ? ` (${d.filePath})` : ''} | chunks: ${d.chunks.length} | chars: ${d.fullText.length}`,
    `Repo: ${d.repoName || 'Local'} | URL: ${d.sourceUrl || 'local'}`,
    `Categories: ${d.categories.slice(0, 8).join(', ') || '-'}`,
  ].join('\n')).join('\n\n---\n\n');
}

function readDocument({ document_id, document_path, source_url, query, start_index, max_chars } = {}) {
  const idx = getDocumentIndex();
  let doc = null;
  if (document_id) doc = idx.get(String(document_id)) || null;
  if (!doc && document_path) {
    const needle = String(document_path).toLowerCase();
    doc = [...idx.values()].find((d) =>
      (d.filePath || '').toLowerCase() === needle ||
      (d.filePath || '').toLowerCase().endsWith(needle) ||
      (d.documentName || '').toLowerCase() === needle) || null;
  }
  if (!doc && source_url) {
    const needle = String(source_url).toLowerCase();
    doc = [...idx.values()].find((d) => (d.sourceUrl || '').toLowerCase().includes(needle)) || null;
  }
  if (!doc) return 'Document not found. Use list_documents to discover document_id/document_path values.';
  const queryNeedle = String(query || '').toLowerCase();
  let text = doc.fullText;
  let offset = Math.max(0, Number(start_index) || 0);
  if (queryNeedle) {
    const hit = text.toLowerCase().indexOf(queryNeedle, offset);
    if (hit >= 0) offset = hit;
  }
  const cap = Math.min(Math.max(Number(max_chars) || 20000, 500), 60000);
  const slice = text.slice(offset, offset + cap);
  const end = Math.min(text.length, offset + cap);
  const totalChunks = doc.chunks.length;
  const firstChunk = doc.chunks.find((c) => {
    const pos = text.indexOf(String(c.content || '').slice(0, 40));
    return pos >= 0 && pos <= offset;
  });
  return [
    `Document: ${doc.documentName}${doc.filePath ? ` (${doc.filePath})` : ''}`,
    `id: ${doc.id} | repo: ${doc.repoName || 'Local'} | URL: ${doc.sourceUrl || 'local'}`,
    `Categories: ${doc.categories.join(', ') || '-'}`,
    `Total: ${totalChunks} chunks, ${text.length} chars. Showing chars ${offset}..${end} of ${text.length}.${firstChunk ? ` Starts near chunkIndex ${firstChunk.chunkIndex ?? '-'}.` : ''} ${end < text.length ? 'Call again with start_index=' + end + ' to continue.' : 'End of document.'}`,
    '',
    slice,
  ].join('\n');
}

function readChunk({ chunk_id, document_id, chunk_index } = {}) {
  let ch = null;
  if (chunk_id) ch = findChunkById(String(chunk_id));
  if (!ch && document_id && chunk_index !== undefined && chunk_index !== null && chunk_index !== '') {
    const doc = getDocumentIndex().get(String(document_id));
    const want = Number(chunk_index);
    if (doc && Number.isFinite(want)) ch = doc.chunks.find((c) => (c.chunkIndex ?? -1) === want) || doc.chunks[want] || null;
  }
  if (!ch) return 'Chunk not found. Use a chunk_id from search results, or document_id + chunk_index from list_documents/read_document.';
  return [
    `Chunk: ${ch.id || '-'} | document_id: ${documentRefOf(ch)} | chunkIndex: ${ch.chunkIndex ?? '-'}`,
    `Heading: ${ch.heading || ch.documentName || ''}`,
    `Source: ${ch.documentName} | ${ch.repoName || 'Local'} | ${ch.sourceUrl || 'local'} | filePath: ${ch.filePath || '-'}`,
    `Categories: ${(ch.categories || []).join(', ') || '-'}`,
    '',
    String(ch.content || ''),
  ].join('\n');
}

async function executeTool(name, args = {}) {
  switch (name) {
    case 'search_security_knowledge': {
      const out = await store.search(args.query || '', {
        category: args.category,
        technology: args.technology,
        topK: 5,
      });
      return formatSearchResults(out.results);
    }
    case 'search_vulnerability_reports': {
      const q = `${args.vulnerability_type || ''} ${args.query || ''} disclosed report writeup`.trim();
      const out = await store.search(q, { topK: 5 });
      return formatSearchResults(out.results);
    }
    case 'search_payloads': {
      const q = `${args.query || ''} ${args.context || ''} payload bypass`.trim();
      const out = await store.search(q, { topK: 5 });
      return formatSearchResults(out.results);
    }
    case 'search_cve': {
      const q = `${args.query || ''} CVE KEV`.trim();
      const out = await store.search(q, { topK: 5 });
      return formatSearchResults(out.results);
    }
    case 'get_security_methodology': {
      const out = await store.search(`${args.vulnerability_type || ''} testing methodology checklist`, {
        category: args.vulnerability_type,
        topK: 5,
      });
      return formatSearchResults(out.results);
    }
    case 'get_knowledge_stats':
      return JSON.stringify(store.getStats(), null, 2);
    case 'list_documents':
      return listDocuments(args);
    case 'read_document':
      return readDocument(args);
    case 'read_chunk':
      return readChunk(args);
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

// ---------------------------------------------------------------------- http
const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
};

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { ...corsHeaders, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (c) => {
      total += c.length;
      if (total > BODY_LIMIT) { reject(new Error('Request body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function handleRpc(msg) {
  const id = msg && msg.id !== undefined ? msg.id : null;
  const method = msg?.method || '';
  try {
    if (method === 'initialize') {
      const requested = typeof msg.params?.protocolVersion === 'string' ? msg.params.protocolVersion : null;
      return { jsonrpc: '2.0', id, result: {
        protocolVersion: requested || '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'redteam-rag-mcp', version: '1.0.0' },
      } };
    }
    if (method === 'ping') return { jsonrpc: '2.0', id, result: {} };
    if (method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: READONLY_TOOLS } };
    if (method === 'tools/call') {
      const text = await executeTool(msg.params?.name, msg.params?.arguments || {});
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }] } };
    }
    if (id !== null) return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
    return null; // notification
  } catch (err) {
    if (id !== null) return { jsonrpc: '2.0', id, error: { code: -32000, message: err.message } };
    return null;
  }
}

const server = http.createServer(async (req, res) => {
  const pathname = (req.url || '/').split('?')[0].replace(/\/+$/, '') || '/';

  if (req.method === 'OPTIONS') { res.writeHead(204, corsHeaders); return res.end(); }

  if (pathname === '/health' && req.method === 'GET') {
    return sendJson(res, 200, {
      ok: true,
      service: 'redteam-rag-mcp',
      chunks: store.chunks.length,
      sources: store.getSources().length,
      documents: getDocumentIndex().size,
      tools: READONLY_TOOLS.map((t) => t.name),
    });
  }

  if (pathname === '/rag/search' && req.method === 'POST') {
    try {
      const body = JSON.parse((await readBody(req)) || '{}');
      const topK = Math.min(Math.max(Number(body.topK) || 5, 1), 20);
      const out = await store.search(body.query || '', {
        category: body.category,
        technology: body.technology,
        topK,
      });
      return sendJson(res, 200, {
        results: out.results.map((r) => ({
          score: r.score,
          heading: r.chunk.heading,
          documentName: r.chunk.documentName,
          repoName: r.chunk.repoName || null,
          sourceUrl: r.chunk.sourceUrl || null,
          categories: r.chunk.categories || [],
          chunk_id: r.chunk.id || null,
          document_id: documentRefOf(r.chunk),
          filePath: r.chunk.filePath || null,
          chunkIndex: r.chunk.chunkIndex ?? null,
          snippet: snippetOf(r.chunk.content),
          content: String(r.chunk.content || '').slice(0, 2000),
        })),
      });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (pathname === '/mcp' && req.method === 'GET') {
    // Streamable-HTTP companion stream: keep an SSE channel open with pings.
    res.writeHead(200, { ...corsHeaders, 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
    res.write(': connected\n\n');
    const ping = setInterval(() => { try { res.write(': ping\n\n'); } catch (_) {} }, 15000);
    if (ping.unref) ping.unref();
    req.on('close', () => clearInterval(ping));
    return;
  }

  if (pathname === '/mcp' && req.method === 'POST') {
    let payload;
    try {
      payload = JSON.parse((await readBody(req)) || '{}');
    } catch {
      return sendJson(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    }
    if (Array.isArray(payload)) {
      const results = [];
      for (const msg of payload) {
        const r = await handleRpc(msg);
        if (r) results.push(r);
      }
      if (!results.length) { res.writeHead(202, corsHeaders); return res.end(); }
      return sendJson(res, 200, results);
    }
    if (typeof payload?.method === 'string' && payload.method.startsWith('notifications/')) {
      res.writeHead(202, corsHeaders);
      return res.end();
    }
    const result = await handleRpc(payload);
    if (!result) { res.writeHead(202, corsHeaders); return res.end(); }
    return sendJson(res, 200, result);
  }

  return sendJson(res, 404, { error: `Not found: ${req.method} ${pathname}` });
});

server.listen(PORT, HOST, () => {
  console.log(`redteam-rag-mcp listening on http://${HOST}:${PORT} chunks=${store.chunks.length} sources=${store.getSources().length}`);
});
for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => server.close(() => process.exit(0)));
}
