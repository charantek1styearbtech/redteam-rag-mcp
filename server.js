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
 *   GET  /health       { ok, chunks, sources, tools }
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
];

function formatSearchResults(results) {
  if (!results || results.length === 0) return 'No matching security knowledge found in the local vector DB.';
  return results
    .map((r, i) => {
      const ch = r.chunk;
      return `[${i + 1}] ${ch.heading || ch.documentName} (score: ${r.score})\nCategories: ${(ch.categories || []).join(', ')}\nSource: ${ch.documentName} | ${ch.repoName || 'Local'} | ${ch.sourceUrl || 'local'}\n\n${ch.content}`;
    })
    .join('\n\n---\n\n');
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
