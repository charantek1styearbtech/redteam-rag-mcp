# redteam-rag-mcp

Read-only red-team knowledge RAG served as an **HTTP MCP server** — gives
Claude Code explicit, searchable knowledge (tricks, payloads, methods, past
disclosed reports) on demand, with no per-turn prompt bloat.

Hybrid retrieval: deterministic local embeddings (512-dim hashing) + BM25 +
taxonomy-aware reranking. Zero runtime dependencies (Node ≥18 built-ins only).

## Knowledge base (prebuilt index in `data/`)

| Source | Role | Chunks |
|---|---|---|
| swisskyrepo/PayloadsAllTheThings | Tricks & payloads | 5,427 |
| codebygk/hackerone-bug-bounty-reports | Past disclosed reports | 4,208 |
| THeOLdMAn48/Offensive-Security-Playbook | Methods / playbooks | 134 |
| Starter methodology pack (bundled) | Core checklists | 25 |

~9,800 chunks, ~36 MB index, ~180 MB RAM at runtime.

## Run locally

```bash
npm start            # http://127.0.0.1:8787
curl http://127.0.0.1:8787/health
```

## Endpoints (no authentication)

The service is intentionally unauthenticated: it serves only read-only
search over public knowledge datasets. Do not add secrets to it.

| Endpoint | Description |
|---|---|
| `POST /mcp` | MCP JSON-RPC: `initialize`, `tools/list`, `tools/call`, `ping` |
| `GET /mcp` | SSE companion stream |
| `POST /rag/search` | REST search: `{ "query": "...", "topK": 5, "category"?, "technology"? }` — results carry `chunk_id`, `document_id`, `filePath`, `snippet` refs |
| `GET /health` | `{ ok, chunks, sources, documents, tools[] }` |

MCP tools:

- **Search (header list + snippet):** `search_security_knowledge`,
  `search_vulnerability_reports`, `search_payloads`, `search_cve`,
  `get_security_methodology` — each hit returns heading, categories, source
  URL, `chunk_id`, `document_id`, file path and a short snippet (not the
  full chunk), so the agent can scan many results cheaply.
- **Read whole content:** `list_documents` (discover indexed documents),
  `read_document` (full document text in order, paginated with
  `start_index`/`max_chars`, optional `query` window), and `read_chunk`
  (one hit's full text by `chunk_id` or document + index).
- `get_knowledge_stats` — index statistics.

## Connect Claude Code (e.g. on a VPS)

```bash
claude mcp add --transport http --scope user redteam-rag https://<your-render-host>/mcp
claude mcp list        # redteam-rag should show Connected
```

Try: *"Use search_payloads to find SSTI Jinja2 bypass techniques."*

## Deploy on Render (free plan)

The index is baked into the Docker image, so Render's ephemeral filesystem
and spin-down are not a problem — every restart loads the same prebuilt
`data/` (~180 MB RAM, fits the free 512 MB instance).

1. Push this repo to GitHub.
2. Render Dashboard → **New → Blueprint** → select this repo → Apply.
3. (Or: New → Web Service → Docker, root directory = repo root.)
4. Health check path is `/health` (already set in `render.yaml`).
5. Auto-deploys on every `git push` after the service is connected.

Free-plan notes: the service spins down after 15 min idle (first MCP call
after idle may take ~1 min while it wakes and loads the index).

## Rebuild / extend the index

```bash
node scripts/build-index.js                       # seed + 3 sources above
INCLUDE_HACKTRICKS=1 node scripts/build-index.js  # + HackTricks wiki (capped)
git add data/chunks.json data/vectors.f32 data/sources.json data/meta.json
git commit -m "Rebuild index" && git push         # Render redeploys with new index
```

`data/repos/` (clones used while building) is git-ignored; only the built
index files (`chunks.json`, `vectors.f32`, `sources.json`, `meta.json`) are
committed.

## Tests

```bash
npm test   # boots the real server against the shipped index
```
