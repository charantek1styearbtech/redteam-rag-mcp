#!/usr/bin/env node
/**
 * Build (or rebuild) the red-team knowledge index into ./data.
 * Sources: PayloadsAllTheThings (tricks/payloads), Offensive-Security-Playbook
 * (methods), HackerOne disclosed reports (past reports) + bundled starter pack.
 * Set INCLUDE_HACKTRICKS=1 to also ingest HackTricks wiki (capped files).
 * Embeddings are local (deterministic hashing) — no API keys required.
 */
const path = require('path');
const { LocalVectorStore } = require('../vectorStore');
const { KnowledgeIngestion } = require('../ingestion');

const SOURCES = [
  'https://github.com/swisskyrepo/PayloadsAllTheThings',
  'https://github.com/THeOLdMAn48/Offensive-Security-Playbook',
  'https://github.com/codebygk/hackerone-bug-bounty-reports',
];
if (process.env.INCLUDE_HACKTRICKS === '1') {
  SOURCES.push('https://github.com/HackTricks-wiki/hacktricks');
}

async function main() {
  const ragDir = process.env.RAG_DATA_DIR || path.join(__dirname, '..', 'data');
  const store = new LocalVectorStore({ ragDir });
  const ingestion = new KnowledgeIngestion(store);

  console.log('Seeding starter pack...');
  const seed = await ingestion.ingestStarterPack();
  console.log('seed:', JSON.stringify(seed));

  for (const url of SOURCES) {
    const maxFiles = url.includes('hacktricks') ? 600 : 800;
    console.log(`Ingesting ${url} (maxFiles=${maxFiles})...`);
    const t0 = Date.now();
    const res = await ingestion.ingestGitHubRepo({ repoUrl: url, maxFiles });
    console.log(`done in ${Math.round((Date.now() - t0) / 1000)}s:`, JSON.stringify({
      filesProcessed: res.filesProcessed, added: res.added, updated: res.updated,
      source: res.source && { name: res.source.name, chunkCount: res.source.chunkCount },
    }));
  }

  const stats = store.getStats();
  console.log('INDEX BUILT:', JSON.stringify({
    chunks: store.chunks.length,
    sources: store.getSources().map((s) => ({ name: s.name, files: s.fileCount, chunks: s.chunkCount })),
    categories: Object.keys(stats.categories || {}).length,
  }, null, 2));
}

main().catch((err) => { console.error('BUILD FAILED:', err.message); process.exit(1); });
