/**
 * Local Vector DB + BM25 Hybrid Search + Reranker + Optional Qdrant Backend
 * Persists metadata, chunks, binary Float32 vector matrix, and research notes under ~/.jan-rea-proxy/rag/
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { tokenize, EmbeddingService, DEFAULT_DIM } = require('./embeddings');
const { classifyQuery, detectDocumentMetadata } = require('./taxonomy');

const DEFAULT_RAG_DIR = path.join(os.homedir(), '.jan-rea-proxy', 'rag');

const DEFAULT_CONFIG = {
  enabled: false,
  mode: 'AUTO', // 'OFF' | 'AUTO' | 'FORCE'
  sidecarPort: 1338,
  upstreamPort: 1337,
  vectorBackend: 'local', // 'local' | 'qdrant'
  qdrantUrl: 'http://localhost:6333',
  qdrantCollection: 'bugbounty_rag',
  embeddingProvider: 'local', // 'local' | 'ollama' | 'provider'
  embeddingProviderId: '',
  embeddingModel: 'local-sec-512',
  ollamaUrl: 'http://localhost:11434',
  topK: 14,
  maxContextTokens: 5000,
  relevanceThreshold: 0.35,
  minRetrievalScore: 0.16,
  rerank: true,
  autoSyncClaudeCode: true,
  includeChatPage: true,
};

function cosineSimilarity(a, b, offsetB = 0, dim = a.length) {
  let dot = 0;
  for (let i = 0; i < dim; i++) {
    dot += a[i] * b[offsetB + i];
  }
  return dot;
}

class LocalVectorStore {
  constructor(options = {}) {
    this.ragDir = options.ragDir || DEFAULT_RAG_DIR;
    this.reposDir = path.join(this.ragDir, 'repos');
    this.uploadsDir = path.join(this.ragDir, 'uploads');

    this.configFile = path.join(this.ragDir, 'config.json');
    this.sourcesFile = path.join(this.ragDir, 'sources.json');
    this.chunksFile = path.join(this.ragDir, 'chunks.json');
    this.vectorsFile = path.join(this.ragDir, 'vectors.f32');
    this.metaFile = path.join(this.ragDir, 'meta.json');
    this.notesFile = path.join(this.ragDir, 'notes.json');

    this.providerManager = options.providerManager || null;
    this.embeddingService = new EmbeddingService(this.providerManager);

    this.config = { ...DEFAULT_CONFIG };
    this.sources = [];
    this.chunks = [];
    this.vectorDim = DEFAULT_DIM;
    this.vectors = new Float32Array(0);
    this.notes = [];

    // In-memory indexes
    this.hashToIndex = new Map();
    this.bm25Index = new Map(); // term -> Array<{ idx, tf }>
    this.docLengths = [];
    this.avgDocLength = 1;
    this.retrievalCache = new Map();

    this._ensureDirs();
    this.load();
  }

  _ensureDirs() {
    for (const d of [this.ragDir, this.reposDir, this.uploadsDir]) {
      if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true });
    }
  }

  load() {
    try {
      if (fs.existsSync(this.configFile)) {
        const parsed = JSON.parse(fs.readFileSync(this.configFile, 'utf8'));
        this.config = { ...DEFAULT_CONFIG, ...parsed };
      }
    } catch (_) {}

    try {
      if (fs.existsSync(this.sourcesFile)) {
        const parsed = JSON.parse(fs.readFileSync(this.sourcesFile, 'utf8'));
        if (Array.isArray(parsed)) this.sources = parsed;
      }
    } catch (_) {}

    try {
      if (fs.existsSync(this.metaFile)) {
        const meta = JSON.parse(fs.readFileSync(this.metaFile, 'utf8'));
        if (meta && typeof meta.vectorDim === 'number' && meta.vectorDim > 0) {
          this.vectorDim = meta.vectorDim;
        }
      }
    } catch (_) {}

    try {
      if (fs.existsSync(this.chunksFile)) {
        const parsed = JSON.parse(fs.readFileSync(this.chunksFile, 'utf8'));
        if (Array.isArray(parsed)) this.chunks = parsed;
      }
    } catch (_) {}

    try {
      if (fs.existsSync(this.vectorsFile) && this.chunks.length > 0) {
        const buf = fs.readFileSync(this.vectorsFile);
        const expectedBytes = this.chunks.length * this.vectorDim * 4;
        if (buf.byteLength === expectedBytes) {
          this.vectors = new Float32Array(buf.buffer, buf.byteOffset, buf.byteLength / 4);
        } else {
          this.vectors = new Float32Array(0);
        }
      }
    } catch (_) {
      this.vectors = new Float32Array(0);
    }

    try {
      if (fs.existsSync(this.notesFile)) {
        const parsed = JSON.parse(fs.readFileSync(this.notesFile, 'utf8'));
        if (Array.isArray(parsed)) this.notes = parsed;
      }
    } catch (_) {}

    this._rebuildIndexes();
  }

  _saveConfig() {
    this._ensureDirs();
    fs.writeFileSync(this.configFile, JSON.stringify(this.config, null, 2));
  }

  _saveSources() {
    this._ensureDirs();
    fs.writeFileSync(this.sourcesFile, JSON.stringify(this.sources, null, 2));
  }

  _saveChunksAndVectors() {
    this._ensureDirs();
    fs.writeFileSync(this.metaFile, JSON.stringify({ vectorDim: this.vectorDim, chunkCount: this.chunks.length, updatedAt: new Date().toISOString() }, null, 2));
    fs.writeFileSync(this.chunksFile, JSON.stringify(this.chunks));
    const byteView = Buffer.from(this.vectors.buffer, this.vectors.byteOffset, this.vectors.byteLength);
    fs.writeFileSync(this.vectorsFile, byteView);
    this.retrievalCache.clear();
  }

  _saveNotes() {
    this._ensureDirs();
    fs.writeFileSync(this.notesFile, JSON.stringify(this.notes, null, 2));
  }

  _rebuildIndexes() {
    this.hashToIndex.clear();
    this.bm25Index.clear();
    this.docLengths = new Array(this.chunks.length).fill(0);
    let totalLen = 0;

    for (let idx = 0; idx < this.chunks.length; idx++) {
      const ch = this.chunks[idx];
      if (ch.contentHash) this.hashToIndex.set(ch.contentHash, idx);

      const textForBm25 = `${ch.heading || ''} ${(ch.categories || []).join(' ')} ${(ch.technologies || []).join(' ')} ${ch.documentName || ''} ${ch.content || ''}`;
      const tokens = tokenize(textForBm25);
      this.docLengths[idx] = tokens.length;
      totalLen += tokens.length;

      const tfMap = new Map();
      for (const tok of tokens) tfMap.set(tok, (tfMap.get(tok) || 0) + 1);
      for (const [tok, tf] of tfMap.entries()) {
        let list = this.bm25Index.get(tok);
        if (!list) {
          list = [];
          this.bm25Index.set(tok, list);
        }
        list.push({ idx, tf });
      }
    }

    this.avgDocLength = this.chunks.length > 0 ? Math.max(1, totalLen / this.chunks.length) : 1;
  }

  getConfig() {
    return { ...this.config };
  }

  updateConfig(partial = {}) {
    const prevProvider = `${this.config.embeddingProvider}:${this.config.embeddingModel}`;
    this.config = { ...this.config, ...partial };
    // Keep enabled & mode synchronized if caller explicitly sets mode or enabled
    if (partial.mode && partial.enabled === undefined) {
      this.config.enabled = partial.mode !== 'OFF';
    } else if (partial.enabled !== undefined && partial.mode === undefined) {
      if (!partial.enabled) this.config.mode = 'OFF';
      else if (this.config.mode === 'OFF') this.config.mode = 'AUTO';
    }
    if (`${this.config.embeddingProvider}:${this.config.embeddingModel}` !== prevProvider) {
      this.embeddingService.clearCache();
    }
    this.retrievalCache.clear();
    this._saveConfig();
    return this.getConfig();
  }

  getSources() {
    return [...this.sources];
  }

  upsertSource(source) {
    const idx = this.sources.findIndex((s) => s.id === source.id);
    if (idx >= 0) this.sources[idx] = { ...this.sources[idx], ...source };
    else this.sources.unshift(source);
    this._saveSources();
    return idx >= 0 ? this.sources[idx] : this.sources[0];
  }

  /**
   * Add or update chunks + compute vector embeddings with deduplication
   */
  async addChunks(newChunks, options = {}) {
    if (!Array.isArray(newChunks) || newChunks.length === 0) {
      return { added: 0, skippedDuplicates: 0, updated: 0 };
    }

    let added = 0;
    let skippedDuplicates = 0;
    let updated = 0;
    const toAppend = [];
    const vectorsToAppend = [];

    for (const chunk of newChunks) {
      const existingIdx = chunk.contentHash ? this.hashToIndex.get(chunk.contentHash) : undefined;
      if (existingIdx !== undefined && !options.forceReindex) {
        // Already indexed with exact hash
        skippedDuplicates++;
        continue;
      }

      const embedText = `${chunk.heading ? chunk.heading + '\n' : ''}${(chunk.categories || []).join(', ')}\n${chunk.content}`;
      const embRes = await this.embeddingService.embed(embedText, this.config);
      const vec = embRes.vector;

      if (this.chunks.length === 0 && vectorsToAppend.length === 0) {
        this.vectorDim = vec.length;
      } else if (vec.length !== this.vectorDim) {
        // Dimension changed (e.g. switched embedding model): fallback or re-project safely
        console.warn(`[RAG VectorStore] Embedding dim mismatch (${vec.length} vs ${this.vectorDim}), keeping ${this.vectorDim}-dim local index consistency.`);
      }

      const storedVec = vec.length === this.vectorDim ? vec : this._resizeVector(vec, this.vectorDim);

      if (existingIdx !== undefined) {
        this.chunks[existingIdx] = { ...this.chunks[existingIdx], ...chunk };
        this.vectors.set(storedVec, existingIdx * this.vectorDim);
        updated++;
      } else {
        toAppend.push({ ...chunk, feedbackScore: chunk.feedbackScore || 0 });
        vectorsToAppend.push(storedVec);
        added++;
      }
    }

    if (toAppend.length > 0) {
      const oldLen = this.chunks.length;
      const newTotal = oldLen + toAppend.length;
      const nextVectors = new Float32Array(newTotal * this.vectorDim);
      if (this.vectors.length === oldLen * this.vectorDim) {
        nextVectors.set(this.vectors, 0);
      }
      for (let i = 0; i < vectorsToAppend.length; i++) {
        nextVectors.set(vectorsToAppend[i], (oldLen + i) * this.vectorDim);
      }
      this.chunks.push(...toAppend);
      this.vectors = nextVectors;
    }

    if (added > 0 || updated > 0) {
      this._rebuildIndexes();
      this._saveChunksAndVectors();

      if (this.config.vectorBackend === 'qdrant' && this.config.qdrantUrl) {
        this._syncChunksToQdrant(toAppend, vectorsToAppend).catch((err) => {
          console.warn('[RAG Qdrant] Upsert failed (local vector DB still holds data):', err.message);
        });
      }
    }

    return { added, skippedDuplicates, updated };
  }

  _resizeVector(vec, targetDim) {
    const out = new Float32Array(targetDim);
    const len = Math.min(vec.length, targetDim);
    for (let i = 0; i < len; i++) out[i] = vec[i];
    return out;
  }

  /**
   * Remove all chunks belonging to a sourceId and compact the Float32 vector matrix
   */
  removeSource(sourceId) {
    const keepIndices = [];
    const nextChunks = [];
    for (let i = 0; i < this.chunks.length; i++) {
      if (this.chunks[i].sourceId !== sourceId) {
        keepIndices.push(i);
        nextChunks.push(this.chunks[i]);
      }
    }

    const removedChunks = this.chunks.length - nextChunks.length;
    if (removedChunks > 0) {
      const nextVectors = new Float32Array(nextChunks.length * this.vectorDim);
      for (let j = 0; j < keepIndices.length; j++) {
        const oldOffset = keepIndices[j] * this.vectorDim;
        nextVectors.set(this.vectors.subarray(oldOffset, oldOffset + this.vectorDim), j * this.vectorDim);
      }
      this.chunks = nextChunks;
      this.vectors = nextVectors;
      this._rebuildIndexes();
      this._saveChunksAndVectors();
    }

    const source = this.sources.find((s) => s.id === sourceId);
    this.sources = this.sources.filter((s) => s.id !== sourceId);
    this._saveSources();

    return { removedChunks, removedSource: source || null };
  }

  /**
   * Hybrid Search: Query Understanding + Vector Similarity + BM25 + Metadata Filter + Reranker + Deduplication
   */
  async search(query, options = {}) {
    const t0 = Date.now();
    const topK = options.topK || this.config.topK || 5;
    const minScore = options.minScore !== undefined ? options.minScore : (this.config.minRetrievalScore ?? 0.16);
    const categoryFilter = options.category ? String(options.category).toLowerCase() : null;
    const techFilter = options.technology ? String(options.technology).toLowerCase() : null;
    const sourceTypeFilter = options.sourceType || null;
    const useRerank = options.rerank !== undefined ? options.rerank : this.config.rerank;

    const classification = options.classification || classifyQuery(query, options.conversationTexts || []);

    const cacheKey = JSON.stringify({
      q: query,
      topK,
      minScore,
      categoryFilter,
      techFilter,
      sourceTypeFilter,
      useRerank,
      n: this.chunks.length,
    });

    if (this.retrievalCache.has(cacheKey)) {
      const cached = this.retrievalCache.get(cacheKey);
      return {
        ...cached,
        cached: true,
        retrievalLatencyMs: 0,
        embeddingLatencyMs: 0,
      };
    }

    if (this.chunks.length === 0) {
      return {
        results: [],
        classification,
        cached: false,
        retrievalLatencyMs: Date.now() - t0,
        embeddingLatencyMs: 0,
        backend: this.config.vectorBackend,
      };
    }

    // 1. Embed expanded query
    const embRes = await this.embeddingService.embed(classification.expandedQuery || query, this.config);
    const queryVec = embRes.vector.length === this.vectorDim ? embRes.vector : this._resizeVector(embRes.vector, this.vectorDim);

    // 2. Vector similarity search (Qdrant if enabled & reachable, else local Float32 matrix)
    let vectorScores = new Map();
    let activeBackend = 'local';

    if (this.config.vectorBackend === 'qdrant' && this.config.qdrantUrl) {
      try {
        vectorScores = await this._searchQdrant(queryVec, Math.max(topK * 5, 30));
        activeBackend = 'qdrant';
      } catch (err) {
        console.warn('[RAG Qdrant] Search failed, using local vector DB:', err.message);
      }
    }

    if (activeBackend === 'local') {
      const n = this.chunks.length;
      const dim = this.vectorDim;
      for (let i = 0; i < n; i++) {
        const sim = cosineSimilarity(queryVec, this.vectors, i * dim, dim);
        if (sim > 0.02) vectorScores.set(i, sim);
      }
    }

    // 3. BM25 keyword retrieval
    const bm25Scores = new Map();
    const qTokens = tokenize(classification.expandedQuery || query);
    const N = this.chunks.length;
    const k1 = 1.5;
    const b = 0.75;

    for (const tok of qTokens) {
      const postings = this.bm25Index.get(tok);
      if (!postings) continue;
      const df = postings.length;
      const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
      for (const { idx, tf } of postings) {
        const dl = this.docLengths[idx] || 1;
        const denom = tf + k1 * (1 - b + b * (dl / this.avgDocLength));
        const score = idf * ((tf * (k1 + 1)) / denom);
        bm25Scores.set(idx, (bm25Scores.get(idx) || 0) + score);
      }
    }

    // Normalize BM25 & vector scores
    let maxBm25 = 0;
    for (const v of bm25Scores.values()) if (v > maxBm25) maxBm25 = v;

    let maxVec = 0;
    for (const v of vectorScores.values()) if (v > maxVec) maxVec = v;

    // 4. Candidate union + Metadata filtering + Hybrid merging
    const candidateIndices = new Set([...vectorScores.keys(), ...bm25Scores.keys()]);
    const sourceMap = new Map(this.sources.map((s) => [s.id, s]));
    const candidates = [];

    for (const idx of candidateIndices) {
      const chunk = this.chunks[idx];
      if (!chunk) continue;

      if (categoryFilter) {
        const cats = (chunk.categories || []).map((c) => c.toLowerCase());
        if (!cats.some((c) => c.includes(categoryFilter) || categoryFilter.includes(c))) continue;
      }
      if (techFilter) {
        const techs = (chunk.technologies || []).map((t) => t.toLowerCase());
        const inText = chunk.content.toLowerCase().includes(techFilter) || (chunk.heading || '').toLowerCase().includes(techFilter);
        if (!techs.some((t) => t.includes(techFilter)) && !inText) continue;
      }
      if (sourceTypeFilter) {
        const src = sourceMap.get(chunk.sourceId);
        if (!src || src.type !== sourceTypeFilter) continue;
      }

      const rawVec = vectorScores.get(idx) || 0;
      const normVec = maxVec > 0 ? rawVec / maxVec : 0;
      const rawBm25 = bm25Scores.get(idx) || 0;
      const normBm25 = maxBm25 > 0 ? rawBm25 / maxBm25 : 0;

      // Hybrid blend (weighted semantic + lexical)
      let hybridScore = 0.58 * rawVec + 0.42 * normBm25;

      // 5. Cross-feature reranking
      let rerankBoost = 0;
      if (useRerank) {
        const headingLower = (chunk.heading || '').toLowerCase();
        const queryLower = query.toLowerCase();
        const contentLower = chunk.content.toLowerCase();

        // Category match boost
        const chunkCats = (chunk.categories || []).map((c) => c.toLowerCase());
        const matchedCats = classification.categories.filter((qc) =>
          chunkCats.some((cc) => cc === qc.toLowerCase() || cc.includes(qc.toLowerCase()))
        );
        rerankBoost += Math.min(0.18, matchedCats.length * 0.08);

        // Technology match boost
        const chunkTechs = (chunk.technologies || []).map((t) => t.toLowerCase());
        const matchedTechs = classification.technologies.filter((qt) =>
          chunkTechs.some((ct) => ct.includes(qt.toLowerCase()))
        );
        rerankBoost += Math.min(0.10, matchedTechs.length * 0.05);

        // Exact CVE or exact query term in heading
        const cveMatch = queryLower.match(/cve-\d{4}-\d+/i);
        if (cveMatch && (contentLower.includes(cveMatch[0]) || headingLower.includes(cveMatch[0]))) {
          rerankBoost += 0.25;
        }
        for (const qt of tokenize(query)) {
          if (qt.length >= 3 && headingLower.includes(qt)) rerankBoost += 0.04;
        }

        // User feedback score adjustment
        const fb = chunk.feedbackScore || 0;
        if (fb !== 0) rerankBoost += Math.max(-0.15, Math.min(0.15, fb * 0.04));

        // Personal research notes boost
        if (sourceMap.get(chunk.sourceId)?.type === 'notes') {
          rerankBoost += 0.05;
        }

        // Penalize link-index markdown tables (e.g. program report link lists with no technical content)
        const lines = chunk.content.split('\n');
        const linkTableLines = lines.filter((l) => /\|[^\n]*\[[^\]]+\]\(https?:\/\//i.test(l) || /^\s*\|\s*\d+\s*\|/.test(l)).length;
        const markdownLinkCount = (chunk.content.match(/\]\(https?:\/\/[^\s)]+\)/gi) || []).length;
        if (linkTableLines >= 3 || (lines.length > 0 && linkTableLines / lines.length > 0.35) || markdownLinkCount >= 6) {
          rerankBoost -= 0.38;
        }

        // Boost actionable technical content (code/payload blocks, HTTP headers, testing steps)
        if (/```|`[^`]{4,}`|Authorization:|Transfer-Encoding:|X-Forwarded-|SELECT\s+|UNION\s+|\{\{|\<!ENTITY/i.test(chunk.content)) {
          rerankBoost += 0.08;
        }
      }

      const finalScore = Math.min(1, Math.max(0, hybridScore + rerankBoost));
      if (finalScore >= minScore) {
        candidates.push({
          chunk,
          score: Number(finalScore.toFixed(4)),
          vectorScore: Number(rawVec.toFixed(4)),
          normVectorScore: Number(normVec.toFixed(4)),
          bm25Score: Number(rawBm25.toFixed(4)),
          rerankBoost: Number(rerankBoost.toFixed(4)),
        });
      }
    }

    candidates.sort((a, b) => b.score - a.score);

    // 6. Deduplicate near-identical snippets & enforce source document diversity (max 2 chunks per doc)
    const deduped = [];
    const seenFingerprints = new Set();
    const docCounts = new Map();
    for (const item of candidates) {
      const fp = item.chunk.content.slice(0, 140).toLowerCase().replace(/\s+/g, ' ');
      if (seenFingerprints.has(fp)) continue;
      const docKey = `${item.chunk.sourceId}:${item.chunk.filePath || item.chunk.documentName}`;
      const curCount = docCounts.get(docKey) || 0;
      if (curCount >= 2 && candidates.length > topK) continue;

      seenFingerprints.add(fp);
      docCounts.set(docKey, curCount + 1);
      deduped.push(item);
      if (deduped.length >= topK) break;
    }

    const resultPayload = {
      results: deduped,
      classification,
      cached: false,
      retrievalLatencyMs: Date.now() - t0,
      embeddingLatencyMs: embRes.latencyMs,
      backend: activeBackend,
    };

    if (this.retrievalCache.size > 400) {
      const firstKey = this.retrievalCache.keys().next().value;
      this.retrievalCache.delete(firstKey);
    }
    this.retrievalCache.set(cacheKey, resultPayload);

    return resultPayload;
  }

  /**
   * Feedback adjustment on retrieved chunk
   */
  recordFeedback(chunkId, rating, comment = '') {
    const idx = this.chunks.findIndex((c) => c.id === chunkId);
    if (idx === -1) return null;
    const delta = rating === 'up' || rating > 0 ? 1 : -1;
    this.chunks[idx].feedbackScore = (this.chunks[idx].feedbackScore || 0) + delta;
    if (comment) {
      this.chunks[idx].feedbackNotes = [...(this.chunks[idx].feedbackNotes || []), { rating: delta, comment, timestamp: new Date().toISOString() }];
    }
    this._saveChunksAndVectors();
    return this.chunks[idx];
  }

  /**
   * Persistent personal research notes & payloads
   */
  getNotes() {
    return [...this.notes];
  }

  async addNote({ title, content, category, technologies = [], noteType = 'observation' }) {
    const detected = detectDocumentMetadata(`${title || ''}\n${content}`, title || '');
    const categories = category ? [category, ...detected.categories.filter((c) => c !== category)] : detected.categories;
    const note = {
      id: 'note_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6),
      title: title || content.slice(0, 50).trim(),
      content: String(content || '').trim(),
      categories,
      technologies: technologies.length > 0 ? technologies : detected.technologies,
      noteType, // 'methodology' | 'payload' | 'false_positive' | 'observation' | 'report'
      createdAt: new Date().toISOString(),
    };
    this.notes.unshift(note);
    this._saveNotes();

    // Ensure 'Personal Research Notes' source exists & index this note as a searchable vector chunk
    const notesSourceId = 'src_personal_notes';
    this.upsertSource({
      id: notesSourceId,
      name: 'Personal Research Notes',
      type: 'notes',
      location: this.notesFile,
      categories: ['Disclosed Bug Bounty Reports', 'Technology-Specific Testing'],
      license: 'Private / Personal',
      chunkCount: this.notes.length,
      fileCount: this.notes.length,
      lastUpdated: new Date().toISOString(),
      status: 'indexed',
    });

    const contentHash = crypto.createHash('sha256').update(`note:${note.id}:${note.content}`).digest('hex');
    await this.addChunks([
      {
        id: 'chk_' + contentHash.slice(0, 20),
        docId: note.id,
        sourceId: notesSourceId,
        documentName: `Note: ${note.title}`,
        sourceUrl: 'local://research-notes',
        repoName: 'Personal Research Memory',
        filePath: note.id,
        heading: `[${noteType}] ${note.title}`,
        categories: note.categories,
        technologies: note.technologies,
        updatedAt: note.createdAt,
        license: 'Private',
        chunkIndex: 0,
        contentHash,
        content: note.content,
      },
    ]);

    return note;
  }

  deleteNote(noteId) {
    this.notes = this.notes.filter((n) => n.id !== noteId);
    this._saveNotes();
    // Remove corresponding chunk
    const keepIndices = [];
    const nextChunks = [];
    for (let i = 0; i < this.chunks.length; i++) {
      if (this.chunks[i].docId !== noteId) {
        keepIndices.push(i);
        nextChunks.push(this.chunks[i]);
      }
    }
    if (nextChunks.length !== this.chunks.length) {
      const nextVectors = new Float32Array(nextChunks.length * this.vectorDim);
      for (let j = 0; j < keepIndices.length; j++) {
        const oldOffset = keepIndices[j] * this.vectorDim;
        nextVectors.set(this.vectors.subarray(oldOffset, oldOffset + this.vectorDim), j * this.vectorDim);
      }
      this.chunks = nextChunks;
      this.vectors = nextVectors;
      this._rebuildIndexes();
      this._saveChunksAndVectors();
    }
    return true;
  }

  getStats() {
    const categoryCounts = {};
    for (const ch of this.chunks) {
      for (const c of ch.categories || []) {
        categoryCounts[c] = (categoryCounts[c] || 0) + 1;
      }
    }
    const vectorsBytes = this.vectors ? this.vectors.byteLength : 0;
    return {
      ragDir: this.ragDir,
      totalSources: this.sources.length,
      totalChunks: this.chunks.length,
      totalNotes: this.notes.length,
      vectorDim: this.vectorDim,
      vectorsSizeMB: Number((vectorsBytes / (1024 * 1024)).toFixed(2)),
      vocabularySize: this.bm25Index.size,
      categoryCounts,
      embeddingStats: this.embeddingService.stats,
      retrievalCacheSize: this.retrievalCache.size,
      config: this.getConfig(),
    };
  }

  // ---------- Optional Qdrant REST Integration ----------

  async _ensureQdrantCollection() {
    const url = `${this.config.qdrantUrl.replace(/\/+$/, '')}/collections/${this.config.qdrantCollection}`;
    const res = await fetch(url);
    if (res.ok) return;
    await fetch(url, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        vectors: { size: this.vectorDim, distance: 'Cosine' },
      }),
    });
  }

  async _syncChunksToQdrant(chunks, vectors) {
    if (!chunks || chunks.length === 0) return;
    await this._ensureQdrantCollection();
    const baseUrl = this.config.qdrantUrl.replace(/\/+$/, '');
    const points = chunks.map((c, i) => ({
      id: parseInt(crypto.createHash('md5').update(c.id).digest('hex').slice(0, 12), 16),
      vector: Array.from(vectors[i]),
      payload: { chunkId: c.id, heading: c.heading, categories: c.categories, documentName: c.documentName },
    }));
    await fetch(`${baseUrl}/collections/${this.config.qdrantCollection}/points?wait=true`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ points }),
    });
  }

  async _searchQdrant(queryVec, limit = 25) {
    const baseUrl = this.config.qdrantUrl.replace(/\/+$/, '');
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    try {
      const res = await fetch(`${baseUrl}/collections/${this.config.qdrantCollection}/points/search`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          vector: Array.from(queryVec),
          limit,
          with_payload: true,
        }),
        signal: controller.signal,
      });
      if (!res.ok) throw new Error(`Qdrant HTTP ${res.status}`);
      const json = await res.json();
      const idToIdx = new Map(this.chunks.map((c, idx) => [c.id, idx]));
      const scores = new Map();
      for (const hit of json.result || []) {
        const chunkId = hit.payload?.chunkId;
        const idx = idToIdx.get(chunkId);
        if (idx !== undefined) scores.set(idx, hit.score || 0);
      }
      return scores;
    } finally {
      clearTimeout(timer);
    }
  }
}

module.exports = {
  LocalVectorStore,
  DEFAULT_CONFIG,
  DEFAULT_RAG_DIR,
};
