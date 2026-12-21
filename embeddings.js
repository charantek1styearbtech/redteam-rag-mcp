/**
 * Embedding Engine for Local Bug Bounty Vector DB
 * Supports:
 *   - 'local'    : Zero-dependency 512-dim Security-Semantic + Subword Dense Vectorizer (always works offline)
 *   - 'ollama'   : Local Ollama /api/embeddings (e.g. bge-m3, nomic-embed-text)
 *   - 'provider' : Any OpenAI-compatible Switchboard provider (/v1/embeddings, e.g. OpenAI / NVIDIA NV-Embed)
 * Automatically falls back to 'local' if an external embedder is unavailable.
 */

const crypto = require('crypto');

const DEFAULT_DIM = 512;

// Domain synonym graph so local dense vectors align security concepts semantically
const SECURITY_SYNONYMS = {
  idor: ['bola', 'ownership', 'authorization', 'object', 'horizontal', 'privilege', 'uuid'],
  bola: ['idor', 'ownership', 'authorization', 'api', 'object', 'access'],
  bfla: ['authorization', 'function', 'admin', 'role', 'privilege'],
  ssrf: ['metadata', 'imds', '169.254.169.254', 'internal', 'webhook', 'dns', 'rebinding', 'fetch'],
  xss: ['script', 'dom', 'innerhtml', 'csp', 'postmessage', 'sanitization', 'mxss', 'alert'],
  sqli: ['sql', 'union', 'blind', 'database', 'query', 'postgres', 'mysql', 'injection'],
  ssti: ['template', 'jinja2', 'twig', 'freemarker', 'sandbox', 'rce'],
  xxe: ['xml', 'entity', 'doctype', 'dtd', 'soap', 'xinclude'],
  jwt: ['token', 'jwks', 'jku', 'kid', 'alg', 'hs256', 'rs256', 'signature', 'bearer'],
  oauth: ['oidc', 'redirect_uri', 'pkce', 'state', 'authorization_code', 'token', 'sso'],
  csrf: ['xsrf', 'samesite', 'origin', 'referer', 'state'],
  cors: ['origin', 'credentials', 'preflight', 'acao'],
  graphql: ['introspection', '__schema', 'mutation', 'resolver', 'apollo', 'batching'],
  smuggling: ['desync', 'cl.te', 'te.cl', 'transfer-encoding', 'content-length', 'h2'],
  cache: ['poisoning', 'deception', 'unkeyed', 'vary', 'cdn', 'x-forwarded-host'],
  race: ['toctou', 'concurrent', 'single-packet', 'parallel', 'limit-overrun'],
  traversal: ['lfi', 'directory', 'dot-dot-slash', 'passwd', 'arbitrary-file'],
  upload: ['multipart', 'svg', 'polyglot', 'extension', 'zip-slip', 'magic-bytes'],
  deserialization: ['gadget', 'ysoserial', 'pickle', 'prototype', '__proto__', 'viewstate'],
  waf: ['bypass', 'cloudflare', 'encoding', 'obfuscation', 'modsecurity'],
  recon: ['subdomain', 'enumeration', 'endpoints', 'wayback', 'nuclei', 'ffuf', 'sourcemap'],
  cve: ['kev', 'nvd', 'advisory', 'exploit', 'patch', 'cwe'],
};

function fnv1a(str, seed = 2166136261) {
  let h = seed >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h;
}

function normalizeL2(vec) {
  let sumSq = 0;
  for (let i = 0; i < vec.length; i++) sumSq += vec[i] * vec[i];
  const norm = Math.sqrt(sumSq);
  if (norm > 1e-12) {
    for (let i = 0; i < vec.length; i++) vec[i] /= norm;
  }
  return vec;
}

function tokenize(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .split(/[^a-z0-9_.\-\/]+/)
    .filter((t) => t.length >= 2 && t.length <= 64);
}

/**
 * Deterministic 512-dim dense feature-hashed semantic embedding
 */
function embedLocal(text, dim = DEFAULT_DIM) {
  const vec = new Float32Array(dim);
  const tokens = tokenize(text);
  if (tokens.length === 0) return vec;

  const tf = new Map();
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    tf.set(tok, (tf.get(tok) || 0) + 1);

    // Bigrams capture phrases like "redirect uri", "object ownership", "single packet"
    if (i + 1 < tokens.length) {
      const bi = `${tok}_${tokens[i + 1]}`;
      tf.set(bi, (tf.get(bi) || 0) + 0.7);
    }

    // Security synonym expansion (guard against Object.prototype keys like constructor/toString)
    const syns = Object.hasOwn(SECURITY_SYNONYMS, tok) ? SECURITY_SYNONYMS[tok] : null;
    if (Array.isArray(syns)) {
      for (const s of syns) {
        tf.set(`syn:${s}`, (tf.get(`syn:${s}`) || 0) + 0.45);
      }
    }

    // Character 3-grams for partial/code matching (e.g. cve-2024, __schema, /v1/users)
    if (tok.length >= 4 && tok.length <= 24) {
      for (let j = 0; j <= tok.length - 3; j++) {
        const tri = `c3:${tok.slice(j, j + 3)}`;
        tf.set(tri, (tf.get(tri) || 0) + 0.18);
      }
    }
  }

  for (const [feat, rawWeight] of tf.entries()) {
    const w = 1 + Math.log1p(rawWeight);
    const h1 = fnv1a(feat, 2166136261);
    const h2 = fnv1a(feat, 374761393);
    const idx1 = h1 % dim;
    const idx2 = h2 % dim;
    const sign1 = (h1 & 1) === 0 ? 1 : -1;
    const sign2 = (h2 & 1) === 0 ? 1 : -1;
    vec[idx1] += sign1 * w;
    vec[idx2] += sign2 * w * 0.65;
  }

  return normalizeL2(vec);
}

class EmbeddingService {
  constructor(providerManager = null) {
    this.providerManager = providerManager;
    this.cache = new Map();
    this.maxCacheEntries = 2500;
    this.stats = {
      hits: 0,
      misses: 0,
      totalLatencyMs: 0,
      calls: 0,
      fallbacks: 0,
    };
  }

  _cacheKey(text, config) {
    const hash = crypto.createHash('sha1').update(String(text || '')).digest('hex');
    return `${config.embeddingProvider || 'local'}:${config.embeddingModel || 'local-sec-512'}:${hash}`;
  }

  _putCache(key, vec) {
    if (this.cache.size >= this.maxCacheEntries) {
      const oldest = this.cache.keys().next().value;
      this.cache.delete(oldest);
    }
    this.cache.set(key, vec);
  }

  clearCache() {
    this.cache.clear();
  }

  async embed(text, config = {}) {
    const t0 = Date.now();
    const key = this._cacheKey(text, config);
    if (this.cache.has(key)) {
      this.stats.hits++;
      return { vector: this.cache.get(key), cached: true, latencyMs: 0, backend: config.embeddingProvider || 'local' };
    }

    this.stats.misses++;
    const mode = config.embeddingProvider || 'local';
    let vector = null;
    let backendUsed = mode;

    try {
      if (mode === 'ollama') {
        vector = await this._embedOllama(text, config);
      } else if (mode === 'provider') {
        vector = await this._embedOpenAIProvider(text, config);
      }
    } catch (err) {
      this.stats.fallbacks++;
      console.warn(`[RAG Embeddings] ${mode} failed (${err.message}); falling back to local dense vectors.`);
    }

    if (!vector) {
      vector = embedLocal(text, DEFAULT_DIM);
      backendUsed = 'local';
    }

    const latencyMs = Date.now() - t0;
    this.stats.calls++;
    this.stats.totalLatencyMs += latencyMs;
    this._putCache(key, vector);

    return { vector, cached: false, latencyMs, backend: backendUsed };
  }

  async embedBatch(texts, config = {}) {
    const out = [];
    for (const text of texts) {
      const res = await this.embed(text, config);
      out.push(res.vector);
    }
    return out;
  }

  async _embedOllama(text, config) {
    const baseUrl = (config.ollamaUrl || 'http://localhost:11434').replace(/\/+$/, '');
    const model = config.embeddingModel || 'bge-m3';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const res = await fetch(`${baseUrl}/api/embeddings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ model, prompt: String(text || '').slice(0, 6000) }),
        signal: controller.signal,
      });
      if (!res.ok) throw new Error(`Ollama HTTP ${res.status}`);
      const json = await res.json();
      if (!Array.isArray(json.embedding) || json.embedding.length === 0) {
        throw new Error('Empty embedding from Ollama');
      }
      return normalizeL2(Float32Array.from(json.embedding));
    } finally {
      clearTimeout(timer);
    }
  }

  async _embedOpenAIProvider(text, config) {
    if (!this.providerManager) throw new Error('No providerManager available');
    const providers = this.providerManager.getProviders();
    const provider = providers.find((p) => p.id === config.embeddingProviderId && p.enabled)
      || providers.find((p) => p.enabled && p.apiKeys?.some((k) => k.active));
    if (!provider) throw new Error('No enabled provider for embeddings');
    const keyObj = provider.apiKeys?.find((k) => k.active);
    if (!keyObj) throw new Error('No active API key for embedding provider');

    const baseUrl = (provider.baseUrl || 'https://api.openai.com/v1').replace(/\/+$/, '');
    const url = baseUrl.endsWith('/v1') ? `${baseUrl}/embeddings` : `${baseUrl}/v1/embeddings`;
    const model = config.embeddingModel || 'text-embedding-3-small';

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${keyObj.key}`,
        },
        body: JSON.stringify({ model, input: String(text || '').slice(0, 6000) }),
        signal: controller.signal,
      });
      if (!res.ok) throw new Error(`Embeddings HTTP ${res.status}`);
      const json = await res.json();
      const emb = json?.data?.[0]?.embedding;
      if (!Array.isArray(emb) || emb.length === 0) throw new Error('Empty embedding vector');
      return normalizeL2(Float32Array.from(emb));
    } finally {
      clearTimeout(timer);
    }
  }
}

module.exports = {
  DEFAULT_DIM,
  embedLocal,
  normalizeL2,
  tokenize,
  EmbeddingService,
};
