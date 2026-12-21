/**
 * Document Parser, Cleaner, and Semantic Chunker
 * Supports Markdown, TXT, JSON, YAML (e.g. Nuclei templates), HTML, and PDF.
 * Preserves hierarchical headings, code blocks, and full citation metadata.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const { execFileSync } = require('child_process');
const { detectDocumentMetadata } = require('./taxonomy');

const SUPPORTED_EXTENSIONS = new Set([
  '.md', '.mdx', '.markdown',
  '.txt', '.text', '.rst',
  '.json', '.jsonl',
  '.yaml', '.yml',
  '.html', '.htm',
  '.pdf',
]);

function sha256(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

/**
 * Strip HTML tags while preserving structure (headings, paragraphs, code blocks)
 */
function parseHtmlToMarkdown(html) {
  let text = String(html || '');
  text = text.replace(/<script[\s\S]*?<\/script>/gi, ' ');
  text = text.replace(/<style[\s\S]*?<\/style>/gi, ' ');
  text = text.replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ');
  text = text.replace(/<h1[^>]*>([\s\S]*?)<\/h1>/gi, '\n# $1\n');
  text = text.replace(/<h2[^>]*>([\s\S]*?)<\/h2>/gi, '\n## $1\n');
  text = text.replace(/<h3[^>]*>([\s\S]*?)<\/h3>/gi, '\n### $1\n');
  text = text.replace(/<h4[^>]*>([\s\S]*?)<\/h4>/gi, '\n#### $1\n');
  text = text.replace(/<pre[^>]*>([\s\S]*?)<\/pre>/gi, '\n```\n$1\n```\n');
  text = text.replace(/<code[^>]*>([\s\S]*?)<\/code>/gi, '`$1`');
  text = text.replace(/<li[^>]*>([\s\S]*?)<\/li>/gi, '\n- $1');
  text = text.replace(/<\/(p|div|section|article|tr|blockquote)>/gi, '\n');
  text = text.replace(/<br\s*\/?>/gi, '\n');
  text = text.replace(/<[^>]+>/g, '');
  text = text
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, ' ');
  return text;
}

/**
 * Parse JSON / JSONL (e.g., CVE feeds, HackerOne disclosed exports, Nuclei JSON)
 */
function parseJsonToReadableText(raw, fileName = '') {
  try {
    const trimmed = raw.trim();
    if (!trimmed) return '';
    // Handle JSONL
    if (fileName.endsWith('.jsonl') || (!trimmed.startsWith('{') && !trimmed.startsWith('[') && trimmed.includes('\n{'))) {
      const lines = trimmed.split(/\r?\n/).filter(Boolean).slice(0, 500);
      return lines
        .map((line, i) => {
          try {
            const obj = JSON.parse(line);
            return formatJsonRecord(obj, `Record ${i + 1}`);
          } catch (_) {
            return line;
          }
        })
        .join('\n\n');
    }

    const data = JSON.parse(trimmed);
    if (Array.isArray(data)) {
      return data.slice(0, 500).map((item, idx) => formatJsonRecord(item, `Item ${idx + 1}`)).join('\n\n');
    }
    // NVD / CISA KEV catalog structures
    if (Array.isArray(data.vulnerabilities)) {
      return data.vulnerabilities
        .slice(0, 500)
        .map((v) => formatJsonRecord(v.cve || v, (v.cve && v.cve.id) || v.cveID || 'Vulnerability'))
        .join('\n\n');
    }
    return formatJsonRecord(data, path.basename(fileName) || 'Document');
  } catch (_) {
    return raw;
  }
}

function formatJsonRecord(obj, fallbackTitle) {
  if (!obj || typeof obj !== 'object') return String(obj ?? '');
  const title = obj.id || obj.cveID || obj.title || obj.name || obj.vulnerabilityName || fallbackTitle;
  const parts = [`## ${title}`];
  const priorityKeys = ['title', 'name', 'vulnerabilityName', 'severity', 'cvss', 'cwe', 'weakness', 'description', 'shortDescription', 'summary', 'impact', 'remediation', 'requiredAction', 'references', 'url', 'tags'];
  const seen = new Set();

  for (const k of priorityKeys) {
    if (obj[k] !== undefined && obj[k] !== null && obj[k] !== '') {
      seen.add(k);
      const val = typeof obj[k] === 'object' ? JSON.stringify(obj[k]) : String(obj[k]);
      parts.push(`**${k}:** ${val}`);
    }
  }
  for (const [k, v] of Object.entries(obj)) {
    if (seen.has(k) || v === undefined || v === null || v === '') continue;
    const val = typeof v === 'object' ? JSON.stringify(v) : String(v);
    if (val.length <= 1500) {
      parts.push(`**${k}:** ${val}`);
    }
  }
  return parts.join('\n');
}

/**
 * Lightweight PDF text extractor: tries Python pypdf if available, then pure JS FlateDecode fallback
 */
function extractPdfText(filePathOrBuffer) {
  const isBuffer = Buffer.isBuffer(filePathOrBuffer);

  // 1. If a file path was provided, try Python pypdf (installed on system if available) for high-fidelity extraction
  if (!isBuffer && typeof filePathOrBuffer === 'string') {
    try {
      const pyScript = [
        'import sys',
        'try:',
        '  import pypdf',
        '  r = pypdf.PdfReader(sys.argv[1])',
        '  print("\\n\\n".join((p.extract_text() or "") for p in r.pages))',
        'except Exception:',
        '  sys.exit(1)',
      ].join('\n');
      const out = execFileSync('python', ['-c', pyScript, filePathOrBuffer], {
        encoding: 'utf8',
        timeout: 15000,
        maxBuffer: 10 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      if (out && out.trim().length > 20) return out.trim();
    } catch (_) {
      // Fallback to pure JS parser below
    }
  }

  // 2. Pure-JS fallback PDF stream extractor
  try {
    const buf = isBuffer ? filePathOrBuffer : fs.readFileSync(filePathOrBuffer);
    const raw = buf.toString('latin1');
    const textParts = [];

    const streamRegex = /stream[\r\n]+([\s\S]*?)[\r\n]*endstream/g;
    let match;
    while ((match = streamRegex.exec(raw)) !== null) {
      let content = match[1];
      try {
        const inflated = zlib.inflateSync(Buffer.from(content, 'latin1'));
        content = inflated.toString('latin1');
      } catch (_) {
        // Not compressed or unsupported filter, inspect raw
      }
      const tjMatches = content.match(/\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj/g) || [];
      for (const tj of tjMatches) {
        const inner = tj.replace(/^\(/, '').replace(/\)\s*Tj$/, '').replace(/\\([()\\])/g, '$1');
        if (/[a-zA-Z0-9]{2,}/.test(inner)) textParts.push(inner);
      }
      const tjArrays = content.match(/\[(.*?)\]\s*TJ/g) || [];
      for (const arr of tjArrays) {
        const strings = arr.match(/\(([^()\\]*(?:\\.[^()\\]*)*)\)/g) || [];
        const line = strings.map((s) => s.slice(1, -1).replace(/\\([()\\])/g, '$1')).join('');
        if (/[a-zA-Z0-9]{2,}/.test(line)) textParts.push(line);
      }
    }

    if (textParts.length > 0) {
      return textParts.join(' ').replace(/\s{2,}/g, ' ').trim();
    }
    // Last-ditch ASCII printable strings
    const printable = raw.replace(/[^\x20-\x7E\r\n]/g, ' ').replace(/\s{3,}/g, '\n');
    return printable.trim();
  } catch (err) {
    console.warn('[RAG Chunker] PDF extraction failed:', err.message);
    return '';
  }
}

/**
 * Clean normalized text without destroying code snippets or payloads
 */
function cleanText(text) {
  return String(text || '')
    .replace(/\r\n/g, '\n')
    .replace(/\u0000/g, '')
    .replace(/\n{4,}/g, '\n\n\n')
    .trim();
}

/**
 * Parse raw file content or buffer based on extension
 */
function parseDocument({ filePath = '', fileName = '', rawContent = null, buffer = null }) {
  const name = fileName || (filePath ? path.basename(filePath) : 'document.txt');
  const ext = path.extname(name).toLowerCase() || '.txt';

  if (ext === '.pdf') {
    const pdfText = extractPdfText(buffer || filePath);
    return cleanText(pdfText);
  }

  const text = rawContent !== null ? String(rawContent) : fs.readFileSync(filePath, 'utf8');

  if (ext === '.html' || ext === '.htm') {
    return cleanText(parseHtmlToMarkdown(text));
  }
  if (ext === '.json' || ext === '.jsonl') {
    return cleanText(parseJsonToReadableText(text, name));
  }
  return cleanText(text);
}

/**
 * Semantic Markdown/Section-aware chunker.
 * Preserves heading hierarchy, keeps code fences together where possible, and attaches metadata.
 */
function chunkDocument(text, metadata = {}, options = {}) {
  const maxChunkChars = options.maxChunkChars || 1100;
  const minChunkChars = options.minChunkChars || 120;
  const overlapChars = options.overlapChars || 140;

  const cleaned = cleanText(text);
  if (!cleaned) return [];

  const lines = cleaned.split('\n');
  const sections = [];
  let headingStack = [];
  let currentLines = [];
  let inCodeFence = false;

  const flushSection = () => {
    const body = currentLines.join('\n').trim();
    if (body) {
      sections.push({
        heading: headingStack.length > 0 ? headingStack.map((h) => h.text).join(' > ') : (metadata.defaultHeading || metadata.documentName || 'General'),
        content: body,
      });
    }
    currentLines = [];
  };

  for (const line of lines) {
    if (/^\s*```/.test(line)) {
      inCodeFence = !inCodeFence;
      currentLines.push(line);
      continue;
    }

    if (!inCodeFence) {
      const headingMatch = line.match(/^(#{1,6})\s+(.+?)\s*#*\s*$/);
      if (headingMatch) {
        flushSection();
        const level = headingMatch[1].length;
        const hText = headingMatch[2].trim();
        headingStack = headingStack.filter((h) => h.level < level);
        headingStack.push({ level, text: hText });
        continue;
      }
    }

    currentLines.push(line);
  }
  flushSection();

  if (sections.length === 0) {
    sections.push({
      heading: metadata.defaultHeading || metadata.documentName || 'General',
      content: cleaned,
    });
  }

  // Split oversized sections on paragraph/code boundaries with overlap
  const rawChunks = [];
  for (const sec of sections) {
    if (sec.content.length <= maxChunkChars) {
      rawChunks.push(sec);
      continue;
    }

    const paragraphs = sec.content.split(/\n{2,}/);
    let buffer = '';
    for (const para of paragraphs) {
      if (buffer && buffer.length + para.length + 2 > maxChunkChars) {
        rawChunks.push({ heading: sec.heading, content: buffer.trim() });
        const tail = overlapChars > 0 ? buffer.slice(-overlapChars).trim() : '';
        buffer = tail ? `${tail}\n\n${para}` : para;
      } else {
        buffer = buffer ? `${buffer}\n\n${para}` : para;
      }

      // Hard split if a single paragraph exceeds maxChunkChars * 1.5
      while (buffer.length > maxChunkChars * 1.5) {
        const slice = buffer.slice(0, maxChunkChars);
        rawChunks.push({ heading: sec.heading, content: slice.trim() });
        buffer = buffer.slice(maxChunkChars - Math.min(overlapChars, 120));
      }
    }
    if (buffer.trim()) {
      rawChunks.push({ heading: sec.heading, content: buffer.trim() });
    }
  }

  // Merge tiny trailing chunks if same heading
  const merged = [];
  for (const chunk of rawChunks) {
    if (
      merged.length > 0 &&
      chunk.content.length < minChunkChars &&
      merged[merged.length - 1].heading === chunk.heading &&
      merged[merged.length - 1].content.length + chunk.content.length < maxChunkChars * 1.2
    ) {
      merged[merged.length - 1].content += '\n\n' + chunk.content;
    } else {
      merged.push(chunk);
    }
  }

  const nowIso = new Date().toISOString();
  const seenHashes = new Set();
  const finalChunks = [];

  for (let i = 0; i < merged.length; i++) {
    const item = merged[i];
    const body = item.content.trim();
    if (!body || body.length < 25) continue;

    const contentHash = sha256(`${item.heading}\n${body}`);
    if (seenHashes.has(contentHash)) continue;
    seenHashes.add(contentHash);

    const detected = detectDocumentMetadata(`${item.heading}\n${body}`, metadata.filePath || metadata.documentName || '', {
      categories: metadata.categories,
      technologies: metadata.technologies,
    });

    finalChunks.push({
      id: 'chk_' + contentHash.slice(0, 20),
      docId: metadata.docId || null,
      sourceId: metadata.sourceId || null,
      documentName: metadata.documentName || 'Untitled',
      sourceUrl: metadata.sourceUrl || '',
      repoName: metadata.repoName || '',
      filePath: metadata.filePath || '',
      heading: item.heading,
      categories: detected.categories,
      technologies: detected.technologies,
      updatedAt: metadata.updatedAt || nowIso,
      license: metadata.license || 'Unspecified',
      chunkIndex: i,
      contentHash,
      content: body,
    });
  }

  return finalChunks;
}

module.exports = {
  SUPPORTED_EXTENSIONS,
  parseDocument,
  chunkDocument,
  cleanText,
  sha256,
  extractPdfText,
};
