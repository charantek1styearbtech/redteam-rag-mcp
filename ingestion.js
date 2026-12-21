/**
 * Bug Bounty Knowledge Ingestion Engine
 * Supports GitHub repositories (git clone / pull), local files & folders,
 * raw/uploaded Markdown/TXT/JSON/HTML/PDF documents, and built-in seed packs.
 */

const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const { promisify } = require('util');
const {
  SUPPORTED_EXTENSIONS,
  parseDocument,
  chunkDocument,
  sha256,
} = require('./chunker');
const { STARTER_DOCUMENTS } = require('./seedPack');

const execFileAsync = promisify(execFile);

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  '.github',
  '.vscode',
  'dist',
  'build',
  '__pycache__',
  'images',
  'img',
  'assets',
  'screenshots',
  'media',
]);

function normalizeGitHubUrl(input) {
  let raw = String(input || '').trim();
  if (!raw) throw new Error('Repository URL is required');
  // Allow owner/repo shorthand
  if (/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(raw)) {
    raw = `https://github.com/${raw}.git`;
  }
  if (raw.startsWith('https://github.com/') && !raw.endsWith('.git')) {
    raw = raw.replace(/\/+$/, '') + '.git';
  }
  return raw;
}

function repoSlugFromUrl(repoUrl) {
  const cleaned = repoUrl.replace(/\.git$/, '').replace(/\/+$/, '');
  const parts = cleaned.split('/').slice(-2);
  return parts.join('__').replace(/[^a-zA-Z0-9_.-]/g, '_');
}

function detectRepoLicense(dirPath) {
  const candidates = ['LICENSE', 'LICENSE.md', 'LICENSE.txt', 'COPYING'];
  for (const name of candidates) {
    const p = path.join(dirPath, name);
    if (fs.existsSync(p)) {
      try {
        const text = fs.readFileSync(p, 'utf8').slice(0, 1000);
        if (/MIT License/i.test(text)) return 'MIT';
        if (/Apache License/i.test(text)) return 'Apache-2.0';
        if (/Creative Commons|CC BY/i.test(text)) return 'CC-BY-SA';
        if (/GNU GENERAL PUBLIC/i.test(text)) return 'GPL';
        if (/BSD/i.test(text)) return 'BSD';
        return 'See LICENSE';
      } catch (_) {}
    }
  }
  return 'Upstream Repo License';
}

function walkFiles(rootDir, maxFiles = 1500, subPath = '') {
  const startDir = subPath ? path.join(rootDir, subPath) : rootDir;
  if (!fs.existsSync(startDir)) return [];

  const stat = fs.statSync(startDir);
  if (stat.isFile()) {
    const ext = path.extname(startDir).toLowerCase();
    return SUPPORTED_EXTENSIONS.has(ext) ? [startDir] : [];
  }

  const results = [];
  const stack = [startDir];

  while (stack.length > 0 && results.length < maxFiles) {
    const cur = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch (_) {
      continue;
    }

    for (const entry of entries) {
      if (results.length >= maxFiles) break;
      const fullPath = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORE_DIRS.has(entry.name.toLowerCase())) {
          stack.push(fullPath);
        }
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (SUPPORTED_EXTENSIONS.has(ext)) {
          // Skip giant minified files > 2MB
          try {
            const fstat = fs.statSync(fullPath);
            if (fstat.size > 0 && fstat.size <= 2 * 1024 * 1024) {
              results.push(fullPath);
            }
          } catch (_) {}
        }
      }
    }
  }

  return results;
}

class KnowledgeIngestion {
  constructor(vectorStore) {
    this.store = vectorStore;
  }

  /**
   * Ingest curated starter bug bounty knowledge pack
   */
  async ingestStarterPack() {
    const sourceId = 'src_starter_pack';
    const allChunks = [];
    for (const doc of STARTER_DOCUMENTS) {
      const chunks = chunkDocument(doc.content, {
        docId: 'doc_' + sha256(doc.documentName).slice(0, 16),
        sourceId,
        documentName: doc.documentName,
        sourceUrl: doc.sourceUrl,
        repoName: doc.repoName,
        categories: doc.categories,
        technologies: doc.technologies,
        license: doc.license,
      });
      allChunks.push(...chunks);
    }

    const res = await this.store.addChunks(allChunks);
    const source = this.store.upsertSource({
      id: sourceId,
      name: 'Bug Bounty Methodology Starter Pack',
      type: 'seed',
      location: 'built-in://starter-pack',
      repoName: 'Switchboard Bug Bounty Starter Pack',
      license: 'MIT',
      categories: ['IDOR / BOLA', 'GraphQL', 'JWT', 'OAuth', 'SSRF', 'XSS', 'SQL Injection', 'Request Smuggling', 'Web Cache Poisoning', 'Race Conditions'],
      fileCount: STARTER_DOCUMENTS.length,
      chunkCount: this.store.chunks.filter((c) => c.sourceId === sourceId).length,
      lastUpdated: new Date().toISOString(),
      status: 'indexed',
    });

    return { source, ...res, filesProcessed: STARTER_DOCUMENTS.length };
  }

  /**
   * Clone (or pull) a GitHub repository and index its Markdown/Text/JSON/YAML/PDF files into vectors
   */
  async ingestGitHubRepo({ repoUrl, branch = '', subPath = '', categories = [], maxFiles = 800, onProgress = null }) {
    const cloneUrl = normalizeGitHubUrl(repoUrl);
    const webUrl = cloneUrl.replace(/\.git$/, '');
    const repoName = webUrl.replace(/^https?:\/\/github\.com\//i, '');
    const slug = repoSlugFromUrl(cloneUrl);
    const localRepoDir = path.join(this.store.reposDir, slug);
    const sourceId = 'src_gh_' + sha256(cloneUrl + ':' + subPath).slice(0, 14);

    if (onProgress) onProgress({ stage: 'cloning', message: `Cloning or updating ${repoName}…` });

    if (fs.existsSync(path.join(localRepoDir, '.git'))) {
      await execFileAsync('git', ['-C', localRepoDir, 'pull', '--ff-only'], { timeout: 120000 }).catch(() => {});
    } else {
      if (fs.existsSync(localRepoDir)) {
        fs.rmSync(localRepoDir, { recursive: true, force: true });
      }
      const args = ['clone', '--depth', '1'];
      if (branch && branch.trim()) {
        args.push('--branch', branch.trim());
      }
      args.push(cloneUrl, localRepoDir);
      await execFileAsync('git', args, { timeout: 180000 });
    }

    let commitHash = '';
    let activeBranch = branch || 'main';
    try {
      const { stdout: rev } = await execFileAsync('git', ['-C', localRepoDir, 'rev-parse', '--short', 'HEAD'], { timeout: 5000 });
      commitHash = rev.trim();
      const { stdout: br } = await execFileAsync('git', ['-C', localRepoDir, 'rev-parse', '--abbrev-ref', 'HEAD'], { timeout: 5000 });
      if (br.trim() && br.trim() !== 'HEAD') activeBranch = br.trim();
    } catch (_) {}

    const license = detectRepoLicense(localRepoDir);
    const files = walkFiles(localRepoDir, maxFiles, subPath);

    if (onProgress) onProgress({ stage: 'chunking', message: `Processing ${files.length} files from ${repoName}…` });

    const allChunks = [];
    let filesProcessed = 0;

    for (const filePath of files) {
      const relPath = path.relative(localRepoDir, filePath).replace(/\\/g, '/');
      try {
        const text = parseDocument({ filePath });
        if (!text || text.length < 40) continue;

        const fileUrl = `${webUrl}/blob/${activeBranch}/${relPath}`;
        const chunks = chunkDocument(text, {
          docId: 'doc_' + sha256(`${sourceId}:${relPath}`).slice(0, 16),
          sourceId,
          documentName: path.basename(filePath),
          sourceUrl: fileUrl,
          repoName,
          filePath: relPath,
          categories,
          license,
          updatedAt: new Date().toISOString(),
        });
        allChunks.push(...chunks);
        filesProcessed++;
      } catch (err) {
        console.warn(`[RAG Ingest] Skipping ${relPath}:`, err.message);
      }
    }

    if (onProgress) onProgress({ stage: 'embedding', message: `Converting ${allChunks.length} chunks to vectors…` });

    const stats = await this.store.addChunks(allChunks);
    const totalSourceChunks = this.store.chunks.filter((c) => c.sourceId === sourceId).length;
    const catSet = new Set(categories);
    for (const ch of allChunks) {
      for (const c of ch.categories || []) catSet.add(c);
    }

    const source = this.store.upsertSource({
      id: sourceId,
      name: repoName + (subPath ? ` (${subPath})` : ''),
      type: 'github',
      location: webUrl,
      cloneUrl,
      localPath: localRepoDir,
      subPath,
      branch: activeBranch,
      commitHash,
      repoName,
      license,
      categories: Array.from(catSet).slice(0, 12),
      fileCount: filesProcessed,
      chunkCount: totalSourceChunks,
      lastUpdated: new Date().toISOString(),
      status: 'indexed',
    });

    return { source, filesProcessed, chunksExtracted: allChunks.length, ...stats };
  }

  /**
   * Ingest a local file or directory (.md, .txt, .json, .yaml, .html, .pdf)
   */
  async ingestLocalPath({ targetPath, name = '', categories = [], sourceUrl = '', maxFiles = 1000 }) {
    const resolved = path.resolve(String(targetPath || '').trim());
    if (!fs.existsSync(resolved)) {
      throw new Error(`Path does not exist: ${resolved}`);
    }

    const stat = fs.statSync(resolved);
    const isDir = stat.isDirectory();
    const sourceId = 'src_local_' + sha256(resolved).slice(0, 14);
    const files = walkFiles(resolved, maxFiles);

    if (files.length === 0) {
      throw new Error('No supported documents (.md, .txt, .json, .yaml, .html, .pdf) found at this path.');
    }

    const allChunks = [];
    let filesProcessed = 0;

    for (const filePath of files) {
      const rel = isDir ? path.relative(resolved, filePath).replace(/\\/g, '/') : path.basename(filePath);
      try {
        const text = parseDocument({ filePath });
        if (!text || text.length < 30) continue;

        const chunks = chunkDocument(text, {
          docId: 'doc_' + sha256(`${sourceId}:${rel}`).slice(0, 16),
          sourceId,
          documentName: path.basename(filePath),
          sourceUrl: sourceUrl || `file://${filePath.replace(/\\/g, '/')}`,
          repoName: name || (isDir ? path.basename(resolved) : 'Local Document'),
          filePath: rel,
          categories,
          license: 'Local Research',
          updatedAt: new Date(fs.statSync(filePath).mtimeMs).toISOString(),
        });
        allChunks.push(...chunks);
        filesProcessed++;
      } catch (err) {
        console.warn(`[RAG Ingest] Failed to parse ${filePath}:`, err.message);
      }
    }

    const stats = await this.store.addChunks(allChunks);
    const totalSourceChunks = this.store.chunks.filter((c) => c.sourceId === sourceId).length;
    const catSet = new Set(categories);
    for (const ch of allChunks) for (const c of ch.categories || []) catSet.add(c);

    const source = this.store.upsertSource({
      id: sourceId,
      name: name || path.basename(resolved),
      type: isDir ? 'folder' : 'file',
      location: resolved,
      repoName: name || path.basename(resolved),
      license: 'Local Research',
      categories: Array.from(catSet).slice(0, 12),
      fileCount: filesProcessed,
      chunkCount: totalSourceChunks,
      lastUpdated: new Date().toISOString(),
      status: 'indexed',
    });

    return { source, filesProcessed, chunksExtracted: allChunks.length, ...stats };
  }

  /**
   * Ingest uploaded / pasted raw text, Markdown, JSON, HTML, or base64 PDF from Switchboard UI
   */
  async ingestUploadedDocument({ fileName, content, isBase64 = false, sourceUrl = '', categories = [] }) {
    if (!fileName) throw new Error('File name is required');
    const safeName = path.basename(fileName).replace(/[^a-zA-Z0-9._-]/g, '_');
    const targetFile = path.join(this.store.uploadsDir, `${Date.now()}_${safeName}`);

    const buffer = isBase64 ? Buffer.from(content, 'base64') : Buffer.from(String(content || ''), 'utf8');
    fs.writeFileSync(targetFile, buffer);

    const text = parseDocument({
      filePath: targetFile,
      fileName: safeName,
      rawContent: isBase64 ? null : String(content || ''),
      buffer: isBase64 ? buffer : null,
    });

    if (!text || text.length < 20) {
      throw new Error(`Could not extract readable text from "${safeName}".`);
    }

    const sourceId = 'src_upload_' + sha256(safeName + ':' + sha256(text).slice(0, 10)).slice(0, 14);
    const chunks = chunkDocument(text, {
      docId: 'doc_' + sha256(text).slice(0, 16),
      sourceId,
      documentName: fileName,
      sourceUrl: sourceUrl || `upload://${safeName}`,
      repoName: 'Uploaded Security Research',
      filePath: safeName,
      categories,
      license: 'User Provided',
      updatedAt: new Date().toISOString(),
    });

    const stats = await this.store.addChunks(chunks);
    const totalSourceChunks = this.store.chunks.filter((c) => c.sourceId === sourceId).length;
    const catSet = new Set(categories);
    for (const ch of chunks) for (const c of ch.categories || []) catSet.add(c);

    const source = this.store.upsertSource({
      id: sourceId,
      name: fileName,
      type: 'file',
      location: targetFile,
      repoName: 'Uploaded Security Research',
      license: 'User Provided',
      categories: Array.from(catSet).slice(0, 12),
      fileCount: 1,
      chunkCount: totalSourceChunks,
      lastUpdated: new Date().toISOString(),
      status: 'indexed',
    });

    return { source, filesProcessed: 1, chunksExtracted: chunks.length, ...stats };
  }

  /**
   * Re-pull / re-index all GitHub and local folder/file sources incrementally
   */
  async updateAllSources() {
    const sources = this.store.getSources();
    const updated = [];
    for (const src of sources) {
      try {
        if (src.type === 'github' && src.cloneUrl) {
          const res = await this.ingestGitHubRepo({
            repoUrl: src.cloneUrl,
            branch: src.branch || '',
            subPath: src.subPath || '',
            categories: src.categories || [],
          });
          updated.push({ id: src.id, name: src.name, ok: true, added: res.added });
        } else if ((src.type === 'folder' || src.type === 'file') && src.location && fs.existsSync(src.location)) {
          const res = await this.ingestLocalPath({
            targetPath: src.location,
            name: src.name,
            categories: src.categories || [],
          });
          updated.push({ id: src.id, name: src.name, ok: true, added: res.added });
        }
      } catch (err) {
        updated.push({ id: src.id, name: src.name, ok: false, error: err.message });
      }
    }
    return updated;
  }
}

module.exports = { KnowledgeIngestion };
