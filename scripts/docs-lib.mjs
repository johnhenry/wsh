// Shared helpers for the documentation guardrails (test/docs-*.test.mjs). Pure
// functions over text, so each guardrail can be shown to fail on a seeded error
// without touching the tree.
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, existsSync, statSync } from 'node:fs';
import { join, dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = fileURLToPath(new URL('..', import.meta.url));

/** Tracked Markdown files (repo-relative, forward slashes). */
export function trackedMarkdown(root = ROOT) {
  try {
    return execFileSync('git', ['ls-files', '-z', '*.md'], { cwd: root, encoding: 'utf8' })
      .split('\0').filter((f) => f && existsSync(join(root, f)) && !f.includes('node_modules/'));
  } catch {
    const out = [];
    const walk = (d) => {
      for (const e of readdirSync(d, { withFileTypes: true })) {
        if (['node_modules', '.git', 'target'].includes(e.name) || e.isSymbolicLink()) continue;
        const p = join(d, e.name);
        if (e.isDirectory()) walk(p);
        else if (e.name.endsWith('.md')) out.push(relative(root, p));
      }
    };
    walk(root);
    return out;
  }
}

export const readJson = (path) => JSON.parse(readFileSync(path, 'utf8'));

/** GitHub's heading slug, close enough for this repo's headings. */
export function slug(heading) {
  let h = heading.trim().toLowerCase();
  // Tags first, repeated until nothing changes: one pass can leave a new tag behind ("<<b>script>").
  for (let prev = ''; prev !== h;) { prev = h; h = h.replace(/<[^<>]*>/g, ''); }
  return h.replace(/[^\p{L}\p{N}\s_-]/gu, '').replace(/\s/g, '-');
}

/** Fenced blocks: { lang, code, line } where line is the 1-based line of the opening fence. */
export function fencedBlocks(text) {
  const lines = text.split('\n');
  const blocks = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(\s*)(`{3,}|~{3,})\s*([\w-]*)/);
    if (!m) continue;
    const fence = m[2];
    const body = [];
    let j = i + 1;
    while (j < lines.length && !new RegExp(`^\\s*${fence[0]}{${fence.length},}\\s*$`).test(lines[j])) body.push(lines[j++]);
    blocks.push({ lang: m[3], code: body.join('\n'), line: i + 1 });
    i = j;
  }
  return blocks;
}

/** Heading anchors (with GitHub's -1, -2 suffix for repeats) and explicit <a name|id>. */
export function anchorsOf(text) {
  const out = new Set();
  const seen = {};
  let fence = false;
  for (const l of text.split('\n')) {
    if (/^\s*(```|~~~)/.test(l)) fence = !fence;
    if (fence) continue;
    const m = l.match(/^#{1,6}\s+(.*?)\s*#*$/);
    if (m) {
      const a = slug(m[1].replace(/\[([^\]]*)\]\([^)]*\)/g, '$1'));
      const n = seen[a] || 0;
      seen[a] = n + 1;
      out.add(n ? `${a}-${n}` : a);
    }
    for (const x of l.matchAll(/<a\s+(?:name|id)="([^"]+)"/g)) out.add(x[1]);
  }
  return out;
}

/** Link targets outside fenced blocks and inline code: [{ href, line }]. */
export function linksOf(text) {
  const out = [];
  let fence = false;
  text.split('\n').forEach((l, i) => {
    if (/^\s*(```|~~~)/.test(l)) fence = !fence;
    if (fence) return;
    const masked = l.replace(/(`+)[^`]*?\1/g, '');
    for (const m of masked.matchAll(/\]\(<?([^)\s>]+)>?(?:\s+"[^"]*")?\)/g)) out.push({ href: m[1], line: i + 1 });
    const ref = masked.match(/^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+"[^"]*")?\s*$/);
    if (ref) out.push({ href: ref[1], line: i + 1 });
    for (const m of masked.matchAll(/\b(?:href|src)="([^"]+)"/g)) out.push({ href: m[1], line: i + 1 });
  });
  return out;
}

const isExternal = (href) => /^([a-z][a-z0-9+.-]*:|\/\/)/i.test(href);

/**
 * Relative links and anchors across `files`. `read(file)` returns a file's text;
 * `exists(path)` says whether a repo-relative path exists.
 */
export function linkProblems({ files, read, exists, isDir = () => false }) {
  const problems = [];
  const anchorCache = new Map();
  const anchors = (f) => {
    if (!anchorCache.has(f)) anchorCache.set(f, anchorsOf(read(f)));
    return anchorCache.get(f);
  };
  for (const f of files) {
    for (const { href, line } of linksOf(read(f))) {
      if (isExternal(href)) continue;
      const [p, a] = href.split('#');
      let target = f;
      if (p) {
        const base = p.startsWith('/') ? p.slice(1) : join(dirname(f), decodeURIComponent(p));
        target = join(base).replace(/\\/g, '/');
        if (target.startsWith('..')) { problems.push(`${f}:${line}: link leaves the repository: ${href}`); continue; }
        if (!exists(target)) { problems.push(`${f}:${line}: missing file ${href}`); continue; }
      }
      if (a && /\.md$/.test(target) && !isDir(target) && !anchors(target).has(decodeURIComponent(a).toLowerCase())) {
        problems.push(`${f}:${line}: missing anchor ${href}`);
      }
    }
  }
  return problems;
}

export const RUNNABLE = /^\/\/ runnable\s*$/;
export const EXEMPT = /^\/\/ runnable-exempt:\s*(.*)$/;

/** Blocks whose first line is the runnable marker or an explicit exemption with a reason. */
export function runnableBlocks(file, text) {
  const out = [];
  for (const b of fencedBlocks(text)) {
    if (!/^(js|javascript|mjs)$/.test(b.lang)) continue;
    const first = b.code.split('\n', 1)[0];
    if (RUNNABLE.test(first)) out.push({ file, line: b.line, code: b.code, exempt: null });
    else {
      const m = first.match(EXEMPT);
      if (m) out.push({ file, line: b.line, code: b.code, exempt: m[1].trim() });
    }
  }
  return out;
}

/** Imports of @johnhenry/wsh and its subpaths in JS blocks: [{ spec, names, hasDefault, line }]. */
export function importsIn(text) {
  const out = [];
  for (const b of fencedBlocks(text)) {
    if (!/^(js|javascript|mjs|ts)$/.test(b.lang)) continue;
    const re = /import\s+(?:([\w$]+)\s*,?\s*)?(?:\{([^}]*)\}|\*\s+as\s+[\w$]+)?\s*from\s+['"](@johnhenry\/wsh(?:\/[\w./-]+)?)['"]/g;
    for (const m of b.code.matchAll(re)) {
      const names = (m[2] || '').split(',').map((s) => s.trim().replace(/^type\s+/, '').split(/\s+as\s+/)[0]).filter(Boolean);
      out.push({ spec: m[3], names, hasDefault: Boolean(m[1]), line: b.line + 1 + b.code.slice(0, m.index).split('\n').length - 1 });
    }
  }
  return out;
}

export const existsIn = (root) => (p) => existsSync(resolve(root, p));
export const isDirIn = (root) => (p) => { try { return statSync(resolve(root, p)).isDirectory(); } catch { return false; } };
