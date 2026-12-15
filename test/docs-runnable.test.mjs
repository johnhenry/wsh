// test/docs-runnable.test.mjs -- every fenced JS block whose first line is `// runnable` is run as written, as an ES module,
// against this checkout (from a scratch directory inside it, so the package name resolves to this checkout) (README.md and docs/guide/*). A block that needs a network, a key or a host that already exists is
// marked `// runnable-exempt: <reason>` instead, and the reason is required.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, trackedMarkdown, runnableBlocks } from '../scripts/docs-lib.mjs';

const TIMEOUT_MS = 30_000;
const CONCURRENCY = 4;
const SCOPE = (f) => f === 'README.md' || (f.startsWith('docs/guide/') && f.endsWith('.md'));
const blocks = trackedMarkdown().filter(SCOPE).flatMap((f) => runnableBlocks(f, readFileSync(join(ROOT, f), 'utf8')));

describe('runnable documentation blocks', () => {
  it('finds blocks in the README and the guides', () => {
    const files = new Set(blocks.map((b) => b.file));
    assert.ok(files.has('README.md'), 'the README quick start is marked runnable or exempt with a reason');
    for (const f of ['docs/guide/getting-started.md', 'docs/guide/handshake-by-hand.md', 'docs/guide/hosts.md', 'docs/guide/gateway.md']) {
      assert.ok(files.has(f), `${f} has a "// runnable" block`);
    }
    assert.ok(blocks.filter((b) => b.exempt === null).length >= 8, 'the guides keep their runnable blocks');
  });

  it('every exemption carries a reason', () => {
    for (const b of blocks.filter((x) => x.exempt !== null)) {
      assert.ok(b.exempt.length >= 10, `${b.file}:${b.line}: "// runnable-exempt:" needs a reason (say what it needs: a network, a key, a host)`);
    }
  });

  it('every runnable block runs and exits 0', async () => {
    const tmp = join(ROOT, '.docs-runnable');
    rmSync(tmp, { recursive: true, force: true });
    mkdirSync(tmp, { recursive: true });
    const todo = blocks.filter((b) => b.exempt === null).map((b, i) => ({ ...b, path: join(tmp, `block-${i}.mjs`) }));
    const failures = [];
    let next = 0;
    const worker = async () => {
      while (next < todo.length) {
        const b = todo[next++];
        writeFileSync(b.path, b.code);
        const r = await run(b.path);
        if (r.code !== 0) failures.push(`${b.file}:${b.line}: ${r.timedOut ? `no exit within ${TIMEOUT_MS / 1000}s` : `exit ${r.code}`}\n${r.stderr.trim().split('\n').slice(0, 8).join('\n')}`);
      }
    };
    try {
      await Promise.all(Array.from({ length: CONCURRENCY }, worker));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
    assert.deepEqual(failures, []);
  });

  it('a block that fails, or never exits, is reported', async () => {
    const tmp = join(ROOT, '.docs-runnable-fixture');
    mkdirSync(tmp, { recursive: true });
    try {
      writeFileSync(join(tmp, 'bad.mjs'), 'import { nope } from "@johnhenry/wsh";\nconsole.log(nope);\n');
      const bad = await run(join(tmp, 'bad.mjs'), 5_000);
      assert.notEqual(bad.code, 0);
      writeFileSync(join(tmp, 'hang.mjs'), 'setInterval(() => {}, 1000);\n');
      const hang = await run(join(tmp, 'hang.mjs'), 1_000);
      assert.equal(hang.timedOut, true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

function run(path, limit = TIMEOUT_MS) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [path], { cwd: ROOT, stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '';
    let timedOut = false;
    child.stderr.on('data', (d) => { stderr += d; });
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, limit);
    child.on('close', (code) => { clearTimeout(timer); resolve({ code: timedOut ? null : code, stderr, timedOut }); });
  });
}

describe('the block parser', () => {
  const md = (first, rest = 'console.log(1)') => `text\n\n\`\`\`js\n${first}\n${rest}\n\`\`\`\n`;
  it('picks the marker only on the first line of a js block', () => {
    assert.equal(runnableBlocks('a.md', md('// runnable')).length, 1);
    assert.equal(runnableBlocks('a.md', md('const x = 1', '// runnable')).length, 0);
    assert.equal(runnableBlocks('a.md', '```sh\n// runnable\n```\n').length, 0);
  });
  it('reads an exemption and its reason', () => {
    const [b] = runnableBlocks('a.md', md('// runnable-exempt: needs a running host'));
    assert.equal(b.exempt, 'needs a running host');
    assert.equal(runnableBlocks('a.md', md('// runnable-exempt:'))[0].exempt, '');
  });
});
