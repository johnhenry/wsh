// test/api-index.test.mjs -- docs/api/*.md and the wire table in docs/reference/api.md are generated from the source
// (scripts/api-index.mjs). This fails when they are stale, when an export has no page entry, and when a new export has no
// doc comment and is not in the shrink-only baseline. Run `npm run docs:api` after changing an export or its comment.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, rm, cp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { check, generate, write, firstSentence, methodBuilders, specSummaries } from '../scripts/api-index.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

const SRC = `/** A documented thing. It has a second sentence. */
export function alpha(a, b = 1) {}

export class Beta extends Object {
  constructor(x) { super() }
}

export const GAMMA = 16 * 1024

export { delta } from './other.mjs'
`;

// Each scenario gets its own directory: Node caches imported modules by path.
async function fixture(sub = '/** Sub export. */\nexport function subFn() {}\n', index = SRC) {
  const root = await mkdtemp(join(tmpdir(), 'api-index-'));
  const put = async (path, content) => {
    await mkdir(join(root, path, '..'), { recursive: true });
    await writeFile(join(root, path), content);
  };
  await put('package.json', JSON.stringify({
    name: '@scope/x',
    exports: { '.': { types: './src/index.d.ts', import: './src/index.mjs' }, './sub': { import: './src/sub.mjs' }, './spec/*.json': './spec/*.json' },
  }));
  await put('src/index.mjs', index);
  await put('src/index.d.ts', '/** Typed only comment. */\nexport const GAMMA: number;\n');
  await put('src/other.mjs', '/** Re-exported helper. */\nexport const delta = () => 1\n');
  await put('src/sub.mjs', sub);
  return { root, put };
}

describe('api index: the repository', () => {
  it('docs/api and the wire table match the source and the baseline (run `npm run docs:api` if this fails)', async () => {
    assert.deepEqual(await check(ROOT), []);
  });

  it('names every runtime export of every entry point of package.json exports, one page per entry point', async () => {
    const pkg = JSON.parse(await readFile(join(ROOT, 'package.json'), 'utf8'));
    const { api, files } = await generate(ROOT);
    const wanted = Object.keys(pkg.exports).filter((k) => !k.includes('*') && !/\.(json|md|yaml)$/.test(k));
    assert.deepEqual(api.entries.map((e) => e.subpath), wanted);
    let total = 0;
    for (const e of api.entries) {
      const page = files.get(`docs/api/${e.page}.md`);
      for (const i of e.items) {
        total++;
        assert.ok(page.includes(`| \`${i.name}\` |`), `${e.specifier}: ${i.name} is not listed`);
        assert.ok(i.source, `${e.specifier}: ${i.name} has no source file`);
      }
    }
    assert.ok(total > 400, `expected over 400 names, found ${total}`);
  });

  it('the wire table has a row for every message of the spec', async () => {
    const { MSG } = await import('../src/messages.gen.mjs');
    const text = await readFile(join(ROOT, 'docs/reference/api.md'), 'utf8');
    const a = text.indexOf('<!-- wire-table:start');
    const b = text.indexOf('<!-- wire-table:end -->');
    const rows = text.slice(a, b).split('\n').filter((l) => /^\| [a-z_0-9]+ \| [A-Z]/.test(l));
    assert.equal(rows.length, Object.keys(MSG).length);
  });
});

describe('api index: drift detection', () => {
  const SUB = '/** Sub export. */\nexport function subFn() {}\n';

  it('renders kind, signature, summary and source for each entry point, with .d.ts as the fallback for comments', async () => {
    const { root } = await fixture();
    try {
      await write(root, { initBaseline: true });
      assert.deepEqual(await check(root), []);
      const page = await readFile(join(root, 'docs/api/index.md'), 'utf8');
      assert.match(page, /`alpha` \| function \| `alpha\(a, b = 1\)` \| A documented thing\./);
      assert.match(page, /`Beta` \| class \| `new Beta\(x\) extends Object`/);
      assert.match(page, /`GAMMA` \| constant \| `16 \* 1024` \| Typed only comment\./);
      assert.match(page, /`delta` \| function \| `delta\(\)` \| Re-exported helper\./);
      assert.match(await readFile(join(root, 'docs/api/sub.md'), 'utf8'), /^# `@scope\/x\/sub`/);
    } finally { await rm(root, { recursive: true, force: true }); }
  });

  it('fails when the source gained an export and the pages were not regenerated', async () => {
    const a = await fixture();
    const b = await fixture(`${SUB}/** New. */\nexport function subTwo() {}\n`);
    try {
      await write(a.root, { initBaseline: true });
      await cp(join(a.root, 'docs'), join(b.root, 'docs'), { recursive: true });
      await cp(join(a.root, 'scripts'), join(b.root, 'scripts'), { recursive: true });
      const problems = await check(b.root);
      assert.ok(problems.some((p) => /docs\/api\/sub\.md is out of date/.test(p)), problems.join('\n'));
    } finally {
      await rm(a.root, { recursive: true, force: true });
      await rm(b.root, { recursive: true, force: true });
    }
  });

  it('fails on a new export with no doc comment even after regeneration (the baseline never grows by itself)', async () => {
    const { root } = await fixture(`${SUB}export function subThree() {}\n`);
    try {
      await write(root);
      const problems = await check(root);
      assert.ok(problems.some((p) => p.includes('`subThree` has no doc comment')), problems.join('\n'));
    } finally { await rm(root, { recursive: true, force: true }); }
  });

  it('fails when a baseline entry gained a comment and was not pruned (shrink-only)', async () => {
    const a = await fixture(`${SUB}export function subThree() {}\n`);
    const b = await fixture(`${SUB}/** Now documented. */\nexport function subThree() {}\n`);
    try {
      await write(a.root, { initBaseline: true });
      await cp(join(a.root, 'scripts'), join(b.root, 'scripts'), { recursive: true });
      await write(b.root); // pages regenerated, baseline pruned
      assert.deepEqual(await check(b.root), []);
      await cp(join(a.root, 'scripts'), join(b.root, 'scripts'), { recursive: true }); // stale baseline back
      const problems = await check(b.root);
      assert.ok(problems.some((p) => p.includes('subThree') && p.includes('remove it')), problems.join('\n'));
    } finally {
      await rm(a.root, { recursive: true, force: true });
      await rm(b.root, { recursive: true, force: true });
    }
  });

  it('is deterministic', async () => {
    const a = await generate(ROOT);
    const b = await generate(ROOT);
    assert.deepEqual([...a.files], [...b.files]);
    assert.equal(a.wire, b.wire);
  });
});

describe('api index: parsing helpers', () => {
  it('takes the first sentence, skips tags, escapes table characters, unwraps {@link}', () => {
    assert.equal(firstSentence(['Does a | b with <T>. More text.', '@param x']), 'Does a \\| b with &lt;T&gt;.');
    assert.equal(firstSentence(['See {@link Foo#bar} now.']), 'See Foo#bar now.');
    assert.equal(firstSentence(['@returns nothing']), '');
    assert.equal(firstSentence(null), '');
  });

  it('reads a folded spec description', () => {
    const yaml = 'messages:\n  handshake:\n    Hello:\n      code: 0x01\n      description: >\n        First message. It\n        has more.\n      fields:\n        x:\n          type: string\n';
    assert.equal(specSummaries(yaml).get('Hello'), 'First message.');
  });

  it('finds which public methods call a message builder, and does not blame a method for the private one after it', () => {
    const src = "import { hello as helloMsg } from './messages.mjs'\nexport class C {\n  async send() {\n    return 1\n  }\n  async greet() {\n    await helloMsg({})\n  }\n  #priv() {\n    helloMsg({})\n  }\n  async other() {}\n}\nconst tail = helloMsg({})\n";
    const m = methodBuilders(src);
    assert.deepEqual([...m.keys()].sort(), ['#priv', 'greet']);
  });
});
