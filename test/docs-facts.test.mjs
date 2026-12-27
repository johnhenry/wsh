// test/docs-facts.test.mjs -- facts the docs state that the repository can answer: the message-type count, the channel kinds,
// the entry-point and command tables, the Node floor, the example count and scripts, the Rust tag in prose, the changelog entry
// for the package version, the imports shown in the docs, the flags of the JS commands, and the package metadata.
// (The API index is checked by api-index.test.mjs, the wire table with it, the Rust command-line reference by
// `node scripts/cli-reference.mjs --check` in CI's rust job, and the message matrix by `npm run matrix:check`.)
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, readJson, trackedMarkdown, importsIn } from '../scripts/docs-lib.mjs';
import { MSG, CHANNEL_KIND } from '../src/messages.gen.mjs';

const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const pkg = readJson(join(ROOT, 'package.json'));
const NUMBER_WORDS = { one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, eleven: 11, twelve: 12, thirteen: 13, fourteen: 14, fifteen: 15, sixteen: 16, seventeen: 17, eighteen: 18, nineteen: 19, twenty: 20 };
const asNumber = (w) => (/^\d+$/.test(w) ? Number(w) : NUMBER_WORDS[w.toLowerCase()]);

/** Pages written by hand: not the generated API pages, the changelog, or the generated protocol spec. */
const handWritten = (f) => !f.startsWith('docs/api/') && f !== 'CHANGELOG.md' && f !== 'spec/wsh-v1.md' && f !== 'spec/message-matrix.md';
const docsFiles = () => trackedMarkdown().filter(handWritten);

/** "110 message types", "`MSG` ... 110 message type constants": every count of message types a doc states. */
export function messageCountClaims(text) {
  return [...text.matchAll(/\b(\d+)\s+message\s+type(?:s| constants)?\b/gi)].map((m) => ({ n: Number(m[1]), text: m[0] }));
}

/** On a line that names CHANNEL_KIND, the lower-case words in backticks, when there are enough to be a list of the kinds. */
export function channelKindClaims(text) {
  return text.split('\n').flatMap((line, i) => {
    if (!line.includes('CHANNEL_KIND')) return [];
    const words = [...line.matchAll(/`([a-z]+)`/g)].map((m) => m[1]);
    return words.length >= 4 ? [{ line: i + 1, kinds: words }] : [];
  });
}

/** "Node.js 26 or later", "Node 26+": the major version a doc gives as the floor (not "Node 24.7+", a feature floor). */
export function nodeFloorClaims(text) {
  return [...text.matchAll(/\bNode(?:\.js)?\s+(\d+)(?![\d.])(?:\s+or\s+(?:later|newer)|\+)/g)].map((m) => ({ major: Number(m[1]), text: m[0] }));
}

/** "28 examples" and the like. */
export function exampleCountClaims(text) {
  return [...text.matchAll(/\b(\d+|[a-z]+)\s+(?:runnable\s+|self-verifying\s+)?examples\b/gi)]
    .map((m) => ({ n: asNumber(m[1]), text: m[0] }))
    .filter((c) => c.n !== undefined && c.n >= 10);
}

const semver = (v) => v.split('.').map(Number);
const newer = (a, b) => { for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i]; return false; };

/** `rust-vX.Y.Z` tags a doc names that are newer than the workspace version (a typo, or a release that does not exist), and any in `forbidIn`. */
export function rustTagProblems(file, text, workspaceVersion, forbid = false) {
  const problems = [];
  for (const m of text.matchAll(/rust-v(\d+\.\d+\.\d+)/g)) {
    if (forbid) problems.push(`${file}: names ${m[0]}; say "the latest rust-v* release" instead, so a Rust-only release cannot make the page stale`);
    else if (newer(semver(m[1]), semver(workspaceVersion))) problems.push(`${file}: names ${m[0]}, newer than the workspace version ${workspaceVersion}`);
  }
  return problems;
}

/** Commands that install a release by its tag, and name another one than the workspace version: a reader would get an old release. */
export function installTagProblems(file, text, workspaceVersion) {
  return [...text.matchAll(/(?:--tag\s+|\b(?:WSH_VERSION|TAG)=)rust-v(\d+\.\d+\.\d+)/g)]
    .filter((m) => m[1] !== workspaceVersion)
    .map((m) => `${file}: "${m[0]}" does not install rust-v${workspaceVersion}`);
}

/** Long flags a `--help` text lists, one per option line. */
export function helpFlags(help) {
  return [...new Set([...help.matchAll(/^\s+(?:-\w,\s+)?(--[\w-]+)/gm)].map((m) => m[1]))].filter((f) => f !== '--help');
}

/** The first column of a Markdown table row, when it is one code span. */
const firstCodeCells = (text) => [...text.matchAll(/^\|\s*`([^`]+)`/gm)].map((m) => m[1]);

describe('the protocol, as the code defines it', () => {
  const total = Object.keys(MSG).length;

  it('every stated count of message types equals the number of MSG constants', () => {
    const wrong = [];
    for (const f of docsFiles()) for (const c of messageCountClaims(read(f))) if (c.n !== total) wrong.push(`${f}: "${c.text}" but MSG has ${total}`);
    assert.deepEqual(wrong, []);
    assert.ok(messageCountClaims(read('docs/reference/api.md')).length >= 2, 'docs/reference/api.md still states the count');
  });

  it('every list of channel kinds is the whole of CHANNEL_KIND', () => {
    const kinds = Object.values(CHANNEL_KIND).sort();
    const wrong = [];
    let seen = 0;
    for (const f of docsFiles()) {
      for (const c of channelKindClaims(read(f))) {
        seen++;
        if (JSON.stringify([...new Set(c.kinds)].sort()) !== JSON.stringify(kinds)) wrong.push(`${f}:${c.line}: lists ${c.kinds.join(', ')}; CHANNEL_KIND is ${kinds.join(', ')}`);
      }
    }
    assert.ok(seen >= 2, 'found the documented lists');
    assert.deepEqual(wrong, []);
  });

  it('the claim readers catch a stale count, a short list and a wrong floor', () => {
    assert.deepEqual(messageCountClaims('**109 message types** and `MSG` | 109 message type constants').map((c) => c.n), [109, 109]);
    assert.deepEqual(channelKindClaims('`CHANNEL_KIND` | `pty`, `exec`, `meta`, `file`, `tcp`, `udp`, `job`')[0].kinds.length, 7);
    assert.deepEqual(nodeFloorClaims('Node.js 24 or later; Node 26+; Node 24.7+ for ML-KEM; Node 26 has it').map((c) => c.major), [24, 26]);
  });
});

describe('the README tables', () => {
  const readme = read('README.md');
  const cells = firstCodeCells(readme);

  it('the entry-point table lists every subpath export of package.json, and no other', () => {
    const exported = Object.keys(pkg.exports).filter((k) => !k.startsWith('./spec/')).map((k) => (k === '.' ? '@johnhenry/wsh' : `@johnhenry/wsh/${k.slice(2)}`)).sort();
    const listed = cells.filter((c) => c.startsWith('@johnhenry/wsh')).sort();
    assert.deepEqual(listed, exported);
  });

  it('the command table lists every bin of package.json, and the two Rust commands', () => {
    const commands = cells.filter((c) => /^wsh(-[a-z-]+)?$/.test(c));
    for (const bin of Object.keys(pkg.bin)) assert.ok(commands.includes(bin), `${bin} is in the README command table`);
    for (const c of commands) assert.ok(Object.hasOwn(pkg.bin, c) || c === 'wsh' || c === 'wsh-server', `${c} is a bin or a Rust command`);
  });

  it('every entry point has an API page, and every page an entry point', () => {
    const pages = readdirSync(join(ROOT, 'docs/api')).filter((f) => f.endsWith('.md') && !['README.md', 'index.md'].includes(f)).map((f) => f.slice(0, -3));
    const subpaths = Object.keys(pkg.exports).filter((k) => k !== '.' && !k.startsWith('./spec/')).map((k) => k.slice(2));
    assert.deepEqual(pages.sort(), subpaths.sort(), 'one page in docs/api/ per subpath export');
    assert.ok(existsSync(join(ROOT, 'docs/api/index.md')), 'the root entry point has docs/api/index.md');
  });
});

describe('the Node floor', () => {
  it('every Node major the docs give as the floor equals engines.node', () => {
    const floor = Number(pkg.engines.node.match(/(\d+)/)[1]);
    const wrong = [];
    let seen = 0;
    for (const f of [...docsFiles(), 'examples/README.md']) for (const c of nodeFloorClaims(read(f))) { seen++; if (c.major !== floor) wrong.push(`${f}: "${c.text}" but engines.node is ${pkg.engines.node}`); }
    assert.ok(seen >= 4, 'found the documented floors');
    assert.deepEqual(wrong, []);
  });
});

describe('the examples', () => {
  const files = readdirSync(join(ROOT, 'examples')).filter((f) => /^\d\d-.*\.mjs$/.test(f)).sort();

  it('each numbered example has an example:NN script, and each script names an existing file', () => {
    for (const f of files) assert.equal(pkg.scripts[`example:${f.slice(0, 2)}`], `node examples/${f}`, `example:${f.slice(0, 2)}`);
    assert.equal(Object.keys(pkg.scripts).filter((k) => /^example:\d\d$/.test(k)).length, files.length, 'one example:NN script per numbered example');
  });

  it('each numbered example has a row in examples/README.md', () => {
    const readme = read('examples/README.md');
    for (const f of files) assert.ok(readme.includes(`[\`${f}\`]`), `${f} is listed in examples/README.md`);
  });

  it('a count of examples written in prose equals the number of numbered files', () => {
    const wrong = [];
    for (const f of [...docsFiles(), 'examples/README.md']) for (const c of exampleCountClaims(read(f))) if (c.n !== files.length) wrong.push(`${f}: "${c.text}" but there are ${files.length}`);
    assert.deepEqual(wrong, []);
    assert.deepEqual(exampleCountClaims('all 28 examples, two examples').map((c) => c.n), [28]);
  });
});

describe('the Rust version', () => {
  const workspace = read('Cargo.toml').match(/^version\s*=\s*"(\d+\.\d+\.\d+)"/m)[1];

  it('the README names no rust-v tag, and no page names one newer than the workspace', () => {
    const problems = [...rustTagProblems('README.md', read('README.md'), workspace, true)];
    for (const f of docsFiles().filter((x) => x !== 'README.md')) problems.push(...rustTagProblems(f, read(f), workspace));
    assert.deepEqual(problems, []);
  });

  it('the commands that install a release name the current one', () => {
    const problems = ['scripts/install.sh', ...docsFiles()].flatMap((f) => installTagProblems(f, read(f), workspace));
    assert.deepEqual(problems, []);
    assert.equal(installTagProblems('a.md', 'cargo install --tag rust-v0.32.0; TAG=rust-v0.32.0; WSH_VERSION=rust-v0.33.0; since rust-v0.1.0', '0.33.0').length, 2);
  });

  it('a hard-coded tag is caught in the README and a future tag anywhere', () => {
    assert.equal(rustTagProblems('README.md', 'built from rust-v0.32.0', '0.32.0', true).length, 1);
    assert.equal(rustTagProblems('a.md', 'TAG=rust-v0.32.0 and rust-v0.6.0', '0.32.0').length, 0);
    assert.equal(rustTagProblems('a.md', 'TAG=rust-v0.33.0', '0.32.0').length, 1);
  });
});

describe('the changelog and the package metadata', () => {
  it('CHANGELOG.md opens with an entry for the version in package.json', () => {
    const first = read('CHANGELOG.md').match(/^## (\d+\.\d+\.\d+)\b/m);
    assert.ok(first, 'the changelog has npm release headings');
    assert.equal(first[1], pkg.version, `the newest "## x.y.z" heading is ${first[1]} but package.json says ${pkg.version}`);
  });

  it('the package says what it is, where it lives and what it ships', () => {
    assert.ok(pkg.description && pkg.description.length > 30, 'description');
    assert.ok(Array.isArray(pkg.keywords) && pkg.keywords.length >= 5, 'keywords');
    assert.match(pkg.homepage, /^https:\/\//, 'homepage');
    assert.match(pkg.repository.url, /johnhenry\/wsh/, 'repository');
    assert.equal(pkg.license, 'MIT');
    assert.ok(pkg.engines.node, 'engines');
    for (const f of ['src', 'bin', 'docs', 'README.md', 'LICENSE']) assert.ok(pkg.files.includes(f), `files ships ${f}`);
    assert.ok(pkg.types, 'types for the root entry point');
    for (const [k, v] of Object.entries(pkg.exports)) if (typeof v === 'object' && !k.startsWith('./spec/')) assert.ok(v.types && existsSync(join(ROOT, v.types)), `${k} declares an existing types file`);
  });
});

describe('imports shown in the docs', () => {
  const cache = new Map();
  const exportsOf = (spec) => {
    if (!cache.has(spec)) cache.set(spec, import(spec).then((m) => Object.keys(m), (e) => e));
    return cache.get(spec);
  };

  it('every named import from @johnhenry/wsh is a real export of that entry point', async () => {
    const problems = [];
    let seen = 0;
    for (const f of docsFiles()) {
      for (const imp of importsIn(read(f))) {
        seen++;
        const names = await exportsOf(imp.spec);
        if (names instanceof Error) { problems.push(`${f}:${imp.line}: cannot import ${imp.spec}: ${names.message.split('\n')[0]}`); continue; }
        if (imp.hasDefault && !names.includes('default')) problems.push(`${f}:${imp.line}: ${imp.spec} has no default export`);
        for (const n of imp.names) if (!names.includes(n)) problems.push(`${f}:${imp.line}: ${n} is not exported by ${imp.spec}`);
      }
    }
    assert.ok(seen > 40, 'found the documented imports');
    assert.deepEqual(problems, []);
  });

  it('the import reader handles named, default and aliased imports', () => {
    const md = '```js\nimport A, { b, c as d } from \'@johnhenry/wsh\'\nimport { e } from "@johnhenry/wsh/server"\nimport x from \'other\'\n```\n';
    assert.deepEqual(importsIn(md).map((i) => [i.spec, i.names, i.hasDefault]), [['@johnhenry/wsh', ['b', 'c'], true], ['@johnhenry/wsh/server', ['e'], false]]);
  });

  it('a name the entry point does not export is caught', async () => {
    const names = await exportsOf('@johnhenry/wsh');
    assert.ok(names.includes('WshClient') && !names.includes('WshClientt'));
  });
});

describe('command line references', () => {
  const docsText = () => ['README.md', ...trackedMarkdown().filter((f) => f.startsWith('docs/') && !f.startsWith('docs/api/'))].map(read).join('\n');

  for (const bin of Object.keys(pkg.bin)) {
    it(`${bin}: every flag in --help appears in the docs`, () => {
      const help = execFileSync(process.execPath, [join(ROOT, pkg.bin[bin]), '--help'], { encoding: 'utf8' });
      const flags = helpFlags(help);
      assert.ok(flags.length >= 3, 'parsed the options');
      const text = docsText();
      assert.deepEqual(flags.filter((f) => !text.includes(f)), []);
    });
  }

  it('a flag missing from the docs is caught', () => {
    assert.deepEqual(helpFlags('Usage: x\n  -l, --user NAME   login\n      --brand-new N   x\n  --port N  y\n  -h, --help   this'), ['--user', '--brand-new', '--port']);
  });
});
