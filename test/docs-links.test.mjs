// test/docs-links.test.mjs -- relative links and anchors in every tracked Markdown file resolve. External links are not
// checked here. (npm shows README.md with relative links resolved against the repository, so it needs no special rule.)
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, trackedMarkdown, linkProblems, anchorsOf, slug, existsIn, isDirIn } from '../scripts/docs-lib.mjs';

describe('relative links and anchors', () => {
  it('every relative link in tracked Markdown points at a real file and heading', () => {
    const files = trackedMarkdown();
    assert.ok(files.length > 40, 'found the tracked Markdown files');
    assert.ok(files.includes('README.md') && files.includes('docs/reference/api.md') && files.includes('docs/api/index.md'));
    const problems = linkProblems({ files, read: (f) => readFileSync(join(ROOT, f), 'utf8'), exists: existsIn(ROOT), isDir: isDirIn(ROOT) });
    assert.deepEqual(problems, []);
  });

  it('catches a missing file, a missing anchor and a link out of the repository', () => {
    const tree = { 'a.md': '# Title\n\n[ok](b.md#there) [bad file](nope.md) [bad anchor](b.md#absent) [out](../../x.md)\n', 'b.md': '## There\n' };
    const problems = linkProblems({ files: Object.keys(tree), read: (f) => tree[f], exists: (p) => p in tree });
    assert.equal(problems.length, 3);
    assert.match(problems[0], /missing file nope\.md/);
    assert.match(problems[1], /missing anchor b\.md#absent/);
    assert.match(problems[2], /leaves the repository/);
  });

  it('ignores links in code, and repeats a heading as -1', () => {
    const tree = { 'a.md': '```\n[x](gone.md)\n```\nUse `[y](gone.md)`. [r](b.md#same-1)\n', 'b.md': '# Same\n# Same\n' };
    assert.deepEqual(linkProblems({ files: Object.keys(tree), read: (f) => tree[f], exists: (p) => p in tree }), []);
  });

  it('reads headings the way GitHub slugs them', () => {
    assert.equal(slug('A `code` heading: v2?'), 'a-code-heading-v2');
    assert.equal(slug('<<b>script>x'), 'x');
    assert.ok(anchorsOf('## [Link](x.md) text\n<a name="old"></a>\n').has('link-text'));
    assert.ok(anchorsOf('<a name="old"></a>\n').has('old'));
  });
});
