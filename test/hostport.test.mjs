// test/hostport.test.mjs -- spec/hostport.vectors.json (#358): what the `host:port` notations accept and match, class by class. The JavaScript readers of the
// `capability` and `relay-destination` classes run it here; the Rust readers of all three run the same file in their unit tests.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { checkCapabilities } from '@johnhenry/wsh/capabilities';
import { parseRelayPolicy, destinationAllowed } from '@johnhenry/wsh/relay-policy';

const read = (name) => readFileSync(new URL(`../spec/${name}`, import.meta.url), 'utf8');
const VECTORS = JSON.parse(read('hostport.vectors.json'));
const CLASSES = ['capability', 'relay-destination', 'gateway-rule'];

const policyOf = (pattern) => parseRelayPolicy({ version: 1, allowedOrigins: ['https://a.example'], destinations: [pattern] });
const READERS = {
  capability: {
    accepts: (pattern) => checkCapabilities([`gateway:tcp:${pattern}`], { kind: 'tcp', host: 'x.invalid', port: 1 })?.code !== 'bad-capability',
    matches: (pattern, host, port) => ['tcp', 'udp'].map((kind) => checkCapabilities([`gateway:${kind}:${pattern}`], { kind, host, port }) === null),
  },
  'relay-destination': {
    accepts: (pattern) => policyOf(pattern).ok,
    matches: (pattern, host, port) => [destinationAllowed(policyOf(pattern).policy, host, port)],
  },
};

describe('spec/hostport.vectors.json (#358)', () => {
  it('names the three classes, and every case judges what it must', () => {
    assert.equal(VECTORS.version, 1);
    assert.deepEqual(Object.keys(VECTORS.classes), CLASSES);
    const patterns = new Map(VECTORS.patterns.map((c) => [c.pattern, c.accepted]));
    assert.equal(patterns.size, VECTORS.patterns.length, 'no pattern is listed twice');
    for (const accepted of patterns.values()) assert.deepEqual(Object.keys(accepted).sort(), [...CLASSES].sort());
    for (const c of VECTORS.matches) {
      const accepted = patterns.get(c.pattern);
      assert.ok(accepted, `${c.pattern} is among the patterns`);
      assert.deepEqual(Object.keys(c.matches).sort(), CLASSES.filter((k) => accepted[k]).sort(), `${c.pattern}: exactly the classes that accept it`);
    }
    for (const k of CLASSES) {
      assert.ok(VECTORS.matches.some((c) => c.matches[k] === true) && VECTORS.matches.some((c) => c.matches[k] === false), k);
    }
  });

  it('only the port-optional class accepts a pattern without a port', () => {
    for (const { pattern, accepted } of VECTORS.patterns) {
      const hasPort = /:(\*|\d+(-\d+)?)$/.test(pattern) && !/^[^[\]]*:[^[\]]*:/.test(pattern);
      if (!hasPort) assert.ok(!accepted.capability && !accepted['relay-destination'], pattern);
    }
  });

  for (const [name, reader] of Object.entries(READERS)) {
    describe(name, () => {
      for (const { pattern, accepted } of VECTORS.patterns) {
        it(`${JSON.stringify(pattern)} is ${accepted[name] ? 'accepted' : 'refused'}`, () => assert.equal(reader.accepts(pattern), accepted[name]));
      }
      for (const c of VECTORS.matches.filter((x) => name in x.matches)) {
        it(`${c.pattern} ${c.matches[name] ? 'names' : 'does not name'} ${c.host}:${c.port}`, () => {
          for (const got of reader.matches(c.pattern, c.host, c.port)) assert.equal(got, c.matches[name]);
        });
      }
    });
  }

  it('spec/hostport.md is linked from the two documents whose notation it covers', () => {
    for (const doc of ['capabilities.md', 'relay-policy.md']) assert.match(read(doc), /\]\(hostport\.md\)/, doc);
  });
});
