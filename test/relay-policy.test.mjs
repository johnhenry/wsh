// The relay policy validator and loader (src/relay-policy.mjs, wsh #364) against the spec's vectors
// (spec/relay-policy.vectors.json), plus the loader: missing file, bad JSON, invalid document, reload.
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdtemp, writeFile, rm, unlink, chmod } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  parseRelayPolicy, parseStreamRules, combineStreamRules, refuseAllPolicy, isCompiledRelayPolicy,
  portAllowed, originAllowed, keyAllowed, destinationAllowed, registryAllowed, keyFingerprint,
  describeRelayPolicy, loadRelayPolicy, openRelayPolicy,
  DEFAULT_CAPS, DEFAULT_PORTS, MAIL_PORTS, PATTERNS, CAP_MAXIMUMS, RELAY_POLICY_VERSION,
} from '../src/relay-policy.mjs';
import { fingerprintToPodId } from '../src/identity.mjs';

const spec = (f) => JSON.parse(readFileSync(new URL(`../spec/${f}`, import.meta.url), 'utf8'));
const vectors = spec('relay-policy.vectors.json');
const schema = spec('relay-policy.schema.json');

/** The effective policy's fields as the vectors write them. */
const effectiveOf = (p) => ({
  allowedOrigins: [...p.allowedOrigins],
  allowedKeys: [...p.allowedKeys],
  destinations: p.destinations === null ? null : [...p.destinations],
  ports: p.ports.map((r) => [...r]),
  udp: p.udp,
  addresses: [...p.addresses],
  caps: { ...p.caps },
  registryProxy: { enabled: p.registryProxy.enabled, allow: [...p.registryProxy.allow] },
  admitsNobody: p.admitsNobody,
});
const rulesOf = (r) => ({ ports: r.ports.map((x) => [...x]), udp: r.udp, addresses: [...r.addresses], caps: { ...r.caps } });
const pick = (o, keys) => Object.fromEntries(keys.map((k) => [k, o[k]]));

describe('relay policy: matches the published schema and vectors', () => {
  it('the defaults, mail ports, patterns and limits are the schema\'s', () => {
    assert.deepEqual([...MAIL_PORTS], vectors.mailPorts);
    assert.deepEqual({ ...DEFAULT_CAPS }, vectors.defaults.caps);
    assert.deepEqual(DEFAULT_PORTS.map((p) => [p, p]), vectors.defaults.ports);
    const d = schema.$defs;
    assert.equal(PATTERNS.origin, d.allowedOrigins.items.pattern);
    assert.equal(PATTERNS.key, d.allowedKeys.items.pattern);
    assert.equal(PATTERNS.hostport, d.hostport.pattern);
    const range = d.ports.items.oneOf.find((s) => s.type === 'string');
    assert.equal(PATTERNS.portRange, range.pattern);
    for (const [k, max] of Object.entries(CAP_MAXIMUMS)) {
      assert.equal(d.caps.properties[k].maximum, max, `caps.${k} maximum`);
      assert.equal(d.caps.properties[k].default, DEFAULT_CAPS[k], `caps.${k} default`);
    }
    assert.equal(schema.properties.version.const, RELAY_POLICY_VERSION);
    assert.deepEqual(Object.keys(d.streamRules.properties).sort(), ['addresses', 'caps', 'ports', 'udp']);
  });

  for (const v of vectors.valid) {
    it(`valid: ${v.name}`, () => {
      const r = parseRelayPolicy(v.document);
      assert.equal(r.ok, true, r.error);
      assert.equal(r.policy.refuseAll, false);
      assert.deepEqual(effectiveOf(r.policy), v.effective);
      assert.ok(Object.isFrozen(r.policy) && Object.isFrozen(r.policy.caps), 'a parsed policy is frozen');
      assert.ok(isCompiledRelayPolicy(r.policy));
      // The same document as text parses the same.
      assert.deepEqual(effectiveOf(parseRelayPolicy(JSON.stringify(v.document)).policy), v.effective);
    });
  }

  for (const v of vectors.invalid) {
    it(`invalid (${v.by}): ${v.name}`, () => {
      const r = parseRelayPolicy(v.document);
      assert.equal(r.ok, false, `${v.name} must be refused`);
      assert.match(r.error, /^\$/);
      assert.equal(typeof r.path, 'string');
      // Also as text, where the document is representable as JSON.
      assert.equal(parseRelayPolicy(JSON.stringify(v.document)).ok, false);
    });
  }

  for (const v of vectors.unparseable) {
    it(`unparseable: ${v.name}`, () => {
      const r = parseRelayPolicy(v.text);
      assert.equal(r.ok, false);
      assert.match(r.error, /not JSON/);
    });
  }

  for (const v of vectors.streamRules.valid) {
    it(`stream rules, valid: ${v.name}`, () => {
      const r = parseStreamRules(v.rules);
      assert.equal(r.ok, true, r.error);
      assert.deepEqual(rulesOf(r.rules), v.effective);
    });
  }
  for (const v of vectors.streamRules.invalid) {
    it(`stream rules, invalid: ${v.name}`, () => {
      assert.equal(parseStreamRules(v.rules).ok, false);
    });
  }
});

describe('relay policy: the rules a relay asks', () => {
  const ok = (doc) => { const r = parseRelayPolicy({ version: 1, ...doc }); assert.ok(r.ok, r.error); return r.policy; };

  it('ports: listed ones only, mail ports never, a refuse-all policy nothing', () => {
    const p = ok({ allowedOrigins: ['https://a.example'], ports: ['20-600', 8080] });
    for (const port of [20, 24, 26, 464, 466, 586, 588, 600, 8080]) assert.equal(portAllowed(p, port), true, String(port));
    for (const port of [19, 25, 465, 587, 601, 8079, 0, 65536, 1.5]) assert.equal(portAllowed(p, port), false, String(port));
    assert.deepEqual(p.listedMailPorts, [25, 465, 587]);
    assert.equal(portAllowed(refuseAllPolicy('x'), 443), false);
  });

  it('origins match byte for byte; a missing origin never does', () => {
    const p = ok({ allowedOrigins: ['https://a.example', 'http://localhost:5173'] });
    assert.equal(originAllowed(p, 'https://a.example'), true);
    assert.equal(originAllowed(p, 'http://localhost:5173'), true);
    for (const o of ['https://A.example', 'https://a.example/', 'http://a.example', 'null', undefined, null]) assert.equal(originAllowed(p, o), false, String(o));
  });

  it('keys match in either spelling (fingerprint or pod id)', () => {
    const fp = 'a'.repeat(64);
    const podId = fingerprintToPodId(fp);
    assert.equal(keyFingerprint(podId), fp);
    const byFp = ok({ allowedKeys: [fp] });
    const byPod = ok({ allowedKeys: [podId] });
    for (const p of [byFp, byPod]) {
      assert.equal(keyAllowed(p, fp), true);
      assert.equal(keyAllowed(p, podId), true);
      assert.equal(keyAllowed(p, 'b'.repeat(64)), false);
      assert.equal(keyAllowed(p, 'not a key'), false);
    }
    assert.equal(byFp.admitsNobody, false);
  });

  it('destinations: absent admits any host; names, suffixes and addresses match as written', () => {
    const any = ok({ allowedOrigins: ['https://a.example'] });
    assert.equal(any.destinations, null);
    assert.equal(destinationAllowed(any, 'anything.example', 443), true);
    const p = ok({
      allowedOrigins: ['https://a.example'],
      ports: [80, 443, 8443],
      destinations: ['api.example.com:443', '*.cdn.example.net:*', '203.0.113.7:8443', '[2001:db8::1]:443'],
    });
    const yes = [['api.example.com', 443], ['API.example.com.', 443], ['img.cdn.example.net', 80], ['a.b.cdn.example.net', 8443],
      ['203.0.113.7', 8443], ['2001:db8::1', 443], ['[2001:db8:0::1]', 443], ['::ffff:203.0.113.7', 8443]];
    const no = [['api.example.com', 80], ['example.com', 443], ['cdn.example.net', 80], ['evilcdn.example.net', 80],
      ['203.0.113.7', 443], ['203.0.113.8', 8443], ['2001:db8::2', 443], ['', 443], [undefined, 443]];
    for (const [h, port] of yes) assert.equal(destinationAllowed(p, h, port), true, `${h}:${port}`);
    for (const [h, port] of no) assert.equal(destinationAllowed(p, h, port), false, `${h}:${port}`);
    // A name pattern never matches an address, even one the name would resolve to.
    const named = ok({ allowedOrigins: ['https://a.example'], destinations: ['localhost:443'] });
    assert.equal(destinationAllowed(named, '127.0.0.1', 443), false);
    assert.equal(destinationAllowed(refuseAllPolicy('x'), 'api.example.com', 443), false);
    assert.equal(ok({ allowedOrigins: ['https://a.example'], destinations: [] }).destinations.length, 0);
    assert.equal(destinationAllowed(ok({ allowedOrigins: ['https://a.example'], destinations: [] }), 'a.example', 443), false);
  });

  it('the registry proxy fetches only when enabled, and only from listed hosts', () => {
    const off = ok({ allowedOrigins: ['https://a.example'], registryProxy: { allow: ['registry.example:443'] } });
    assert.equal(registryAllowed(off, 'registry.example', 443), false);
    const on = ok({ allowedOrigins: ['https://a.example'], registryProxy: { enabled: true, allow: ['registry.example:443', '*.blobs.example:443'] } });
    assert.equal(registryAllowed(on, 'registry.example', 443), true);
    assert.equal(registryAllowed(on, 'eu.blobs.example', 443), true);
    assert.equal(registryAllowed(on, 'registry.example', 80), false);
    assert.equal(registryAllowed(on, 'other.example', 443), false);
  });

  it('combineStreamRules takes the stricter of each field', () => {
    const ceiling = parseStreamRules({ ports: ['400-500', 8080], udp: true, caps: { total: 64, perClient: 16 } }).rules;
    const grant = parseStreamRules({ ports: [443, 8080, 9000], caps: { perClient: 32, idleTimeout: 60 } }).rules;
    const both = combineStreamRules(ceiling, grant);
    assert.deepEqual(rulesOf(both), {
      ports: [[443, 443], [8080, 8080]], udp: false, addresses: ['public'],
      caps: { ...DEFAULT_CAPS, total: 64, perClient: 16, idleTimeout: 60 },
    });
    assert.equal(combineStreamRules(both, refuseAllPolicy('gone')).refuseAll, true);
    assert.throws(() => combineStreamRules({ ports: [] }, grant), TypeError);
  });

  it('a hand-written object is not a compiled policy', () => {
    assert.equal(isCompiledRelayPolicy({ ...ok({ allowedOrigins: ['https://a.example'] }) }), false);
    assert.throws(() => destinationAllowed({ refuseAll: false }, 'a.example', 443), TypeError);
  });

  it('the schema\'s size limits hold', () => {
    const d = schema.$defs;
    const port = (i) => 1000 + i;
    const origin = (i) => `https://h${i}.example`;
    const host = (i) => `h${i}.example:443`;
    const key = (i) => i.toString(16).padStart(64, '0');
    const cases = [
      ['allowedOrigins', d.allowedOrigins.maxItems, origin], ['allowedKeys', d.allowedKeys.maxItems, key],
      ['destinations', d.destinations.maxItems, host], ['ports', d.ports.maxItems, port],
    ];
    for (const [field, max, make] of cases) {
      assert.equal(parseRelayPolicy({ version: 1, [field]: Array.from({ length: max }, (_, i) => make(i)) }).ok, true, `${field}: ${max} entries`);
      const r = parseRelayPolicy({ version: 1, [field]: Array.from({ length: max + 1 }, (_, i) => make(i)) });
      assert.equal(r.ok, false, `${field}: ${max + 1} entries`);
      assert.match(r.error, /more than/);
    }
    const allow = (n) => ({ version: 1, registryProxy: { allow: Array.from({ length: n }, (_, i) => host(i)) } });
    assert.equal(parseRelayPolicy(allow(d.registryProxy.properties.allow.maxItems)).ok, true);
    assert.equal(parseRelayPolicy(allow(d.registryProxy.properties.allow.maxItems + 1)).ok, false);
    const desc = schema.properties.description.maxLength;
    assert.equal(parseRelayPolicy({ version: 1, description: 'x'.repeat(desc) }).ok, true);
    assert.equal(parseRelayPolicy({ version: 1, description: 'x'.repeat(desc + 1) }).ok, false);
    assert.equal(parseRelayPolicy({ version: 1, ports: [443, 443] }).ok, false, 'entries are unique');
  });

  it('errors name the field', () => {
    const cases = [
      [{ version: 1, caps: { perClient: 0 } }, '$.caps.perClient'],
      [{ version: 1, allowedOrigins: ['https://a.example/'] }, '$.allowedOrigins[0]'],
      [{ version: 1, ports: [80, '9-3'] }, '$.ports[1]'],
      [{ version: 1, allowAll: true }, '$.allowAll'],
      [{ version: 1, registryProxy: { enabled: true, allow: ['*:443'] } }, '$.registryProxy.allow[0]'],
      [{ allowedOrigins: [] }, '$.version'],
    ];
    for (const [doc, where] of cases) {
      const r = parseRelayPolicy(doc);
      assert.equal(r.ok, false);
      assert.equal(r.path, where, r.error);
      assert.ok(r.error.startsWith(`${where}: `), r.error);
    }
  });

  it('describe says exactly what is allowed, and says when nothing is', () => {
    const lines = describeRelayPolicy(ok({ allowedOrigins: ['https://a.example'], ports: [443, 25] }), { source: '/etc/relay.json' });
    const text = lines.join('\n');
    assert.match(text, /policy file: \/etc\/relay\.json/);
    assert.match(text, /origins: https:\/\/a\.example/);
    assert.match(text, /ports: 443; mail ports 25, 465, 587 always refused \(listed but refused: 25\)/);
    assert.match(text, /caps: 32 streams per client, 128 streams in total, 32 streams per connection, 1073741824 bytes per connection, 8 streams per destination host, idle cut after 300 s/);
    assert.match(describeRelayPolicy(ok({})).join('\n'), /ADMITS NOBODY/);
    assert.match(describeRelayPolicy(refuseAllPolicy('bad file')).join('\n'), /REFUSING EVERYTHING: bad file/);
  });
});

describe('relay policy: the loader', () => {
  let dir;
  before(async () => { dir = await mkdtemp(path.join(tmpdir(), 'wsh-relay-policy-')); });
  after(async () => { await rm(dir, { recursive: true, force: true }); });
  const file = (name) => path.join(dir, name);
  const refusesAll = (r) => {
    assert.equal(r.ok, false);
    assert.equal(r.policy.refuseAll, true);
    assert.equal(r.policy.reason, r.error);
    assert.equal(portAllowed(r.policy, 443), false);
    assert.equal(originAllowed(r.policy, 'https://a.example'), false);
  };

  it('a valid file loads', async () => {
    await writeFile(file('good.json'), JSON.stringify({ version: 1, allowedOrigins: ['https://a.example'] }));
    const r = await loadRelayPolicy(file('good.json'));
    assert.equal(r.ok, true);
    assert.equal(r.source, file('good.json'));
    assert.equal(originAllowed(r.policy, 'https://a.example'), true);
  });

  it('no file given, a missing file, an empty file: refuse everything', async () => {
    for (const f of [undefined, '']) {
      const r = await loadRelayPolicy(f);
      refusesAll(r);
      assert.match(r.error, /no policy file/);
    }
    const missing = await loadRelayPolicy(file('nope.json'));
    refusesAll(missing);
    assert.match(missing.error, /no such file/);
    await writeFile(file('empty.json'), '  \n');
    const empty = await loadRelayPolicy(file('empty.json'));
    refusesAll(empty);
    assert.match(empty.error, /empty/);
  });

  it('bad JSON, an unknown version, an invalid document: refuse everything', async () => {
    const cases = [['bad.json', '{ "version": 1, }', /not JSON/], ['v2.json', '{ "version": 2 }', /version/],
      ['nov.json', '{ "allowedOrigins": ["https://a.example"] }', /version/], ['unk.json', '{ "version": 1, "allowAll": true }', /unknown field/]];
    for (const [name, text, re] of cases) {
      await writeFile(file(name), text);
      const r = await loadRelayPolicy(file(name));
      refusesAll(r);
      assert.match(r.error, re);
      assert.ok(r.error.startsWith(file(name)), 'the error names the file');
    }
  });

  it('an unreadable path (a directory) refuses everything and does not throw', async () => {
    const r = await loadRelayPolicy(dir);
    refusesAll(r);
    assert.match(r.error, /cannot be read/);
  });

  it('reload picks up a new document, and a broken or deleted file switches to refusing everything', async () => {
    const f = file('live.json');
    await writeFile(f, JSON.stringify({ version: 1, allowedOrigins: ['https://a.example'] }));
    const live = await openRelayPolicy(f);
    assert.equal(live.ok, true);
    assert.equal(live.source, f);
    assert.equal(originAllowed(live.policy, 'https://a.example'), true);

    await writeFile(f, JSON.stringify({ version: 1, allowedOrigins: ['https://b.example'], ports: [443] }));
    let r = await live.reload();
    assert.deepEqual([r.ok, r.changed], [true, true]);
    assert.equal(originAllowed(live.policy, 'https://a.example'), false);
    assert.equal(originAllowed(live.policy, 'https://b.example'), true);
    assert.equal(portAllowed(live.policy, 80), false);

    await writeFile(f, '{ "version": 1, "allowedOrigins": [ "https://b.example" ] ');
    r = await live.reload();
    assert.equal(r.ok, false);
    assert.equal(live.ok, false);
    assert.match(live.error, /not JSON/);
    assert.equal(live.policy.refuseAll, true, 'a broken reload does not keep the old policy');
    assert.equal(originAllowed(live.policy, 'https://b.example'), false);

    await writeFile(f, JSON.stringify({ version: 1, allowedOrigins: ['https://b.example'] }));
    r = await live.reload();
    assert.equal(r.ok, true);
    assert.equal(live.error, undefined);
    assert.equal(originAllowed(live.policy, 'https://b.example'), true);

    await unlink(f);
    r = await live.reload();
    assert.equal(r.ok, false);
    assert.match(r.error, /no such file/);
    assert.equal(live.policy.refuseAll, true);
  });

  it('a file that starts missing refuses everything until it appears', async () => {
    const f = file('later.json');
    const live = await openRelayPolicy(f);
    assert.equal(live.policy.refuseAll, true);
    await writeFile(f, JSON.stringify({ version: 1, allowedOrigins: ['https://a.example'] }));
    await chmod(f, 0o644);
    assert.equal((await live.reload()).ok, true);
    assert.equal(originAllowed(live.policy, 'https://a.example'), true);
  });
});
