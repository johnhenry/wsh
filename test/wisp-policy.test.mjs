// test/wisp-policy.test.mjs -- the Wisp relay's policy document (wsh #362): since #363 it is the shared relay policy format
// (#364, src/relay-policy.mjs), read through `@johnhenry/wsh/wisp`: valid and invalid documents, the defaults, unknown
// fields, and "missing or invalid refuses everything". test/relay-policy.test.mjs runs the format's own vectors.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  parseRelayPolicy, refuseAllPolicy, portAllowed, describeRelayPolicy, isCompiledRelayPolicy, DEFAULT_CAPS, DEFAULT_PORTS, MAIL_PORTS,
  loadRelayPolicy,
} from '../src/wisp.mjs';

const ok = (doc) => {
  const r = parseRelayPolicy(doc);
  assert.equal(r.ok, true, r.error);
  return r.policy;
};
const bad = (doc, re) => {
  const r = parseRelayPolicy(doc);
  assert.equal(r.ok, false, `${JSON.stringify(doc)} should be refused`);
  if (re) assert.match(r.error, re);
};

describe('relay policy: defaults', () => {
  it('only version is required; the rest defaults to ports 80/443, TCP only, public addresses, the default caps', () => {
    const p = ok({ version: 1, allowedOrigins: ['https://app.example'] });
    assert.deepEqual([...p.allowedOrigins], ['https://app.example']);
    assert.deepEqual(p.ports.map((r) => [...r]), [[80, 80], [443, 443]]);
    assert.deepEqual([...DEFAULT_PORTS], [80, 443]);
    assert.equal(p.udp, false);
    assert.deepEqual([...p.addresses], ['public']);
    assert.deepEqual({ ...p.caps }, { ...DEFAULT_CAPS });
    assert.equal(p.refuseAll, false);
    assert.ok(isCompiledRelayPolicy(p));
    assert.ok(!isCompiledRelayPolicy({ ...p }), 'a hand-written copy is not a compiled policy');
  });

  it('caps can be given one by one; the rest keep their defaults', () => {
    const p = ok({ version: 1, allowedOrigins: [], caps: { perHost: 2, idleTimeout: 1000 } });
    assert.equal(p.caps.perHost, 2);
    assert.equal(p.caps.idleTimeout, 1000);
    assert.equal(p.caps.total, DEFAULT_CAPS.total);
  });

  it('accepts JSON text and every field of the format', () => {
    const p = ok(JSON.stringify({ $schema: 'x', version: 1, allowedOrigins: ['http://localhost:8080'], allowedKeys: [], registryProxy: { enabled: false, allow: [] }, udp: true, addresses: ['public'] }));
    assert.equal(p.udp, true);
  });
});

describe('relay policy: invalid documents are refused', () => {
  it('not an object, not JSON, no allowedOrigins', () => {
    bad('nope', /not JSON/);
    bad(null);
    bad([]);
    bad(42);
    bad({}, /version: is required/);
    bad({ allowedOrigins: ['https://app.example'] }, /version: is required/);
    bad({ version: 1, allowedOrigins: 'https://app.example' }, /array/);
  });

  it('origins are exact: no wildcard, no null, no path, written as a browser sends them', () => {
    const origin = /origin as a browser sends it/;
    bad({ version: 1, allowedOrigins: ['*'] }, /wildcard/);
    bad({ version: 1, allowedOrigins: ['https://*.example'] }, /wildcard/);
    bad({ version: 1, allowedOrigins: ['null'] }, origin);
    bad({ version: 1, allowedOrigins: ['https://app.example/'] }, origin);
    bad({ version: 1, allowedOrigins: ['https://app.example/path'] }, origin);
    bad({ version: 1, allowedOrigins: ['https://APP.example'] }, origin);
    bad({ version: 1, allowedOrigins: ['https://app.example:443'] }, /default port/);
    bad({ version: 1, allowedOrigins: ['app.example'] });
    bad({ version: 1, allowedOrigins: ['file:///tmp/x.html'] });
    bad({ version: 1, allowedOrigins: [''] });
    bad({ version: 1, allowedOrigins: [7] });
  });

  it('unknown fields are refused, not ignored, at the top and in caps', () => {
    bad({ version: 1, allowedOrigins: [], allowAll: true }, /\$\.allowAll: unknown field/);
    bad({ version: 1, allowedOrigins: [], caps: { perPage: 1 } }, /caps\.perPage: is not a cap/);
  });

  it('bad ports, udp, addresses, caps and version', () => {
    const v = (more) => ({ version: 1, allowedOrigins: [], ...more });
    bad(v({ ports: 443 }));
    bad(v({ ports: [0] }));
    bad(v({ ports: [65536] }));
    bad(v({ ports: ['443'] }));
    bad(v({ ports: [80.5] }));
    bad(v({ udp: 'yes' }));
    bad(v({ addresses: ['any'] }), /public/);
    bad(v({ addresses: ['private'] }));
    bad(v({ addresses: 'public' }), /array/);
    bad(v({ caps: { total: 0 } }));
    bad(v({ caps: { total: -1 } }));
    bad(v({ caps: { total: 1.5 } }));
    bad(v({ caps: { total: '5' } }));
    bad(v({ caps: [] }));
    bad({ allowedOrigins: [], version: 2 }, /version/);
  });

  it('allowedPeers is not a field (it was folded into allowedKeys); bad keys and registry hosts are refused', () => {
    bad({ version: 1, allowedOrigins: [], allowedPeers: ['peer-1'] }, /allowedPeers: unknown field/);
    bad({ version: 1, allowedOrigins: [], allowedKeys: ['ssh-ed25519 AAAA'] }, /allowedKeys/);
    bad({ version: 1, allowedOrigins: [], registryProxy: { enabled: true, allow: ['registry.example'] } }, /registryProxy/);
  });
});

describe('relay policy: mail ports and refuse-all', () => {
  it('a listed mail port is kept for the record but never allowed', () => {
    const p = ok({ version: 1, allowedOrigins: [], ports: [25, 443, 465, 587] });
    assert.deepEqual([...p.listedMailPorts], [...MAIL_PORTS]);
    for (const port of MAIL_PORTS) assert.equal(portAllowed(p, port), false, port);
    assert.equal(portAllowed(p, 443), true);
    assert.equal(portAllowed(p, 80), false);
  });

  it('a refuse-all policy allows nothing and says why', () => {
    const p = refuseAllPolicy('the file is missing');
    assert.equal(p.refuseAll, true);
    assert.equal(portAllowed(p, 443), false);
    assert.deepEqual([...p.allowedOrigins], []);
    assert.match(describeRelayPolicy(p).join('\n'), /REFUSING EVERYTHING: the file is missing/);
  });

  it('loadRelayPolicy: a missing, unreadable or invalid file refuses everything; a valid one is read', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'wsh-wisp-policy-'));
    try {
      const none = await loadRelayPolicy(undefined);
      assert.equal(none.ok, false);
      assert.equal(none.policy.refuseAll, true);
      const missing = await loadRelayPolicy(path.join(dir, 'nope.json'));
      assert.equal(missing.policy.refuseAll, true);
      assert.match(missing.error, /no such file/);
      const dirAsFile = await loadRelayPolicy(dir);
      assert.equal(dirAsFile.policy.refuseAll, true);
      writeFileSync(path.join(dir, 'bad.json'), '{"version": 1, "allowedOrigins": ["*"]}');
      const invalid = await loadRelayPolicy(path.join(dir, 'bad.json'));
      assert.equal(invalid.policy.refuseAll, true);
      assert.match(invalid.error, /bad\.json: .*wildcard/);
      writeFileSync(path.join(dir, 'good.json'), '{"version": 1, "allowedOrigins": ["https://app.example"], "ports": [443]}');
      const good = await loadRelayPolicy(path.join(dir, 'good.json'));
      assert.equal(good.ok, true);
      assert.deepEqual(good.policy.ports.map((r) => [...r]), [[443, 443]]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('describe says exactly what is allowed: origins, addresses, ports, udp, caps and the file', () => {
    const p = ok({ version: 1, allowedOrigins: ['https://app.example', 'http://localhost:3000'], ports: [443, 25], udp: false, caps: { perHost: 3 } });
    const text = describeRelayPolicy(p, { url: 'ws://127.0.0.1:1/wisp/', source: '/etc/policy.json' }).join('\n');
    assert.match(text, /listening on ws:\/\/127\.0\.0\.1:1\/wisp\/ \(loopback only\)/);
    assert.match(text, /policy file: \/etc\/policy\.json/);
    assert.match(text, /origins: https:\/\/app\.example, http:\/\/localhost:3000/);
    assert.match(text, /addresses: public only/);
    assert.match(text, /ports: 443; mail ports 25, 465, 587 always refused \(listed but refused: 25\)/);
    assert.match(text, /udp: off \(TCP only\)/);
    assert.match(text, /3 streams per destination host/);
  });
});
