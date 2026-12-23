/**
 * The relay policy format (#364, a design draft): spec/relay-policy.schema.json, spec/relay-policy.vectors.json and
 * spec/relay-policy.md must agree.
 *
 * This file checks the documents against each other:
 *  - every `valid` vector passes the schema and the spec's extra rules, and resolves to its `effective` policy;
 *  - every `invalid` vector fails exactly where it says (`by: schema` fails the schema; `by: rule` passes it and fails a rule);
 *  - `unparseable` text is not JSON;
 *  - the schema's defaults are the vectors' defaults, every object in the schema refuses unknown fields, and the
 *    examples in the spec document are the vectors of the same name.
 * The schema checker below covers the keywords the schema uses and nothing else; an unknown keyword fails the test, so the
 * schema cannot silently grow a rule this file does not check. The implementation, src/relay-policy.mjs, runs the same
 * vectors in test/relay-policy.test.mjs; the last test here checks it against this file's schema checker and rules on a few
 * thousand mutated documents, so the code and the published schema cannot drift apart.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { isIPv6 } from 'node:net';
import { parseRelayPolicy, parseStreamRules } from '../src/relay-policy.mjs';

const read = (name) => readFileSync(new URL(`../spec/${name}`, import.meta.url), 'utf8');
const schema = JSON.parse(read('relay-policy.schema.json'));
const vectors = JSON.parse(read('relay-policy.vectors.json'));
const doc = read('relay-policy.md');

// ---- a checker for the JSON Schema keywords this schema uses ---------------------------------------------------------

const KNOWN = new Set(['$schema', '$id', 'title', 'description', 'default', '$defs', '$ref', 'type', 'const', 'enum', 'required',
  'properties', 'additionalProperties', 'items', 'uniqueItems', 'minItems', 'maxItems', 'minimum', 'maximum', 'maxLength',
  'pattern', 'oneOf']);

const typeOf = (v) => (v === null ? 'null' : Array.isArray(v) ? 'array' : Number.isInteger(v) ? 'integer' : typeof v);
const deref = (ref) => {
  assert.match(ref, /^#\/\$defs\/[A-Za-z]+$/, `only local $defs references are used: ${ref}`);
  return schema.$defs[ref.slice('#/$defs/'.length)];
};

/** The errors of `value` against `s` (empty when it passes). */
function check(value, s, path = '$') {
  for (const k of Object.keys(s)) assert.ok(KNOWN.has(k), `schema keyword "${k}" at ${path} is not checked by this test`);
  if (s.$ref) return check(value, deref(s.$ref), path);
  const errors = [];
  const t = typeOf(value);
  if (s.type && !(s.type === t || (s.type === 'number' && t === 'integer'))) return [`${path}: ${t}, not ${s.type}`];
  if ('const' in s && value !== s.const) errors.push(`${path}: not ${JSON.stringify(s.const)}`);
  if (s.enum && !s.enum.includes(value)) errors.push(`${path}: not one of ${JSON.stringify(s.enum)}`);
  if (s.oneOf) {
    const passing = s.oneOf.filter((alt) => check(value, alt, path).length === 0).length;
    if (passing !== 1) errors.push(`${path}: matches ${passing} of oneOf`);
  }
  if (t === 'object') {
    // Own fields only, on both sides: `toString` is neither a field of a document nor a property of the schema (#389).
    for (const r of s.required ?? []) if (!Object.hasOwn(value, r)) errors.push(`${path}: missing ${r}`);
    for (const [k, v] of Object.entries(value)) {
      if (s.properties && Object.hasOwn(s.properties, k)) errors.push(...check(v, s.properties[k], `${path}.${k}`));
      else if (s.additionalProperties === false) errors.push(`${path}: unknown field ${k}`);
    }
  }
  if (t === 'array') {
    if (s.minItems !== undefined && value.length < s.minItems) errors.push(`${path}: fewer than ${s.minItems}`);
    if (s.maxItems !== undefined && value.length > s.maxItems) errors.push(`${path}: more than ${s.maxItems}`);
    if (s.uniqueItems && new Set(value.map((v) => JSON.stringify(v))).size !== value.length) errors.push(`${path}: repeated item`);
    if (s.items) value.forEach((v, i) => errors.push(...check(v, s.items, `${path}[${i}]`)));
  }
  if (t === 'integer' || t === 'number') {
    if (s.minimum !== undefined && value < s.minimum) errors.push(`${path}: below ${s.minimum}`);
    if (s.maximum !== undefined && value > s.maximum) errors.push(`${path}: above ${s.maximum}`);
  }
  if (t === 'string') {
    if (s.maxLength !== undefined && value.length > s.maxLength) errors.push(`${path}: longer than ${s.maxLength}`);
    if (s.pattern && !new RegExp(s.pattern, 'u').test(value)) errors.push(`${path}: does not match ${s.pattern}`);
  }
  return errors;
}

// ---- the spec's rules beyond the schema (spec/relay-policy.md, "Rules beyond the schema") -----------------------------

const DEFAULT_PORT = { 'https:': 443, 'http:': 80 };
const POD_ID_LAST = new Set('AEIMQUYcgkosw048');

function hostRuleErrors(host, where) {
  if (host.startsWith('[')) return isIPv6(host.slice(1, -1)) ? [] : [`${where}: not an IPv6 address`];
  if (/^[0-9.]+$/.test(host)) {
    const octets = host.split('.');
    const canonical = octets.length === 4 && octets.every((o) => /^(0|[1-9][0-9]{0,2})$/.test(o) && Number(o) <= 255);
    return canonical ? [] : [`${where}: not four canonical decimal octets`];
  }
  return [];
}

function hostportRuleErrors(entry, where) {
  const i = entry.lastIndexOf(':');
  const port = entry.slice(i + 1);
  return [...hostRuleErrors(entry.slice(0, i), where), ...(port !== '*' && Number(port) > 65535 ? [`${where}: port above 65535`] : [])];
}

function ruleErrors(d, { block = false } = {}) {
  const errors = [];
  for (const p of d.ports ?? []) {
    if (typeof p !== 'string') continue;
    const [lo, hi] = p.split('-').map(Number);
    if (!(lo < hi) || hi > 65535) errors.push(`ports: ${p} is not LOW-HIGH with LOW < HIGH <= 65535`);
  }
  if (block) return errors;
  for (const o of d.allowedOrigins ?? []) {
    const m = /^(https?:)\/\/(\[[^\]]+\]|[^:]+)(?::(\d+))?$/.exec(o);
    if (m[3] !== undefined && (Number(m[3]) > 65535 || Number(m[3]) === DEFAULT_PORT[m[1]])) errors.push(`allowedOrigins: ${o} has a bad or default port`);
    if (m[2].startsWith('[') && !isIPv6(m[2].slice(1, -1))) errors.push(`allowedOrigins: ${o} is not an IPv6 address`);
  }
  for (const e of [...(d.destinations ?? []), ...(d.registryProxy?.allow ?? [])]) errors.push(...hostportRuleErrors(e, e));
  for (const k of d.allowedKeys ?? []) if (k.length === 43 && !POD_ID_LAST.has(k[42])) errors.push(`allowedKeys: ${k} is not 32 bytes`);
  return errors;
}

// ---- what a valid document means (defaults filled in, ports resolved) ----------------------------------------------------

const MAIL = new Set(vectors.mailPorts);

/** Listed ports as merged [low, high] ranges, with the mail ports taken out. */
function resolvePorts(list) {
  const allowed = new Set();
  for (const p of list) {
    const [lo, hi] = typeof p === 'number' ? [p, p] : p.split('-').map(Number);
    for (let n = lo; n <= hi; n++) if (!MAIL.has(n)) allowed.add(n);
  }
  const ranges = [];
  for (const n of [...allowed].sort((a, b) => a - b)) {
    const last = ranges.at(-1);
    if (last && last[1] === n - 1) last[1] = n;
    else ranges.push([n, n]);
  }
  return ranges;
}

const capDefaults = () => Object.fromEntries(Object.entries(schema.$defs.caps.properties).map(([k, v]) => [k, v.default]));

function resolveRules(d) {
  return {
    ports: resolvePorts(d.ports ?? schema.$defs.ports.default),
    udp: d.udp ?? schema.$defs.udp.default,
    addresses: d.addresses ?? schema.$defs.addresses.default,
    caps: { ...capDefaults(), ...d.caps },
  };
}

function resolve(d) {
  const allowedOrigins = d.allowedOrigins ?? schema.$defs.allowedOrigins.default;
  const allowedKeys = d.allowedKeys ?? schema.$defs.allowedKeys.default;
  const { ports, udp, addresses, caps } = resolveRules(d);
  return {
    allowedOrigins, allowedKeys, destinations: d.destinations ?? null, ports, udp, addresses, caps,
    registryProxy: { enabled: false, allow: [], ...d.registryProxy },
    admitsNobody: allowedOrigins.length === 0 && allowedKeys.length === 0,
  };
}

// ---- the tests ---------------------------------------------------------------------------------------------------------

test('every valid vector passes the schema and the rules, and resolves to its effective policy', () => {
  assert.ok(vectors.valid.length >= 5);
  for (const v of vectors.valid) {
    assert.deepEqual(check(v.document, schema), [], `${v.name}: schema`);
    assert.deepEqual(ruleErrors(v.document), [], `${v.name}: rules`);
    assert.deepEqual(resolve(v.document), v.effective, `${v.name}: effective`);
  }
});

test('every invalid vector is refused where it says', () => {
  assert.ok(vectors.invalid.some((v) => v.by === 'schema') && vectors.invalid.some((v) => v.by === 'rule'));
  for (const v of vectors.invalid) {
    const schemaErrors = check(v.document, schema);
    if (v.by === 'schema') assert.notDeepEqual(schemaErrors, [], `${v.name}: the schema should refuse it`);
    else {
      assert.equal(v.by, 'rule', `${v.name}: by is schema or rule`);
      assert.deepEqual(schemaErrors, [], `${v.name}: passes the schema (a rule refuses it)`);
      assert.notDeepEqual(ruleErrors(v.document), [], `${v.name}: a rule should refuse it`);
    }
  }
});

test('missing or invalid means refuse everything: an empty object, a null and an unknown version are invalid', () => {
  for (const name of ['missing-version', 'null-document', 'unknown-version', 'unknown-top-level-field']) {
    const v = vectors.invalid.find((x) => x.name === name);
    assert.ok(v, name);
    assert.notDeepEqual(check(v.document, schema), [], name);
  }
  assert.deepEqual(schema.required, ['version']);
});

test('unparseable text is not JSON', () => {
  for (const v of vectors.unparseable) assert.throws(() => JSON.parse(v.text), SyntaxError, v.name);
});

test('embeddable stream rules: valid blocks resolve, blocks never name anyone or carry a version', () => {
  const rules = schema.$defs.streamRules;
  for (const v of vectors.streamRules.valid) {
    assert.deepEqual(check(v.rules, rules), [], v.name);
    assert.deepEqual(ruleErrors(v.rules, { block: true }), [], v.name);
    assert.deepEqual(resolveRules(v.rules), v.effective, v.name);
  }
  for (const v of vectors.streamRules.invalid) assert.notDeepEqual(check(v.rules, rules), [], v.name);
  assert.deepEqual(Object.keys(rules.properties).sort(), ['addresses', 'caps', 'ports', 'udp']);
});

test("the schema's defaults are the vectors' defaults", () => {
  const top = resolve({ version: 1 });
  delete top.admitsNobody;
  assert.deepEqual(top, vectors.defaults);
  assert.deepEqual(schema.$defs.ports.default, [80, 443]);
  assert.equal(schema.$defs.udp.default, false);
  assert.deepEqual(schema.$defs.registryProxy.default, { enabled: false, allow: [] });
  assert.deepEqual(vectors.mailPorts, [25, 465, 587]);
});

test('every object in the schema refuses unknown fields', () => {
  const walk = (s, path) => {
    if (!s || typeof s !== 'object') return;
    if (s.type === 'object') assert.equal(s.additionalProperties, false, `${path} must refuse unknown fields`);
    for (const [k, v] of Object.entries(s)) if (k !== 'default' && k !== 'const') walk(v, `${path}/${k}`);
  };
  walk(schema, '#');
});

test('the examples in spec/relay-policy.md are the vectors of the same name', () => {
  const blocks = [...doc.matchAll(/<!-- vector: ([a-z0-9-]+) -->\n```json\n([\s\S]*?)\n```/g)];
  assert.ok(blocks.length >= 4, 'the document marks its examples');
  const named = new Map([...vectors.valid.map((v) => [v.name, v.document]), ...vectors.streamRules.valid.map((v) => [v.name, v.rules])]);
  for (const [, name, json] of blocks) {
    assert.ok(named.has(name), `${name} is a vector`);
    assert.deepEqual(JSON.parse(json), named.get(name), name);
  }
  for (const name of ['laptop-relay', 'public-relay', 'egress-grant-block']) assert.ok(blocks.some((b) => b[1] === name), `${name} is in the document`);
});

test('the defaults table in spec/relay-policy.md says what the schema says', () => {
  for (const [cap, s] of Object.entries(schema.$defs.caps.properties)) {
    const row = doc.split('\n').find((l) => l.startsWith(`| \`${cap}\` |`));
    assert.ok(row, `${cap} has a row in the caps table`);
    assert.ok(row.split('|')[2].trim().startsWith(String(s.default)), `${cap}: the table's default is ${s.default}`);
  }
});

test('src/relay-policy.mjs agrees with the schema and the rules on mutated documents', () => {
  // Every valid vector, with each field (at every level) removed, replaced by an odd value, or joined by an unknown sibling.
  const ODD = [null, true, false, 0, -1, 1, 1.5, 65535, 65536, 1000001, 86401, '', 'x', '1', '80-80', '80-443', '0-9', '*', 'public', 'private',
    [], [1], [0], [80, 80], ['*'], ['public'], ['public', 'public'], ['https://a.example'], ['https://a.example/'], ['HTTPS://A.EXAMPLE'],
    ['a.example:443'], ['*.example:443'], ['*.a.example:*'], ['127.1:80'], ['1.2.3.4:80'], ['[::1]:443'], ['[::1::]:443'], ['a.example:65536'],
    ['a'.repeat(64)], ['A'.repeat(64)], ['B'.repeat(43)], ['B'.repeat(42) + 'A'], {}, { enabled: true }, { allow: [] }, { x: 1 }];
  const INHERITED = ['toString', 'constructor', '__proto__', 'hasOwnProperty', 'valueOf'];
  const mutants = [];
  const walk = (value, set) => {
    if (value === null || typeof value !== 'object') return;
    const keys = Object.keys(value);
    for (const k of keys) {
      const without = Array.isArray(value) ? value.filter((_, i) => String(i) !== k) : Object.fromEntries(Object.entries(value).filter(([kk]) => kk !== k));
      mutants.push(set(without));
      for (const o of ODD) mutants.push(set(Array.isArray(value) ? value.map((x, i) => (String(i) === k ? o : x)) : { ...value, [k]: o }));
      walk(value[k], (inner) => set(Array.isArray(value) ? value.map((x, i) => (String(i) === k ? inner : x)) : { ...value, [k]: inner }));
    }
    if (!Array.isArray(value)) {
      mutants.push(set({ ...value, unknownField: 1 }));
      // Names every object inherits (#389): unknown fields too. A computed key makes `__proto__` an own field, as JSON.parse does.
      for (const name of INHERITED) if (!Object.hasOwn(value, name)) mutants.push(set({ ...value, [name]: 1 }), set({ ...value, [name]: {} }));
    }
  };
  for (const v of vectors.valid) {
    mutants.push(v.document);
    walk(v.document, (d) => d);
    for (const field of ['ports', 'udp', 'addresses', 'caps', 'destinations', 'allowedKeys', 'registryProxy', 'allowedOrigins']) {
      for (const o of ODD) mutants.push({ ...v.document, [field]: o });
    }
  }
  let accepted = 0;
  for (const d of mutants) {
    // The rules are checked only on what passes the schema (as in the spec: the rules come after the schema).
    const schemaErrors = check(d, schema);
    const errors = schemaErrors.length ? schemaErrors : ruleErrors(d);
    const oracleOk = errors.length === 0;
    const r = parseRelayPolicy(d);
    assert.equal(r.ok, oracleOk, `${JSON.stringify(d)}: the oracle says ${oracleOk ? 'valid' : `invalid (${errors.join('; ')})`}, the code says ${r.ok ? 'valid' : r.error}`);
    if (!oracleOk) continue;
    accepted++;
    const p = r.policy;
    assert.deepEqual(JSON.parse(JSON.stringify({
      allowedOrigins: p.allowedOrigins, allowedKeys: p.allowedKeys, destinations: p.destinations, ports: p.ports, udp: p.udp,
      addresses: p.addresses, caps: p.caps, registryProxy: p.registryProxy, admitsNobody: p.admitsNobody,
    })), resolve(d), JSON.stringify(d));
  }
  assert.ok(mutants.length > 2000 && accepted > 100, `${mutants.length} documents, ${accepted} valid`);
  // The embeddable block, the same way.
  const blockSchema = schema.$defs.streamRules;
  for (const v of vectors.streamRules.valid) {
    const blocks = [];
    walk(v.rules, (d) => d);
    for (const field of ['ports', 'udp', 'addresses', 'caps', 'version', 'allowedOrigins']) for (const o of ODD) blocks.push({ ...v.rules, [field]: o });
    for (const d of blocks) {
      const oracleOk = check(d, blockSchema).length === 0 && ruleErrors(d, { block: true }).length === 0; // && short-circuits: rules only after the schema
      assert.equal(parseStreamRules(d).ok, oracleOk, JSON.stringify(d));
    }
  }
});
