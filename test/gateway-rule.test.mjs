// test/gateway-rule.test.mjs -- the `gateway-rule` class of spec/hostport.md read in JavaScript (#356), against the vectors the Rust reader runs.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseGatewayRule, gatewayRulesAllow } from '../src/gateway-rule.mjs';

const vectors = JSON.parse(readFileSync(new URL('../spec/hostport.vectors.json', import.meta.url), 'utf8'));
const rules = (...texts) => texts.map((t) => { const r = parseGatewayRule(t); assert.ok(r.ok, `${t}: ${r.reason}`); return r.rule; });

describe('the gateway-rule vectors', () => {
  it('accepts and refuses the same texts', () => {
    for (const { pattern, accepted } of vectors.patterns) assert.equal(parseGatewayRule(pattern).ok, accepted['gateway-rule'], pattern);
  });
  it('matches the same destinations', () => {
    let n = 0;
    for (const { pattern, host, port, matches } of vectors.matches) {
      if (!('gateway-rule' in matches)) continue;
      n++;
      assert.equal(gatewayRulesAllow(rules(pattern), host, port) !== null, matches['gateway-rule'], `${pattern} ${host} ${port}`);
    }
    assert.ok(n > 30, String(n));
  });
});

describe('a block and a name', () => {
  it('the name may be looked up, and only an address in the block may be dialled', () => {
    const allow = gatewayRulesAllow(rules('93.184.216.0/24:443', '2606:2800::/32'), 'a.example', 443);
    assert.equal(allow('93.184.216.34'), true);
    assert.equal(allow('93.184.217.34'), false);
    assert.equal(allow('2606:2800::1'), true);
    assert.equal(allow('::ffff:93.184.216.34'), true);
    assert.equal(gatewayRulesAllow(rules('::/0'), 'a.example', 443)('::ffff:93.184.216.34'), false);
    assert.equal(gatewayRulesAllow(rules('::/0'), '64:ff9b::a00:1', 443), null);
    assert.equal(gatewayRulesAllow(rules('93.184.216.0/24:443'), 'a.example', 80), null);
  });
  it('a rule for the name itself is not narrowed by a block beside it', () => {
    assert.equal(gatewayRulesAllow(rules('93.184.216.0/24', 'a.example'), 'a.example', 443)('8.8.8.8'), true);
  });
  it('an address outside every block is refused before it is asked for; nothing is named by no rules, or by a star with a port', () => {
    assert.equal(gatewayRulesAllow(rules('93.184.216.0/24'), '8.8.8.8', 443), null);
    assert.equal(gatewayRulesAllow([], 'a.example', 443), null);
    assert.equal(gatewayRulesAllow(rules('*:443'), '*', 443), null);
  });
  it('what is no rule is refused with a reason', () => {
    for (const t of [undefined, 5, '  ', '[]:80', '[::1', '[::1]80', '[::1 ]/128', '1.2.3.4/', '/8', '1.2.3.4/8/8', '[::1/128', '+80:+80', 'a:+80']) assert.equal(parseGatewayRule(t).ok, false, String(t));
  });
  it('an IPv4-mapped block with a prefix below /96 says what was meant', () => {
    for (const t of ['::ffff:10.0.0.0/8', '[::ffff:a00:0]/8', '::ffff:10.0.0.0/8:443']) assert.match(parseGatewayRule(t).reason ?? '', /IPv4-mapped.*below \/96.*"10\.0\.0\.0\/8" or "::ffff:10\.0\.0\.0\/104"/, t);
    assert.match(parseGatewayRule('::ffff:0:0/64').reason ?? '', /IPv4-mapped.*below \/96/);
  });
  it('white space is taken off as Rust does, and nowhere but around the rule', () => {
    for (const space of [' ', '\t', '\u0085', '\u00a0', '\u2028', '\u3000']) assert.equal(rules(`${space}a.example:443${space}`)[0].host, 'a.example', JSON.stringify(space));
    for (const t of ['\ufeffa.example', 'a.example\ufeff', '\ufeff93.184.216.34', '93.184.216.34 :80', '[ ::1]', '[::1\u0085]:80', 'a:b:c', '*:443', 'b\u00fccher.example']) assert.equal(rules(t)[0].host, null, JSON.stringify(t));
    for (const t of ['93.184.216.34 /32', '\ufeff93.184.216.34/32', '[ ::1]/128', '[::1\ufeff]/128', '93.184.216.0/ 24']) assert.equal(parseGatewayRule(t).ok, false, JSON.stringify(t));
  });
});
