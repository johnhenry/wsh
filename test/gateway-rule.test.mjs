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
    assert.equal(allow('::ffff:93.184.216.34'), false);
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
    for (const t of [undefined, 5, '  ', '[example.com]:80', '[1.2.3.4]:80', 'a:b:c', '1.2.3.4/', '/8', '1.2.3.4/8/8', '[::1/128', '+80:+80', 'a:+80']) assert.equal(parseGatewayRule(t).ok, false, String(t));
  });
});
