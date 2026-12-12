/**
 * Type-only fixture: `@johnhenry/wsh/relay-policy` resolves by its published subpath and types the validator and loader.
 */
import {
  parseRelayPolicy, parseStreamRules, combineStreamRules, refuseAllPolicy, portAllowed, originAllowed, keyAllowed,
  destinationAllowed, describeRelayPolicy, loadRelayPolicy, openRelayPolicy, DEFAULT_CAPS,
  type RelayPolicy, type StreamRules, type RelayCaps, type PortRange, type RelayPolicyDocument,
} from '@johnhenry/wsh/relay-policy';

const written: RelayPolicyDocument = { version: 1, allowedOrigins: ['https://app.example'], ports: [443, '8000-8100'], caps: { idleTimeout: 60 } };
void parseRelayPolicy(written);
// @ts-expect-error -- version is required
const noVersion: RelayPolicyDocument = { allowedOrigins: [] };
void noVersion;
// @ts-expect-error -- public is the only address class
const privateToo: RelayPolicyDocument = { version: 1, addresses: ['private'] };
void privateToo;

const r = parseRelayPolicy('{"version":1}');
if (r.ok) {
  const p: RelayPolicy = r.policy;
  const ports: readonly PortRange[] = p.ports;
  const caps: RelayCaps = p.caps;
  const dest: readonly string[] | null = p.destinations;
  const lines: string[] = describeRelayPolicy(p, { source: 'x.json' });
  const yes: boolean = portAllowed(p, 443) && originAllowed(p, 'https://a.example') && keyAllowed(p, 'k') && destinationAllowed(p, 'a.example', 443);
  void ports; void caps; void dest; void lines; void yes;
} else {
  const where: string = r.path;
  void where;
}
const s = parseStreamRules({ caps: { perClient: 8 } });
if (s.ok) {
  const both: StreamRules = combineStreamRules(s.rules, refuseAllPolicy('none'));
  void both;
}
const idle: number = DEFAULT_CAPS.idleTimeout;
void idle;

async function load() {
  const one = await loadRelayPolicy('policy.json');
  const p: RelayPolicy = one.policy;
  const live = await openRelayPolicy('policy.json');
  const again = await live.reload();
  const changed: boolean = again.changed;
  void p; void changed;
}
void load;
