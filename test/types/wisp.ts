/**
 * Type-only fixture for `@johnhenry/wsh/wisp` (wsh #362): the loopback Wisp relay. Checked by `npm run typecheck`, not run.
 */
import { createWispRelay, loadRelayPolicy, parseRelayPolicy, DEFAULT_CAPS, type RelayCounters, type WispRelay } from '@johnhenry/wsh/wisp';

async function main(): Promise<void> {
  const loaded = await loadRelayPolicy('/etc/wsh/wisp-policy.json');
  const relay: WispRelay = createWispRelay({
    policy: loaded.policy,
    policySource: loaded.source ?? undefined,
    port: 0,
    lookup: async () => [{ address: '93.184.216.34' }],
    onEvent: (e) => { if (e.type === 'refused') void e.reason; },
  });
  const { url } = await relay.listen();
  const counters: RelayCounters = relay.counters();
  const perHost: number = DEFAULT_CAPS.perHost;
  const lines: string[] = relay.describe();
  void [url, counters.refused.origin, counters.cut.idle, perHost, lines];
  await relay.kill();

  const parsed = parseRelayPolicy({ allowedOrigins: ['https://app.example'], caps: { perHost: 2 } });
  if (parsed.ok) createWispRelay({ policy: parsed.policy });
  else void parsed.error.length;

  createWispRelay({ policy: { allowedOrigins: ['https://app.example'], ports: [443], udp: false } });
  // @ts-expect-error -- allowedOrigins is required
  createWispRelay({ policy: { ports: [443] } });
  // @ts-expect-error -- public is the only address mode
  createWispRelay({ policy: { allowedOrigins: [], addresses: 'private' } });
  // @ts-expect-error -- udp is a boolean
  createWispRelay({ policy: { allowedOrigins: [], udp: 'on' } });
}
void main;
