/**
 * Type-only fixture for `@johnhenry/wsh/wisp` (wsh #362, #363): the loopback Wisp relay and the core under it. Checked by
 * `npm run typecheck`, not run.
 */
import {
  createWispRelay, loadRelayPolicy, parseRelayPolicy, DEFAULT_CAPS, createRelayGuard, createWispServer, dataChannelTransport,
  framedStreamTransport, refuseAllPolicy, WISP_CLOSE, RelayRefusal, parseWispFrame, encodeWispInfo, encodeWispConnect,
  WISP_FRAME, WISP_STREAM, WISP_EXTENSION, type StreamReservation,
  type RelayCounters, type WispRelay, type WispTransport, type GuardCounters,
} from '@johnhenry/wsh/wisp';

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

  const parsed = parseRelayPolicy({ version: 1, allowedOrigins: ['https://app.example'], caps: { perHost: 2 } });
  if (parsed.ok) createWispRelay({ policy: parsed.policy });
  else void parsed.error.length;

  createWispRelay({ policy: { version: 1, allowedOrigins: ['https://app.example'], ports: [443, '8000-8100'], udp: false } });
  // @ts-expect-error -- version is required
  createWispRelay({ policy: { allowedOrigins: [], ports: [443] } });
  // @ts-expect-error -- public is the only address class
  createWispRelay({ policy: { version: 1, allowedOrigins: [], addresses: ['private'] } });
  // @ts-expect-error -- udp is a boolean
  createWispRelay({ policy: { version: 1, allowedOrigins: [], udp: 'on' } });

  // The core: a guard, a session, a transport.
  const guard = createRelayGuard(refuseAllPolicy('no file'), {
    dial: async ({ address, port }) => ({ address, port }),
    authorizeDestination: ({ host }) => (host.endsWith('.example') ? true : { reason: 'no-grant' }),
    clock: { now: () => Date.now() },
  });
  const g: GuardCounters = guard.counters();
  const server = createWispServer({ guard, bufferFrames: 32 });
  const t: WispTransport = dataChannelTransport({} as RTCDataChannel, { client: { kind: 'key', fingerprint: 'a'.repeat(64) } });
  const ended: { reason: string } = await server.serve(t, { version: 2 });
  framedStreamTransport(new TransformStream<Uint8Array, Uint8Array>(), { client: { kind: 'origin', origin: 'https://app.example' } });
  const blocked: 0x48 = WISP_CLOSE.hostBlocked;
  const r = guard.connect({ kind: 'origin', origin: 'https://app.example' });
  if (r.ok) {
    try { await r.connection.openStream({ type: 'tcp', host: 'example.com', port: 443 }); } catch (e) { if (e instanceof RelayRefusal) void e.closeCode; }
  }
  // An embedder's own rules, dialler and counts (browsermesh #490).
  const held: StreamReservation = { release() {}, account: (_d, n) => n < 10 || 'byte-budget', opened: (lease) => lease.end('revoked', WISP_CLOSE.hostBlocked) };
  createRelayGuard(refuseAllPolicy('no file'), {
    dialHost: async ({ host, port, signal, timeoutMs, context }) => { void [host, port, signal.aborted, timeoutMs, context]; return { socket: {}, address: '93.184.216.34' }; },
    authorizeDestination: async ({ context }) => context !== undefined || { reason: 'budget', closeCode: 0x49 },
    reserve: ({ client }) => (client.kind === 'key' ? held : { reason: 'cap-total' }),
  });
  // @ts-expect-error -- reserve answers at once
  createRelayGuard(refuseAllPolicy('no file'), { reserve: async () => held });
  createWispServer({ guard, requireUdpExtension: true });
  const frame = parseWispFrame(encodeWispConnect(1, WISP_STREAM.TCP, 443, 'example.com'));
  if (frame.type === WISP_FRAME.CONNECT) void frame.host.length;
  if (frame.type === WISP_FRAME.INFO) void frame.extensions[0]?.payload.byteLength;
  void encodeWispInfo({ extensions: [{ id: WISP_EXTENSION.UDP }] });
  if (r.ok) r.connection.end('revoked');
  void [g.streams.open, ended.reason, blocked];
}
void main;
