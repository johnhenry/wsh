#!/usr/bin/env node
// wsh-wisp (wsh #362): a Wisp relay on this computer's loopback, for web pages you name. Built on the Wisp core (#363) and
// the relay policy format (#364). See src/wisp.mjs, spec/wisp-relay.md and docs/reference/relay.md#a-wisp-relay-on-your-own-computer-wsh-wisp-362.

import { parseArgs } from 'node:util';
import { createRequire } from 'node:module';
import { createWispRelay, loadRelayPolicy } from '../src/wisp.mjs';

const { version } = createRequire(import.meta.url)('../package.json');

const HELP = `wsh-wisp ${version} -- a Wisp relay on this computer's loopback, for the web pages a policy names

Usage: wsh-wisp --policy FILE [options]

  --policy FILE     the relay policy (JSON, spec/relay-policy.md: version 1, allowedOrigins, ports, udp, addresses,
                    destinations, caps). Required: without it, or if it is missing or invalid, the relay refuses
                    everything and does not start
  --host ADDR       a loopback address to listen on (default 127.0.0.1; ::1 and localhost also work; nothing else)
  --port N          the port (default 0: one the system picks, printed on start)
  --path P          the WebSocket path (default /wisp/)
  --quiet           do not print each refusal and cut on stderr
  -h, --help        this text
  -V, --version

It is an OPEN RELAY FOR THE ALLOWED ORIGINS: any page from those origins, in any browser on this computer,
can open TCP connections through it to the public addresses and ports the policy allows, as you.

Stop it (the kill switch): Ctrl-C, or SIGTERM / SIGHUP. Every connection is cut at once.
SIGUSR2 prints the counters (open connections and streams, bytes, refusals by reason) on stderr.
Exit status: 0 stopped, 2 could not start (no policy, an invalid one, a bad option, the port in use).
`;

function usage(message) {
  process.stderr.write(`wsh-wisp: ${message}\nTry \`wsh-wisp --help\`.\n`);
  process.exit(2);
}

let values;
try {
  ({ values } = parseArgs({
    allowPositionals: false,
    options: {
      policy: { type: 'string' },
      host: { type: 'string' },
      port: { type: 'string' },
      path: { type: 'string' },
      quiet: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean', short: 'V' },
    },
  }));
} catch (e) { usage(e.message); }
if (values.help) { process.stdout.write(HELP); process.exit(0); }
if (values.version) { process.stdout.write(`${version}\n`); process.exit(0); }

let port = 0;
if (values.port !== undefined) {
  port = Number(values.port);
  if (!/^\d+$/.test(values.port) || port > 65535) usage('--port must be a whole number from 0 to 65535');
}

const loaded = await loadRelayPolicy(values.policy);
if (!loaded.ok) {
  process.stderr.write(`wsh-wisp: refusing everything, so not starting: ${loaded.error}\n`);
  process.exit(2);
}

/** What a page wrote, for a line of the log: every control character escaped, and no longer than a host name can be. */
function shown(text) {
  const MOST = 253;
  const t = String(text);
  const safe = t.slice(0, MOST).replace(/[\p{C}\p{Zl}\p{Zp}\\]/gu, (c) => (c === '\\' ? '\\\\' : `\\u{${c.codePointAt(0).toString(16)}}`));
  return t.length > MOST ? `${safe}... (${Buffer.byteLength(t)} bytes)` : safe;
}

let relay;
try {
  relay = createWispRelay({
    policy: loaded.policy,
    policySource: loaded.source,
    host: values.host ?? '127.0.0.1',
    port,
    path: values.path ?? '/wisp/',
    wispLogLevel: 'none',
    onEvent: values.quiet ? undefined : (e) => {
      if (e.type === 'refused' || e.type === 'cut') {
        const where = e.host !== undefined ? ` ${shown(e.stream ?? 'tcp')} ${shown(e.host)}:${shown(e.port)}` : '';
        process.stderr.write(`wsh-wisp: ${e.type} (${e.reason})${e.origin ? ` from ${shown(e.origin)}` : ''}${where}${e.why ? `: ${shown(e.why)}` : ''}\n`);
      }
    },
  });
} catch (e) { usage(e.message); }

try {
  await relay.listen();
} catch (e) {
  process.stderr.write(`wsh-wisp: could not start: ${e.message}\n`);
  process.exit(2);
}

const allowed = loaded.policy.allowedOrigins.length ? `the origins ${loaded.policy.allowedOrigins.join(', ')}` : 'no origin at all';
process.stdout.write([
  `wsh-wisp ${version}: an OPEN Wisp relay for ${allowed}, within this policy:`,
  ...relay.describe().map((l) => `  ${l}`),
  '  stop: Ctrl-C or SIGTERM (the kill switch); SIGUSR2 prints the counters',
  '',
].join('\n'));

const printCounters = () => process.stderr.write(`wsh-wisp: counters ${JSON.stringify(relay.counters())}\n`);
let stopping = false;
const stop = async (signal) => {
  if (stopping) process.exit(0); // a second signal does not wait
  stopping = true;
  await relay.kill(signal);
  process.stderr.write(`wsh-wisp: stopped (${signal}); every connection was cut\n`);
  printCounters();
  process.exit(0);
};
for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(s, () => { stop(s); });
if (process.platform !== 'win32') process.on('SIGUSR2', printCounters);
