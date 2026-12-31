#!/usr/bin/env node
// wsh-http-fetch (wsh #356): make the HTTP requests a wsh host asks for, from this computer, under the rules given here. See src/http-fetch-operator.mjs,
// spec/fetch-form.md and docs/reference/rpc.md#the-command-wsh-http-fetch.

import { parseArgs } from 'node:util';
import { createRequire } from 'node:module';
import { userInfo } from 'node:os';
import { WshClient, rpcProtocolFeature } from '../src/index.mjs';
import { HTTP_FETCH_PROTOCOL } from '../src/http-fetch.mjs';
import { createHttpFetchOperator } from '../src/http-fetch-operator.mjs';
import { loadIdentity, defaultIdentityPath } from '../src/mcp-stdio.mjs';

const { version } = createRequire(import.meta.url)('../package.json');

const HELP = `wsh-http-fetch ${version} -- make the HTTP requests that a wsh host (a page, for example) asks for, from this computer

Usage: wsh-http-fetch --allow RULE [options] [user@]<url>

  <url>                   ws://, wss:// or https:// URL of the wsh host (one that asks over the rpc channel "http-fetch")
      --allow RULE        what may be fetched: HOST:PORT, *.DOMAIN:PORT, an address or block, or * (spec/hostport.md, gateway-rule).
                          Without a port: every port. May be given more than once; at least one is required
      --method NAME       a method to allow; may be given more than once, and then only these (default: GET and HEAD)
      --allow-credentials send the authorization header the host gives (default: such a request is refused)
  -l, --user NAME         login name (default: the user@ part of the URL, else $WSH_USER, $USER, or the OS user)
  -i, --identity FILE     Ed25519 private key (default: ~/.wsh/keys/default.pem, the key \`wsh keygen\` makes)
      --sealed            seal the whole session end to end and refuse a host that cannot (a host behind a relay, a page)
      --host-key KEY      pin the host: a hex fingerprint, or an ssh-ed25519 line (default: not pinned, with a warning)
      --timeout MS        to log in (default: 15000)
      --quiet             do not print a line for each request on stderr
  -h, --help              this text
  -V, --version

It LENDS THIS COMPUTER'S PLACE ON THE NETWORK TO THE HOST, within the rules. An address that is not public (loopback, your own
network) is fetched from only if a rule is that very address, such as --allow 127.0.0.1:8080, and the host asks for it as an address.

Stop it: Ctrl-C, or SIGTERM. Every request is cut at once.
Exit status: 0 stopped, 1 the connection to the host was lost, 2 it could not start.
`;

const say = (line) => { process.stderr.write(`wsh-http-fetch: ${line}\n`); };
function usage(message) {
  say(`${message}\nTry \`wsh-http-fetch --help\`.`);
  process.exit(2);
}

let parsed;
try {
  parsed = parseArgs({
    allowPositionals: true,
    options: {
      allow: { type: 'string', multiple: true },
      method: { type: 'string', multiple: true },
      'allow-credentials': { type: 'boolean' },
      user: { type: 'string', short: 'l' },
      identity: { type: 'string', short: 'i' },
      sealed: { type: 'boolean' },
      'host-key': { type: 'string' },
      timeout: { type: 'string' },
      quiet: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean', short: 'V' },
    },
  });
} catch (e) { usage(e.message); }
const { values, positionals } = parsed;
if (values.help) { process.stdout.write(HELP); process.exit(0); }
if (values.version) { process.stdout.write(`${version}\n`); process.exit(0); }
if (positionals.length !== 1) usage('exactly one host URL is required');
if (!values.allow?.length) usage('at least one --allow RULE is required: nothing is fetched that no rule names');

let [url] = positionals;
let userFromUrl;
const named = /^([^/:@]+)@(.*)$/.exec(url);
if (named) [, userFromUrl, url] = named;
if (!/^(wss?|https?):\/\//.test(url)) usage(`${url}: expected a ws://, wss:// or https:// URL`);
const timeout = Number(values.timeout ?? 15_000);
if (!Number.isInteger(timeout) || timeout < 1) usage('--timeout must be a whole number of at least 1');
const username = values.user ?? userFromUrl ?? process.env.WSH_USER ?? process.env.USER ?? userInfo().username;

/** One line for each request: never a path, a header or a body. */
function record({ method, host, port, status, bytes, refused, ended }) {
  const what = host === undefined ? method ?? 'a request' : `${method} ${host.includes(':') ? `[${host}]` : host}:${port}`;
  say(`${what}: ${refused ? `refused (${refused})` : `${status ?? 'no response'}, ${bytes} bytes${ended ? `, ended early (${ended})` : ''}`}`);
}

let operator;
try {
  operator = createHttpFetchOperator({
    allow: values.allow, allowCredentials: values['allow-credentials'] === true, onEvent: values.quiet ? undefined : record,
    ...(values.method ? { methods: values.method.map((m) => m.toUpperCase()) } : {}),
  });
} catch (e) { usage(e.message.replace(/^createHttpFetchOperator: /, '')); }

const client = new WshClient();
let over = false;
/** End with `code`. Leaving closes the connections, and the host's requests with them. */
async function end(code, why) {
  if (over) return;
  over = true;
  say(why);
  await Promise.race([client.disconnect().catch(() => {}), new Promise((r) => setTimeout(r, 1_000))]);
  process.exit(code);
}
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, () => { void end(0, `stopped (${signal})`); });

try {
  const signer = await loadIdentity(values.identity ?? defaultIdentityPath());
  await client.connect(url, {
    username, signer, timeout, ...(values['host-key'] ? { expectHostKey: values['host-key'] } : {}), ...(values.sealed ? { sealSession: true } : {}),
  });
  client.onClose = () => { void end(1, 'the connection to the host was lost'); };
  if (client.hostKey?.status === 'unpinned') say(`the host key of ${url} is not pinned (${client.hostKey.fingerprint ?? 'none proven'}); pass --host-key to verify it`);
  if (!client.hasFeature(rpcProtocolFeature(HTTP_FETCH_PROTOCOL))) throw new Error('this host does not ask for HTTP requests (it offers no "http-fetch" channel)');
  const channel = await operator.serve(client);
  channel.onClose = () => { void end(1, 'the host closed the channel'); };
  if (channel.closed) await end(1, 'the host closed the channel');
  say(`ready: ${url} may fetch from ${values.allow.join(', ')}${values['allow-credentials'] ? ', with credentials' : ''}`);
} catch (e) {
  await end(2, e?.message ?? String(e));
}
