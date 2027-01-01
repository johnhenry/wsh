// test/server-unknown-options.test.mjs -- `createWshServer` names the options it does not know, and the list of those it knows is complete.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { createWshServer } from '@johnhenry/wsh/server';
import { KNOWN_OPTIONS } from '../src/server/known-options.mjs';

const source = (file) => readFileSync(new URL(`../src/${file}`, import.meta.url), 'utf8');

/** The warnings of `createWshServer(options)`. */
async function warningsOf(options) {
  const seen = [];
  const listen = (w) => { if (w.code === 'WSH_UNKNOWN_OPTION') seen.push(w.message); };
  process.on('warning', listen);
  try {
    createWshServer(options);
    await new Promise((resolve) => setImmediate(resolve));
  } finally {
    process.off('warning', listen);
  }
  return seen;
}

const fn = () => {};
const PAIR = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
const network = { connectTcp: fn };

describe('createWshServer and an option it does not know', () => {
  it('warns once per call, with every name and the known one that is near', async () => {
    const [message, ...more] = await warningsOf({ auht: {}, hostkey: true, auth: { autorize: fn, rateLimit: { windowMS: 1 } }, somethingElse: 1, onlog: fn });
    assert.deepEqual(more, []);
    assert.equal(message, 'createWshServer: unknown options, ignored: "auht" (did you mean "auth"?), "hostkey" (did you mean "hostKey"?), '
      + '"auth.autorize" (did you mean "auth.authorize"?), "auth.rateLimit.windowMS" (did you mean "auth.rateLimit.windowMs"?), "somethingElse", "onlog" (did you mean "onLog"?)');
    assert.equal((await warningsOf({ foo: 1 })).length, 1);
    assert.equal((await warningsOf({ foo: 1 })).length, 1, 'the next call says it again');
  });

  it('looks into every option whose names are fixed', async () => {
    for (const [options, name] of [
      [{ exec: { xx: 1 } }, 'exec.xx'],
      [{ pty: { spawn: fn, xx: 1 } }, 'pty.xx'],
      [{ fs: { root: '/tmp', xx: 1 } }, 'fs.xx'],
      [{ hostKey: { file: '/tmp/x', xx: 1 } }, 'hostKey.xx'],
      [{ mcp: { xx: 1 } }, 'mcp.xx'],
      [{ fs: { root: '/tmp' }, rpc: { 'wsh-fs': { root: '/tmp', xx: 1 } } }, 'rpc.wsh-fs.xx'],
      [{ sessions: { xx: 1 } }, 'sessions.xx'],
      [{ relay: { xx: 1 } }, 'relay.xx'],
      [{ gateway: { xx: 1 } }, 'gateway.xx'],
      [{ gateway: { socks: { host: 'h', port: 1, xx: 1 } } }, 'gateway.socks.xx'],
      [{ gateway: { unix: { xx: 1 } } }, 'gateway.unix.xx'],
      [{ gateway: { reverse: { xx: 1 } } }, 'gateway.reverse.xx'],
      [{ gateway: { udp: { xx: 1 } } }, 'gateway.udp.xx'],
      [{ gateway: { endpoints: { e: { open: fn, xx: 1 } } } }, 'gateway.endpoints.e.xx'],
      [{ webTransport: { xx: 1 } }, 'webTransport.xx'],
      [{ webTransport: { selfSigned: { xx: 1 } } }, 'webTransport.selfSigned.xx'],
      [{ targets: { t: { exec: { xx: 1 } } } }, 'targets.t.exec.xx'],
      [{ targets: { t: { endpoints: { e: { open: fn, xx: 1 } } } } }, 'targets.t.endpoints.e.xx'],
    ]) assert.deepEqual(await warningsOf(options), [`createWshServer: unknown option, ignored: "${name}"`]);
  });

  it('shows no value, and no character that a terminal acts on', async () => {
    const [message] = await warningsOf({ sessionsecret: 'hunter2', '\u001b[2Jx\u009b\u202e\n': 'hunter2', auth: { passwrd: 'hunter2' }, ['n'.repeat(500)]: 1 });
    assert.doesNotMatch(message, /hunter2/);
    assert.match(message, /^[\x20-\x7e]*$/);
    assert.match(message, /"\\u001b\[2Jx\\u009b\\u202e\\n"/);
    assert.ok(message.length < 500, message);
  });

  it('reads nothing of an option it does not know', async () => {
    const options = { get foo() { throw new Error('read'); } };
    // Taking the known ones out of it does not read `foo` either.
    assert.equal((await warningsOf(options)).length, 1);
  });

  it('says nothing about what is accepted today', async () => {
    class Files { root = undefined; cache = new Map(); operate() {} readWhole() {} writeWhole() {} writeAt() {} }
    class Endpoint { count = 0; open() {} }
    for (const options of [
      undefined,
      {},
      { auth: fn, exec: fn, pty: undefined, hostKey: true, sessions: true, gateway: undefined, relay: undefined },
      { auth: { authorizedKeys: [], authorize: undefined, password: fn, rateLimit: { now: Date.now, key: fn } } },
      { exec: true, sessions: false, webTransport: false, hostKey: false, rpc: null, targets: null, mcp: null, fs: null },
      { hostKey: PAIR },
      { hostKey: { publicKey: PAIR.publicKey, privateKey: PAIR.privateKey } },
      { tls: { cert: '', key: '', minVersion: 'TLSv1.3', ALPNProtocols: [] } },
      { rpc: { 'wsh-host': true, 'wsh-fs': { root: '/tmp', readOnly: true }, 'my-own': fn }, extensions: { anything: fn } },
      { fs: new Files() },
      { fs: { operate: fn, readWhole: fn, writeWhole: fn, writeAt: fn, maxFileBytes: 1, mine: 1 } },
      // `node-pty` itself, as `require` and as `import * as` give it
      { pty: { spawn: fn, fork: fn, createTerminal: fn, open: fn, native: {} } },
      { pty: await import('node:child_process') },
      { exec: { env: { ANYTHING: '1' }, run: fn } },
      { mcp: { tools: { mine: { description: '', inputSchema: {}, call: fn, title: 'x' } } } },
      { gateway: { allow: [], log: fn, endpoints: { any: fn, other: new Endpoint() } } },
      { gateway: { allow: [], network, dns: true } },
      { targets: { mine: { description: 'x', exec: true }, other: { exec: { run: fn } } }, requireTarget: false },
    ]) assert.deepEqual(await warningsOf(options), []);
  });
});

/** `{ name: text of its type }` of the members in `text`, which is what stands between the braces of an interface or an object type. */
function members(text) {
  const found = {};
  let depth = 0; let start = 0;
  const take = (end) => {
    const m = /^\s*(?:readonly\s+)?(\w+|'[^']+')(\??\s*)(?=[:(])/.exec(text.slice(start, end));
    if (m) found[m[1].replaceAll("'", '')] = text.slice(start + m[0].length, end);
    start = end + 1;
  };
  for (let i = 0; i < text.length; i++) {
    if ('{([<'.includes(text[i])) depth++;
    else if ('})]>'.includes(text[i]) && text.slice(i - 1, i + 1) !== '=>') depth--;
    else if (depth === 0 && (text[i] === ';' || text[i] === ',')) take(i);
  }
  take(text.length);
  return found;
}
/** What is between the `{` at or after `from` and its `}`. */
function braces(text, from = 0) {
  const open = text.indexOf('{', from);
  if (open < 0) return null;
  for (let i = open, depth = 0; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}' && --depth === 0) return text.slice(open + 1, i);
  }
  return null;
}
const withoutComments = (text) => text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');

const types = withoutComments(source('server/index.d.ts'));
const hostTypes = withoutComments(source('host.d.ts'));
function typed(name, text = types) {
  const at = text.search(new RegExp(`export interface ${name}\\b`));
  assert.ok(at >= 0, `no interface ${name}`);
  return members(braces(text, at));
}

describe('the list of options that createWshServer knows', () => {
  const options = typed('WshServerOptions');
  const gateway = typed('WshServerGatewayOptions');
  const k = KNOWN_OPTIONS.keys;
  const inline = (type) => members(braces(type));

  for (const [name, known, declared, untyped = []] of [
    ['', k, options],
    ['auth', k.auth.keys, typed('WshServerAuthOptions')],
    ['auth.rateLimit', k.auth.keys.rateLimit.keys, inline(typed('WshServerAuthOptions').rateLimit), ['now']],
    ['exec', k.exec.keys, typed('WshServerExecOptions')],
    ['pty', k.pty.keys, typed('WshServerPtyOptions'), ['fork', 'createTerminal', 'open', 'native', 'default']],
    ['fs', k.fs.keys, typed('WshServerFsOptions')],
    ['hostKey', k.hostKey.keys, inline(options.hostKey)],
    ['mcp', k.mcp.keys, typed('WshServerMcpOptions')],
    ['sessions', k.sessions.keys, typed('WshServerSessionsOptions')],
    ['relay', k.relay.keys, typed('WshServerRelayOptions')],
    ['gateway', k.gateway.keys, gateway, ['log']],
    ['gateway.socks', k.gateway.keys.socks.keys, inline(gateway.socks)],
    ['gateway.unix', k.gateway.keys.unix.keys, inline(gateway.unix)],
    ['gateway.reverse', k.gateway.keys.reverse.keys, inline(gateway.reverse)],
    ['gateway.udp', k.gateway.keys.udp.keys, inline(gateway.udp)],
    ['gateway.endpoints.*', k.gateway.keys.endpoints.each.keys, inline(gateway.endpoints)],
    ['webTransport', k.webTransport.keys, typed('WshServerWebTransportOptions')],
    ['webTransport.selfSigned', k.webTransport.keys.selfSigned.keys, inline(typed('WshServerWebTransportOptions').selfSigned), ['now']],
    ['targets.*', k.targets.each.keys, typed('WshTargetOptions', hostTypes)],
    ['targets.*.endpoints.*', k.targets.each.keys.endpoints.each.keys, inline(typed('WshTargetOptions', hostTypes).endpoints.replace(/^.*?(?=\{ open)/s, ''))],
  ]) {
    it(`has what index.d.ts has: ${name || 'the options themselves'}`, () => {
      assert.ok(Object.keys(declared).length > 0);
      assert.deepEqual(Object.keys(known).sort(), [...Object.keys(declared), ...untyped].sort());
    });
  }

  it('has what the code takes out of the options, and what the JSDoc describes', () => {
    const code = source('server/index.mjs');
    const at = code.indexOf('export function createWshServer(options = {})');
    assert.ok(at > 0);
    const taken = braces(code.slice(at), 'export function createWshServer(options = {}) {'.length).replace(/=[^,]*?\(\) => \{\}/g, '').split(',').map((s) => s.split('=')[0].trim()).filter(Boolean);
    assert.deepEqual(taken.sort(), Object.keys(k).sort());

    const doc = code.slice(code.lastIndexOf('/**', at), at).replace(/^ \* ?/gm, '');
    const described = [...doc.matchAll(/@param \{(.*)\} \[options\.([\w.]+)/g)];
    assert.ok(described.length > 20, `${described.length} described`);
    for (const [, type, name] of described) {
      let known = KNOWN_OPTIONS;
      for (const part of name.split('.')) {
        assert.ok(Object.hasOwn(known.keys, part), `options.${name}`);
        known = known.keys[part];
      }
      const inner = known && type.startsWith('Record<') ? null : known && braces(type);
      if (inner) for (const key of Object.keys(members(inner))) assert.ok(Object.hasOwn(known.keys, key), `options.${name}.${key}`);
    }
  });
});
