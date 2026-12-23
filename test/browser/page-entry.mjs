// What the test page loads: the package's browser entry points, handed to the tests on `window.wsh`, plus a few small
// helpers (`window.h`) so a spec's `page.evaluate` bodies stay short. Nothing here is under test except the package.
import * as client from '../../src/index.mjs';
import * as memory from '../../src/memory-host.mjs';
import * as host from '../../src/host.mjs';
import * as reverse from '../../src/reverse-host.mjs';
import * as pageHost from '../../src/page-host.mjs';
import * as capabilities from '../../src/capabilities.mjs';
import * as identity from '../../src/identity.mjs';
import * as doubles from '../../src/testing-doubles.mjs';
import * as objects from '../../src/objects-core.mjs';
import { newRendezvousId, pipeUrl } from '../../src/pipe-relay.mjs';
import * as gatewayEntry from '../../src/gateway.mjs';
import { createVirtualNetwork, echoService } from '../helpers/virtual-network.mjs';

const wsh = { ...client, ...memory, ...host, ...reverse, ...pageHost, ...capabilities, ...identity, ...doubles, newRendezvousId, pipeUrl, gatewayEntry,createDuplexPeer: objects.createDuplexPeer, createObjectsServer: objects.createObjectsServer, createObjectsClient: objects.createObjectsClient };
window.wsh = wsh;

const dec = new TextDecoder();
const enc = new TextEncoder();
const keys = new Map();
const clients = new Map();
const sessions = new Map();
let counter = 0;

/** Record a session's output as text. */
function record(session) {
  const rec = { text: '', exit: undefined, closed: false, session };
  session.onData = (d) => { rec.text += dec.decode(d); };
  session.onExit = (c) => { rec.exit = c; };
  session.onClose = () => { rec.closed = true; };
  const id = `s${++counter}`;
  sessions.set(id, rec);
  return id;
}

window.h = {
  enc, dec,
  /** Make a key pair held by the page (non-extractable unless asked); returns its authorized_keys line. */
  async newKey(name = 'k', { extractable = false } = {}) {
    const kp = await wsh.generateKeyPair(extractable);
    keys.set(name, kp);
    return wsh.exportPublicKeySSH(kp.publicKey);
  },
  key: (name = 'k') => keys.get(name),
  /** Connect a client over the page's own WebSocket; returns its id. */
  async connect(url, { key = 'k', username = 'alice', ...options } = {}) {
    const transport = new wsh.WebSocketTransport();
    const c = new wsh.WshClient({ transportFactories: { ws: () => transport } });
    await c.connect(url, { username, keyPair: keys.get(key), transport: 'ws', ...options });
    const id = ++counter;
    clients.set(id, { client: c, transport });
    return id;
  },
  client: (id) => clients.get(id).client,
  /** The network goes away with no Close frame (what a resume is for). */
  drop: (id) => clients.get(id).transport.close(),
  async disconnect(id) { await clients.get(id).client.disconnect(); clients.delete(id); },
  /** Open a session and record its output; returns the recorder's id. */
  async open(id, options) {
    const session = await clients.get(id).client.openSession(options);
    return record(session);
  },
  recorder: (sid) => { const r = sessions.get(sid); return { text: r.text, exit: r.exit, closed: r.closed, seq: r.session.seq, sessionId: r.session.sessionId, dataMode: r.session.dataMode }; },
  session: (sid) => sessions.get(sid).session,
  resumeToken: (sid) => Array.from(sessions.get(sid).session.resumeToken),
  async resume(id, sessionId, token, lastSeq) {
    const { session } = await clients.get(id).client.resumeSession(sessionId, new Uint8Array(token), { lastSeq });
    const sid = `s${++counter}`;
    const rec = { text: '', exit: undefined, closed: false, session };
    session.onData = (d) => { rec.text += dec.decode(d); };
    session.onExit = (c) => { rec.exit = c; };
    session.onClose = () => { rec.closed = true; };
    sessions.set(sid, rec);
    return sid;
  },
};
// ── A host that lives in the page ───────────────────────────────────────────────────────────────────────────────────────
// Backends a page could really have: an exec function, a pty that echoes (no node-pty in a browser), an in-memory file
// system. Everything they are asked is recorded so a spec can check what reached them.
const hosts = new Map();

function memoryFs(initial) {
  const files = new Map(Object.entries(initial).map(([k, v]) => [k, enc.encode(v)]));
  const fail = (m) => Object.assign(new Error(m), { wsh: true });
  return {
    files,
    maxFileBytes: 1 << 20,
    async operate(op, path, { offset, length, newPath } = {}) {
      switch (op) {
        case 'list': return { entries: [...files].map(([name, d]) => ({ name: name.replace(/^\//, ''), size: d.byteLength, modified: 0, type: 'file' })), metadata: { path } };
        case 'stat': { const d = files.get(path); if (!d) throw fail('no such file'); return { metadata: { name: path, size: d.byteLength, modified: 0, type: 'file' } }; }
        case 'read': { const d = files.get(path); if (!d) throw fail('no such file'); return { metadata: { data: d.subarray(offset ?? 0, (offset ?? 0) + (length ?? d.byteLength)), size: d.byteLength } }; }
        case 'remove': files.delete(path); return { metadata: { removed: path } };
        case 'rename': files.set(newPath, files.get(path)); files.delete(path); return { metadata: { renamed: path, to: newPath } };
        default: throw fail(`${op} is not offered`);
      }
    },
    async readWhole(path) { const d = files.get(path); if (!d) throw fail('no such file'); return d; },
    async writeWhole(path, data) { files.set(path, data.slice()); },
    async writeAt(path, data) { files.set(path, data.slice()); },
  };
}

/**
 * Named endpoints a page can offer: `echo` sends back what it receives; `count` reads to the end and answers with the byte count.
 * `echoName` adds a second echo under a name the spec chose (a long random one, so that looking for it in recorded bytes cannot match by chance, #342).
 */
function pageEndpoints(record, echoName) {
  const echo = (name) => async (duplex) => { record.opened.push({ name, user: duplex.who.username }); await duplex.readable.pipeTo(duplex.writable); };
  return {
    echo: echo('echo'),
    ...(echoName ? { [echoName]: echo(echoName) } : {}),
    count: async (duplex) => {
      record.opened.push({ name: 'count', user: duplex.who.username });
      let n = 0;
      const reader = duplex.readable.getReader();
      for (;;) { const { done, value } = await reader.read(); if (done) break; n += value.byteLength; }
      const writer = duplex.writable.getWriter();
      await writer.write(enc.encode(String(n)));
      await writer.close();
    },
    private: { open: async (duplex) => { await duplex.writable.close(); }, authorize: (who) => who.username === 'root' },
  };
}

window.h.startHost = async ({ authorizedKeys, dataStreams, hostKey, sessions = false, initialFiles = {}, endpoints = false, requireChannelBinding, sealSession, shares = false } = {}) => {
  const log = [];
  const record = { opened: [], shares: new Map() };
  const ptyCalls = [];
  const fs = memoryFs(initialFiles);
  let hostKeyOption;
  let hostKeyPair = null;
  if (hostKey === 'pair' || hostKey === 'signer') {
    hostKeyPair = await wsh.generateKeyPair(false); // non-extractable: the page can sign with it but never read it
    hostKeyOption = hostKey === 'pair' ? hostKeyPair
      : { publicKey: await wsh.exportPublicKeyRaw(hostKeyPair.publicKey), sign: (d) => wsh.sign(hostKeyPair.privateKey, d) };
  }
  const host = wsh.createMemoryHost({
    // Each entry is an authorized_keys line or the raw key bytes a spec sends as an array of numbers.
    auth: { authorizedKeys: authorizedKeys.map((a) => (typeof a === 'string' ? a : new Uint8Array(a))) },
    exec: async (command, io) => {
      if (command === 'env') { await io.write(JSON.stringify(io.env)); return 0; }
      if (command === 'cat') {
        io.onInput((bytes) => { void io.write(bytes); });
        await new Promise((resolve) => io.onInputEnd(resolve));
        return 0;
      }
      await io.write(`ran:${command}\n`);
      return 3;
    },
    pty: {
      shell: 'page-shell',
      spawn: (file, args, o) => {
        ptyCalls.push({ spawn: [file, o.cols, o.rows] });
        let onData; let onExit;
        return {
          onData: (cb) => { onData = cb; }, onExit: (cb) => { onExit = cb; },
          write: (d) => { ptyCalls.push({ write: d instanceof Uint8Array, text: typeof d === 'string' ? d : dec.decode(d) }); onData(`pty-echo:${typeof d === 'string' ? d : dec.decode(d)}`); },
          resize: (c, r) => ptyCalls.push({ resize: [c, r] }),
          kill: () => onExit({ exitCode: 0 }),
        };
      },
    },
    fs,
    hostKey: hostKeyOption,
    requireChannelBinding,
    sealSession,
    sessions: sessions || undefined,
    endpoints: endpoints ? pageEndpoints(record, typeof endpoints === 'object' ? endpoints.echoName : undefined) : undefined,
    onShare: shares ? (name, shareFs) => { record.shares.set(name, shareFs); } : undefined,
    dataStreams,
    onLog: (l) => log.push(l),
  });
  const id = `h${++counter}`;
  hosts.set(id, { host, log, ptyCalls, fs, hostKeyPair, record });
  return id;
};
/** Serve a WebSocket this page opens to `url` (the byte pipe): `accept(new WebSocket(url))`, the socket still connecting. */
window.h.serve = async (id, url, options) => {
  const socket = new WebSocket(url);
  await hosts.get(id).host.accept(socket, options);
  return socket.readyState;
};
window.h.hostInfo = async (id) => {
  const { log, ptyCalls, fs, hostKeyPair, record } = hosts.get(id);
  return {
    log, ptyCalls, endpointsOpened: record.opened, files: Object.fromEntries([...fs.files].map(([k, v]) => [k, dec.decode(v)])),
    hostFingerprint: hostKeyPair ? await wsh.fingerprint(await wsh.exportPublicKeyRaw(hostKeyPair.publicKey)) : null,
    bufferType: typeof Buffer,
  };
};
window.h.stopHost = (id) => hosts.get(id).host.close();

// ── A host in the page whose gateway dials a network the page supplies (#299) ──────────────────────────────────────────
// The network is a virtual one (`test/helpers/virtual-network.mjs`): an echo service at 93.184.216.7:7, a name that resolves to it, a private address
// that is the network's own, and a UDP echo. What it was asked is recorded so a spec can say what wsh did NOT call.
window.h.startNetworkHost = async ({ authorizedKeys, gateway = {} }) => {
  const udpEcho = async ({ readable, writable }) => { try { await readable.pipeTo(writable); } catch { /* the caller went away */ } };
  const vnet = createVirtualNetwork({
    services: { '93.184.216.7:7': echoService, '10.0.0.5:7': echoService },
    names: { 'svc.test': ['93.184.216.7'], 'inner.test': ['10.0.0.5'] },
    udp: { '93.184.216.7:53': udpEcho },
  });
  const h = wsh.createMemoryHost({
    auth: { authorizedKeys: authorizedKeys.map((a) => (typeof a === 'string' ? a : new Uint8Array(a))) },
    gateway: { network: vnet.network, allow: ['svc.test', 'inner.test', '93.184.216.7'], ...gateway },
  });
  const id = `h${++counter}`;
  hosts.set(id, { host: h, vnet });
  return id;
};
window.h.networkCalls = (id) => {
  const { vnet } = hosts.get(id);
  return {
    connect: vnet.calls.connect.map((c) => [c.host, c.port]),
    resolve: vnet.calls.resolve.map((c) => c.name),
    udp: vnet.calls.udp.map((c) => [c.host, c.port]),
    signalsAborted: vnet.conns.map((r) => r.signalAborted),
  };
};
/** What the gateway entry point exports in the page (it bundled for the browser, so it ran here). */
/** `normalizeGateway` of the gateway entry with no network, in a page: refused up front, in words (there are no sockets to fall back to). */
window.h.gatewayNoNetwork = () => { try { wsh.gatewayEntry.normalizeGateway({ allow: ['*'] }); return 'no error'; } catch (e) { return e.message; } };
window.h.gatewayEntryInfo =() => ({ exports: Object.keys(wsh.gatewayEntry).sort(), policyDenied: wsh.gatewayEntry.GATEWAY_FAIL.POLICY_DENIED, bufferType: typeof Buffer });
/** The names of the shares the operator's CLI offered this in-page host (#159). */
window.h.shareNames = (id) => [...hosts.get(id).record.shares.keys()];
/** Run one operation of a share's `fs` and return something `page.evaluate` can carry back (bytes as text + length + a digest). */
window.h.share = async (id, name, op, ...args) => {
  const shareFs = hosts.get(id).record.shares.get(name);
  if (!shareFs) throw new Error(`no share ${name}`);
  const toBytes = (v) => (typeof v === 'string' ? enc.encode(v) : v);
  try {
    const out = await shareFs[op](...args.map((a, i) => (op === 'writeFile' && i === 1 ? toBytes(a) : a)));
    if (out instanceof Uint8Array) {
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', out));
      return { bytes: out.byteLength, text: out.byteLength < 4096 ? dec.decode(out) : undefined, sha256: [...digest].map((b) => b.toString(16).padStart(2, '0')).join('') };
    }
    return { value: JSON.parse(JSON.stringify(out ?? null)), requests: shareFs.stats.requests };
  } catch (e) {
    return { error: e.code ?? 'ERR', message: e.message };
  }
};

// ── A reverse host that lives in the page (`@johnhenry/wsh/reverse`) ────────────────────────────────────────────────────
const reverseHosts = new Map();
/**
 * Dial `url` (a relay) with the page's own WebSocket as a reverse host. `acceptFingerprints` are the operators `accept`
 * says yes to; every `accept` call and every command the host ran is recorded.
 */
window.h.startReverseHost = async ({ url, acceptFingerprints, requireOperatorProof = true, name = 'host', key = 'host' }) => {
  const keyPair = keys.get(key); // made by `newKey` (non-extractable)
  const accepted = [];
  const ran = [];
  const log = [];
  const host = wsh.createReverseHost({
    url, username: name, keyPair, reconnect: false, proofTimeoutMs: 1500, requireOperatorProof,
    exec: async (command, io) => { ran.push(command); await io.write(`ran:${command}\n`); return 0; },
    accept: (who) => { accepted.push({ ...who, publicKey: who.publicKey ? Array.from(who.publicKey) : null }); return acceptFingerprints.includes(who.fingerprint); },
    onLog: (l) => log.push(l),
  });
  const { fingerprint } = await host.start();
  const id = `r${++counter}`;
  reverseHosts.set(id, { host, accepted, ran, log });
  return { id, fingerprint, bufferType: typeof Buffer };
};
window.h.reverseInfo = (id) => { const { host, accepted, ran, log } = reverseHosts.get(id); return { accepted, ran, log, operators: host.operators }; };
window.h.stopReverseHost = (id) => reverseHosts.get(id).host.close();

// ── A page host (`@johnhenry/wsh/page`): the page's WebMCP tools as MCP ───────────────────────────────────────────────────
// What an application does: install the capture shim first, then register tools through `document.modelContext`, then start the host.
window.h.pageTools = async () => {
  wsh.captureWebMcp(window);
  window.__cart = [];
  window.__ran = [];
  const tool = (name, description, annotations, run) => document.modelContext.registerTool({
    name, description, annotations, inputSchema: { type: 'object', properties: { text: { type: 'string' } } },
    execute: async (input, { signal }) => { window.__ran.push({ name, input, aborted: signal.aborted }); return run(input); },
  });
  await tool('search', 'Search the catalogue', { readOnlyHint: true }, ({ text }) => ({ hits: [`found ${text}`] }));
  await tool('add_to_cart', 'Put an item in the cart', {}, ({ text }) => { window.__cart.push(text); return { cart: window.__cart.slice() }; });
  await tool('read_secret', 'Read something the page keeps to itself', { readOnlyHint: true }, () => ({ secret: 'not for the agent' }));
};
let pageHostHandle = null;
window.h.startPageHost = async ({ relay, connect, authorizedKeys, allow, approve, expose, loginTimeoutMs }) => {
  pageHostHandle = await wsh.createPageHost({
    window, ...(connect !== undefined ? { connect } : { relay }), ...(loginTimeoutMs !== undefined ? { loginTimeoutMs } : {}), name: 'shop-tab', authorizedKeys, onLog: (line) => { (window.__hostLog ??= []).push(line); }, onRefused: (r) => { (window.__hostLog ??= []).push(`refused: ${r.reason} ${r.detail ?? ''}`); },
    ...(allow ? { mcp: { allow, ...(approve ? { approve } : {}) } } : {}),
    ...(expose ? { expose } : {}),
  });
  return { fingerprint: pageHostHandle.fingerprint, origin: pageHostHandle.origin, operatorUrl: pageHostHandle.operatorUrl };
};
/** What the page host has logged (`onLog`, and `onRefused` as "refused: REASON ...") so far. */
window.h.hostLog = () => (window.__hostLog ?? []).slice();
/** An application object for object access to reach into, a title, and a cookie that must stay unreachable. */
window.h.pageApp = () => {
  document.title = 'Planted Shop Title';
  document.cookie = 'sid=planted-cookie-value; path=/';
  window.__calls = [];
  window.app = {
    cart: { items: [{ sku: 'A1', qty: 1 }], add(item) { window.__calls.push(item); this.items.push(item); return { count: this.items.length }; } },
    state: { user: 'alice', flags: { beta: true } },
    secret: 'planted-app-secret',
  };
  // An object that cannot be cloned (a class instance with state), for handles.
  class Account { constructor() { this.balance = 10; } deposit(n) { this.balance += n; return this.balance; } }
  window.app.account = new Account();
  // A call that keeps a callback: the page can call it later, as a real application would (a timer, an event).
  window.__watchers = [];
  window.app.watch = (fn) => { window.__watchers.push(fn); return 'watching'; };
  window.app.tick = (n) => { for (const fn of window.__watchers) fn({ n, at: 'page' }); return window.__watchers.length; };
  window.app.noCallbacks = (fn) => typeof fn;
  // A call whose callbacks may return a value (`(callback:returns)`): the page keeps the stub and asks it later, as a real application would (a confirmation, a vote).
  window.__askers = [];
  window.app.ask = (fn) => { window.__askers.push(fn); return 'asked'; };
};
window.h.pageHostInfo = () => ({ sessions: pageHostHandle.sessions.map((s) => s.fingerprint), closed: pageHostHandle.closed, closedReason: pageHostHandle.closedReason, cart: window.__cart, ran: window.__ran.map((r) => r.name) });
window.h.stopPageHost = () => pageHostHandle?.close();

window.wshReady = true;
