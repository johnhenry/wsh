// test/exec-pipes-host.test.mjs -- the end of stdin on an npm host without data streams (#446): it states `exec-pipes`, and
// grants `Open.stdio: 'pipes'`. An empty SessionData then ends the command's stdin, and stderr has a channel of its own.
import { describe, it, before, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { createWshServer, createReverseHost } from '@johnhenry/wsh/server';
import { createMemoryHost, createSocketPair } from '@johnhenry/wsh/memory';
import { hostFeatures } from '@johnhenry/wsh/host';
import {
  WshClient, WebSocketTransport, generateKeyPair, exportPublicKeySSH, exportPublicKeyRaw, fingerprint, sessionData,
} from '@johnhenry/wsh';

const dec = new TextDecoder();
const text = (parts) => dec.decode(Buffer.concat(parts));

/** Everything a session brings until it is over. */
function collect(session) {
  const out = []; const err = []; let code = null;
  session.onData = (d) => out.push(d);
  session.onStderr = (d) => err.push(d);
  session.onExit = (c) => { code = c; };
  return new Promise((resolve) => { session.onClose = () => resolve({ out: text(out), err: text(err), code }); });
}

describe('exec on plain pipes without data streams (#446)', { skip: process.platform === 'win32' && 'needs a POSIX shell' }, () => {
  let keyPair; let raw; let authorizedKeys;
  const closers = [];
  before(async () => {
    keyPair = await generateKeyPair(true);
    raw = await exportPublicKeyRaw(keyPair.publicKey);
    authorizedKeys = await exportPublicKeySSH(keyPair.publicKey);
  });
  afterEach(async () => { for (const close of closers.splice(0).reverse()) await close(); });

  async function connect(options = {}, accept = { dataStreams: false }) {
    const server = createWshServer({ auth: { authorizedKeys }, exec: true, ...options });
    closers.push(() => server.close());
    const client = new WshClient({
      transportFactories: {
        ws: () => new WebSocketTransport({ WebSocket: class { constructor() { const [c, s] = createSocketPair(); void server.accept(s, accept); return c; } } }),
      },
    });
    await client.connect('ws://unused/', { username: 'alice', keyPair, transport: 'ws' });
    closers.push(() => client.disconnect().catch(() => {}));
    return client;
  }

  it('the feature is stated where exec is on and there are no data streams', () => {
    const execRunner = async () => 0;
    const stated = (cfg, o) => hostFeatures(cfg, o).includes('exec-pipes');
    assert.equal(stated({ execRunner }, { dataStreams: false }), true);
    assert.equal(stated({ targets: new Map([['box', { execRunner }]]) }, { dataStreams: false }), true);
    assert.equal(stated({}, { dataStreams: false }), false, 'no exec');
    assert.equal(stated({ execRunner }), false, 'a data stream has an end of its own');
  });

  for (const [what, options] of [['', {}], [' (a hosted session)', { sessions: true }]]) {
    it(`a command reads its input to the end, and stderr is apart${what}`, async () => {
      const client = await connect(options);
      assert.ok(client.hasFeature('exec-pipes'));
      const session = await client.openSession({ type: 'exec', command: 'wc -c | tr -d " "; echo problem >&2; exit 3', stdio: 'pipes' });
      const over = collect(session);
      await session.write('123');
      await session.write('45');
      await session.closeStdin();
      assert.deepEqual(await over, { out: '5\n', err: 'problem\n', code: 3 });
    });

    it(`4 MiB go in and come out, on both channels${what}`, async () => {
      const client = await connect(options);
      // Not `tee /dev/stderr`: Linux does not open a socket by its name, which Node's pipes are.
      const twice = 'process.stdin.on("data", (d) => { process.stdout.write(d); process.stderr.write(d); })';
      const session = await client.openSession({ type: 'exec', command: `"${process.execPath}" -e '${twice}'`, stdio: 'pipes' });
      let out = 0; let err = 0;
      session.onData = (d) => { out += d.byteLength; };
      session.onStderr = (d) => { err += d.byteLength; };
      const over = new Promise((resolve) => { session.onClose = resolve; });
      const piece = new Uint8Array(64 * 1024).fill(97);
      for (let i = 0; i < 64; i++) await session.write(piece);
      await session.closeStdin();
      await over;
      assert.deepEqual([out, err], [4 * 1024 * 1024, 4 * 1024 * 1024]);
    });
  }

  it('without the request it is as before: an empty message ends nothing, and stderr is among the output', async () => {
    const client = await connect();
    const session = await client.openSession({ type: 'exec', command: 'read a; echo "$a" >&2' });
    assert.equal(session.stderrChannelId, undefined);
    assert.equal(session.capabilities.includes('stdin-eof'), false);
    const over = collect(session);
    await client.sendControl(sessionData({ channelId: session.channelId, data: new Uint8Array(0) }));
    await session.write('still open\n');
    assert.deepEqual(await over, { out: 'still open\n', err: '', code: 0 });
    await assert.rejects(session.closeStdin().then(() => { if (session.state === 'closed') throw new Error('exec-pipes (closed)'); }), /exec-pipes/);
  });

  it('a runner is told of the end once, after all input, and gets no input after it', async () => {
    const seen = [];
    const host = createMemoryHost({
      auth: { authorizedKeys: [raw] }, dataStreams: false,
      exec: (command, io) => new Promise((resolve) => {
        io.onInput((d) => { seen.push(dec.decode(d)); });
        io.onInputEnd(() => { seen.push('end'); setTimeout(async () => { await io.writeErr('e'); await io.write('o'); resolve(0); }, 50); });
      }),
    });
    const client = await host.connect({ username: 'alice', keyPair });
    closers.push(() => client.disconnect().catch(() => {}));
    const session = await client.openSession({ type: 'exec', command: 'x', stdio: 'pipes' });
    const over = collect(session);
    await session.write('a');
    await session.closeStdin();
    for (const data of ['', 'late']) await client.sendControl(sessionData({ channelId: session.channelId, data: new TextEncoder().encode(data) }));
    assert.deepEqual(await over, { out: 'o', err: 'e', code: 0 });
    assert.deepEqual(seen, ['a', 'end']);
  });

  it('works over a relay bridge to a reverse host', async () => {
    const hostKeys = await generateKeyPair(true);
    const hostFp = await fingerprint(await exportPublicKeyRaw(hostKeys.publicKey));
    const relay = createWshServer({
      auth: { authorizedKeys: `${authorizedKeys}\n${await exportPublicKeySSH(hostKeys.publicKey)}` },
      relay: { canRegister: (w) => w.username === 'host', canConnect: () => true },
    });
    const { port } = await relay.listen();
    closers.push(() => relay.close());
    const host = createReverseHost({ url: `ws://127.0.0.1:${port}`, username: 'host', keyPair: hostKeys, exec: true, accept: () => true, reconnect: false });
    await host.start();
    closers.push(() => host.close());
    for (let i = 0; i < 300 && !relay.peerFingerprints().includes(hostFp); i++) await new Promise((r) => setTimeout(r, 10));
    const client = new WshClient();
    await client.connect(`ws://127.0.0.1:${port}`, { username: 'alice', keyPair });
    closers.push(() => client.disconnect().catch(() => {}));
    assert.equal(client.hasFeature('exec-pipes'), false, 'the relay runs nothing itself');
    await client.reverseConnect(hostFp);
    assert.equal(client.hasFeature('exec-pipes'), true);
    const session = await client.openSession({ type: 'exec', command: 'sort; echo done >&2', stdio: 'pipes' });
    const over = collect(session);
    await session.write('b\na\n');
    await session.closeStdin();
    assert.deepEqual(await over, { out: 'a\nb\n', err: 'done\n', code: 0 });
  });
});
