// test/rust/wsh-cli-exec-npm-host.test.mjs -- #405: the built Rust `wsh` running one command on a LISTENING npm host over ws:// and over
// WebTransport, which offers data streams (the default). The output arrives, and so does the exit code, which the host sends after the
// output's end; local stdin reaches the command, and so does its end. #446: the same on one without data streams, where the end of stdin is
// a message, and what `wsh` says to an older host that has none.
//
// Prerequisite: `cargo build --release -p wsh-cli` (or WSH_BIN). The WebTransport cases need the optional native packages
// (@fails-components/webtransport); where they do not run, those cases are skipped, with the reason.
import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomBytes } from 'node:crypto';
import { WebSocketServer } from 'ws';
import { createWshServer } from '@johnhenry/wsh/server';
import { QMuxConnection } from '../../src/qmux-connection.mjs';
import { FrameDecoder, frameEncode } from '../../src/cbor.mjs';
import { MSG, serverHello, challenge, authOk, openOk, exit as exitMsg, close as closeMsg, sessionData } from '../../src/messages.gen.mjs';
import { generateSelfSignedCertificate } from '../../src/server/self-signed.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');

describe('the Rust wsh runs a command on a listening npm host (#405)', () => {
  let home; let env; let server; let port;
  const logs = [];
  before(async () => {
    assert.ok(existsSync(WSH_BIN), `expected the built wsh binary at ${WSH_BIN} (cargo build --release -p wsh-cli, or set WSH_BIN)`);
    home = mkdtempSync(path.join(tmpdir(), 'wsh-cli-npm-host-'));
    env = { PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), USER: 'tester', TERM: 'xterm' };
    execFileSync(WSH_BIN, ['keygen', 'default'], { env, stdio: 'ignore' });
    server = createWshServer({
      auth: { authorizedKeys: readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8').trim() },
      hostKey: true,
      onLog: (l) => logs.push(l),
      exec: async (command, io) => {
        if (command === 'silent') return 3;
        if (command === 'big') { for (let i = 0; i < 40; i++) await io.write('x'.repeat(50_000)); return 0; }
        await io.write(`ran ${command}\n`);
        return command === 'fails' ? 7 : 0;
      },
    });
    ({ port } = await server.listen());
  });
  after(async () => { await server?.close(); if (home) rmSync(home, { recursive: true, force: true }); });

  const wsh = (command) => new Promise((resolve) => {
    const proc = spawn(WSH_BIN, ['--accept-new-host-key', '-t', 'ws', '-p', String(port), `u@ws://127.0.0.1:${port}`, command], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    const out = []; const err = [];
    proc.stdout.on('data', (d) => out.push(d));
    proc.stderr.on('data', (d) => err.push(d));
    const timer = setTimeout(() => proc.kill('SIGKILL'), 20_000);
    proc.once('close', (code) => { clearTimeout(timer); resolve({ code, stdout: Buffer.concat(out).toString(), stderr: Buffer.concat(err).toString() }); });
  });

  it('prints the output and returns the exit code, every time', async () => {
    for (let i = 0; i < 10; i++) {
      const ok = await wsh('hello');
      assert.deepEqual([ok.stdout, ok.code], ['ran hello\n', 0], ok.stderr);
      const bad = await wsh('fails');
      assert.deepEqual([bad.stdout, bad.code], ['ran fails\n', 7], bad.stderr);
    }
    assert.deepEqual(logs.filter((l) => /never appeared/.test(l)), []);
  });

  it('a command without output returns its exit code; a long output arrives whole', async () => {
    const silent = await wsh('silent');
    assert.deepEqual([silent.stdout, silent.code], ['', 3], silent.stderr);
    const big = await wsh('big');
    assert.deepEqual([big.stdout.length, big.code], [2_000_000, 0], big.stderr);
  });
});

let skipWt = false;
try {
  const wt = await import('@fails-components/webtransport');
  await wt.quicheLoaded;
  // Prove the native transport really runs here, not merely imports.
  const probe = generateSelfSignedCertificate();
  const s = new wt.Http3Server({ port: 0, host: '127.0.0.1', secret: 'probe', cert: probe.cert, privKey: probe.privKey });
  s.startServer();
  await s.ready;
  s.stopServer();
} catch (err) {
  skipWt = `the native WebTransport packages are unavailable (${String(err?.message ?? err).split('\n')[0]})`;
}

for (const transport of ['ws', 'wt']) {
  describe(`stdin of a command on a listening npm host, over ${transport === 'ws' ? 'ws://' : 'WebTransport'} (#405)`, { skip: transport === 'wt' && skipWt }, () => {
    let home; let env; let server; let args;
    const host = async (options) => {
      const s = createWshServer({
        auth: { authorizedKeys: readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8').trim() },
        ...(transport === 'wt' ? { webTransport: { selfSigned: true } } : {}), ...options,
      });
      const { port } = await s.listen();
      const wt = transport === 'wt' ? s.webTransport() : null;
      return { s, args: ['--accept-new-host-key', ...(wt ? ['--cert-hash', wt.certificateHashHex, `u@${wt.url}`] : [`u@ws://127.0.0.1:${port}`])] };
    };
    before(async () => {
      assert.ok(existsSync(WSH_BIN), `expected the built wsh binary at ${WSH_BIN} (cargo build --release -p wsh-cli, or set WSH_BIN)`);
      home = mkdtempSync(path.join(tmpdir(), 'wsh-cli-npm-stdin-'));
      env = { PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), USER: 'tester', TERM: 'xterm' };
      execFileSync(WSH_BIN, ['keygen', 'default'], { env, stdio: 'ignore' });
      ({ s: server, args } = await host({ exec: true }));
    });
    after(async () => { await server?.close(); if (home) rmSync(home, { recursive: true, force: true }); });

    /** `input`: what stdin holds; `null` = /dev/null; `undefined` = a pipe that stays open. */
    const wsh = (command, input, { on = args, onSpawn } = {}) => new Promise((resolve) => {
      const proc = spawn(WSH_BIN, [...on, command], { env, stdio: [input === null ? 'ignore' : 'pipe', 'pipe', 'pipe'] });
      const out = []; const err = [];
      proc.stdout.on('data', (d) => { out.push(d); onSpawn?.(d); });
      proc.stderr.on('data', (d) => err.push(d));
      proc.stdin?.on('error', () => {}); // the command may end without reading it all
      if (input) proc.stdin.end(input);
      const timer = setTimeout(() => proc.kill('SIGKILL'), 60_000);
      proc.once('close', (code) => { clearTimeout(timer); resolve({ code, stdout: Buffer.concat(out), stderr: Buffer.concat(err).toString() }); });
    });
    const short = (r) => [r.code, r.stdout.toString()];

    it('reaches the command, and so does its end', async () => {
      const cat = await wsh('cat', 'hello\n');
      assert.deepEqual(short(cat), [0, 'hello\n'], cat.stderr);
      const read = await wsh('read x; echo "got $x"', 'one\ntwo\n');
      assert.deepEqual(short(read), [0, 'got one\n'], read.stderr);
      const late = await wsh('cat > /dev/null; echo after the end; exit 4', 'x');
      assert.deepEqual(short(late), [4, 'after the end\n'], late.stderr);
    });

    it('one signal reaches a command that does not read it (#484)', { skip: process.platform === 'win32' && 'POSIX signals' }, async () => {
      for (const [options, flags] of [[{}, []], [{ dataStreams: false }, []], [{ dataStreams: false, hostKey: true, sealSession: 'offer' }, ['--sealed']]]) {
        const h = await host({ exec: true, ...options });
        const proc = spawn(WSH_BIN, [...flags, ...h.args, 'echo ready; exec sleep 60'], { env, stdio: ['pipe', 'pipe', 'pipe'] });
        try {
          let err = '';
          proc.stderr.on('data', (d) => { err += d; });
          proc.stdin.on('error', () => {});
          const ended = new Promise((r) => proc.once('exit', (code, signal) => r(code ?? signal)));
          await Promise.race([new Promise((r) => proc.stdout.once('data', r)), ended.then((how) => assert.fail(`wsh ended first (${how}): ${err}`))]);
          proc.stdin.write(Buffer.alloc(20_000_000));
          await new Promise((r) => setTimeout(r, 1_500));
          proc.kill('SIGTERM');
          const how = await Promise.race([ended, new Promise((r) => setTimeout(r, 5_000, 'still there'))]);
          assert.equal(how, 143, `${JSON.stringify(options)}: ${err}`);
          assert.match(err, /remote command exited with code/);
        } finally { proc.kill('SIGKILL'); await h.s.close(); }
      }
    });

    it('from /dev/null it is empty and has ended', async () => {
      const cat = await wsh('cat', null);
      assert.deepEqual(short(cat), [0, ''], cat.stderr);
      const read = await wsh('read x || echo no input', null);
      assert.deepEqual(short(read), [0, 'no input\n'], read.stderr);
    });

    it('8 MB go in and come out at the same time, whole', async () => {
      const bytes = randomBytes(8 * 1024 * 1024);
      const sum = (b) => createHash('sha256').update(b).digest('hex');
      const r = await wsh('cat', bytes);
      assert.deepEqual([r.code, r.stdout.length, sum(r.stdout)], [0, bytes.length, sum(bytes)], r.stderr);
    });

    it('a command that ends without reading 8 MB of it gives its exit code; one whose stdin stays open does too', async () => {
      const unread = await wsh('echo done; exit 5', Buffer.alloc(8 * 1024 * 1024));
      assert.deepEqual(short(unread), [5, 'done\n'], unread.stderr);
      const open = await wsh('echo done; exit 6', undefined);
      assert.deepEqual(short(open), [6, 'done\n'], open.stderr);
    });

    it('ends, says nothing, and the command ends too, when nobody reads its output any more', async () => {
      const pidFile = path.join(home, 'pid');
      const proc = spawn(WSH_BIN, [...args, `echo $$ > ${pidFile}; exec yes`], { env, stdio: ['ignore', 'pipe', 'pipe'] });
      let stderr = '';
      proc.stderr.on('data', (d) => { stderr += d; });
      proc.stdout.once('data', () => proc.stdout.destroy());
      const timer = setTimeout(() => proc.kill('SIGKILL'), 15_000);
      const [code, signal] = await new Promise((resolve) => proc.once('exit', (...how) => resolve(how)));
      clearTimeout(timer);
      assert.equal(signal, null, 'still running');
      assert.notEqual(code, 0);
      assert.equal(stderr, '');
      const pid = Number(readFileSync(pidFile, 'utf8'));
      const running = () => { try { process.kill(pid, 0); return true; } catch { return false; } };
      for (let i = 0; i < 100 && running(); i++) await new Promise((r) => setTimeout(r, 50));
      assert.equal(running(), false, 'the command runs on');
    });

    it('a host that goes away before the command has ended gives 255', async () => {
      const other = await host({ exec: true });
      const r = await wsh('echo started; sleep 30', undefined, { on: other.args, onSpawn: () => { void other.s.close(); } });
      assert.equal(r.code, 255, r.stderr);
      assert.equal(r.stdout.toString(), 'started\n');
    });
  });
}

describe('stdin of a command on an npm host without data streams (#446)', () => {
  let home; let env;
  const closers = [];
  before(() => {
    assert.ok(existsSync(WSH_BIN), `expected the built wsh binary at ${WSH_BIN} (cargo build --release -p wsh-cli, or set WSH_BIN)`);
    home = mkdtempSync(path.join(tmpdir(), 'wsh-cli-npm-virtual-'));
    env = { PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), USER: 'tester', TERM: 'xterm' };
    execFileSync(WSH_BIN, ['keygen', 'default'], { env, stdio: 'ignore' });
  });
  after(async () => { for (const close of closers.splice(0).reverse()) await close(); if (home) rmSync(home, { recursive: true, force: true }); });

  /** Listen, and hand each socket to `serve`. Returns the arguments that make `wsh` dial it. */
  async function listen(serve) {
    const wss = new WebSocketServer({ host: '127.0.0.1', port: 0 });
    await new Promise((r) => wss.once('listening', r));
    wss.on('connection', serve);
    closers.push(() => new Promise((r) => { for (const c of wss.clients) c.terminate(); wss.close(r); }));
    return ['--accept-new-host-key', `u@ws://127.0.0.1:${wss.address().port}`];
  }
  async function host(options = {}) {
    const server = createWshServer({ auth: { authorizedKeys: readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8').trim() }, exec: true, hostKey: true, ...options });
    closers.push(() => server.close());
    return listen((ws) => { void server.accept(ws, { dataStreams: false }); });
  }
  const wsh = (args, command, input) => new Promise((resolve) => {
    const proc = spawn(WSH_BIN, [...args, command], { env, stdio: [input === null ? 'ignore' : 'pipe', 'pipe', 'pipe'] });
    const out = []; const err = [];
    proc.stdout.on('data', (d) => out.push(d));
    proc.stderr.on('data', (d) => err.push(d));
    proc.stdin?.on('error', () => {});
    proc.stdin?.end(input);
    const timer = setTimeout(() => proc.kill('SIGKILL'), 60_000);
    proc.once('close', (code) => { clearTimeout(timer); resolve({ code, stdout: Buffer.concat(out), stderr: Buffer.concat(err).toString().replace(/^Warning: Permanently added .*\n/m, '') }); });
  });

  for (const [what, options] of [['', {}], [', a hosted session', { sessions: true }]]) {
    it(`its end reaches the command, and stderr stays apart${what}`, async () => {
      const args = await host(options);
      const count = await wsh(args, 'wc -c', '12345');
      assert.deepEqual([count.code, count.stdout.toString().trim(), count.stderr], [0, '5', '']);
      const none = await wsh(args, 'cat; echo problem >&2', null);
      assert.deepEqual([none.code, none.stdout.toString(), none.stderr], [0, '', 'problem\n']);
      const bytes = randomBytes(8 * 1024 * 1024);
      const all = await wsh(args, 'cat', bytes);
      assert.deepEqual([all.code, all.stdout.equals(bytes)], [0, true], all.stderr);
    });
  }

  it('an older host cannot be told: wsh says so while the command goes on', async () => {
    const args = await listen((ws) => {
      const qmux = new QMuxConnection({ isClient: false, send: (b) => ws.send(b) });
      const decoder = new FrameDecoder();
      let control = null;
      const send = async (...messages) => { for (const m of messages) await control.write(frameEncode(m)); };
      const onMessage = async (m) => {
        if (m.type === MSG.HELLO) await send(serverHello({ sessionId: 's1', features: [] }), challenge({ nonce: new Uint8Array(32).fill(1), sessionId: 's1' }));
        else if (m.type === MSG.AUTH) await send(authOk({ sessionId: 's1', token: new Uint8Array(16), ttl: 0 }));
        else if (m.type === MSG.OPEN) {
          assert.equal('stdio' in m, false);
          await send(openOk({ channelId: 7, dataMode: 'virtual', sessionId: 'x', token: new Uint8Array(4) }));
          setTimeout(() => { void send(exitMsg({ channelId: 7, code: 0 }), closeMsg({ channelId: 7 })); }, 8_000);
        } else if (m.type === MSG.SESSION_DATA) await send(sessionData({ channelId: 7, data: m.data }));
      };
      qmux.onStreamOpen = (s) => { if (s.id === 0) { control = s; s.onData = (d) => { for (const m of decoder.feed(d)) void onMessage(m); }; } };
      qmux.sendHandshake();
      ws.on('message', (d) => qmux.receiveBytes(new Uint8Array(d)));
    });
    const r = await wsh(args, 'cat', 'x');
    assert.deepEqual([r.code, r.stdout.toString()], [0, 'x'], r.stderr);
    assert.match(r.stderr, /the input has ended, but this host cannot tell the command so/);
  });
});
