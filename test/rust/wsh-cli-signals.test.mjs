// test/rust/wsh-cli-signals.test.mjs -- #471: signals end the built Rust `wsh`, whatever the host and the input do.
//
// Prerequisite: `cargo build --release -p wsh-server -p wsh-cli` (or WSH_SERVER_BIN and WSH_BIN).
import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, readFileSync, writeFileSync, existsSync, openSync, closeSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import net from 'node:net';
import dgram from 'node:dgram';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { generateSelfSignedCertificate } from '../../src/server/self-signed.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');

/** Reads its input at `rate` bytes a second; hears SIGTERM and goes on, or (`handle`) ends with 7. */
const READER = `
const [rate, mode] = [Number(process.argv[2]), process.argv[3]];
let n = 0;
process.on('SIGTERM', () => { if (mode === 'handle') { process.stdout.write('heard it after ' + n + '\\n', () => process.exit(7)); } });
process.stdout.write('ready\\n');
for await (const d of process.stdin) { n += d.length; await new Promise((r) => setTimeout(r, d.length / rate * 1000)); }
console.log('read all ' + n);
`;

/** A link of `rate` bytes a second each way to `port` on this machine, for TCP (ws) or UDP (wt). */
async function limitedLink(transport, port, rate) {
  const closers = [];
  /** Passes things on in order, each after the time it takes. `size` waits at most, or more is refused (UDP: lost). */
  const lane = () => {
    let free = 0; let waiting = 0;
    return (bytes, deliver) => {
      const now = performance.now();
      if (transport === 'wt' && waiting > 256 * 1024) return;
      free = Math.max(free, now) + bytes.length / rate * 1000;
      waiting += bytes.length;
      setTimeout(() => { waiting -= bytes.length; deliver(bytes); }, free - now + 10);
    };
  };
  if (transport === 'ws') {
    const server = net.createServer((near) => {
      const far = net.connect(port, '127.0.0.1');
      for (const [from, to] of [[near, far], [far, near]]) {
        const pass = lane();
        from.on('data', (d) => { from.pause(); pass(d, () => { if (!to.destroyed) to.write(d); from.resume(); }); });
        from.on('error', () => {}); from.on('close', () => setTimeout(() => to.destroy(), 100));
        closers.push(() => from.destroy());
      }
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    closers.push(() => server.close());
    return { port: server.address().port, close: () => closers.forEach((f) => f()) };
  }
  const near = dgram.createSocket('udp4'); const far = dgram.createSocket('udp4');
  let client; let open = true;
  const [there, back] = [lane(), lane()];
  near.on('message', (d, from) => { client = from.port; there(d, () => open && far.send(d, port, '127.0.0.1')); });
  far.on('message', (d) => back(d, () => open && near.send(d, client, '127.0.0.1')));
  await Promise.all([near, far].map((s) => new Promise((r) => s.bind(0, '127.0.0.1', r))));
  return { port: near.address().port, close: () => { open = false; near.close(); far.close(); } };
}

describe('signals end the Rust wsh (#471)', { skip: process.platform === 'win32' && 'POSIX signals' }, () => {
  let home; let authorizedKeys;
  before(() => {
    for (const bin of [WSH_BIN, SERVER_BIN]) assert.ok(existsSync(bin), `expected the built binary at ${bin}`);
    home = mkdtempSync(path.join(tmpdir(), 'wsh-cli-signals-'));
    execFileSync(WSH_BIN, ['keygen', 'default'], { env: { PATH: process.env.PATH, HOME: home }, stdio: 'ignore' });
    authorizedKeys = readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8');
    writeFileSync(path.join(home, 'much'), Buffer.alloc(20_000_000, 'x'));
    writeFileSync(path.join(home, 'reader.mjs'), READER);
  });
  after(() => { if (home) rmSync(home, { recursive: true, force: true }); });

  /** `wsh` over `transport` ('ws', 'wt', 'sealed': ws and end-to-end encrypted) with `input` ('much', 'little') runs `command`, over a link of `rate` if there is one; `fn` gets it once the command has printed "ready". */
  async function running(how, input, command, fn, rate) {
    const sealed = how === 'sealed';
    const transport = sealed ? 'ws' : how;
    const dir = mkdtempSync(path.join(home, 'server-'));
    mkdirSync(path.join(dir, '.wsh'), { mode: 0o700 });
    writeFileSync(path.join(dir, '.wsh', 'authorized_keys'), authorizedKeys, { mode: 0o600 });
    const cert = generateSelfSignedCertificate({});
    writeFileSync(path.join(dir, 'cert.pem'), cert.cert);
    writeFileSync(path.join(dir, 'key.pem'), cert.privKey, { mode: 0o600 });
    if (sealed) writeFileSync(path.join(dir, '.wsh', 'config.toml'), `[server]\nhost_key = ${JSON.stringify(path.join(dir, '.wsh', 'host_key'))}\nseal_session = "offer"\n`);
    const server = spawn(SERVER_BIN, ['--port', '0', ...(sealed ? ['--config', path.join(dir, '.wsh', 'config.toml')] : []), '--cert', path.join(dir, 'cert.pem'), '--key', path.join(dir, 'key.pem')], { env: { ...process.env, HOME: dir, USERPROFILE: dir }, stdio: ['ignore', 'pipe', 'pipe'] });
    let client; let stdin; let link;
    try {
      let port = await new Promise((resolve, reject) => {
        let log = '';
        const more = (d) => { log += d; const m = /listening on [^\s]*:(\d+)/.exec(log.replace(/\x1b\[[0-9;]*m/g, '')); if (m) resolve(m[1]); };
        server.stdout.on('data', more); server.stderr.on('data', more);
        server.once('exit', () => reject(new Error(`wsh-server did not start: ${log}`)));
      });
      if (rate) { link = await limitedLink(transport, Number(port), rate); port = String(link.port); }
      stdin = input === 'much' ? openSync(path.join(home, 'much'), 'r') : null;
      client = spawn(WSH_BIN, ['--accept-new-host-key', ...(sealed ? ['--sealed'] : []), '-t', transport, ...(transport === 'wt' ? ['--cert-hash', cert.hashHex] : []), '-p', port, `${userInfo().username}@127.0.0.1`, command], {
        env: { PATH: process.env.PATH, HOME: home, USER: 'tester', TERM: 'xterm', SSL_CERT_FILE: path.join(dir, 'cert.pem') }, stdio: [stdin ?? 'pipe', 'pipe', 'pipe'],
      });
      const seen = { bytes: 0, last: '', stderr: '' };
      let ready;
      const started = new Promise((r) => { ready = r; });
      client.stdout.on('data', (d) => { if (!seen.bytes) ready(); seen.bytes += d.length; seen.last = (seen.last + d.subarray(-200).toString()).slice(-200); });
      client.stderr.on('data', (d) => { seen.stderr += d; });
      const ended = new Promise((r) => client.once('close', (code, signal) => r(code ?? signal)));
      await Promise.race([started, ended.then((how) => assert.fail(`wsh ended first (${how}): ${seen.stderr}`))]);
      await sleep(500);
      await fn({ client, server, seen, within: (ms) => Promise.race([ended, sleep(ms, 'still there')]) });
    } finally {
      client?.kill('SIGKILL');
      server.kill('SIGKILL');
      link?.close();
      if (stdin) closeSync(stdin);
    }
  }

  for (const transport of ['ws', 'wt']) {
    for (const [signal, status] of [['SIGTERM', 143], ['SIGINT', 130], ['SIGHUP', 129]]) {
      it(`${transport}: ${signal} while the command does not read its input: the second one ends it at once`, async () => {
        await running(transport, 'much', 'echo ready; exec sleep 60', async ({ client, within, seen }) => {
          client.kill(signal);
          await sleep(300);
          client.kill(signal);
          assert.equal(await within(2_000), status, seen.stderr);
        });
      });
    }

    const ways = transport === 'ws' ? ['ws', 'sealed'] : ['wt'];
    for (const way of ways) {
      for (const [signal, status] of [['SIGTERM', 143], ['SIGINT', 130], ['SIGHUP', 129]]) {
        it(`${way}: one ${signal} reaches a command that does not read its input (#484)`, async () => {
          await running(way, 'much', 'echo ready; exec sleep 60', async ({ client, within, seen }) => {
            await sleep(1_000);
            client.kill(signal);
            assert.equal(await within(5_000), status, seen.stderr);
            assert.match(seen.stderr, /remote command exited with code/);
          });
        });
      }

      it(`${way}: a signal goes before the input that waits, and a command that ignores it still gets all of that (#484)`, async () => {
        const reader = (mode) => `exec '${process.execPath}' '${path.join(home, 'reader.mjs')}' 2000000 ${mode}`;
        await Promise.all([
          running(way, 'much', reader('handle'), async ({ client, within, seen }) => {
            client.kill('SIGTERM');
            assert.equal(await within(5_000), 7, seen.stderr);
            assert.ok(Number(/heard it after (\d+)/.exec(seen.last)[1]) < 6_000_000, seen.last);
          }),
          running(way, 'much', reader('ignore'), async ({ client, within, seen }) => {
            client.kill('SIGTERM');
            assert.equal(await within(60_000), 0, seen.stderr);
            assert.match(seen.last, /read all 20000000/);
          }),
        ]);
      });
    }

    it(`${transport}: the second signal ends it at once when the host is silent`, async () => {
      await running(transport, 'little', 'echo ready; cat', async ({ client, server, within, seen }) => {
        server.kill('SIGSTOP');
        client.kill('SIGTERM');
        await sleep(300);
        client.kill('SIGTERM');
        assert.equal(await within(2_000), 143, seen.stderr);
      });
    });

    // The input takes its time here, and the signal has to wait for most of it.
    it(`${transport}: the second signal ends it at once when nobody reads its stderr`, async () => {
      await running(transport, 'little', 'trap "" TERM; echo ready; sleep 1; head -c 8000000 /dev/zero >&2; exec cat', async ({ client }) => {
        client.stderr.pause();
        const gone = new Promise((r) => client.once('exit', r)); // `close` waits for the rest of stderr
        await sleep(3_000);
        client.kill('SIGTERM');
        await sleep(500);
        client.kill('SIGTERM');
        assert.equal(await Promise.race([gone, sleep(2_000, 'still there')]), 143);
      });
    });

    it(`${transport}: nothing is lost when stderr waits 40 s for its reader, with a signal and without (#479)`, async () => {
      await Promise.all([true, false].map((signal) => running(transport, 'little', 'trap "" TERM; echo ready; sleep 1; head -c 8000000 /dev/zero >&2', async ({ client, within, seen }) => {
        client.stderr.pause();
        await sleep(3_000);
        if (signal) client.kill('SIGTERM');
        await sleep(40_000);
        client.stderr.resume();
        const how = await within(20_000);
        assert.equal(seen.stderr.split('\0').length - 1, 8_000_000, `signal: ${signal}`);
        assert.equal(how, 0, `signal: ${signal}, ${seen.stderr.replaceAll('\0', '')}`);
      })));
    });

    it(`${transport}: one signal never ends it: a command that reads nothing for a while goes on when it does`, async () => {
      await running(transport, 'much', 'trap "" TERM; echo ready; sleep 20; exec wc -c', async ({ client, within, seen }) => {
        client.kill('SIGTERM');
        assert.equal(await within(40_000), 0, seen.stderr);
        assert.match(seen.last, /20000000/);
      });
    });

    it(`${transport}: a command that reads its input slowly is not cut off after one signal`, async () => {
      const reader = (rate, mode) => `exec '${process.execPath}' '${path.join(home, 'reader.mjs')}' ${rate} ${mode}`;
      const cases = [[800_000, 2_000_000], [2_000_000, 1_000_000]]; // the command is slow; the link is
      await Promise.all(cases.flatMap(([rate, link]) => [
        running(transport, 'much', reader(rate, 'ignore'), async ({ client, within, seen }) => {
          client.kill('SIGTERM');
          assert.equal(await within(90_000), 0, seen.stderr);
          assert.match(seen.last, /read all 20000000/);
        }, link),
        running(transport, 'much', reader(rate, 'handle'), async ({ client, within, seen }) => {
          client.kill('SIGTERM');
          assert.equal(await within(90_000), 7, seen.stderr);
          assert.match(seen.last, /heard it after/);
        }, link),
      ]));
    });

    it(`${transport}: a command that ignores the signal goes on, and its output is not cut while it waits for its reader`, async () => {
      await running(transport, 'little', 'trap "" TERM; echo ready; sleep 1; head -c 8000000 /dev/zero; exec cat', async ({ client, within, seen }) => {
        client.stdout.pause();
        client.kill('SIGTERM');
        assert.equal(await within(15_000), 'still there', seen.stderr);
        client.stdout.resume();
        client.stdin.end();
        assert.equal(await within(10_000), 0, seen.stderr);
        assert.equal(seen.bytes, 'ready\n'.length + 8_000_000);
      });
    });
  }
});
