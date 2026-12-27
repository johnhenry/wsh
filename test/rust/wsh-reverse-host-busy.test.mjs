// test/rust/wsh-reverse-host-busy.test.mjs -- a Rust reverse host (`wsh reverse`) that has much to take in and much to send at once goes on
// answering. Its connection used to stand still for good: dealing with a message waited for room in the queue of what is to be sent, and
// nothing emptied that queue meanwhile.
//
// Prerequisite: cargo build --release -p wsh-cli (or WSH_BIN).
import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WshClient, generateKeyPair, exportPublicKeySSH, fingerprint, MSG } from '@johnhenry/wsh';
import { createWshServer } from '@johnhenry/wsh/server';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(cond, what, ms = 20_000) {
  const t0 = Date.now();
  for (;;) { const v = await cond(); if (v) return v; if (Date.now() - t0 > ms) throw new Error(`timed out waiting for ${what}`); await sleep(20); }
}
const cleanup = [];
before(() => assert.ok(existsSync(WSH_BIN), `expected the built wsh at ${WSH_BIN}`));
after(async () => { for (const c of cleanup.reverse()) await c(); });

describe('a Rust reverse host that is busy both ways', () => {
  it('goes on answering while a command is sent, and sends back, more than its queues hold', async () => {
    const home = mkdtempSync(path.join(tmpdir(), 'wsh-busy-'));
    cleanup.push(() => rmSync(home, { recursive: true, force: true }));
    const env = { PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), USER: 'tester', TERM: 'xterm' };
    execFileSync(WSH_BIN, ['keygen', 'default'], { env, stdio: 'ignore' });
    const hostKey = readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8').trim();
    const hostFp = await fingerprint(new Uint8Array(Buffer.from(hostKey.split(/\s+/)[1], 'base64').subarray(-32)));
    const keyPair = await generateKeyPair(true);
    const relay = createWshServer({
      auth: { authorizedKeys: `${hostKey}\n${await exportPublicKeySSH(keyPair.publicKey)} op` }, relay: { canRegister: () => true, canConnect: () => true },
    });
    const { port } = await relay.listen();
    cleanup.push(() => relay.close());
    const host = spawn(WSH_BIN, ['-t', 'ws', 'reverse', `ws://127.0.0.1:${port}/`], { env, stdio: 'ignore' });
    cleanup.push(() => host.kill('SIGKILL'));

    const op = new WshClient();
    await op.connect(`ws://127.0.0.1:${port}`, { username: 'op', keyPair });
    cleanup.push(() => op.disconnect());
    await until(async () => (await op.listPeers()).length, 'the host to register');
    assert.equal((await op.reverseConnect(hostFp, 8000)).type, MSG.REVERSE_ACCEPT);

    const cat = await op.openSession({ type: 'exec', command: 'cat' });
    let got = 0;
    cat.onData = (d) => { got += d.length; };
    const lines = new TextEncoder().encode(`${'a'.repeat(99)}\n`.repeat(40));
    for (let sent = 0; sent < 3_000_000; sent += lines.length) await cat.write(lines);

    // The host has all of it on its way, and is asked for something else.
    const opened = await op.openSession({ type: 'exec', command: 'echo here', timeout: 45_000 }).then(() => 'opened', (e) => `not opened: ${e.message}`);
    assert.equal(opened, 'opened', `${got} bytes had come back`);
  });
});
