/**
 * A real wsh server on loopback, and the stock client against it (the guide: docs/guide/getting-started.md).
 *
 * Examples 03 to 11 simulate the peers in-process. This one starts `@johnhenry/wsh/server` on 127.0.0.1 with an OS-chosen
 * port, so every byte crosses a real socket, and shows what a host owner decides: which keys may log in and what each may do,
 * a host key a client pins, files confined to one directory, and a session that outlives its connection.
 * Needs the optional peer `ws`. Nothing leaves the machine; it runs `echo` and `cat` through /bin/sh.
 */

import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { WshClient, HostKeyError, WshAuthError, generateKeyPair, exportPublicKeySSH } from '@johnhenry/wsh';
import { createWshServer } from '@johnhenry/wsh/server';

const text = (bytes) => new TextDecoder().decode(bytes);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (test, what) => { for (let i = 0; i < 200 && !test(); i++) await sleep(10); assert.ok(test(), what); };

const root = await mkdtemp(join(tmpdir(), 'wsh-example-12-'));

// ── 1. Three keys, three levels of trust ──────────────────────────────

console.log('1. a host with three keys');
const alice = await generateKeyPair();   // may do everything the host offers
const ci = await generateKeyPair();      // may only run commands
const stranger = await generateKeyPair();   // is not listed at all
const authorizedKeys = [
  await exportPublicKeySSH(alice.publicKey),
  `capabilities="exec" ${await exportPublicKeySSH(ci.publicKey)}`,
].join('\n');

const server = createWshServer({
  host: '127.0.0.1',
  port: 0,                                   // let the OS pick
  auth: { authorizedKeys },
  hostKey: true,                             // a fresh host key per start; real hosts use { file }
  exec: true,                                // opt in: every capability off the machine is off unless passed
  fs: { root },                              // opt in: files, confined to this one directory
  sessions: true,                            // opt in: a session may outlive its connection
});
const { port } = await server.listen();
const url = `ws://127.0.0.1:${port}`;
const { fingerprint } = server.hostKey();
console.log(`   listening on ${url}; host key ${fingerprint.slice(0, 16)}...`);

// ── 2. A command, with the host key pinned ────────────────────────────

console.log('2. alice runs a command, pinning the host key');
const run = await WshClient.exec(url, 'echo hello from the host', { username: 'alice', keyPair: alice, expectHostKey: fingerprint });
assert.equal(text(run.stdout), 'hello from the host\n');
assert.equal(run.exitCode, 0);
console.log(`   ALLOWED: ${JSON.stringify(text(run.stdout))} exit ${run.exitCode}`);

const wrongPin = await WshClient.exec(url, 'echo x', { username: 'alice', keyPair: alice, expectHostKey: 'ab'.repeat(32) }).catch((e) => e);
assert.ok(wrongPin instanceof HostKeyError && wrongPin.code === 'HOST_KEY_MISMATCH');
console.log(`   REFUSED by the client before it signed anything: ${wrongPin.code}`);

// ── 3. Who may log in, and what a key may do ─────────────────────────

console.log('3. a key that is not listed, and a key that may only exec');
const unknown = await WshClient.exec(url, 'echo x', { username: 'eve', keyPair: stranger }).catch((e) => e);
assert.ok(unknown instanceof WshAuthError);
console.log(`   REFUSED: unlisted key -> ${unknown.code}`);

const ciClient = new WshClient();
await ciClient.connect(url, { username: 'ci', keyPair: ci, expectHostKey: fingerprint });
const ciRun = await ciClient.openSession({ type: 'exec', command: 'echo built' });
const seen = [];
ciRun.onData = (d) => seen.push(text(d));
await until(() => seen.join('').includes('built'), 'ci output');
console.log('   ALLOWED: ci runs a command');
const ciWrite = await ciClient.fileWrite('notes.txt', 'nope');
assert.equal(ciWrite.success, false);
console.log(`   REFUSED: ci writes a file -> ${ciWrite.error_message}`);
await ciClient.disconnect();

// ── 4. Files, confined to one directory ───────────────────────────────

console.log('4. alice works with files under the served root');
const client = new WshClient();
await client.connect(url, { username: 'alice', keyPair: alice, expectHostKey: fingerprint });
assert.equal((await client.fileWrite('todo.txt', 'ship it\n')).success, true);
assert.equal(await readFile(join(root, 'todo.txt'), 'utf8'), 'ship it\n');
assert.equal((await client.fileRename('todo.txt', 'done.txt')).success, true);
const listing = await client.fileList('/');
assert.deepEqual(listing.entries.map((e) => e.name), ['done.txt']);
console.log(`   ALLOWED: wrote, renamed, listed: ${listing.entries.map((e) => e.name).join(', ')}`);
const escape = await client.fileWrite('../escape.txt', 'x');
assert.equal(escape.success, false);
console.log(`   REFUSED: a path outside the root -> ${escape.error_message}`);

// ── 5. A session that outlives its connection ─────────────────────────

console.log('5. detach a running session and resume it from a new connection');
const long = await client.openSession({ type: 'exec', command: 'echo one; sleep 0.5; echo two' });
const first = [];
long.onData = (d) => first.push(text(d));
await until(() => first.join('') === 'one\n', 'first line');
const { sessionId, resumeToken } = long;
const lastSeq = long.seq;                  // output bytes seen so far
await client.detach(sessionId);            // leave it running, then let the connection go
await client.disconnect();
console.log(`   detached after ${lastSeq} output bytes; the connection is gone and the command is still running`);

const client2 = new WshClient();
await client2.connect(url, { username: 'alice', keyPair: alice, expectHostKey: fingerprint });
const { session } = await client2.resumeSession(sessionId, resumeToken, { lastSeq });
const second = [];
session.onData = (d) => second.push(text(d));
await until(() => second.join('') === 'two\n', 'second line');
console.log(`   ALLOWED: resumed from a new connection and saw ${JSON.stringify(second.join(''))}; "one" was not replayed`);

await client2.disconnect();
await server.close();
await rm(root, { recursive: true, force: true });
console.log('done');
