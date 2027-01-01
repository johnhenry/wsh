// test/rust/wsh-cli-stdout-closed.test.mjs -- `wsh keys | head -1`: a command whose reader has gone ends without a word, as any Unix tool
// does, and one that cannot write (a full disk) says so and fails. Either way it cleans up. `wsh host command` has its own file,
// wsh-cli-exec-output-closed.test.mjs.
//
// Prerequisite: `cargo build --release -p wsh-cli -p wsh-server` (or WSH_BIN and WSH_SERVER_BIN). HOME is a scratch directory.

import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { listeningPort } from './helpers/listening.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');
const NO_FULL = !existsSync('/dev/full') && 'no /dev/full here';
const NO_SCRIPT = (process.platform !== 'linux' || !(process.env.PATH ?? '').split(':').some((d) => existsSync(path.join(d, 'script')))) && "needs Linux's script(1)";

describe('the Rust wsh when its stdout cannot be written', () => {
  let home; let env; let user;
  const servers = [];
  const q = (text) => `'${String(text).replaceAll("'", "'\\''")}'`;

  before(() => {
    assert.ok(existsSync(WSH_BIN), `expected the built wsh at ${WSH_BIN}`);
    assert.ok(existsSync(SERVER_BIN), `expected the built wsh-server at ${SERVER_BIN}`);
    home = mkdtempSync(path.join(tmpdir(), 'wsh-stdout-closed-'));
    env = { PATH: process.env.PATH, HOME: home, USERPROFILE: home, USER: 'tester', TERM: 'xterm', SHELL: '/bin/sh', SSL_CERT_FILE: path.join(home, '.wsh', 'cert.pem') };
    for (const name of ['default', 'other']) execFileSync(WSH_BIN, ['keygen', name], { env, stdio: 'ignore' });
    mkdirSync(path.join(home, '.wsh'), { recursive: true });
    writeFileSync(path.join(home, '.wsh', 'authorized_keys'), readFileSync(path.join(home, '.wsh', 'keys', 'default.pub')), { mode: 0o600 });
    user = execFileSync('id', ['-un'], { encoding: 'utf8' }).trim();
  });

  after(async () => {
    for (const server of servers) if (server.exitCode === null) { const gone = new Promise((r) => server.once('exit', r)); server.kill(); await gone; }
    rmSync(home, { recursive: true, force: true });
  });

  /** The options that reach a new `wsh-server`. It limits the logins of one address per minute, so no server is used for much. */
  async function serve() {
    const config = path.join(home, 'server.toml');
    writeFileSync(config, '[[mcp.tools]]\nname = "hello"\ndescription = "says hello"\ncommand = "echo hello"\n');
    const server = spawn(SERVER_BIN, ['--port', '0', '--generate-cert', '--enable-relay', '--config', config], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    servers.push(server);
    let log = '';
    const port = await new Promise((resolve, reject) => {
      const more = (d) => { log += d; const p = listeningPort(log); if (p) resolve(p); };
      server.stdout.on('data', more);
      server.stderr.on('data', more);
      server.once('exit', (code) => reject(new Error(`wsh-server exited (${code}): ${log}`)));
      setTimeout(() => reject(new Error(`wsh-server not ready: ${log}`)), 20_000).unref();
    });
    return ['--accept-new-host-key', '-t', 'ws', '-p', String(port)];
  }

  /** Run a shell command line; `{code, signal, out, err}`. */
  const sh = (line, command = 'sh', args = ['-c']) => new Promise((resolve) => {
    const proc = spawn(command, [...args, line], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    const got = { out: '', err: '' };
    proc.stdout.on('data', (d) => { got.out += d; });
    proc.stderr.on('data', (d) => { got.err += d; });
    const timer = setTimeout(() => proc.kill('SIGKILL'), 30_000);
    proc.once('close', (code, signal) => { clearTimeout(timer); resolve({ code, signal, ...got }); });
  });
  const line = (args) => [WSH_BIN, ...args].map(q).join(' ');

  /** `wsh args | true`, started when `true` has ended: the status of `wsh`, and its stderr. */
  async function intoClosedPipe(args) {
    const r = await sh(`{ sleep 0.2; ${line(args)}; echo "status=$?" >&2; } | true`);
    const m = /status=(\d+)\n$/.exec(r.err);
    assert.ok(m, `no status: ${r.err}`);
    return { code: Number(m[1]), err: r.err.slice(0, m.index) };
  }

  /** Every command here prints something and succeeds. `options`: what to put before each. */
  async function everyOne(commands, check, options = () => []) {
    for (const command of commands) {
      const args = [...await options(), ...command];
      const whole = await sh(`${line(args)} </dev/null`);
      assert.equal(whole.code, 0, `${args.join(' ')}: ${whole.err}`);
      assert.notEqual(whole.out, '', `${args.join(' ')} prints nothing`);
      await check(args);
    }
  }
  const quietly = async (args) => {
    const { code, err } = await intoClosedPipe(args);
    assert.equal(code, 0, `${args.join(' ')}: ${err}`);
    // `scp` shows its progress there.
    assert.equal(args.includes('scp') ? err.replace(/^\r.*100\.0%.*\n$/, '') : err, '', args.join(' '));
  };
  const fails = async (args) => {
    const r = await sh(`${line(args)} >/dev/full`);
    assert.deepEqual([r.code, r.signal], [1, null], `${args.join(' ')}: ${r.err}`);
    assert.equal(r.err.match(/wsh: cannot write to stdout: .*space/gi)?.length, 1, `${args.join(' ')}: ${r.err}`);
  };
  const local = () => [
    ['keys'],
    ['agent', 'status'],
    ['--help'],
    ['keys', '--help'],
    ['--version'],
  ];

  it('a local command ends without a word when the reader has gone', () => everyOne(local(), quietly));

  it('a local command that cannot write fails', { skip: NO_FULL }, () => everyOne(local(), fails));

  it('wsh keygen still makes the key', { skip: NO_FULL }, async () => {
    await quietly(['keygen', 'for-nobody']);
    await fails(['keygen', 'on-a-full-disk']);
    for (const name of ['for-nobody', 'on-a-full-disk']) assert.ok(existsSync(path.join(home, '.wsh', 'keys', `${name}.pub`)));
  });

  const remote = () => {
    writeFileSync(path.join(home, 'up'), 'content');
    writeFileSync(path.join(home, 'batch'), `pwd\nput ${path.join(home, 'up')} ${path.join(home, 'batched')}\nls\n`);
    const at = `${user}@localhost`;
    return [
      ['tools', at],
      ['ls', `${at}:${home}`],
      ['scp', path.join(home, 'up'), `${at}:${path.join(home, 'copied')}`],
      ['sftp', at, '-b', path.join(home, 'batch')],
      ['peers', at],
      ['check', 'relay', at],
    ];
  };

  it('a command on a host ends without a word when the reader has gone, with its work done', async () => {
    const commands = remote();
    await everyOne(commands, quietly, serve);
    for (const copy of ['copied', 'batched']) rmSync(path.join(home, copy));
    const options = await serve();
    for (const args of commands.filter(([name]) => name === 'scp' || name === 'sftp')) await quietly([...options, ...args]);
    for (const copy of ['copied', 'batched']) assert.equal(readFileSync(path.join(home, copy), 'utf8'), 'content');
  });

  it('a command on a host that cannot write fails', { skip: NO_FULL }, async () => everyOne(remote(), fails, serve));

  /** Run `wsh args` on a terminal with `redirect` after it. What the terminal was before and after, its status, and what it showed. */
  async function onTerminal(args, redirect) {
    const file = path.join(home, 'run.sh');
    writeFileSync(file, `echo "before=$(stty -g)"\n{ sleep 0.2; ${line(args)}; echo "status=$?" >&2; } ${redirect}\necho "after=$(stty -g)"\n`);
    chmodSync(file, 0o755);
    const r = await sh(`sh ${q(file)}`, 'script', ['-qec']);
    return { ...r, before: /before=(\S+)/.exec(r.out)?.[1], after: /after=(\S+)/.exec(r.out)?.[1], status: Number(/status=(\d+)/.exec(r.out)?.[1]) };
  }

  for (const [name, redirect, status, skip] of [['the reader has gone', '| true', 0, NO_SCRIPT], ['it cannot write', '>/dev/full', 1, NO_SCRIPT || NO_FULL]]) {
    it(`wsh connect leaves the session and restores the terminal when ${name}`, { skip }, async () => {
      const options = await serve();
      const r = await onTerminal([...options, 'connect', `${user}@localhost`], redirect);
      assert.ok(r.before && r.after, `did not end: ${r.out}`);
      assert.equal(r.after, r.before, 'the terminal stays in raw mode');
      assert.equal(r.status, status, r.out);
      assert.equal(/cannot write to stdout/.test(r.out), status !== 0, r.out);
      const left = await sh(line([...options, 'sessions']));
      assert.match(left.out, /^[0-9a-f]{32} +\S+ +0 /m, `the host still has a client on the session: ${left.out}${left.err}`);
      if (status === 0) await quietly([...options, 'sessions']);
      else await fails([...options, 'sessions']);
    });
  }

  it('wsh --tty host command hangs up on the command when the reader has gone', { skip: NO_SCRIPT }, async () => {
    const options = await serve();
    const pidFile = path.join(home, 'pid');
    const r = await onTerminal([...options, '--tty', `${user}@localhost`, `echo $$ > ${pidFile}; exec yes`], '| true');
    assert.ok(r.before && r.after, `did not end: ${r.out}`);
    assert.equal(r.after, r.before, 'the terminal stays in raw mode');
    assert.notEqual(r.status, 0);
    assert.doesNotMatch(r.out, /stdout|Broken/);
    const pid = Number(readFileSync(pidFile, 'utf8'));
    const running = () => { try { process.kill(pid, 0); return true; } catch { return false; } };
    for (let i = 0; i < 100 && running(); i++) await new Promise((r2) => setTimeout(r2, 50));
    assert.equal(running(), false, 'the command runs on');
  });
});
