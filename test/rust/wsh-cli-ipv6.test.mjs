// test/rust/wsh-cli-ipv6.test.mjs -- the built Rust `wsh` with an IPv6 address as the host: `wsh scp` with brackets (#470), and an address
// with a zone (#469), which is used to connect and is not in the name that the certificate is checked against.
//
// Prerequisite: `cargo build --release -p wsh-cli` (or WSH_BIN), and `openssl`. Every `wsh` runs with HOME in a scratch directory.

import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { networkInterfaces, tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWshServer } from '@johnhenry/wsh/server';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const LOOPBACK = Object.values(networkInterfaces()).flat().some((a) => a.address === '::1');

describe('wsh: an IPv6 address as the host', { skip: !LOOPBACK && 'no ::1 here' }, () => {
  let dir; let port; let server; let env;
  before(async () => {
    assert.ok(existsSync(WSH_BIN), `expected the built wsh at ${WSH_BIN} (cargo build --release -p wsh-cli, or set WSH_BIN)`);
    dir = mkdtempSync(path.join(tmpdir(), 'wsh-cli-ipv6-'));
    env = { PATH: process.env.PATH, HOME: dir, USERPROFILE: dir, USER: 'tester', SSL_CERT_FILE: path.join(dir, 'cert') };
    execFileSync(WSH_BIN, ['keygen', 'default'], { env, stdio: 'ignore' });
    server = createWshServer({
      host: '::', port: 0, hostKey: true, exec: true, fs: { root: dir }, tls: certificate('::1'),
      auth: { authorizedKeys: readFileSync(path.join(dir, '.wsh', 'keys', 'default.pub'), 'utf8') },
    });
    ({ port } = await server.listen());
  });
  after(async () => { await server?.close(); rmSync(dir, { recursive: true, force: true }); });

  /** A certificate for one address, which `wsh` trusts. */
  function certificate(address) {
    const [key, cert] = [path.join(dir, 'key'), path.join(dir, 'cert')];
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', '/CN=test',
      '-addext', `subjectAltName=IP:${address}`, '-addext', 'basicConstraints=critical,CA:FALSE', '-keyout', key, '-out', cert], { stdio: 'ignore' });
    return { key: readFileSync(key), cert: readFileSync(cert) };
  }

  const wsh = (...args) => new Promise((resolve) => {
    const proc = spawn(WSH_BIN, ['--accept-new-host-key', '-t', 'ws', '-p', String(port), ...args], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = ''; let stderr = '';
    proc.stdout.on('data', (d) => { stdout += d; }); proc.stderr.on('data', (d) => { stderr += d; });
    proc.once('close', (code) => resolve({ code, stdout, stderr }));
  });

  it('scp takes it in brackets, both ways, and without them says to add them (#470)', async () => {
    writeFileSync(path.join(dir, 'local'), 'content');
    const up = await wsh('scp', path.join(dir, 'local'), 'alice@[::1]:/up');
    assert.equal(up.code, 0, up.stderr);
    const down = await wsh('scp', 'alice@[::1]:/up', path.join(dir, 'down'));
    assert.equal(down.code, 0, down.stderr);
    assert.equal(readFileSync(path.join(dir, 'down'), 'utf8'), 'content');
    const bare = await wsh('scp', path.join(dir, 'local'), 'alice@::1:/up');
    assert.notEqual(bare.code, 0);
    assert.match(bare.stderr, /brackets.*\[::1\]:path/s);
  });

  // Linux takes the number of the interface as the zone of any address; the loopback interface has the number 1.
  it('a zone: the certificate has to name the address without it, and known_hosts has it (#469)', { skip: process.platform !== 'linux' && 'for Linux' }, async () => {
    for (const host of ['alice@::1%1', 'alice@[::1%1]', `alice@wss://[::1%251]:${port}`]) {
      const r = await wsh(host, 'echo', 'here');
      assert.deepEqual([r.code, r.stdout], [0, 'here\n'], `${host}: ${r.stderr}`);
    }
    const known = readFileSync(path.join(dir, '.wsh', 'known_hosts'), 'utf8').split('\n').filter((l) => l.startsWith('[::1%'));
    assert.equal(known.length, 1);
    assert.ok(known[0].startsWith(`[::1%1]:${port} `), known[0]);
    const copied = await wsh('scp', path.join(dir, 'local'), 'alice@[::1%1]:/zone');
    assert.equal(copied.code, 0, copied.stderr);
    // The certificate does not name this address.
    const link = Object.entries(networkInterfaces()).flatMap(([name, all]) => all.filter((a) => a.family === 'IPv6' && a.address.startsWith('fe80:')).map((a) => `${a.address}%${name}`))[0];
    if (link) {
      const other = await wsh(`alice@${link}`, 'echo', 'here');
      assert.notEqual(other.code, 0);
      assert.match(other.stderr, /certificate/, other.stderr);
    }
    const none = await wsh('alice@fe80::1%nosuch0', 'true');
    assert.match(none.stderr, /no network interface for 'fe80::1%nosuch0'/);
  });
});
