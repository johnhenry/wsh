// A SEALED SESSION (#155, stage b), the embedder's case in a real Chromium page: a host that lives in the page, with
// `sealSession: 'require'`, reached by the freshly BUILT Rust `wsh --sealed -N -L sock:endpoint=NAME` through a byte-copying
// pipe. The pipe records every byte it copies; the endpoint's traffic must not be among them. Runs the binary named by
// WSH_CLI_BIN (CI builds it first); without it the specs are skipped locally, and fail in CI.
import { test, expect } from './fixtures.mjs';
import { startPipe } from './nodes.mjs';
import { localRustCli, runWsh, spawnWsh } from './rust-cli.mjs';
import { randomBytes } from 'node:crypto';
import net from 'node:net';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

const cli = localRustCli();
let home; let sockDir; let pipe; let operatorKey; let endpoint;

const roundTrip = (sock, payload) => new Promise((resolve, reject) => {
  const s = net.connect(sock); const cs = [];
  s.on('connect', () => s.end(payload));
  s.on('data', (d) => cs.push(d)); s.on('close', () => resolve(Buffer.concat(cs))); s.on('error', reject);
});

/** Is this text among the bytes the pipe copied, in either direction? */
const recorded = (text) => pipe.recording().includes(Buffer.from(text));

test.describe('built Rust CLI --sealed -L -> named endpoint of a sealing host in the page', () => {
  test.beforeAll(() => {
    if (!cli && process.env.CI) throw new Error('WSH_CLI_BIN must name the built wsh CLI in CI');
  });
  test.beforeEach(async () => {
    test.skip(!cli, 'set WSH_CLI_BIN to a built wsh (cargo build -p wsh-cli) to run the sealed-session acceptance case');
    home = await mkdtemp(path.join(tmpdir(), 'wsh-rust-seal-home-'));
    sockDir = await mkdtemp(path.join('/tmp', 'wsh-seal-'));
    const keygen = await runWsh(cli.path, home, ['keygen'], { insecureLoopbackTls: false });
    expect(keygen.code, keygen.stderr).toBe(0);
    operatorKey = (await readFile(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8')).trim();
    pipe = await startPipe();
    // The endpoint's name is looked for in the recording. Sealed bytes look random, so a short name ('echo') is found by chance in a 12 MiB
    // recording about once in 300 runs (#342); a 35-character name is not (far below 2^-200 per run).
    endpoint = `ep-${randomBytes(16).toString('hex')}`;
  });
  test.afterEach(async () => {
    await pipe?.close();
    if (home) await rm(home, { recursive: true, force: true });
    if (sockDir) await rm(sockDir, { recursive: true, force: true });
  });

  async function startHost(page, sealSession) {
    const id = await page.evaluate((o) => window.h.startHost(o), { authorizedKeys: [operatorKey], dataStreams: false, endpoints: { echoName: endpoint }, hostKey: 'pair', sealSession });
    await page.evaluate(([i, url]) => window.h.serve(i, url), [id, pipe.hostUrl]);
    return id;
  }
  async function forward(args, sock) {
    const child = spawnWsh(cli.path, home, ['--accept-new-host-key', '-p', String(pipe.operatorTlsPort), '-t', 'ws', ...args, '-N', '-L', `${sock}:endpoint=${endpoint}`, 'alice@127.0.0.1']);
    for (let i = 0; i < 300 && !/forwarding|sealed|refus|requires|offer/i.test(child.err) && child.exitCode === null; i++) await new Promise((r) => setTimeout(r, 50));
    return child;
  }

  test('a host that requires sealing: data round-trips, a 12 MiB transfer is intact, and the recording pipe sees none of it', async ({ page }) => {
    const id = await startHost(page, 'require');
    const sock = path.join(sockDir, 'echo.sock');
    const child = await forward(['--sealed'], sock);
    await expect.poll(() => child.err).toMatch(/forwarding/); // the line after the one about sealing, where `forward` stops waiting
    const marker = 'PLANTED-MARKER-QUOKKA-7731';
    expect((await roundTrip(sock, marker)).toString()).toBe(marker);
    const big = randomBytes(12 * 1024 * 1024);
    expect(Buffer.compare(await roundTrip(sock, big), big)).toBe(0); // far past the credit window: credit works through the seal
    expect(recorded(marker)).toBe(false);
    expect(recorded(endpoint)).toBe(false); // the endpoint's name crosses only inside a frame
    const info = await page.evaluate((i) => window.h.hostInfo(i), id);
    expect(info.endpointsOpened[0]).toEqual({ name: endpoint, user: 'alice' });
    expect(info.log.join('\n')).toMatch(/session sealed/);
    child.kill('SIGINT');
    await child.exited;
  });

  // The control for the checks above: the same forward without a seal, through the same pipe, and the same two lookups find what they look for.
  // If `recorded()` ever stopped seeing what crosses the pipe, the sealed case would pass for the wrong reason; this one would fail.
  test('without a seal the same pipe records the endpoint name and the data (the control for the check above)', async ({ page }) => {
    const id = await startHost(page, undefined);
    const sock = path.join(sockDir, 'plain.sock');
    const child = await forward([], sock);
    await expect.poll(() => child.err).toMatch(/forwarding/); // the line after the one about sealing, where `forward` stops waiting
    const marker = 'PLANTED-MARKER-QUOKKA-7731';
    expect((await roundTrip(sock, marker)).toString()).toBe(marker);
    expect(recorded(marker)).toBe(true);
    expect(recorded(endpoint)).toBe(true);
    expect((await page.evaluate((i) => window.h.hostInfo(i), id)).log.join('\n')).not.toMatch(/session sealed/);
    child.kill('SIGINT');
    await child.exited;
  });

  test('--sealed against a host that does not offer sealing fails with a sentence, and sends nothing', async ({ page }) => {
    await startHost(page, undefined); // has a host key and offers nothing
    const child = await forward(['--sealed'], path.join(sockDir, 'y.sock'));
    expect(await child.exited).not.toBe(0);
    expect(child.err).toMatch(/does not offer "e2e-session"/);
    expect(child.err).toMatch(/nothing was sent/);
  });
});
