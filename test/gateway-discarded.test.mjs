// test/gateway-discarded.test.mjs -- a client that sends much to an origin which reads slowly, and then drops the connection (a FIRST GatewayClose
// with the reason "discarded"): the origin gets all that was sent, as from wsh-server, and only then the end. The host used to destroy the origin's
// socket with up to a credit window of it still queued, and the origin saw an ordinary end of a shorter stream.
//
// Until it is written the connection counts as one of the client's, and the half-close idle bound ends it if the origin takes nothing.
import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import { GatewayChannel, GATEWAY_DISCARDED, GATEWAY_MAX_FRAME } from '../src/gateway-channel.mjs';
import { fixture, until, sleep, listen } from './gateway-fixture.mjs';

const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

describe('the Node host: a first close "discarded" drops nothing the client had sent', () => {
  const fx = fixture();
  afterEach(() => fx.teardown());

  /** An origin that reads nothing until `read()`. `talks`: it sends all the time; `endless`: also after the end of what it reads. */
  async function slowOrigin({ talks = false, endless = false } = {}) {
    const o = { got: [], ended: false, closed: false };
    const server = net.createServer({ allowHalfOpen: true }, (s) => {
      o.sock = s;
      s.on('error', () => {});
      s.on('end', () => { o.ended = true; if (!endless) s.end(); });
      const talk = talks && setInterval(() => { if (s.writable && s.writableLength < 65536) s.write(Buffer.alloc(16384, 7)); }, 1);
      s.on('close', () => { o.closed = true; clearInterval(talk); });
    });
    o.port = await listen(server);
    fx.nets.push(server);
    o.read = () => { o.sock.on('data', (d) => o.got.push(d)); };
    return o;
  }

  /** Send until nothing moves any more: the kernel's buffers and the credit window are full. Returns what was sent. */
  async function fill(duplex) {
    const w = duplex.writable.getWriter();
    w.closed.catch(() => {});
    const sent = [];
    for (let i = 0; ; i++) {
      const chunk = crypto.randomBytes(GATEWAY_MAX_FRAME); // one frame, and the window is a whole number of them
      const went = await Promise.race([w.write(chunk).then(() => true, () => false), sleep(400).then(() => false)]);
      if (!went) return Buffer.concat(sent);
      sent.push(chunk);
    }
  }

  for (const talks of [false, true]) {
    it(`the origin gets every byte, then the end${talks ? ', also when it sends meanwhile' : ''}`, async () => {
      const o = await slowOrigin({ talks });
      const { client } = await fx.setup({ allow: [`127.0.0.1:${o.port}`] });
      const duplex = await client.openTcp('127.0.0.1', o.port);
      const sent = await fill(duplex);
      duplex.destroy();
      await sleep(200);
      assert.equal(o.ended, false);
      o.read();
      await until(() => o.ended || o.closed, 'the end at the origin', 20_000);
      const got = Buffer.concat(o.got);
      assert.equal(got.length, sent.length);
      assert.equal(sha(got), sha(sent));
      assert.equal(o.ended, true, 'an orderly end, not a reset');
    });
  }

  it('an origin that never stops sending is let go 2 s after all is written', async () => {
    const o = await slowOrigin({ talks: true, endless: true });
    const { client } = await fx.setup({ allow: [`127.0.0.1:${o.port}`] });
    const duplex = await client.openTcp('127.0.0.1', o.port);
    const sent = await fill(duplex);
    duplex.destroy();
    o.read();
    await until(() => o.closed, 'the host to close', 10_000);
    assert.equal(sha(Buffer.concat(o.got)), sha(sent));
  });

  it('until then it counts as a connection of the client', async () => {
    const o = await slowOrigin();
    const { client } = await fx.setup({ allow: [`127.0.0.1:${o.port}`], maxConnections: 1 });
    const duplex = await client.openTcp('127.0.0.1', o.port);
    await fill(duplex);
    duplex.destroy();
    await assert.rejects(client.openTcp('127.0.0.1', o.port), /too many/);
    o.read();
    await until(() => o.ended, 'the end at the origin', 20_000);
    (await client.openTcp('127.0.0.1', o.port)).destroy();
  });

  /** An origin that answers the first bytes it gets; `closes`: and ends then. It never ends by itself otherwise. */
  async function answers(closes) {
    const o = { open: new Set() };
    const server = net.createServer({ allowHalfOpen: true }, (s) => {
      o.open.add(s);
      s.on('error', () => {});
      s.on('close', () => o.open.delete(s));
      s.once('data', () => { if (closes) s.end('answer'); else s.write('answer'); });
      s.resume();
    });
    o.port = await listen(server);
    fx.nets.push(server);
    return o;
  }

  for (const [closes, lanes, count] of [[true, 32, 480], [false, 24, 360]]) {
    it(`${lanes} at a time, each opened as soon as one is closed, to an origin that ${closes ? 'closes' : 'does not close'}: none is refused`, async () => {
      const o = await answers(closes);
      const { client } = await fx.setup({ allow: [`127.0.0.1:${o.port}`], maxConnections: 32 });
      let left = count;
      const refused = [];
      await Promise.all(Array.from({ length: lanes }, async () => {
        while (left-- > 0) {
          let duplex;
          try { duplex = await client.openTcp('127.0.0.1', o.port); } catch (e) { refused.push(e.message); continue; }
          const w = duplex.writable.getWriter();
          const r = duplex.readable.getReader();
          await w.write(new Uint8Array(100));
          assert.equal(Buffer.from((await r.read()).value).toString(), 'answer');
          if (closes) { await r.read(); await w.close().catch(() => {}); } else duplex.destroy();
        }
      }));
      assert.equal(refused.length, 0, refused[0]);
    });
  }

  it('500 quick ones to an origin that does not close: none is refused, and never more than twice the limit are left', async () => {
    const o = await answers(false);
    const { client } = await fx.setup({ allow: [`127.0.0.1:${o.port}`], maxConnections: 32 });
    for (let i = 0; i < 500; i++) (await client.openTcp('127.0.0.1', o.port)).destroy();
    // The origin has the end of each; that the host has closed the socket it learns only when it writes.
    for (let i = 0; i < 3; i++) { for (const s of o.open) s.write('x'); await sleep(50); }
    assert.ok(o.open.size <= 2 * 32, `${o.open.size} are left`);
    assert.ok(o.open.size > 1, 'they linger');
  });

  it('more of them than the limit, which all still have data to write: each origin gets every byte', async () => {
    const origins = [];
    for (let i = 0; i < 5; i++) origins.push(await slowOrigin());
    const { client } = await fx.setup({ allow: origins.map((o) => `127.0.0.1:${o.port}`), maxConnections: 2 });
    for (const o of origins) {
      const duplex = await client.openTcp('127.0.0.1', o.port);
      o.sent = await fill(duplex);
      o.sock.end();
      duplex.close();
      await sleep(50);
    }
    for (const o of origins) o.read();
    for (const o of origins) {
      await until(() => o.ended || o.closed, 'the end at the origin', 20_000);
      assert.equal(sha(Buffer.concat(o.got)), sha(o.sent));
    }
  });

  it('of those that are over, one that still has data to write is not closed for others', async () => {
    const slow = await slowOrigin();
    const o = await answers(false);
    const { client } = await fx.setup({ allow: [`127.0.0.1:${o.port}`, `127.0.0.1:${slow.port}`], maxConnections: 2 });
    const duplex = await client.openTcp('127.0.0.1', slow.port);
    const sent = await fill(duplex);
    slow.sock.end(); // over from both ends, and the host still has much of it
    duplex.close();
    for (let i = 0; i < 20; i++) (await client.openTcp('127.0.0.1', o.port)).destroy();
    slow.read();
    await until(() => slow.ended || slow.closed, 'the end at the origin', 20_000);
    assert.equal(sha(Buffer.concat(slow.got)), sha(sent));
  });

  it('an origin that takes nothing is let go after the half-close idle bound', async () => {
    const o = await slowOrigin();
    const { client } = await fx.setup({ allow: [`127.0.0.1:${o.port}`], maxConnections: 1, halfCloseIdleMs: 500 });
    const duplex = await client.openTcp('127.0.0.1', o.port);
    await fill(duplex);
    duplex.destroy();
    await assert.rejects(client.openTcp('127.0.0.1', o.port), /too many/);
    await until(() => client.openTcp('127.0.0.1', o.port).then((d) => { d.destroy(); return true; }, () => false), 'the slot to be free again', 5000);
  });

  it('when the client goes away the origin is let go at once', async () => {
    const o = await slowOrigin();
    const { client } = await fx.setup({ allow: [`127.0.0.1:${o.port}`], halfCloseIdleMs: 0 });
    const duplex = await client.openTcp('127.0.0.1', o.port);
    const sent = await fill(duplex);
    duplex.destroy();
    await sleep(200);
    await client.disconnect();
    await sleep(200);
    o.read();
    await until(() => o.ended || o.closed, 'the end at the origin', 20_000);
    assert.ok(Buffer.concat(o.got).length < sent.length, 'what was still queued in the host went with the client');
  });
});

describe('GatewayChannel: a discard while a sink still writes', () => {
  const mk = (extra) => {
    const closes = []; const sent = [];
    const channel = new GatewayChannel({ id: 1, sendData: () => {}, sendCredit: () => {}, sendClose: (r) => sent.push(r), onData: () => {}, writeAfterRemoteClose: true, onClose: (reason, graceful) => closes.push({ reason, graceful }), ...extra });
    return { channel, closes, sent };
  };

  it('a first close waits for it and says nothing to the peer', async () => {
    const { channel, closes, sent } = mk();
    channel.receive(new Uint8Array(10));
    channel.remoteClosed(GATEWAY_DISCARDED);
    assert.equal(channel.closed, false);
    await assert.rejects(channel.write(new Uint8Array(1)), /closed/);
    channel.consumed(4);
    assert.equal(channel.closed, false);
    channel.consumed(6);
    assert.deepEqual(closes, [{ reason: GATEWAY_DISCARDED, graceful: true }]);
    assert.deepEqual(sent, []);
  });

  it('a second close does not', () => {
    const { channel, closes } = mk();
    channel.receive(new Uint8Array(10));
    channel.remoteClosed();
    channel.remoteClosed(GATEWAY_DISCARDED);
    assert.deepEqual(closes, [{ reason: GATEWAY_DISCARDED, graceful: false }]);
  });

  it('nor does a flow that is not a byte stream (UDP)', () => {
    const { channel } = mk({ writeAfterRemoteClose: false });
    channel.receive(new Uint8Array(10));
    channel.remoteClosed(GATEWAY_DISCARDED);
    assert.equal(channel.closed, true);
  });
});
