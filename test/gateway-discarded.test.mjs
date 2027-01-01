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

  /** The slot is free, at once or in a moment. */
  const opens = (client, port) => until(() => client.openTcp('127.0.0.1', port).catch((e) => { assert.match(e.message, /too many/); }), 'the slot to be free', 5000);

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
    await opens(client, o.port);
  });

  it('and also while the origin goes on sending after it got all', async () => {
    const o = await slowOrigin({ talks: true, endless: true });
    const { client } = await fx.setup({ allow: [`127.0.0.1:${o.port}`], maxConnections: 1 });
    const duplex = await client.openTcp('127.0.0.1', o.port);
    await fill(duplex);
    duplex.destroy();
    o.read();
    await until(() => o.ended, 'the end at the origin', 20_000);
    assert.equal(o.closed, false);
    await assert.rejects(client.openTcp('127.0.0.1', o.port), /too many/);
    await until(() => o.closed, 'the host to close', 10_000);
    await opens(client, o.port);
  });

  it('a client at the limit that drops one and opens one at once is served, or told that there are too many, and served a moment later', async () => {
    const o = await slowOrigin();
    const { client } = await fx.setup({ allow: [`127.0.0.1:${o.port}`], maxConnections: 1 });
    for (let i = 0; i < 20; i++) {
      const duplex = await opens(client, o.port);
      o.read();
      duplex.destroy();
      await client.openTcp('127.0.0.1', o.port).then((d) => { o.read(); d.destroy(); }, (e) => assert.match(e.message, /too many gateway connections/));
    }
  });

  it('a connection that ended by itself counts while the host still writes to a slow peer', async () => {
    const o = await slowOrigin();
    const { client } = await fx.setup({ allow: [`127.0.0.1:${o.port}`], maxConnections: 1 });
    const duplex = await client.openTcp('127.0.0.1', o.port);
    await fill(duplex);
    o.sock.end(); // the origin has nothing to say, and has not read yet
    duplex.close();
    await sleep(200);
    await assert.rejects(client.openTcp('127.0.0.1', o.port), /too many/);
    o.read();
    await opens(client, o.port);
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
