/**
 * Relay (reverse-mode) hub for `@johnhenry/wsh/server`: what lets a host that
 * cannot accept connections (behind NAT, or a browser tab) register with this
 * server, and an operator reach it through it.
 *
 *   peer      --ReverseRegister-->  hub   (a signed peer record, verified here)
 *   operator  --ReverseList----->   hub   (peers it may connect to)
 *   operator  --ReverseConnect-->   hub  --ReverseConnect(from_fingerprint)--> peer
 *   peer      --ReverseAccept---->  hub  --ReverseAccept------------------>  operator
 *   operator <==RelayForward{from_fingerprint, inner}==> peer     (bridged)
 *
 * Nothing is open by default: `canRegister` and `canConnect` both default to
 * "no". `from_fingerprint` is always the sender's own authenticated key, set
 * here and never taken from a payload; only the spec's `forwardable` message
 * types cross a bridge.
 *
 * By default there is one operator per peer, and the bridge lasts as long as
 * both connections: when either ends the hub closes the other, so no
 * half-bridged state (and no processes belonging to a departed operator)
 * outlives it. With `maxOperatorsPerPeer` > 1 a peer that states
 * `relay-multi-operator` in its ReverseAccept may be bridged to several
 * operators at once (#89): it addresses each reply with
 * `RelayForward.to_fingerprint`, and is told with a `ReverseClose` when one
 * operator leaves (instead of being closed). A peer that never stated it is
 * still held to one operator, and still closed when its operator leaves.
 */

import { cborEncode, cborDecode } from '../cbor.mjs';
import { fingerprint as fingerprintOf, importPublicKeyRaw, verifyPeerRecord } from '../auth.mjs';
import { MSG, isRelayForwardable, isRelayGatewayForwardable, relayForward, reversePeers, reverseReject, reverseClose } from '../messages.gen.mjs';
import { OPERATOR_PROOF_FEATURE } from '../operator-proof.mjs';
import { RELAY_GATEWAY_FEATURE } from '../features.mjs';
import { GATEWAY_LOSSLESS_FEATURE, GATEWAY_LISTEN_END_FEATURE } from '../gateway-channel.mjs';

import { Fifo, QUEUED_MESSAGE_COST } from './flow.mjs';

export const DEFAULT_MAX_PEERS = 1024;
export const DEFAULT_CONNECT_TIMEOUT_MS = 8000;
const MAX_FORWARD_BYTES = 8 * 1024 * 1024;
/** What the relay holds of one sender for a recipient that is slower (credit keeps one gateway connection to 256 KiB a direction, so this is more than a hundred of them). */
export const MAX_QUEUED_FORWARD_BYTES = 32 * 1024 * 1024;
const MAX_REMEMBERED_SEQS = 4096;
const MAX_CAPABILITIES = 32;
const MAX_FEATURES = 64;
const MAX_FEATURE_LENGTH = 128;
const MAX_OPERATOR_FEATURES = 16;
const SHORT_PREFIX_MIN = 8;

/** `ReverseReject.reason` for a peer that already has an operator (or a request awaiting its answer). */
/** `ReverseAccept.features` entry by which a peer says it serves several operators (addresses replies, understands `ReverseClose`). */
export const MULTI_OPERATOR_FEATURE = 'relay-multi-operator';
/** `ReverseReject.reason` for a peer that is answering another operator's request right now. */
export const BUSY_ANSWERING = 'busy: this peer is answering another operator\'s request (retry in a moment)';

export const BUSY_PEER = 'busy: this peer already has an operator (the relay bridges one operator per peer at a time; retry when it leaves)';
/** `ReverseReject.reason` for a multi-operator peer already at the relay's operator cap. */
export function busyPeerFull(max) {
  return `busy: this peer already has its maximum of ${max} operators (retry when one leaves)`;
}
/** `ReverseReject.reason` for an operator that already has a bridge, or a request in flight. */
export const BUSY_OPERATOR = 'busy: you already have a bridge or a pending connect on this relay (one at a time)';

const isStr = (v, max) => typeof v === 'string' && v.length <= max;

/**
 * A connection as the hub sees it.
 * @typedef {object} RelayHandle
 * @property {(msg: object) => unknown} send - deliver a message to that connection
 * @property {(why?: string) => void} close - end that connection; `why` is told to it
 * @property {(bytes: number) => void} [count] - so many more bytes (or, negative, fewer) that it sent are waiting here
 * @property {string} fingerprint - its authenticated key
 * @property {string} username
 */

/** Why an operator is ended that sends on while it has no more room; it gets this as the reason of the close. */
export const FLOODED_PEER = 'the host does not keep up with what this connection sends it';

/**
 * What the relay holds for ONE recipient: sends run in the order they were pushed, one at a time (each waits for the transport to take
 * the one before), and what is waiting is bounded by bytes for each sender. Past the bound the queue is dead for that sender: it refuses
 * this push and every later one and sends nothing more of it, so the recipient never sees a message with a hole before it.
 */
export class ForwardQueue {
  #next = new Fifo();
  #running = false;
  /** sender -> what waits from it */
  #bytes = new Map();
  #dead = new WeakSet();
  constructor(limitBytes) { this.limitBytes = limitBytes; }
  get bytes() { return [...this.#bytes.values()].reduce((a, b) => a + b, 0); }
  /**
   * @param {() => unknown} send
   * @param {number} size
   * @param {object} [from] - who sends it: the bound is for each sender, and only the one over it can send nothing more
   * @param {() => void} [done] - called when it was sent, or never will be
   * @returns {boolean} false: over the bound
   */
  push(send, size, from = this, done = () => {}) {
    const waiting = (this.#bytes.get(from) ?? 0) + size;
    if (this.isStopped(from) || waiting > this.limitBytes) { this.stop(from); done(); return false; }
    this.#bytes.set(from, waiting);
    this.#next.push({ send, size, from, done });
    if (!this.#running) { this.#running = true; void Promise.resolve().then(() => this.#run()); }
    return true;
  }
  /** Nothing more from this sender is sent, and what waits already is let go at once. */
  stop(from) {
    if (this.#dead.has(from)) return;
    this.#dead.add(from);
    for (const next of this.#next.remove((n) => n.from === from)) this.#settle(next);
  }
  isStopped(from) { return this.#dead.has(from); }
  #settle({ size, from, done }) {
    const left = this.#bytes.get(from) - size;
    if (left > 0) this.#bytes.set(from, left); else this.#bytes.delete(from);
    done();
  }
  async #run() {
    for (let next; (next = this.#next.shift());) {
      try { await next.send(); } catch { /* the recipient is gone */ }
      this.#settle(next);
    }
    this.#running = false;
  }
}

export class RelayHub {
  /** @type {Map<string, { handle: RelayHandle, meta: object }>} */
  #peers = new Map();
  /** operator -> the peer it is bridged to (an operator has one bridge). @type {Map<RelayHandle, RelayHandle>} */
  #operatorPeer = new Map();
  /** peer -> its bridged operators, by the operator's fingerprint. @type {Map<RelayHandle, Map<string, RelayHandle>>} */
  #peerOperators = new Map();
  /** peers that stated `relay-multi-operator` in their last ReverseAccept. @type {WeakSet<RelayHandle>} */
  #multiPeers = new WeakSet();
  /** peers that stated `relay-gateway` in their last ReverseAccept: the gateway's requests cross THEIR bridges (and no other). @type {WeakSet<RelayHandle>} */
  #gatewayPeers = new WeakSet();
  /** recipient handle -> what is queued for it (forwards are delivered in order, one at a time). @type {WeakMap<RelayHandle, ForwardQueue>} */
  #queues = new WeakMap();
  /** target handle -> { operator, timer } while a ReverseConnect awaits its answer */
  #pending = new Map();
  /** fingerprint -> the highest record seq ever accepted (survives disconnects, bounded). */
  #lastSeq = new Map();

  constructor({ canRegister, canConnect, maxPeers = DEFAULT_MAX_PEERS, maxOperatorsPerPeer = 1, connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS, onUnreachable, carryGateway = true, log = () => {} } = {}) {
    if (typeof carryGateway !== 'boolean') throw new TypeError('createWshServer: relay.carryGateway must be a boolean');
    /** Does this relay carry a reverse host's gateway requests (`relay-gateway`)? Only for a peer that asks, whatever this says. */
    this.carryGateway = carryGateway;
    for (const [name, fn] of [['canRegister', canRegister], ['canConnect', canConnect], ['onUnreachable', onUnreachable]]) {
      if (fn !== undefined && typeof fn !== 'function') throw new TypeError(`createWshServer: relay.${name} must be a function`);
    }
    if (!Number.isSafeInteger(maxOperatorsPerPeer) || maxOperatorsPerPeer < 1) throw new TypeError('createWshServer: relay.maxOperatorsPerPeer must be a positive integer');
    this.maxOperatorsPerPeer = maxOperatorsPerPeer;
    this.canRegister = canRegister ?? (() => false);
    this.canConnect = canConnect ?? (() => false);
    this.maxPeers = maxPeers;
    this.connectTimeoutMs = connectTimeoutMs;
    this.onUnreachable = onUnreachable;
    this.log = log;
  }

  get peerCount() { return this.#peers.size; }

  /** Fingerprints currently registered. */
  peerFingerprints() { return [...this.#peers.keys()]; }

  async #allowed(fn, ...args) {
    try { return (await fn(...args)) === true; } catch (e) { this.log(`relay policy threw: ${e.message}`); return false; }
  }

  /**
   * Verify and record a `ReverseRegister`. Resolves to `null` on success or a reason.
   * @param {RelayHandle} handle
   * @param {object} msg
   * @param {{ username: string, fingerprint: string }} who - the authenticated connection
   */
  async register(handle, msg, who) {
    // Cheap structural checks first, then policy, then the signature (the expensive part).
    if (!(msg.public_key instanceof Uint8Array) || !(msg.record_signature instanceof Uint8Array)) return 'missing signed-record fields';
    const seq = typeof msg.seq === 'bigint' ? Number(msg.seq) : msg.seq;
    if (!Number.isSafeInteger(seq) || seq < 0) return 'missing or invalid record seq';
    if (!isStr(msg.username, 64) || !isStr(msg.peer_type ?? 'host', 64) || !isStr(msg.shell_backend ?? 'pty', 64)) return 'malformed record';
    const caps = msg.capabilities ?? [];
    if (!Array.isArray(caps) || caps.length > MAX_CAPABILITIES || !caps.every((c) => isStr(c, 64))) return 'malformed capabilities';
    if ((await fingerprintOf(msg.public_key)) !== who.fingerprint) return 'public_key does not match the authenticated identity';

    if (!(await this.#allowed(this.canRegister, { username: who.username, fingerprint: who.fingerprint }, {
      username: msg.username, capabilities: caps, peerType: msg.peer_type ?? 'host', shellBackend: msg.shell_backend ?? 'pty',
    }))) return 'registration not permitted';

    const previous = this.#lastSeq.get(who.fingerprint);
    if (previous !== undefined && seq <= previous) return `stale record (seq ${seq} <= ${previous})`;

    let key;
    try { key = await importPublicKeyRaw(msg.public_key); } catch { return 'malformed public_key'; }
    let ok = false;
    try {
      ok = await verifyPeerRecord(key, msg.record_signature, {
        username: msg.username,
        peerType: msg.peer_type,
        shellBackend: msg.shell_backend,
        capabilities: msg.capabilities,
        supportsAttach: msg.supports_attach,
        supportsReplay: msg.supports_replay,
        supportsEcho: msg.supports_echo,
        supportsTermSync: msg.supports_term_sync,
        seq,
      });
    } catch { ok = false; }
    if (!ok) return 'record signature does not verify';

    // Re-check after the awaits: a concurrent registration may have moved the counter.
    const latest = this.#lastSeq.get(who.fingerprint);
    if (latest !== undefined && seq <= latest) return `stale record (seq ${seq} <= ${latest})`;
    const existing = this.#peers.get(who.fingerprint);
    if (!existing && this.#peers.size >= this.maxPeers) return 'relay is full';

    this.#lastSeq.delete(who.fingerprint);
    this.#lastSeq.set(who.fingerprint, seq);
    while (this.#lastSeq.size > MAX_REMEMBERED_SEQS) this.#lastSeq.delete(this.#lastSeq.keys().next().value);

    if (existing && existing.handle !== handle) {
      // The same key came back on a new connection: the old one is dead or superseded.
      this.#peers.delete(who.fingerprint);
      this.drop(existing.handle);
      existing.handle.close();
    }
    this.#peers.set(who.fingerprint, {
      handle,
      meta: {
        fingerprint: who.fingerprint,
        fingerprint_short: who.fingerprint.slice(0, 12),
        username: msg.username,
        capabilities: [...caps],
        peer_type: msg.peer_type ?? 'host',
        shell_backend: msg.shell_backend ?? 'pty',
        source: 'wsh-relay',
        supports_attach: !!msg.supports_attach,
        supports_replay: !!msg.supports_replay,
        supports_echo: !!msg.supports_echo,
        supports_term_sync: !!msg.supports_term_sync,
        last_seen: Date.now(),
        public_key: msg.public_key,
        seq,
        record_signature: msg.record_signature,
      },
    });
    this.log(`relay: peer registered ${who.fingerprint.slice(0, 12)} (${msg.username})`);
    return null;
  }

  /** Is this connection a registered peer? Refreshes its `last_seen` when it is. */
  touch(handle) {
    const e = this.#peers.get(handle.fingerprint);
    if (e && e.handle === handle) e.meta.last_seen = Date.now();
  }

  /** The peers `who` is allowed to connect to -- an operator sees only what it could reach. */
  async list(who) {
    const out = [];
    for (const { meta, handle } of this.#peers.values()) {
      if (handle.fingerprint === who.fingerprint) continue;
      if (await this.#allowed(this.canConnect, who, { fingerprint: meta.fingerprint, username: meta.username, capabilities: meta.capabilities })) out.push({ ...meta });
    }
    return reversePeers({ peers: out });
  }

  #find(target) {
    if (typeof target !== 'string') return undefined;
    const exact = this.#peers.get(target);
    if (exact) return exact;
    if (target.length < SHORT_PREFIX_MIN) return undefined;
    const hits = [...this.#peers.values()].filter((p) => p.meta.fingerprint.startsWith(target));
    return hits.length === 1 ? hits[0] : undefined;
  }

  /** `ReverseConnect` from `operator`: forward it to the target, with the identity the hub knows. */
  async connect(operator, msg) {
    const reject = (reason) => operator.send(reverseReject({ targetFingerprint: String(msg.target_fingerprint ?? ''), username: msg.username ?? '', reason }));
    const target = this.#find(msg.target_fingerprint);
    if (!target && this.onUnreachable) {
      // Tell the host application nobody is registered under that name (it may know another way to reach them, e.g. a
      // push notification). Fire and forget: it never changes the answer, and a throw is logged, not propagated.
      try {
        Promise.resolve(this.onUnreachable({ username: operator.username, fingerprint: operator.fingerprint }, String(msg.target_fingerprint ?? ''), { username: msg.username }))
          .catch((e) => this.log(`relay onUnreachable threw: ${e.message}`));
      } catch (e) { this.log(`relay onUnreachable threw: ${e.message}`); }
    }
    // Unknown, unreachable-by-policy and self look the same to the caller.
    if (!target || target.handle === operator
      || !(await this.#allowed(this.canConnect, { username: operator.username, fingerprint: operator.fingerprint }, {
        fingerprint: target.meta.fingerprint, username: target.meta.username, capabilities: target.meta.capabilities,
      }))) return reject('no such peer');
    if (this.#peers.get(target.meta.fingerprint) !== target) return reject('no such peer');
    // One bridge per operator. A peer serves one operator unless the relay allows more AND the peer said it can
    // address them (RelayForward.to_fingerprint) and be told when one leaves (ReverseClose); it also answers one
    // request at a time, since a ReverseAccept does not name the operator it answers.
    if (this.bridged(operator) || [...this.#pending.values()].some((p) => p.operator === operator)) {
      return reject(BUSY_OPERATOR);
    }
    if (this.#pending.has(target.handle)) return reject(this.maxOperatorsPerPeer > 1 ? BUSY_ANSWERING : BUSY_PEER);
    const serving = this.#peerOperators.get(target.handle);
    if (serving?.size) {
      if (this.maxOperatorsPerPeer < 2 || !this.#multiPeers.has(target.handle)) return reject(BUSY_PEER);
      if (serving.has(operator.fingerprint)) return reject(BUSY_OPERATOR);
      if (serving.size >= this.maxOperatorsPerPeer) return reject(busyPeerFull(this.maxOperatorsPerPeer));
    }
    const timer = setTimeout(() => {
      if (this.#pending.get(target.handle)?.operator !== operator) return;
      this.#pending.delete(target.handle);
      reject('peer did not respond');
    }, this.connectTimeoutMs);
    timer.unref?.();
    this.#pending.set(target.handle, { operator, timer });
    // The relay speaks for the operator's identity; whatever the client wrote in these fields is discarded.
    const forwarded = {
      type: MSG.REVERSE_CONNECT,
      target_fingerprint: target.meta.fingerprint,
      username: operator.username,
      from_fingerprint: operator.fingerprint,
    };
    // What the operator says it can do (#117), bounded; it is the operator's own claim and decides nothing here.
    // Only to a peer that advertised `operator-proof` in its registered record: a released peer (rust-v0.6 to v0.8) rejects
    // the field outright (its generated types deny unknown fields), which the operator would see as a timeout. Stripped,
    // that peer answers as it always did, without a challenge; an operator that insists on proof then fails at once.
    const peerCanProve = (target.meta.capabilities ?? []).includes(OPERATOR_PROOF_FEATURE);
    // #286: a peer whose record lists `gateway` (a host that serves the gateway behind this relay, which can decode the field) is also sent the operator's
    // `gateway-lossless-close` and nothing else of it (it cannot answer a proof it did not list); a peer that lists neither is sent none of it.
    // #350: and `gateway-listen-end` (#346), the operator's request to be told when the host ends one of its listeners.
    const peerHasGateway = (target.meta.capabilities ?? []).includes('gateway');
    if ((peerCanProve || peerHasGateway) && Array.isArray(msg.features) && msg.features.length <= MAX_OPERATOR_FEATURES && msg.features.every((f) => isStr(f, MAX_FEATURE_LENGTH))) {
      const sent = peerCanProve ? [...msg.features] : msg.features.filter((f) => f === GATEWAY_LOSSLESS_FEATURE || f === GATEWAY_LISTEN_END_FEATURE);
      if (sent.length) forwarded.features = sent;
    }
    target.handle.send(forwarded);
    this.log(`relay: ${operator.fingerprint.slice(0, 12)} -> ${target.meta.fingerprint.slice(0, 12)} requested`);
  }

  /** `ReverseAccept` / `ReverseReject` from a peer, answering a pending `connect`. */
  answer(peer, msg) {
    const p = this.#pending.get(peer);
    if (!p) return;
    clearTimeout(p.timer);
    this.#pending.delete(peer);
    // The answer names the answering peer, not whatever it wrote; its features claim is bounded.
    const answer = { ...msg, target_fingerprint: peer.fingerprint };
    if (msg.type === MSG.REVERSE_ACCEPT) {
      if (Array.isArray(msg.features) && msg.features.length <= MAX_FEATURES && msg.features.every((f) => isStr(f, MAX_FEATURE_LENGTH))) answer.features = [...msg.features];
      else delete answer.features;
    }
    p.operator.send(answer);
    if (msg.type === MSG.REVERSE_ACCEPT) {
      if (Array.isArray(answer.features) && answer.features.includes(MULTI_OPERATOR_FEATURE)) this.#multiPeers.add(peer);
      else this.#multiPeers.delete(peer);
      if (Array.isArray(answer.features) && answer.features.includes(RELAY_GATEWAY_FEATURE)) this.#gatewayPeers.add(peer);
      else this.#gatewayPeers.delete(peer);
      this.#operatorPeer.set(p.operator, peer);
      let ops = this.#peerOperators.get(peer);
      if (!ops) this.#peerOperators.set(peer, ops = new Map());
      ops.set(p.operator.fingerprint, p.operator);
      this.log(`relay: bridged ${p.operator.fingerprint.slice(0, 12)} <-> ${peer.fingerprint.slice(0, 12)}`);
    }
  }

  /**
   * `ReverseChallenge` from a peer to the operator whose `ReverseConnect` it is answering (#117). Carried, not
   * interpreted: the relay cannot forge it (the peer signed it) and gains nothing by reading it.
   */
  challenge(peer, msg) {
    const p = this.#pending.get(peer);
    if (!p || !(msg.public_key instanceof Uint8Array) || !(msg.signature instanceof Uint8Array) || !(msg.nonce instanceof Uint8Array)
      || !isStr(msg.session_id, 256) || !isStr(msg.operator_fingerprint, 256) || msg.public_key.length > 64 || msg.signature.length > 128 || msg.nonce.length > 64) return;
    p.operator.send({
      type: MSG.REVERSE_CHALLENGE,
      target_fingerprint: peer.fingerprint,
      public_key: msg.public_key,
      operator_fingerprint: msg.operator_fingerprint,
      nonce: msg.nonce,
      session_id: msg.session_id,
      signature: msg.signature,
    });
  }

  /** `ReverseProof` from an operator to the peer it has a pending `ReverseConnect` with (#117). */
  proof(operator, msg) {
    for (const [target, p] of this.#pending) {
      if (p.operator !== operator) continue;
      if (!(msg.public_key instanceof Uint8Array) || !(msg.signature instanceof Uint8Array) || !(msg.nonce instanceof Uint8Array)
        || !isStr(msg.session_id, 256) || !isStr(msg.username, 64) || msg.public_key.length > 64 || msg.signature.length > 128 || msg.nonce.length > 64) return;
      target.send({
        type: MSG.REVERSE_PROOF,
        target_fingerprint: target.fingerprint,
        public_key: msg.public_key,
        username: msg.username,
        nonce: msg.nonce,
        session_id: msg.session_id,
        signature: msg.signature,
        from_fingerprint: operator.fingerprint,
      });
      return;
    }
  }

  /** Is `handle` one end of a bridge? */
  bridged(handle) {
    return this.#operatorPeer.has(handle) || (this.#peerOperators.get(handle)?.size ?? 0) > 0;
  }

  /** Is `handle` an operator on a bridge? */
  operates(handle) { return this.#operatorPeer.has(handle); }

  /** Fingerprints of the operators bridged to the peer with this fingerprint. */
  operatorsOf(peerFingerprint) {
    const peer = this.#peers.get(peerFingerprint)?.handle;
    return peer ? [...(this.#peerOperators.get(peer)?.keys() ?? [])] : [];
  }

  /**
   * Carry a message across `handle`'s bridge. A plain forwardable message is
   * wrapped; a `RelayForward` the client wrote itself is unwrapped, its inner
   * checked, and re-wrapped -- either way `from_fingerprint` is the sender's
   * authenticated key. A peer serving several operators names the recipient
   * with `to_fingerprint` (never set on what is delivered); with one operator
   * it may leave it out. Returns false when there is no bridge.
   */
  forward(handle, msg) {
    const partner = this.#recipient(handle, msg);
    if (partner === undefined) return false;
    if (partner === null) return true; // bridged, but the message could not be addressed: dropped (and logged)
    // The gateway's requests cross only a bridge whose PEER stated `relay-gateway` (the peer is `handle` itself, or the operator's partner).
    const peer = this.#operatorPeer.get(handle) ?? handle;
    const carriesGateway = this.carryGateway && this.#gatewayPeers.has(peer);
    const crosses = (type) => isRelayForwardable(type) || (carriesGateway && isRelayGatewayForwardable(type));
    let inner;
    if (msg.type === MSG.RELAY_FORWARD) {
      if (!(msg.inner instanceof Uint8Array) || msg.inner.byteLength > MAX_FORWARD_BYTES) { this.log('relay: dropped an oversized or malformed RelayForward'); return true; }
      let decoded;
      try { decoded = cborDecode(msg.inner); } catch { this.log('relay: dropped a RelayForward with an undecodable inner'); return true; }
      if (!decoded || typeof decoded.type !== 'number' || !crosses(decoded.type)) {
        this.log(`relay: dropped a RelayForward wrapping a non-forwardable type ${decoded?.type}`);
        return true;
      }
      inner = msg.inner;
    } else {
      if (!crosses(msg.type)) return false;
      inner = cborEncode(msg);
    }
    this.#deliver(partner, relayForward({ fromFingerprint: handle.fingerprint, inner }), inner.byteLength, handle);
    return true;
  }

  /**
   * Hand a forward to its recipient: in order, one at a time (the transport's own flow control is waited for, so a slow reader is not
   * overrun and a later message cannot overtake an earlier one), with a bound on what is queued for it.
   *
   * An operator is held up at its window while its peer's link is behind, as if it were connected to the peer itself. One that sends on
   * regardless is ended, and never the peer, which may serve others.
   *
   * A peer is not held up for one of its operators. An operator that does not keep up past the bound is not given a hole in what it
   * receives: its connection is ended, with a closed transport and no later frame.
   */
  #deliver(partner, message, size, from) {
    let q = this.#queues.get(partner);
    if (!q) this.#queues.set(partner, q = new ForwardQueue(MAX_QUEUED_FORWARD_BYTES));
    if (q.isStopped(from)) return; // it is being ended
    const send = () => partner.send(message);
    const cost = size + QUEUED_MESSAGE_COST;
    if (!this.#operatorPeer.has(from)) {
      if (q.push(send, cost, from)) return;
      this.log(`relay: ${partner.fingerprint.slice(0, 12)} is not keeping up with what is forwarded to it; ending its connection`);
      partner.close();
      return;
    }
    from.count?.(cost);
    if (q.push(send, cost, from, () => from.count?.(-cost))) return;
    this.log(`relay: ${from.fingerprint.slice(0, 12)} sends more than its peer takes; ending its connection`);
    from.close(FLOODED_PEER);
  }

  /**
   * Who `msg` from `handle` goes to: the partner handle; `undefined` if `handle` has no bridge (the caller
   * treats the message as an ordinary one); `null` if it has one but the recipient cannot be determined.
   */
  #recipient(handle, msg) {
    const peer = this.#operatorPeer.get(handle);
    if (peer) return peer; // an operator has exactly one bridge
    const operators = this.#peerOperators.get(handle);
    if (!operators || operators.size === 0) return undefined;
    const to = msg.type === MSG.RELAY_FORWARD ? msg.to_fingerprint : undefined;
    if (to !== undefined) {
      const operator = typeof to === 'string' ? operators.get(to) : undefined;
      if (operator) return operator;
      this.log(`relay: dropped a forward from ${handle.fingerprint.slice(0, 12)} addressed to ${typeof to === 'string' ? to.slice(0, 12) : '?'}, which is not one of its operators`);
      return null;
    }
    if (operators.size === 1) return operators.values().next().value;
    this.log(`relay: dropped an unaddressed forward from ${handle.fingerprint.slice(0, 12)}, which serves ${operators.size} operators (to_fingerprint is required)`);
    return null;
  }

  /** A connection ended: forget it, and end the bridge it was part of. */
  drop(handle) {
    const entry = this.#peers.get(handle.fingerprint);
    if (entry && entry.handle === handle) this.#peers.delete(handle.fingerprint);
    const p = this.#pending.get(handle);
    if (p) { clearTimeout(p.timer); this.#pending.delete(handle); p.operator.send(reverseReject({ targetFingerprint: handle.fingerprint, username: '', reason: 'peer went away' })); }
    for (const [target, pend] of this.#pending) {
      if (pend.operator === handle) { clearTimeout(pend.timer); this.#pending.delete(target); }
    }
    // An operator leaving.
    const peer = this.#operatorPeer.get(handle);
    if (peer) {
      this.#operatorPeer.delete(handle);
      this.#queues.get(peer)?.stop(handle); // the peer hears that it left, and nothing of it after that
      const operators = this.#peerOperators.get(peer);
      operators?.delete(handle.fingerprint);
      if (this.maxOperatorsPerPeer > 1 && this.#multiPeers.has(peer)) {
        // The peer serves others too (or may serve more): tell it which operator left instead of closing it.
        peer.send(reverseClose({ targetFingerprint: handle.fingerprint, reason: 'operator left' }));
      } else {
        this.#peerOperators.delete(peer);
        peer.close();
      }
    }
    // A peer leaving: every operator bridged to it goes with it.
    const operators = this.#peerOperators.get(handle);
    if (operators) {
      this.#peerOperators.delete(handle);
      for (const operator of operators.values()) {
        this.#operatorPeer.delete(operator);
        operator.close();
      }
    }
  }

  /** Server shutdown. */
  closeAll() {
    for (const p of this.#pending.values()) clearTimeout(p.timer);
    this.#pending.clear();
    this.#operatorPeer.clear();
    this.#peerOperators.clear();
    this.#peers.clear();
  }
}
