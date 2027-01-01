/**
 * The options `createWshServer` takes, and the warning about others: a misspelled one used to do nothing, without a word.
 *
 * `test/server-unknown-options.test.mjs` compares this list with `index.d.ts`, the JSDoc and the code, so an option that is added there has to be added
 * here too.
 */

import { GATEWAY_OPTIONS } from '../gateway-shape.mjs';

/** Option names -> `null` (what is in it is not looked at), or what may be in it: `{ keys }`, or `{ each }` for a map whose names are the embedder's. */
const names = (...list) => Object.fromEntries(list.map((name) => [name, null]));

const EXEC = { keys: names('cwd', 'env', 'shell', 'timeoutMs', 'clientEnv', 'run') };
// The last five: `pty` can be the `node-pty` module itself.
const PTY = { keys: names('spawn', 'shell', 'cwd', 'env', 'term', 'clientEnv', 'fork', 'createTerminal', 'open', 'native', 'default') };
// Without a `root` it is the embedder's own object of file operations.
const FS = { when: (fs) => typeof fs.root === 'string', keys: names('root', 'readOnly', 'maxFileBytes') };
const ENDPOINTS = { each: { keys: names('open', 'authorize', 'halfCloseIdleMs') } };

/** @internal */
export const KNOWN_OPTIONS = {
  keys: {
    ...names('host', 'port', 'tls', 'rpcMaxMessageBytes', 'rpcMaxInflight', 'sessionSecret', 'extensions', 'bindTimeoutMs', 'connectionTtlMs', 'sealTimeoutMs',
      'loginTimeoutMs', 'requireChannelBinding', 'sealSession', 'onSealed', 'onLog', 'onShare', 'onRefused', 'requireTarget', 'usernamePattern'),
    auth: {
      keys: {
        ...names('authorizedKeys', 'authorize', 'password'),
        rateLimit: { keys: names('maxFailures', 'windowMs', 'lockoutMs', 'failureDelayMs', 'key', 'now') },
      },
    },
    exec: EXEC,
    pty: PTY,
    fs: FS,
    hostKey: { when: (key) => typeof key.file === 'string', keys: names('file') },
    mcp: { keys: names('tools', 'client', 'authorize', 'maxConcurrent', 'timeoutMs') },
    rpc: { keys: { 'wsh-fs': FS }, more: true },
    sessions: { keys: names('detachTtlMs', 'maxDetached', 'ringBytes', 'sessionSecret') },
    relay: { keys: names('canRegister', 'canConnect', 'onUnreachable', 'maxPeers', 'maxOperatorsPerPeer', 'carryGateway', 'connectTimeoutMs') },
    gateway: {
      keys: {
        ...names(...GATEWAY_OPTIONS),
        socks: { keys: names('host', 'port') },
        unix: { keys: names('connect', 'listen', 'replaceStale', 'maxListeners') },
        reverse: { keys: names('enabled', 'bindAddr', 'allowBindAddrs', 'ports', 'maxListeners', 'maxConnectionsPerListener', 'backlog', 'idleMs') },
        udp: { keys: names('datagrams', 'maxFlows', 'packetsPerSecondPerFlow', 'packetsPerSecondPerClient', 'bytesPerSecondPerClient', 'oversize') },
        endpoints: ENDPOINTS,
      },
    },
    webTransport: {
      keys: {
        ...names('port', 'host', 'path', 'cert', 'privKey', 'secret'),
        selfSigned: { keys: names('hosts', 'validityDays', 'rotate', 'prepareBeforeMs', 'activateBeforeMs', 'now') },
      },
    },
    targets: { each: { keys: { ...names('description', 'authorize'), exec: EXEC, pty: PTY, fs: FS, endpoints: ENDPOINTS } } },
  },
};

/** An object of options and not, for example, an instance of a class or a module, which has things of its own in it. */
function isPlain(value) {
  if (value === null || typeof value !== 'object' || Symbol.toStringTag in value) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === null || Object.getPrototypeOf(proto) === null;
}

/** Changes from `a` to `b`: a letter more, less or another, or two that changed places. */
function distance(a, b) {
  let before = [];
  let row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) {
      next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) next[j] = Math.min(next[j], before[j - 2] + 1);
    }
    before = row;
    row = next;
  }
  return row[b.length];
}

/** The known name that `name` may have been meant to be. */
function nearest(name, known) {
  const plain = (s) => s.toLowerCase().replace(/[-_]/g, '');
  const wanted = plain(name);
  let best;
  let least = wanted.length < 6 ? 2 : 3; // fewer changes than this
  for (const candidate of known) {
    if (Math.abs(candidate.length - wanted.length) > 2) continue;
    const d = distance(wanted, plain(candidate));
    if (d < least) [best, least] = [candidate, d];
  }
  return best;
}

const MAX_NAME = 80;
/** A name to show on a terminal: what could move the cursor or reorder the text is written as an escape. */
const shown = (path) => JSON.stringify(path.length > MAX_NAME ? `${path.slice(0, MAX_NAME)}...` : path)
  .replace(/[\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

function collect(value, known, path, found) {
  if (!isPlain(value) || (known.when && !known.when(value))) return;
  for (const name of Object.keys(value)) {
    const inner = known.each ?? (Object.hasOwn(known.keys, name) ? known.keys[name] : undefined);
    if (inner) collect(value[name], inner, `${path}${name}.`, found);
    else if (inner === undefined && !known.more) {
      const near = nearest(name, Object.keys(known.keys));
      found.push(shown(path + name) + (near ? ` (did you mean ${shown(path + near)}?)` : ''));
    }
  }
}

/** One warning that names every option `createWshServer` does not know. Names only: a value can be a secret. */
export function warnUnknownOptions(options) {
  const found = [];
  collect(options, KNOWN_OPTIONS, '', found);
  if (found.length) process.emitWarning(`createWshServer: unknown option${found.length > 1 ? 's' : ''}, ignored: ${found.join(', ')}`, { code: 'WSH_UNKNOWN_OPTION' });
}
