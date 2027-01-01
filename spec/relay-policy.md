# Relay policy format, version 1

Status: **version 1, approved** ([#364](https://github.com/johnhenry/wsh/issues/364); maintainer decision on
[#365](https://github.com/johnhenry/wsh/pull/365), 2026-12-12). The schema is [`relay-policy.schema.json`](relay-policy.schema.json)
(JSON Schema 2020-12) and the vectors are [`relay-policy.vectors.json`](relay-policy.vectors.json);
`test/relay-policy-spec.test.mjs` checks that the three agree. The implementation is `@johnhenry/wsh/relay-policy`
(`src/relay-policy.mjs`; see "Reading it in code" below): it runs every vector, and is checked against the schema on a few
thousand mutated documents.

One JSON document says, for a relay that dials out on a client's behalf:

- **who** may use it (`allowedOrigins`, `allowedKeys`);
- **to which hosts and ports** (`destinations`, `ports`, `udp`, `addresses`);
- **with which caps** (`caps`), and whether the optional registry proxy is on (`registryProxy`).

The readers it is written for:

- the transport-neutral Wisp core ([#363](https://github.com/johnhenry/wsh/issues/363)), which applies it;
- the wsh local relay, `wsh wisp` ([#362](https://github.com/johnhenry/wsh/issues/362)), which reads it from a file;
- browsermesh egress grants ([johnhenry/browsermesh#487](https://github.com/johnhenry/browsermesh/issues/487)), which embed
  its stream rules per grant;
- any other relay that adopts it: a hosting platform's relay feature is being designed with these same settings.

## The one rule: missing or invalid means refuse everything

A relay that has no valid policy serves nothing. Never "allow all", never "the defaults".

- **Missing:** no file, an empty file, or no policy given to the API.
- **Does not parse:** not JSON (comments and trailing commas included: the file is plain JSON).
- **Invalid:** fails the schema, or fails a rule under [Rules beyond the schema](#rules-beyond-the-schema). One bad entry
  makes the whole document invalid. A reader does not drop the bad entry and keep the rest, because the rest was written on
  the assumption that the bad entry applied.
- **Unknown version:** `version` other than one the reader implements.

What each reader does with a refusal:

| Situation | What the reader does |
| --- | --- |
| a command starts with a missing or invalid policy | exits non-zero before binding anything and prints why (the path, the field, the rule) |
| a library is given a missing or invalid policy | throws at construction (`TypeError`), so nothing is created that could serve |
| a running relay reloads and the new document is invalid | refuses every new client and stream, ends the open ones with reason `policy-invalid`, and says so; it does not keep the old policy (see open question 4) |
| a valid document that admits nobody (no origin and no key) | valid. The relay starts, prints that it admits nobody, and refuses every client |

## Fields

Every field but `version` is optional. An absent field takes its default. `null` is not "absent": it is a type error.

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `version` | `1` | required | The format version. |
| `description` | string, at most 1024 characters | none | Free text for people. A relay never reads it. |
| `$schema` | string | none | Ignored; lets an editor find the schema. |
| `allowedOrigins` | list of origins | `[]` | Web pages that may use the relay, by the WebSocket `Origin` header. |
| `allowedKeys` | list of key hashes | `[]` | Peers that may use the relay over a peer link, by key. |
| `destinations` | list of hostport patterns | absent: any host | Narrows the hosts a stream may name. |
| `ports` | list of ports and ranges | `[80, 443]` | Destination ports, TCP and UDP. 25, 465 and 587 are always refused. |
| `udp` | boolean | `false` | Whether UDP streams are served at all. |
| `addresses` | `["public"]` | `["public"]` | Address classes that may be dialled, judged on the address actually dialled. |
| `caps` | object | see [Caps](#caps) | Bounds on streams, bytes and time. |
| `registryProxy` | `{ enabled, allow }` | `{ "enabled": false, "allow": [] }` | An HTTP fetch to container registries. |

### `allowedOrigins`

Exact web origins in serialized form: `scheme://host`, plus `:port` only when it is not the scheme's default. Lower case, no
path, no trailing slash, no wildcard. `http` and `https` only. IPv6 hosts are in brackets.

```
https://containers.example          yes
http://localhost:5173               yes (a development page)
http://[::1]:8080                   yes
https://containers.example:443      no: the default port is never written, so it could never equal an Origin header
https://containers.example/         no: trailing slash
https://*.containers.example        no: no wildcard
null                                no: an opaque origin (a sandboxed frame, a file: page) cannot be allowed
```

A WebSocket client is admitted when its `Origin` header equals an entry, byte for byte. A client with no `Origin` header is
refused. **What this protects, and what it does not.** A browser sets `Origin` and a page cannot change it, so the list stops
*other web pages* the person visits from using the relay. A program that is not a browser can send any `Origin` it likes, so
on a loopback relay the list does not stop other programs on the same computer, and on a public relay it does not stop
anyone with a WebSocket library. A public relay that must know its clients needs a key (a peer link, `allowedKeys`), a
token in front of it, or both. Say so in the relay's own documentation.

### `allowedKeys`

The SHA-256 of a peer's raw Ed25519 public key, in either of its two spellings: a wsh fingerprint (64 lower-case hex digits)
or a browsermesh pod id (43 base64url characters). They are one hash (`@johnhenry/wsh/identity`: `fingerprintToPodId`,
`podIdToFingerprint`), so a reader converts before comparing, and listing both spellings of one key admits one peer.

A peer is admitted when the identity its transport *verified* (the key the session or link is bound to) is listed. Never a
field of a message, never a name a relay assigned.

A client is admitted when it matches a list for its kind of transport: a WebSocket client by `allowedOrigins`, a peer-link
client by `allowedKeys`. An origin never admits a peer, and a key never admits a WebSocket client.

### `destinations`

Optional. Absent, a stream may name any host that the address and port rules admit. Present, a stream must match an entry
**and** the `ports` list **and** the address rule; a destination entry never widens `ports` or `addresses`.

An entry is the `hostport` of [`capabilities.md`](capabilities.md#grammar) (`host ":" port`), the notation written in
[`hostport.md`](hostport.md), restricted to this format's class (`relay-destination`):

| Host | Matches | Notes |
| --- | --- | --- |
| `example.com` | exactly that name, any case | |
| `*.example.com` | any name below it, at any depth, never the apex | at least two labels after the star: `*.com` is refused |
| `93.184.216.34` | a stream that names exactly that IPv4 literal | four canonical decimal octets: `127.1`, `0x7f.1`, `010.0.0.1` are refused (#360) |
| `[2606:2800:220:1::1]` | a stream that names exactly that IPv6 literal | |
| `*` | | refused: leave `destinations` out instead |

A port is one number or `*` (then `ports` decides). A name entry matches a stream that names the name, never one that names
an address the name resolves to, and the reverse: no rule ever resolves a name to see whether it matches.

### `ports`

Whole numbers 1 to 65535, or ranges written `"LOW-HIGH"` with LOW below HIGH (one port is written as a number). They apply to
TCP and, when `udp` is on, to UDP. Overlaps are allowed and merge. An empty list is valid and serves no stream.

**25, 465 and 587 are always refused**, whatever is listed: a relay is never a mail relay. A document that lists them is still
valid (so a range like `"1-1024"` can be written), and the relay says at start that they are refused. A reader may be stricter
for its own reasons (browsermesh egress also refuses UDP 53, because name lookup is its own form there).

### `udp`

`false` by default: TCP only. With `true`, a UDP stream is judged like a TCP one (ports, addresses, destinations, caps). A
relay that does not implement UDP refuses UDP streams whatever this says.

### `addresses`

The address classes a relay may dial, named as in [`address-class.vectors.json`](address-class.vectors.json). Version 1 has
one mode, `["public"]`: globally routable unicast only. It is judged on **the address actually dialled**: a name is resolved
once, every answer is checked, and the relay connects to an address that passed, never to the name again (so a name that
resolves to a public address for the check and a private one for the connection, DNS rebinding, cannot get through). An
IPv6 address that carries an IPv4 one (IPv4-mapped `::ffff:0:0/96`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) is judged by the
IPv4 address it carries. Teredo (`2001::/32`) is never public, whatever it carries; the local-use NAT64 prefix
`64:ff9b:1::/48` and the IPv4-compatible form are reserved. The vectors file is the authority on every class, and wsh's
`@johnhenry/wsh/address-guard` (`resolveChecked`, `dialChecked`) is the implementation that runs it.

A list, not a string, so that a later version can add a class (for example a private network the owner names) without
changing the field's type. A version 1 reader refuses any other value.

### Caps

Every cap is a finite positive whole number: there is no way to say "unlimited". A cap that is absent takes its default;
`caps: {}` is all defaults. A **connection** is one Wisp connection (one WebSocket, one data channel, one channel), a
**stream** is one Wisp stream inside it, and a **client** is one admitted identity: an origin together with the remote
address of the WebSocket (so on a loopback relay, one origin), or one peer key.

| Cap | Default | Counts | When it is reached |
| --- | --- | --- | --- |
| `perClient` | 32 | open streams of one client, over all its connections | a new stream is refused |
| `total` | 128 | open streams of the whole relay | a new stream is refused |
| `streamsPerConnection` | 32 | open streams in one connection | a new stream is refused |
| `bytesPerConnection` | 1073741824 (1 GiB) | bytes over the life of one connection, both directions, all its streams | the connection ends |
| `perHost` | 8 | open streams of one client to one destination address (the address actually dialled) | a new stream is refused |
| `idleTimeout` | 300 (seconds) | a stream with no byte either way; a connection with no open stream and no frame | that stream, or that connection, ends |

A stream that the client has closed no longer counts, but its socket can stay open for a while, to send what the client sent before. Such sockets
have a limit of their own, of the same size: `perClient` for one client and `total` for the relay. No stream is refused for them. It counts those
that have sent everything and whose destination has sent nothing since: over the limit the oldest of them is closed at once. The
others are not closed for another one. So over the limit, a destination that sends just before or after its socket was closed can
miss bytes that it had not taken yet.

`perHost` counts by the dialled address rather than the name a client wrote, because names are free to invent (any number of
names can point at one address) and the address is what is being protected. It counts the address, not its text: every spelling of
an IPv6 address is one address, and an IPv4-mapped, NAT64 or 6to4 address is the IPv4 address it carries.

### `registryProxy`

Some clients (a container engine in a page pulling an image) need HTTPS to a registry but cannot run TLS over a raw stream.
`registryProxy` lets the relay make that request for them. **The relay is the HTTP client, so it sees the URLs, the headers
(credentials included) and the bodies in plaintext, and could alter them.** Off unless `enabled: true`. `allow` lists the
registry hosts in the same hostport notation as `destinations` (redirects to a blob store must be listed too; a redirect to a
host that is not listed is refused). The address and port rules apply to it as to a stream. `enabled: true` with an empty
`allow` is valid and serves nothing. How the proxy is reached (a path on the relay's HTTP listener) is the relay's business,
not this format's.

## Rules beyond the schema

A JSON schema cannot say everything. A document that passes the schema and breaks one of these is invalid (vectors `by: rule`):

1. A port range has LOW below HIGH, both at most 65535.
2. An origin's port is at most 65535 and is not the scheme's default (443 for `https`, 80 for `http`). A bracketed origin
   host is a valid IPv6 address.
3. A destination or registry host that is all digits and dots is four canonical decimal octets (no leading zero, each at most
   255). A bracketed host is a valid IPv6 address. A destination port is at most 65535.
4. A pod id is the base64url of 32 bytes, so its last character is one of `AEIMQUYcgkosw048`.

## Unknown fields are refused

At every level. A misspelt field (`allowedOrigin`, `caps.perclient`) that a reader ignored would leave a default in force that
the author meant to change, and a field from a newer version that a reader ignored could be a restriction the author relied
on. So a version 1 reader refuses the document. The only free-text field is `description`.

## Versioning

- `version` is a whole number and is required.
- A reader implements a set of versions and refuses every other one (refuse everything).
- Any new field, any new value of an enumerated field (a new address class), and any change of a default is a new version.
  Because unknown fields are refused, there is no "minor" version that an older reader could half-understand.
- A relay that implements version 2 keeps reading version 1 documents with version 1's defaults.
- The schema's `$id` names the version-1 file; a version 2 schema is a new file.

## Embedding: `streamRules`

A system that already says who may use it embeds only the part that names nobody: `$defs/streamRules`, the fields `ports`,
`udp`, `addresses` and `caps`, with the same defaults and rules. A block has no `version` (the enclosing document has its own),
no who-fields, no `destinations` and no `registryProxy`. browsermesh egress is the first such system (below).

## Examples

### 1. A laptop relay for one origin

<!-- vector: laptop-relay -->
```json
{
  "version": 1,
  "description": "My laptop relay: one web app may reach public hosts on 80 and 443 through my connection.",
  "allowedOrigins": ["https://containers.example"],
  "ports": [80, 443],
  "udp": false,
  "caps": { "perClient": 32, "total": 32, "idleTimeout": 600 }
}
```

A page from `https://containers.example` (and no other page) may open up to 32 streams in all, to any public address on 80 or
443, each closed after ten idle minutes. Streams per connection, bytes per connection and per-host take their defaults.

### 2. A public relay with tight caps

<!-- vector: public-relay -->
```json
{
  "version": 1,
  "description": "A public relay for two web apps: package and image hosts only, tight caps.",
  "allowedOrigins": ["https://containers.example", "https://staging.containers.example"],
  "destinations": ["registry.npmjs.org:443", "*.debian.org:80", "*.debian.org:443", "github.com:443", "*.githubusercontent.com:443"],
  "ports": [80, 443],
  "caps": { "perClient": 8, "total": 512, "streamsPerConnection": 8, "bytesPerConnection": 268435456, "perHost": 4, "idleTimeout": 60 },
  "registryProxy": { "enabled": true, "allow": ["registry-1.docker.io:443", "auth.docker.io:443", "production.cloudflare.docker.com:443"] }
}
```

Two apps, a handful of package hosts, eight streams per visitor, 256 MiB per connection, one idle minute, and the registry
proxy for one registry and its blob store. Remember that `Origin` stops other pages, not other programs.

### 3. An egress grant

In browsermesh-egress's `grants.json`, the provider's own block caps every grant, and a grant opts in with `wisp: true` (the
provider's block as it is) or with a block that narrows it for that peer. The peer is the grant's `peer`; the destinations
are the grant's scopes.

<!-- vector: egress-provider-ceiling -->
```json
{ "ports": [443], "caps": { "total": 64, "perClient": 16 } }
```

<!-- vector: egress-grant-block -->
```json
{ "caps": { "perClient": 8, "bytesPerConnection": 268435456, "idleTimeout": 120 } }
```

Together, in the file:

```json
{
  "wisp": { "ports": [443], "caps": { "total": 64, "perClient": 16 } },
  "grants": [
    {
      "peer": "<the consumer's pod id>",
      "scopes": ["egress:tcp:registry.npmjs.org:443:connect", "egress:dns:registry.npmjs.org:resolve"],
      "wisp": { "caps": { "perClient": 8, "bytesPerConnection": 268435456, "idleTimeout": 120 } }
    }
  ]
}
```

The design of that extension (how blocks combine, what a Wisp stream needs from the grant's scopes) is in the browsermesh
design for #487 ([johnhenry/browsermesh#488](https://github.com/johnhenry/browsermesh/pull/488), `docs/design/egress-wisp.md`).

## How it maps to #358's hostport notation and host classes

#358 makes one parser and one set of vectors for `host:port`, with **host classes** so that a stricter consumer declares the
subset it accepts and still runs the vectors. This format declares its class as:

| | `capabilities.md` hostport | Rust `--relay-gateway-allow` rules | this format (`destinations`, `registryProxy.allow`) | browsermesh egress grants (#483) |
| --- | --- | --- | --- | --- |
| exact name | yes | yes | yes | yes |
| `*.suffix` | yes | yes | yes, at least two labels after the star | no (sets only) |
| bare `*` host | yes | yes | no (leave `destinations` out) | only with wide mode acknowledged |
| IPv4 literal | yes (as a domain) | yes | yes, canonical only | yes, canonical only |
| `[v6]` literal | yes | yes | yes | no |
| CIDR | no | yes | no (address rules are classes, not blocks) | sets only |
| port `*` | yes | yes | yes | yes |
| port range | no | yes | no in `destinations` (use `ports`); yes in `ports` | sets only |

Until #358 lands, the schema's `hostport` pattern and the rules above are this format's own statement of the class; when it
lands, the class becomes a named row of its vectors and this format's test runs them.

The address classes come from the same family: `addresses: ["public"]` is the `public: true` column of
`address-class.vectors.json`, which the Node gateway and the Rust `wsh-server` already both run.

## How it maps to browsermesh-egress's `grants.json`

`grants.json` today is `{ grants: [{ peer, scopes, expiresAt? }], sets?, limits?, blockedPorts?, blockedUdpPorts? }`, plus
command-line flags. Its grants are registry scopes, one per form and destination. The mapping:

| This format | egress today | egress with #487 |
| --- | --- | --- |
| `allowedKeys` | a grant's `peer` (a pod id) | unchanged: a block never names a peer |
| `allowedOrigins` | no equivalent (consumers are peers) | not used |
| `destinations` | the grant's `egress:tcp:<host>:<port>:connect` scopes and the operator's `sets` | unchanged: a Wisp stream needs the same TCP (or UDP) grant a `connect` needs |
| `ports` | the port in each scope; `blockedPorts` (25, 465, 587, fixed in wide mode) | the block narrows further; mail ports stay refused |
| `udp` | an `egress:udp:...:send` scope | a Wisp UDP stream needs `udp: true` in the block **and** a UDP scope; UDP 53 stays refused |
| `addresses: ["public"]` | wsh's address guard; `allowPrivate` for exact grants only | Wisp streams are public only, `allowPrivate` does not apply to them |
| `caps.perClient` | `limits.maxConnectionsPerConsumer` (16) | the block's `perClient`, at most the provider's |
| `caps.total` | `limits.maxConnections` (64) | provider's block only (a grant's `total` is ignored with a warning, or refused: open question 6) |
| `caps.streamsPerConnection` | no equivalent | new |
| `caps.bytesPerConnection` | `limits.maxBytesPerConnection` is per **TCP connection** (one stream), 64 MiB | per **Wisp connection**; egress's per-stream limit keeps applying to each stream |
| `caps.perHost` | no equivalent | new |
| `caps.idleTimeout` | `limits.idleMs` (milliseconds) | the block's, in seconds |
| `registryProxy` | the fetch form: `egress:http:<host>:<port>:fetch` scopes, off without an `exchange` | not embedded; the fetch form keeps its own scopes |

## Refinements of the announced field names, and why

The issue announced `allowedOrigins`, `allowedPeers` / `allowedKeys`, `ports`, `udp`, `addresses`, `caps { perClient, total,
streamsPerConnection, bytesPerConnection, perHost, idleTimeout }` and `registryProxy { enabled, allow }`. This draft keeps
every name but one, and adds one field:

1. **`allowedPeers` is folded into `allowedKeys`.** A browsermesh pod id and a wsh fingerprint are two spellings of one
   SHA-256 of one Ed25519 key, so two lists would let one key be written twice with no difference in meaning, and a "peer"
   that is not a key (a name a relay or a signalling server assigns) is not a verified identity and must not admit anyone.
   `allowedKeys` takes both spellings.
2. **`destinations` is added (optional).** A public relay needs to say "these hosts only" (example 2), and the issue asks how
   the format maps to the hostport notation; without a host field there is nothing to map. Absent, it changes nothing.
3. **`addresses` is a list (`["public"]`), not a string**, so that a later version can add a class without a type change.
4. **Units are fixed by the document, not the names:** bytes for `bytesPerConnection`, seconds for `idleTimeout`. The names
   are kept as announced so that a relay already being designed with them need not change; see open question 2.
5. **`version` is required**, because "missing means refuse" needs a way to tell a document from an empty object.

## Reading it in code

`@johnhenry/wsh/relay-policy` is the one reader. It is pure (a page can bundle it); only the two file loaders touch `node:fs`.

```js
import { parseRelayPolicy, openRelayPolicy, portAllowed, originAllowed, keyAllowed, destinationAllowed } from '@johnhenry/wsh/relay-policy';

const r = parseRelayPolicy(text);          // JSON text or a parsed value
if (!r.ok) console.error(r.error);         // "$.caps.perClient: must be from 1 to 1000000"; r.path is "$.caps.perClient"

const live = await openRelayPolicy('/etc/relay-policy.json');
live.policy;                               // always usable: the document, or a policy that refuses everything (live.error says why)
await live.reload();                       // when asked to: a now-missing or broken file switches to refusing everything
portAllowed(live.policy, 443);             // listed, never a mail port
destinationAllowed(live.policy, 'api.example.com', 443); // `destinations` only; the address dialled is still checked
```

- `parseRelayPolicy(input)` gives `{ ok: true, policy }` (the effective policy above, frozen, plus `keyFingerprints`, every key as
  64 hex digits) or `{ ok: false, error, path }`. It never returns a partly understood policy.
- `parseStreamRules(input)` reads an embedded `$defs/streamRules` block; `combineStreamRules(ceiling, grant)` is the stricter of
  the two, field by field (ports in both, UDP only if both, the smaller of each cap).
- `loadRelayPolicy(file)` reads once; `openRelayPolicy(file)` adds `reload()`. A missing, unreadable, empty, non-JSON or invalid
  file gives `refuseAllPolicy(reason)`; neither throws for those. Ending the streams that are open when a reload fails is the
  relay's part (the Wisp core, #363).
- `originAllowed`, `keyAllowed` (either spelling), `portAllowed`, `destinationAllowed`, `registryAllowed`, and
  `describeRelayPolicy(policy)`, the lines a relay prints on start.

The Rust crates have the same reader, `wsh_core::relay_policy` (`crates/wsh-core/src/relay_policy.rs`; #368): `parse_relay_policy`,
`parse_stream_rules`, `combine_stream_rules`, `RelayPolicy::refuse_all`, `load_relay_policy`, the same questions as methods of
`RelayPolicy`, and `describe`. It runs every vector in this directory's file. `wsh_core::relay_guard` applies it, in `wsh wisp`. It is stricter in two
places: a file that is not UTF-8, and an escaped lone surrogate in a string, are refused as not JSON. The wording of an error can
differ from the JavaScript reader's; for a document with one mistake the path is the same.

## The questions put to the maintainers, and the answers

The maintainers approved the draft as designed (#365, 2026-12-12): `allowedPeers` is folded into `allowedKeys`, `destinations` is
optional, `addresses` is a list, and the draft's answer to every other question below stands.

1. Fold `allowedPeers` into `allowedKeys` (this draft), or keep `allowedPeers` as an alias that accepts the same values?
2. Keep `idleTimeout` in seconds, or rename it `idleTimeoutSeconds` (or `idleTimeoutMs`, as wsh's pipe relay spells its own)
   before anyone reads the format?
3. Keep `destinations` in version 1, or leave hosts to each reader (as egress does with scopes) and add it later?
4. On a failed reload: refuse everything and end open streams (this draft), or keep serving the last valid policy and only
   report the error?
5. Add a connection-rate cap (egress has `connectRate`) and a maximum connection lifetime to version 1, or leave them to each
   relay?
6. In an embedded block, is `caps.total` refused (it only has meaning provider-wide) or ignored with a warning?
7. Should the `Origin` check be optional for a relay reached only by keys, or should a document that lists neither origins nor
   keys stay valid-but-admits-nobody (this draft)?
