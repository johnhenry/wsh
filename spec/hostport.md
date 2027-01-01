# `host:port` patterns: one notation, three classes

Version 1 (the `version` field of [`hostport.vectors.json`](hostport.vectors.json)).

Three places in wsh name destinations with a pattern. They share most of a notation and differ in a few points, each on
purpose or for compatibility. This document writes the notation once and says, class by class, which part of it a place
accepts. The vectors record both as data: what each class accepts, and what each accepted pattern matches. An
implementation declares the class it reads and runs the vectors of that class.
In JavaScript both classes read there go through one parser and one matcher (`src/hostport.mjs`).

| Class | Where it is read | Implementations |
| --- | --- | --- |
| `capability` | `gateway:tcp:HOST:PORT`, `gateway:udp:HOST:PORT` ([`capabilities.md`](capabilities.md)) | `src/key-options.mjs`, `crates/wsh-server/src/auth/capabilities.rs` |
| `relay-destination` | `destinations` and `registryProxy.allow` of a relay policy ([`relay-policy.md`](relay-policy.md#destinations)) | `src/relay-policy.mjs`, `crates/wsh-core/src/relay_policy.rs` |
| `gateway-rule` | `wsh --relay-gateway-allow` and `--dynamic-allow`, `[gateway] allowed_destinations` of `wsh-server` | `crates/wsh-core/src/gateway/policy.rs`; `src/gateway-rule.mjs` and `wsh http-fetch --allow` (the operator of [`http-fetch`](fetch-form.md), for which only a rule that is itself an address opens one that is not public) |

Not covered: the `allow` list of the Node host's gateway (`createWshServer({ gateway: { allow } })`), which takes `*`, an exact
`host` (every port) and an exact `host:port`, and compares text.

## Grammar

```
pattern   = "*" / host [ ":" ports ] / ipv6 / cidr [ ":" ports ]
host      = "*" / "*." domain / domain / "[" ipv6 "]"
cidr      = address "/" prefix-length
ports     = "*" / port / port "-" port       ; the first below the second
port      = 1..65535                         ; decimal, no leading zero
domain    = letters, digits, ".", "_", "-", starting and ending with a letter or digit
```

An IPv4 address is a `domain` in form. Without a `ports` part a pattern names every port; that form exists only in a class
that opts into it.

## What each class accepts

| Part | `capability` | `relay-destination` | `gateway-rule` |
| --- | --- | --- | --- |
| no port (every port) | refused: a port is required | refused: a port is required | **accepted** (port-optional) |
| `*` as the port | accepted | accepted | refused: leave the port out |
| a range `LOW-HIGH` | refused | refused (the policy's `ports` has ranges) | accepted |
| `domain`, `*.domain` | accepted, any case | accepted, lower case, canonical labels, at least two after the star | accepted, any case |
| an address | accepted | accepted, canonical (`127.1` is refused) | accepted |
| `[ipv6]` | accepted | accepted | accepted, also bare without a port (`::1`) |
| a CIDR block | refused | refused | accepted |
| `*` alone | refused: write `*:*` | refused: leave `destinations` out | accepted |
| `*` as the host, with a port | accepted | refused | read, but matches nothing (below) |

**Port-optional is a declared class, not the default.** Rules of the `gateway-rule` class are in command lines and
configuration files, where a rule without a port has always meant every port, so that stays. A new consumer of the notation
requires a port unless it says otherwise: a grant that leaves a port out by mistake is then an error, not a grant of every port.

**Texts a `gateway-rule` accepts and gives no meaning.** That parser predates this document and refuses nothing it used to
accept. Where the text is no pattern of the grammar (`a.*.example.com`, `**.example.com`) and for `*:PORT`, it reads a host
literally named so, which no request names: the rule matches nothing. `wsh` and `wsh-server` accept it and say so in a warning when they start. White space around a rule (Unicode `White_Space`, so not
U+FEFF) is taken off; white space or U+FEFF anywhere else makes such a text of a host (`[ ::1 ]:443`), and no address of a CIDR
block, which is refused. A reader may refuse all of these where the rules are options of a program, as the operator of
[`http-fetch`](fetch-form.md) does. For "any host at one port" in this class, write a CIDR
block with a port (`0.0.0.0/0:443`), knowing that a rule naming a range also opens the non-public addresses in it.

## What a pattern matches

- A `domain` matches that name, case-insensitively. It never matches an address the name resolves to.
- `*.domain` matches any name below the domain, at any depth, never the domain itself: `*.example.com` matches `a.example.com`
  and `a.b.example.com`, not `example.com`, `evilexample.com` or `example.com.evil.net`.
- An address matches a destination that names that address.
- A CIDR block matches an address inside it. An IPv4-mapped address is the IPv4 address it carries, in
  the pattern and in the destination: `10.0.0.0/8` and `::ffff:0:0/96` match `::ffff:10.0.0.1`, `::/0` does not. A NAT64 or 6to4 address
  that carries an IPv4 address which is not public is matched only by a block inside `64:ff9b::/96` or `2002::/16`, and a local-use NAT64 address only by one inside `64:ff9b:1::/48`, not by a wider one
  ([`address-rules.vectors.json`](address-rules.vectors.json)). An IPv4-mapped address with a prefix below /96 (`::ffff:10.0.0.0/8`) is
  refused: it is the IPv6 block around that notation, not the IPv4 block it looks like.
- A port range includes both ends.
- A trailing dot on the requested name is ignored by `relay-destination` and `gateway-rule`; `capability` compares it as written.
- `relay-destination` and `gateway-rule` compare addresses as addresses; `capability` compares their text, so another spelling of
  the same IPv6 address does not match, and `*.0.0.1` matches `127.0.0.1`, which no name pattern does in the other two classes.

A match on the name is not the last word. The gateway and a relay also judge the address that is dialled
([`address-class.vectors.json`](address-class.vectors.json)): in the `gateway-rule` class `*`, a name and `*.domain` reach public
addresses only, and an address or a CIDR block reaches what it names.

## The vectors

`hostport.vectors.json` has `patterns` (`accepted`: per class, is the text a pattern) and `matches` (`matches`: per class that
accepts the pattern, does it name `host:port`). Add a case there, never to one suite only.
