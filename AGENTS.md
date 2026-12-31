# Agent playbook

`@johnhenry/wsh` — browser-native remote command execution over
WebTransport/WebSocket with Ed25519 authentication. Single npm package
(no workspaces), Node >= 26, `node --test` (`npm test`), ships source
directly (`src/`, no build step for the JS SDK). A separate Cargo
workspace under `crates/` (`wsh-core`, `wsh-client`, `wsh-cli`,
`wsh-server`) is a native Rust implementation of the same wire protocol,
versioned and released independently of the npm package. Protocol message
types are generated from `spec/wsh-v1.yaml` into both languages — never
hand-edit a `*.gen.*` file.

`CLAUDE.md` in this directory is a symlink to this file.

## The verification loop (before every push)

```bash
npm test                # node --test on every test/*.test.mjs, one process per file, each file announced and bounded
                        # (scripts/run-tests.mjs: a file over 5 minutes is killed and named; `npm test -- test/x.test.mjs` runs one) -- JS SDK only
npm run test:docs       # only the documentation checks, a few seconds: iterate with this (see "Documentation guardrails")
npm run codegen:check   # spec/wsh-v1.yaml vs the three generated outputs
cargo build --workspace # if crates/ changed
cargo test --workspace  # if crates/ changed
cargo fmt --all -- --check
```

- `npm run codegen:check` regenerates all three codegen outputs
  (`src/messages.gen.mjs`, `spec/wsh-v1.md`,
  `crates/wsh-core/src/messages.gen.rs`) into a scratch dir and diffs
  against the checked-in copies -- run it after any `spec/wsh-v1.yaml`
  change, and run `npm run codegen` to actually update the checked-in files
  before committing.
- `docs/api/*` and the wire table in `docs/reference/api.md` are generated from the source
  (`scripts/api-index.mjs`; `npm test` runs `test/api-index.test.mjs`). After adding, renaming or
  removing an export, or changing its doc comment, run `npm run docs:api`. A new export needs a doc
  comment: the baseline of undocumented names (`scripts/api-index-baseline.json`) only shrinks. Never
  hand-edit `docs/api/*` or the block between the `wire-table` markers.
- `npm run test:rust` (`test/rust/*.test.mjs`) spawns the real
  `wsh-server` binary and drives it with this repo's own JS client. It is
  **not** part of `npm test` so JS-only contributors never need a Rust
  toolchain; build the release binaries first (`cargo build --release -p
  wsh-server -p wsh-cli`) or set `WSH_SERVER_BIN` and `WSH_BIN`. It builds
  the examples of `wsh-core` itself.
- `npm run examples` -- every file in `examples/[0-9]*.mjs` is self-verifying;
  CI runs it as a smoke test.
- A genuinely fresh clone before a release:
  `git clone . /tmp/wsh-verifyN && cd $_ && npm ci && npm test`.

CI (`.github/workflows/ci.yml`) runs the Node suite and a separate `rust`
job (fmt/build/test blocking, clippy non-blocking); match both locally
before pushing a change that touches `crates/`.

## Repo-specific gotchas

- **Generated files are not source.** `src/messages.gen.mjs`,
  `spec/wsh-v1.md`, and `crates/wsh-core/src/messages.gen.rs` all come from
  `spec/wsh-v1.yaml` via `spec/codegen.mjs`. Hand-editing any of them is
  invisible until `npm run codegen:check` (or CI) catches the drift.
- **Two peers racing `initiateE2E()` at once used to stall (#33).**
  `#handleControl` discards a `KEY_EXCHANGE` no waiter is listening for; if
  the waiter is registered *after* the local key pair finishes generating,
  whichever peer finishes first sends into the other's blind window and the
  message is never repeated. Both round-1 and round-2 waiters must be
  registered before the `await`s they're racing, not after.
- **The E2E frame role tag must be checked on receive, not just written on
  send (#35).** Before this was fixed, a peer's own frame could be
  reflected back at it and `openFrame()` would accept it. Any change to the
  E2E frame path needs a test that a self-reflected frame is rejected.
- **`WshSession.onClose` has two independent close paths that must agree
  (#36, #37).** A parked file chunk is settled on one path and wasn't on
  the other before the fix; `closeReason` and both teardown paths need to
  move together, not be patched independently.
- **`ServerHello.host_fingerprint` (TOFU host identity, wsh #59) is
  populated by `@johnhenry/wsh/server` (0.19+, `hostKey` option) and by `wsh-server` (opt-in `[server] host_key`), with
  the key and a replay-proof signature carried in `features` strings
  (`src/host-key.mjs`).** A `wsh-server` populates it only with `host_key` set, so don't
  write code, docs, or tests that assume every server pins its host identity
  -- see the [Security model](docs/reference/security.md#security-model).
- **Release binary target names are a stable external contract.** The
  `x86_64-unknown-linux-gnu` / `aarch64-apple-darwin` /
  `x86_64-apple-darwin` / `i686-unknown-linux-musl` archive names under a
  `rust-vX.Y.Z` release are pinned and downloaded by downstream consumers. Don't
  rename them without coordinating downstream.

## Definition of done

A change is done when all of the following hold, not just when tests pass:
- A regression test exists for any bug fixed.
- Anything the feature does **not** do is stated in the reference docs under `docs/reference/` (the
  capability matrix under [Rust implementation](docs/reference/rust.md#rust-implementation)
  for JS/Rust asymmetries, or [Security model](docs/reference/security.md#security-model) for
  trust-boundary caveats), not only in an issue comment.
- `CHANGELOG.md` has an entry citing the issue/PR, in the style the rest of
  the file already uses. Style: each release heading carries its date
  (`## 0.67.1 (2026-12-15)`, taken from the release tag) and the Rust tag it
  shipped with, if any. An entry says what changed for a user, what it
  replaces and what it deliberately does not do; it does not list tests,
  test file names, review rounds or design approvals (those belong in the PR).
- If `spec/wsh-v1.yaml` changed, `npm run codegen` was run and all three
  generated outputs are committed.
- Documentation changes pass `npm run test:docs` (see below), and `npm run docs:api` was run
  if an export or its doc comment changed.

## Documentation guardrails

`npm test` runs these (`npm run test:docs` runs only them). No lockfile exists: install with
`npm install --no-save --include=optional`, or the import and runnable checks cannot load the optional peers.

| Check | Fails when |
| --- | --- |
| `test/docs-links.test.mjs` | A relative link or `#anchor` in any tracked `*.md` does not resolve. |
| `test/docs-runnable.test.mjs` | A JS block whose first line is `// runnable` (README, `docs/guide/*`) does not run as written or exit 0 within 30 s. A block that needs a network, a key or a host that already exists starts with `// runnable-exempt: <reason>` instead; the reason is required. |
| `test/docs-facts.test.mjs` | The `MSG` count or the `CHANNEL_KIND` list in prose is wrong; the README's entry-point or command table differs from `package.json` `exports` and `bin`, or an entry point has no `docs/api/` page; a Node floor in prose differs from `engines.node`; an example lacks its `example:NN` script or row, or a count of examples is wrong; the README names a `rust-v` tag (say "the latest `rust-v*` release") or a page names one newer than `Cargo.toml`; `CHANGELOG.md` has no entry for the `package.json` version; package metadata is missing; a documented `import { x } from '@johnhenry/wsh/...'` names something the entry point does not export; a flag in `--help` of `wsh-mcp`, `wsh-objects-types` or `wsh-wisp` is not in the docs. |
| `test/api-index.test.mjs` | `docs/api/` or the wire table is stale, or the count of undocumented exports grows (`scripts/api-index.mjs --check`). |
| `scripts/cli-reference.mjs --check` | `docs/reference/rust-cli.md` differs from the built binaries' `--help`. Needs `cargo build --workspace`; CI's `rust` job runs it, `npm test` does not. |
| `npm run codegen:check`, `npm run matrix:check` | The generated protocol spec, message tables or message matrix are stale. |

Each text check has fixture tests proving it fails on a seeded error. Do not weaken a check to pass; fix the page.

## Non-goals

Interop with standard asciicast players (`asciinema play`) is explicitly
not a rename target -- both `SessionRecorder` implementations capture
lifecycle events (`open`/`exit`/`Snapshot`) asciicast v2's three event
codes can't represent, and `RecordingExport`'s `format: "asciicast"` option
is accepted on the wire but not implemented server-side. See the "Session recording" feature note in
[`docs/reference/api.md`](docs/reference/api.md#features) before treating this as a bug.

## Releases

**npm (`@johnhenry/wsh`):** bump `version` in `package.json` and add the
`CHANGELOG.md` entry in the PR; merge it. `.github/workflows/publish.yml` runs on
every push to `main`: gated on the full JS suite, it publishes only if that
version is not on npm yet (`--provenance --access public`), then tags
`v<version>` and creates the GitHub Release itself. Do not push the tag by
hand -- the workflow creates it, and pushing it first would only race it.

**Rust binaries (`wsh-cli`/`wsh-server`):** tag `rust-vX.Y.Z` (workspace
version in `Cargo.toml`, independent of the npm package's version) to
trigger `.github/workflows/release-rust.yml`, which builds and publishes
prebuilt binaries for four targets to a GitHub Release. Not published to
crates.io.
