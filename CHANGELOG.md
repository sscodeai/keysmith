# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.5.1 — 2026-12-01

Security/correctness batch on top of 0.5.0: the release users get from
`go install ...@latest` now contains the hardening that had only existed on
`dev`.

### Changed
- Go 1.26.11 is required; the MCP SDK, `filippo.io/age` and the crypto
  dependencies were upgraded.
- `keysmith scan --rotate` rotates each leaked key at most once per scan
  (previously once per matching line).

### Fixed
- The MCP boundary always redacts. `get`, `list`, `put`, `rotate` and
  `secret://secrets` no longer return a stored value verbatim when the key name
  and value shape match no heuristic (for example a passphrase under
  `MY_NOTE`). The human CLI keeps the documented heuristic view.
- `set` and `vault-kv-set` confirmations always redact the stored value.
- `rotate` validates the key name. A name containing `=`, a newline, a control
  character or a bidi override is refused instead of forging a line in
  `list`/resource output.
- Masking uses the key name: `DB_PASSWORD=correcthorsebatterystaple` is masked
  by `get`, `list`, the MCP `get` tool and the resource.
- `put` only accepts a `value_file` inside `<store>/inbox`; paths outside it,
  symlink escapes and the check-to-open race are refused, and an empty value is
  rejected.
- Store writes take an exclusive lock (`<store>/store.lock`), so concurrent
  `set` calls cannot drop keys.
- `--target` paths containing `.`/`..` segments, encoded slashes or backslashes
  are refused, closing an `--allow-path` prefix escape.
- An HTTP listener on a non-loopback address requires `-http-token`; requests
  without a matching `Authorization: Bearer` get 401.
- `keysmith scan` no longer prints the leaked value in its report.
- Session ids and prefixes are validated as lowercase hex; an ambiguous prefix
  is refused, and session writes are serialized.
- Vault addresses must use `https`, or `http` only on loopback.
- Masking fully masks values of four characters or fewer (`***`).
- A missing `key.txt` next to an existing `secrets.enc` fails closed instead of
  silently generating a new identity.
- Value files are opened non-blocking and size-bounded; store and inbox
  permissions are tightened to `0700`/`0600`.
- `randomSecret` uses rejection sampling instead of a biased modulo.
- Malformed `--allow-host`/`--allow-path`/`--allow-header` bindings are refused
  at issue time.

## 0.5.0 — 2026-09-14

### Added
- Redemption target binding: a token can be restricted to specific hosts, path
  prefixes and headers at issue time, and `keysmith run --target` refuses a
  redemption aimed anywhere else (default: deny when a token is bound).

### Changed
- `LICENSE` now carries the full Apache-2.0 text; the copyright statement moved
  to `NOTICE`. GitHub previously reported `NOASSERTION` for this repository.
- The MCP server reports the real build version in `serverInfo.version`
  (it advertised a hardcoded `0.1.0` regardless of the binary).
- `keysmith run` no longer leaves a duplicate entry behind when a redeemed
  variable name is already present in the environment.
- Test coverage: `cmd/keysmith` argument parsing, validation and environment
  merging now have unit tests; CI runs `gofmt`, `go vet`, `go test`,
  `e2e_test.py`, `verify_redeem.py` and the doc-parity check on every push.

### Fixed
- Masking now uses the key name: `DB_PASSWORD=correcthorsebatterystaple` is
  masked by `get`, `list`, the MCP `get` tool and the MCP resource, instead of
  being returned verbatim. `KeyNameIsSensitive` had no callers before.
- `put` only accepts a `value_file` inside `<store>/inbox`; an agent-supplied
  path outside it was an arbitrary-file read and unlink. `keysmith inbox`
  prints the directory, and symlink escapes are refused.
- Store writes take an exclusive lock (`<store>/store.lock`), so the MCP server
  and the CLI can no longer lose each other's updates (20 concurrent `set`
  calls used to store 12 keys).
- `--target` paths containing `.`/`..` segments, encoded slashes or
  backslashes are refused, closing a `--allow-path` prefix escape such as
  `/services/../../admin`.
- An HTTP listener on a non-loopback address requires `-http-token`; requests
  without a matching `Authorization: Bearer` get 401.
- `keysmith scan` no longer prints the leaked value itself in its report.
- `randomSecret` uses rejection sampling instead of a biased modulo.

## 0.4.0 — 2026-09-14

### Added
- Redemption layer (`internal/redeem`): session-bound placeholder tokens
  (`[[keysmith:v1:NAME:sid8]]`) resolved locally, plus the `keysmith token` and
  `keysmith run` commands. Values reach a child process environment without
  entering a model request, a transcript or an argument list. Every failure mode
  is fail-closed, and `<store>/audit.log` records key names only.
- `docs/THREAT-MODEL.md` (adversaries in scope, and explicitly out of scope),
  `docs/REDEEM.md`, and `docs/audit-2026-09-14.md` with captured evidence.
- `verify_redeem.py`: end-to-end checks that read a live child's `/proc` entries.
- Japanese mirrors for the new material in `README.ja.md`, `AGENTS.ja.md`,
  `docs/architecture.ja.md` and `skill/SKILL.ja.md`.

### Fixed
- The `get` and `rotate` MCP tool descriptions told agents to use `--unsafe`,
  a flag that does not exist on the MCP transport; following that advice
  produced a protocol validation error. They now describe the real behaviour and
  point at the redemption layer.

## 0.3.0 and earlier — 2026-08-31

Store (age-encrypted residency), masked views, handle passing, leak-scan with
self-healing rotation, the Vault backend with dynamic short-TTL credentials, the
three MCP transports (stdio, HTTP/SSE, Streamable HTTP), the CLI subcommands,
the bundled agent skill, and the Japanese translations. See the git history for
the individual changes.
