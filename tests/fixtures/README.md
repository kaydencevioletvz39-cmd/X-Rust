# Test fixtures

- `vmess-primitives.json` is the `vmess` section of the Go-oracle fixture
  `tests/fixtures/v08/protocol-primitives.json` from
  <https://github.com/aimalygin/xray-rust> (MPL-2.0). The values are pinned
  against Xray-core's Go implementation: command key, AuthID, KDF outputs and
  encrypted record wire bytes with expected plaintext/padding.
- `localhost.crt` / `localhost.key` are a throwaway self-signed ECDSA P-256
  certificate for `localhost`, `127.0.0.1` and `::1`, generated only for the
  loopback tests in this repository. Never use them outside tests.
- `xray_interop.py` downloads nothing; point `XRAY_BIN` at an official
  Xray-core binary (verified against v26.11.9). The Xray-side test config asks
  its `freedom` outbound to allow loopback via `finalRules`.
