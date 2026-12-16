# Test fixtures

- `vmess-primitives.json` is the `vmess` section of the Go-oracle fixture
  `tests/fixtures/v08/protocol-primitives.json` from
  <https://github.com/aimalygin/xray-rust> (MPL-2.0). The values are pinned
  against Xray-core's Go implementation: command key, AuthID, KDF outputs and
  encrypted record wire bytes with expected plaintext/padding.
- `localhost.crt` / `localhost.key` are a throwaway self-signed ECDSA P-256
  certificate for `localhost`, `127.0.0.1` and `::1`, generated only for the
  loopback tests in this repository. Never use them outside tests.
- `rsa.crt` / `rsa.key` are a throwaway self-signed **RSA-2048** certificate
  (SAN `localhost` + `127.0.0.1`, valid 2025-01-01 to 2035-01-01, SPKI
  `rsaEncryption`, signature `SHA256-RSA`, PKCS#8 private key) used by the
  fingerprint-client tests: a TLS 1.3 server with this certificate signs its
  `CertificateVerify` with `rsa_pss_rsae_sha256/384/512`, which the custom
  TLS 1.3 client in `src/transport/fingerprint.rs` must verify. Regenerate
  with `cd tests/fixtures && go run gen_rsa_cert.go` (Go standard library
  only; the script is not part of the Cargo build). Never use them outside
  tests.
- `xray_interop.py` downloads nothing; point `XRAY_BIN` at an official
  Xray-core binary (verified against v26.11.9). The Xray-side test config asks
  its `freedom` outbound to allow loopback via `finalRules`.
