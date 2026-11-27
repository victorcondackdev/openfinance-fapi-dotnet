# Changelog

## 0.1.0 — 2026-11-27

- Port of the openfinance-fapi-go client: discovery checks, private_key_jwt, PKCE S256, PS256 request objects with PAR, code exchange with `state`/`iss` (RFC 9207) and ID token validation.
- mTLS on every call with custom trust anchors; payments v4 consents and Pix payments with signed JWT bodies, `x-fapi-interaction-id` echo check and `x-idempotency-key`.
- `Jose`: PS256 sign/verify (rejects every other `alg`), JWK import/export, RFC 7638 thumbprints, certificate thumbprints (`x5t#S256`).
- Parity tests on tokens signed by the Go implementation; CI runs the full flow against the Go sandbox.
