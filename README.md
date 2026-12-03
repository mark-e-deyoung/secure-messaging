# Secure Messaging V2 — RDTE v0.2.0-alpha.7

Sanitized, versioned qualification source snapshot. All payloads, grants, registry identities, provider observations and trust evidence are synthetic. Not a production secure messaging release. Do not expose demo services beyond loopback.

## Scope of qualification

- Existing canonical state machine, native Linux/Windows/macOS, SQLite driver, WASM and WASI compile-only, Nostr and WebRTC locked regressions.
- SQLite provider-effect journal: immutable packet/scope and stable effect identifier, durable consumption of non-idempotent upload reservation, ambiguous outcome hold, observed media reconciliation, stable event replay, independent fixture observation required for transport acceptance. State, evidence and receipt committed atomically. No exactly-once remote effect claim.
- Actual disposable Matrix test in a network-disabled namespace. Simulated response loss at local recording boundary, database reopen, refusal to repeat upload, independently observed media and recipient event read, repeat same provider transaction ID. Application-layer age encryption only; no native Matrix room E2EE or provider-native signature claim.
- Signed consumer registry snapshot and durable monotonic epoch/revocation/time checkpoint. Not a credential issuer or production trust protocol. Binding to production state/effect transactions and a trusted clock remains a separate gate.
- Native Windows ESE single-owner exclusion across processes and bounded atomic sealed admission (384 KiB per packet; 1 MiB snapshot). Actual age encrypted artifact reopen/decryption test. ESE delivery, lease/effect/receipt parity remains unavailable; unqualified transitions are denied.

## Run

Go 1.27.4. In v2 run go test ./... and go run ./cmd/demo -mode script. Nested integration modules use go mod download, go mod verify, and go test -mod=readonly -race -v ./... with required native dependencies. The disposable Matrix scenario runs python ../run_matrix_fixture.py from the artifact integration module on Linux with Docker. The Windows ESE admission test runs CGO_ENABLED=0 go test -mod=readonly -run TestESEEncryptedArtifactAdmission -v . from that same module; it does not use the SQLite driver. All dependencies remain pinned. Use only synthetic fixtures. Public release verification checks exact source hashes and locks. No private source, real credentials, production endpoints or deployment.
