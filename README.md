# Secure Messaging V2 — RDTE v0.2.0-alpha.4

This is a reviewed, sanitized public **qualification source snapshot**, not a production-secure messaging implementation. The fixture accepts only synthetic data and simulates identities. No operational payloads, private keys or credentials are provided. Do not expose demo services beyond loopback.

## Run locally
Install Go 1.27.4. From v2:

- `go test ./...` — shared core and demo tests; Windows also runs native ESENT conformance and forced transaction interruption.
- `go run ./cmd/demo -mode script` — JSON lifecycle and replay.
- `go run ./cmd/demo -mode serve` — synthetic loopback demo.
- `python rdte/sql_contract_probe.py` — SQLite statement-level tests.
- From `rdte/sqlite-integration`, `go mod download`, `go mod verify`, then `CGO_ENABLED=1 go test -mod=readonly -race -v ./...` (Linux with GCC). Actual driver, atomic sealed-artifact/receipt binding, recovery and replay.
- From `rdte/artifact-integration`, acquire the pinned candidate dependencies with checksum verification (`go mod tidy`, `go mod verify`); execute the bounded local tests. The required real Matrix job is separate and runs `python ../run_matrix_fixture.py` on a disposable standard Linux runner with Docker. It creates isolated synthetic accounts and a loopback-only homeserver, destroys fixture resources afterward, and never contacts an operational Matrix service.
- WebRTC and Nostr isolated modules retain their verified dependency locks and execute read-only regressions. Browser WASM and native baseline qualification are independent; WASI compile-only.

## Scope of the artifact qualification

The new fixture uses age HybridRecipient file encryption and standard Ed25519 signatures for separate authorization, qualification evidence, ciphertext manifest and recipient receipts. It integrates with the existing SQLite/Go transition core. Policy is checked before reading plaintext, persistence, retry and acknowledgement. It tests a bounded encrypted packet, not arbitrary streaming files, production trust, key issuance or protected OS memory.

The Matrix fixture uses actual authenticated media upload/download and room events between disposable accounts. Ciphertext is sealed before upload. Room events are not Matrix native E2EE; plaintext payload confidentiality comes from application-layer encryption. Non-secret metadata is visible to the fixture homeserver. No production HTTPS, forward secrecy, relay, device attestation, or complete traffic-metadata confidentiality claim. Matrix event replay is tested; media uploads may create orphaned blobs. The synthetic grant and evidence issuers are not production authorities.

The release manifest lists the exact admitted source blobs. All builds use standard public runners and read-only repository permissions; private development history/evidence and operational data are not included. Outputs are synthetic qualification artifacts, not production release packages.
