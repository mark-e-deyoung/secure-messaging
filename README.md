# Secure Messaging V2 — RDTE v0.2.0-alpha.6

Sanitized, versioned **qualification source snapshot**, not a production secure messaging release. All data, identities, authorization grants, trust evidence and relay fixtures are synthetic. Do not expose demo services beyond loopback.

## Scope
- Canonical Go transition engine with a lease-aware reclaim transition. SQLite binds sealed artifact bytes, operation receipts, lease owner/fence/expiry and state transitions transactionally. A sealed artifact worker cannot use the bare metadata-only transition path.
- Signed fixture worker grants and per-operation proof of possession are scoped to one admitted artifact grant. Authorization, policy, expiry and revocation are checked at claim, effect access and finish. The worker must hold a current lease to obtain sealed bytes for a transport effect. Lease expiry and stale owner rejection, competing handles, atomic rollback, historical replay and reopen are qualification gates. Clock and trust sources are fixture-only. A local fence is not a distributed remote-effect fence; stable transport idempotency and ambiguous-outcome reconciliation remain required.
- Existing age hybrid sealed artifact and recipient-signed receipt qualification; actual isolated Matrix media/custom-event delivery. The digest-pinned Synapse and unprivileged Go test share a network-disabled namespace. Room events are not native Matrix E2EE.
- Bounded local Nostr NIP-01 subset over actual loopback WebSockets, encrypted gift wraps, duplicate publication, orderly restart with offline retrieval, tamper rejection and encrypted application receipt. No production relay, live subscriptions, ACL or metadata-anonymity claim.
- Native Linux/Windows/macOS, SQLite driver, WASM runtime and WASI compile-only, locked Nostr/WebRTC primitive regressions. ESE remains bounded metadata only; lease and sealed-byte ESE integration pending.

## Run
Go 1.27.4. In v2 run go test ./... and go run ./cmd/demo -mode script. The demo remains synthetic. For nested qualification modules, use go mod download, go mod verify, go test -mod=readonly -race -v ./... with appropriate native dependencies (GCC for SQLite). The Matrix scenario runs python ../run_matrix_fixture.py from the artifact-integration module on a disposable Linux host with Docker and SM_ARTIFACT_OUT set. Standard public GHA workflow verifies admitted source hashes and exact module locks before execution. No external credentials or public relay required.

The workflow emits only synthetic demo results, dependency locks and encrypted fixture packets/receipts. No production packages, native room E2EE, operational key management, protected metadata, multi-process ESE or exactly-once remote-effect claims.
