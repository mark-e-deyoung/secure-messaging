# Secure Messaging V2 — RDTE v0.2.0-alpha.9

Sanitized qualification source snapshot. All payloads, grants, registry identities, provider observations and device pins are synthetic. Not a production release. Do not expose demo services beyond loopback.

## Scope of qualification

- Existing canonical state machine, native Linux/Windows/macOS, SQLite driver, WASM and WASI compile-only, Nostr and WebRTC locked regressions.
- SQLite provider-effect journal, lease fencing and application-layer encrypted artifact delivery through an actual disposable Matrix homeserver. Unknown upload outcomes are held for reconciliation.
- Fresh protected database can pin a signed registry scope and require exact epoch/digest, valid time and nonrevoked subjects inside the same transaction as state/receipt, lease and provider-effect operations. Artifact service derives subjects from verified fixture credentials. Legacy fixtures are not protected deployments. This does not protect against externally restoring an older database or an untrusted host clock. No production credential issuer.
- Independent native Matrix room encryption trial using Mautrix Go v0.33.0 and goolm. Direct fixture device pins, Olm key sharing, Megolm room messages and encrypted return receipt. No plaintext fallback, reject substituted or additional unapproved device, no prior session on new device. Not yet integrated with artifact service or durable crypto store; no production cross-signing, device enrollment or recovery claim.
- Native Windows ESE single-owner exclusion and bounded encrypted artifact admission only (384 KiB per packet; 1 MiB snapshot); no ESE delivery parity.

## Run

Go 1.27.4. In v2 run go test ./... and go run ./cmd/demo -mode script. Existing nested qualification modules use go mod download, go mod verify, go test -mod=readonly -race -v ./... with required native dependencies. New Matrix E2EE candidate module requires initial go mod tidy and go mod verify with public checksum database; exact resulting lock is qualification evidence, not production admission. The disposable Matrix scenario runs python ../run_matrix_fixture.py from the artifact integration module; the E2EE trial uses python ../run_matrix_fixture.py e2ee from the new matrix-e2ee-integration module on Linux with Docker. Set SM_ARTIFACT_OUT to a disposable directory. Synapse and tests run in a network-disabled namespace. Windows ESE admission uses CGO_ENABLED=0. Only synthetic fixtures and public upstream dependencies. No operational endpoint or credential.

## Corrective qualification
This targeted snapshot changes only the native Matrix build selection to the upstream `goolm` build tag and verifies the selected runtime crypto backend. Earlier independent gates are not rerun here. Actual qualification depends on the workflow result.
