# Secure Messaging V2 — RDTE v0.2.0-alpha.3

Public, sanitized **qualification source release**, not a production-secure messaging implementation. The fixture accepts only synthetic data and simulates identities. No actual messaging transport, encryption, production authorization, encrypted persistent storage, live secrets, or mobile SDKs are implemented. Do not expose the demo server to a network.

## Run locally
Install Go 1.27.4. From v2:

- `go test ./...` — shared core and demo tests; on Windows also exercises native ESE DDL and a bounded transactional metadata Store.
- `go run ./cmd/demo -mode script` — JSON lifecycle and replay.
- `go run ./cmd/demo -mode serve` — http://127.0.0.1:8765; all audience labels share an in-memory record.
- `python rdte/sql_contract_probe.py` — SQLite statement-level tests.
- From `rdte/sqlite-integration`, `go mod download`, `go mod verify`, then `CGO_ENABLED=1 go test -mod=readonly -race -v ./...` (Linux with GCC). This isolated module tests the actual Go-to-SQLite driver, including two database handles, receipt rollback and reopen. The candidate version and the verified go.sum are fixed; the checksum database remains required.
- Browser demo: from v2, build `GOOS=js GOARCH=wasm go build -trimpath -o wasm/demo.wasm ./cmd/wasm`, copy `GOROOT/lib/wasm/wasm_exec.js` into wasm, then serve that directory with a local static HTTP server. The WASM instance is independent of the native demo state.

## New qualification workloads
The Windows ESE Store uses a single bounded long-binary metadata record, atomic receipts and state, one dedicated OS-thread session owner, and explicit close/reopen. It is not a scalable multi-process or encrypted payload store. The JDBC-free JVM HTTP client, package-free .NET 10 client, and PowerShell 5.1/7-compatible client exercise the synthetic loopback service against a common lifecycle vector. The cross-language harness launches independent client processes and checks concurrent replay, changed-request conflict, shared state and historical receipts. These are fixtures, not production SDKs.

The release manifest lists the exact Git blobs of all admitted V2 inputs. The workflow verifies input bytes, uses pinned actions, standard public runners and read-only repository access. Artifacts are synthetic evaluation products; no claim is made of production readiness. WASI is compile-only.

## Alpha.3 targeted qualification
This snapshot preserves the previous core and storage source bytes. It targets the previously failing cross-language setup with an exact vendor JDK archive and fixed SHA-256 verification; no runtime downgrade. It also adds independent dependency modules for Pion WebRTC and Nostr. Each acquires pinned candidate dependencies through the Go checksum database, runs synthetic tests and emits the candidate lockfile. WebRTC binds ephemeral fixture identities to signed offer/answer SDP and exchanges messages and receipts only over loopback. Nostr tests NIP-44 encryption and NIP-59 gift wrapping, recipient and sender checks, and tamper rejection, entirely in memory. It does not publish to any relay. Neither fixture is a production protocol or security certification. The native and WASM baseline jobs can be reproduced from alpha.2, whose unchanged core source is retained here.
