# Secure Messaging V2 — synthetic Go RDTE

Status: experimental, additive, not a secure communications implementation. No real data, credentials, network peers, authorization, encrypted transport, durable persistence, artifact transfer or production use. Preserve existing v1 branches and consumer contract; no migration is performed here.

## Run

Install the pinned Go 1.27.4 toolchain. From v2:

- go test ./... (native; Windows also runs the isolated native ESENT transactional DDL probe)
- go run ./cmd/demo -mode script (JSON lifecycle and replay)
- go run ./cmd/demo -mode serve (local browser on http://127.0.0.1:8765)
- All three audience selectors and JSON calls operate on the same in-process state. Labels are not authentication. Restart clears memory.
- Use /state for current version; POST /apply with a JSON object containing audience and command (id=synthetic-demo, op_id, action, expected). For example: {"audience":"automation","command":{"id":"synthetic-demo","op_id":"fixture-1","action":"submit","expected":0}}. No network exposure beyond loopback.

State transition core and store contract are separate from transport. Store.Apply must atomically record command fingerprint/receipt and updated record. Same principal and operation ID + same request returns prior receipt; different request conflicts. Expected version is compare-and-swap. Tests exercise concurrent callers, duplicate/replay, conflict, invalid transitions and synthetic role rejection.

## Proposed architecture and remaining gates

- One canonical core, Go 1.27.4; Rust optional for vetted specialized libraries, no competing state machine. .NET 10 LTS facade with .NET 11 compatibility testing; retain migration support for current v1 consumers. No .NET uplift in this branch.
- Store adapters: SQLite using a vetted pinned Go driver; Windows ESE via ESENT.dll (per-session OS-thread affinity, transactional compare-and-swap, write-conflict retry, recovery and backup). Native Windows DDL probe is NOT Store adapter conformance. Explicit backend selection, no silent fallback. Browser IndexedDB/host storage only after separately qualifying the same atomic semantics; WASI host storage capability. No durable implementation in this branch.
- Delivery policy evaluated before persistence; ciphertext-only durable queues, no-plaintext live profile, real authentication and per-principal authority, verified recipient and policy capabilities, TTL, lease/fencing, outbox/inbox, authenticated receipt, retention, recovery. Never treat a UI label or transport receipt as authorization or execution completion.
- Matrix first; Nostr NIP-17/NIP-44/NIP-59 using maintained SDK, local relay only in CI, no public keys/events; strict profiles require extra qualified E2EE/forward-secrecy guarantees (NIP-44 alone not enough). WebRTC data channels using Pion v4 and browser native API; bind peer identity to authenticated signaling; STUN/TURN optional, relay fallback explicit, offline durability separate. Do not equate DTLS with verified recipient or store-and-forward.
- Browser JS/WASM execute same core tests; WASI compile-only initially. Standalone browser WASM demo builds from cmd/wasm and runs against the same core; it has isolated memory, not shared native state. Native UI uses localhost HTTP. No durable host store yet. Future browser WebRTC/relay bridges; WASI capability host interfaces.
- R4I: pinned toolchain and actions; clean-repeat and already-converged replay tests; no destructive migration; reversible branch changes. Not yet full install/upgrade/recovery/rollback qualification. ODPAV: observe exact repo/env, discover backend capabilities, plan explicit desired state and rollback, act only within authority, verify independently; unsupported profiles must fail closed in production.
- Independent qualification tracks: A SQLite + ESE common durable conformance (crash, conflict, reopen, backup/restore); B Matrix, Nostr and WebRTC isolated endpoint integration; C .NET/CLI/service/browser WASM SDK and demo; D package/upgrade/rollback and supply chain evidence. Synthetic data only. Standard free-tier public hosted runners, no large runners, external secrets, private minutes, deployment or long-retention artifact uploads.

## Standalone browser WASM demo
From v2, build with GOOS=js GOARCH=wasm go build -trimpath -o wasm/demo.wasm ./cmd/wasm (set environment variables using the host shell), copy GOROOT/lib/wasm/wasm_exec.js into wasm/, then serve that directory with a local static HTTP server. The Node harness takes paths to wasm_exec.js and demo.wasm and exercises the same exported calls. Browser rendering and real browser WebRTC remain independent gates. Generated files are excluded from source.
