# Secure Messaging V2 — RDTE v0.2.0-alpha.12

Sanitized, versioned synthetic qualification snapshot. No operational payloads, real credentials or production deployment. Exact admitted source blobs in RELEASE-MANIFEST.json.

## DOE-002 / DOE-003

The prospective machine-readable design is v2/rdte/doe/next_design.json. DOE-002 compares direct protected SQLite writes and a bounded FIFO process-local writer (capacity 8) at 1/2/4/8 callers and 4/256 KiB packet sizes. Both modes enforce the same signed registry and protected transactions with fixed WAL/FULL/immediate. Four independent runner blocks, 128 submit+replay pairs per cell. Queue delay included. The queue is volatile, bounded, and returns definitive local results; no remote fencing or production queue claim.

DOE-003 varies 1/2/4/8 crypto workers, GOMAXPROCS 1/2/4 and 4/256 KiB payloads, four independent blocks and 64 seal+receive/verify operations per cell. Measures stage wall times, throughput, byte throughput, process CPU and allocation per op. RSS is cumulative process peak, not per-cell peak. CPU budget is scheduler parallelism, not physical core reservation. Pareto candidates are descriptive; no production defaults. Timing excludes race instrumentation; separate correctness/fault tests required.

Run Go 1.27.4 on Linux amd64 with at least four visible CPUs and CGO. In v2/rdte/sqlite-integration or artifact-integration, go mod download, go mod verify, set SM_DOE_NEXT_BLOCK=1..4, SM_DOE_OUT to a disposable directory and GITHUB_SHA to the exact source SHA. Run go test -mod=readonly -v -count=1 -run '^TestDOEWriter$' . or '^TestDOECryptoScale$' . respectively. Aggregate using python v2/rdte/doe/analyze_next.py --input <blocks> --output <results> --source <exact SHA>. Four paired block-level intervals for the writer primary comparison; all other contrasts exploratory. Correctness is mandatory. Separate queue backpressure, cancellation, drain, revocation and receipt rollback race qualification. Earlier provider and platform gates not rerun here; no combined Matrix E2EE+artifact, actual credential issuer or operational release claim.

Packaging-only corrective release. DOE source and preregistered design unchanged from alpha.11.
