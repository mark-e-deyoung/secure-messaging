# Secure Messaging V2 — RDTE v0.2.0-alpha.10

Sanitized, versioned synthetic qualification snapshot, not an operational release. No real credentials, real payloads or operational endpoints. All source inputs are explicitly allowlisted by Git blob in RELEASE-MANIFEST.json.

## Design of experiments DOE-001

v2/rdte/doe/design.json fixes factors, levels, block count, observations, seed and screening rules before execution. Eight independent standard Linux runner blocks, randomized cells, GOMAXPROCS=2, fixed Go 1.27.4. Storage 2^3: concurrency 1/8, opaque bytes 4/256 KiB, guarded vs synthetic unguarded control, 32 submit+replay pairs per cell; WAL/FULL/immediate and two handles fixed. Crypto 2^2: concurrency 1/4, plaintext 4/256 KiB, 16 age seal+decrypt/receipt-verification operations per cell. Timing excludes setup/warmup/oracle; race tests separate. Raw per-operation observations, cell results and paired block-level contrasts with screening intervals; no pooling requests as independent replicates. No performance promotion if correctness fails or cells missing. No production SLO or security downgrade.

Run only on synthetic data. From v2/rdte/sqlite-integration or artifact-integration, go mod download, go mod verify, set GOMAXPROCS=2, SM_DOE_BLOCK=1..4, SM_DOE_OUT to a disposable directory and GITHUB_SHA to the exact source commit, then go test -mod=readonly -v -count=1 -run '^TestDOEStorage$' . or '^TestDOECrypto$' respectively. Aggregate block directories using python v2/rdte/doe/analyze.py --input <blocks> --output <results> --source <exact SHA>. No race instrumentation for timing; separate correctness runs required.

## Additional independent gates

Actual Matrix encrypted artifact transfer with fresh protected SQLite DB, committed synthetic registry revocation before upload, stale worker denial, logical lease expiry/reclaim, stable provider-effect replay, recipient receipt and completion. No native room E2EE in this artifact path. Separate native Mautrix/go-olm room encryption with exact retained module lock and direct fixture pins. No combined production native E2EE+artifact delivery, actual issuer/clock, persistent protected crypto store or deployment claim. Existing ESE/other provider/native baselines are not rerun here unless their source changed.
