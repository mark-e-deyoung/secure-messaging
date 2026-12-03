# Secure Messaging V2 — RDTE v0.2.0-alpha.16

Sanitized, versioned synthetic qualification snapshot. No operational payloads, real credentials or production deployment. Exact admitted source blobs in RELEASE-MANIFEST.json.

## Scope of qualification

- SQLite schema 2 introduces immutable native encrypted-event staging; legacy schema 1 is rejected rather than silently migrated. Fresh synthetic databases only. Staged opaque bytes, digest and publish-pending state commit atomically, guarded by current lease and signed registry checkpoint. Acceptance binds wire digest. Legacy metadata-only publishing cannot bypass native mode.
- Independent storage fault suite tests stage rollback, reopen, expired and stale worker denial, changed scope and bytes, corruption and acceptance proof checks. Actual Go driver and SQL statement probe; race tests.
- Combined isolated Matrix fixture uses native Mautrix/go-olm room encryption and age-encrypted media, exact staged HTTP body across reopen and provider transaction replay, signed registry revocation, replacement worker reclaim, independently observed event and signed encrypted recipient receipt. No persistent crypto custody, production authority, native return receipt staging or exactly-once effect claim. Server may reserialize JSON field order; exact outgoing body digest is bound to independently compared content.
- Existing native room encryption and guarded media artifact trials regress independently. Combined alternate Go module file is a pinned-direct-version qualification candidate; initial checksummed dependency lock is emitted as evidence, not production admission.

## Run

Go 1.27.4. From v2 run go test -race ./... and python rdte/sql_contract_probe.py. From v2/rdte/sqlite-integration run go mod download, go mod verify, go test -mod=readonly -race -v ./... with GCC. From v2/rdte/artifact-integration, existing locked local and Matrix qualification: go mod download, go mod verify, go test -mod=readonly -race -v ./... and python ../run_matrix_fixture.py artifact on a disposable Linux host with Docker and SM_ARTIFACT_OUT set. For the combined trial run go mod tidy -modfile=combined.mod, python ../verify_combined_modules.py, python ../run_matrix_fixture.py combined. Separate native SDK qualification in v2/rdte/matrix-e2ee-integration uses exact lock and python ../run_matrix_fixture.py e2ee. All Synapse test endpoints remain inside a network-disabled container; no operational credentials. Earlier DOE and platform/provider results remain scoped to their exact source and are not rerun here.

No production default or deployment is authorized by fixture tests. No private history, control/evidence files or operational endpoints in this snapshot.

Targeted combined verification repair only. Native/SQLite/artifact independent regressions were exercised by alpha.13. Local replacements are verified against the exact admitted source manifest; external dependency graph and cache verified separately.

Candidate full selected graph lock retains missing entries only from public-sumdb verified Go downloads; contradictions fail closed. No combined test inputs changed.

External-only cache verification preserves original root requirements and rejects selected graph divergence. No test input changes.
