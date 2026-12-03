# Secure Messaging V2 — RDTE v0.2.0-alpha.17

Sanitized, versioned synthetic qualification snapshot. No operational payloads, real credentials or production deployment. Exact admitted source blobs in RELEASE-MANIFEST.json.

## Scope of qualification

- SQLite schema 3 adds native encrypted return-event staging and witnessed atomic acknowledgement. Exact ciphertext, stable transaction, receipt digest and both provider scopes bound to the accepted forward effect. Current guarded state required before dispatch or ACK; no plaintext return fallback. Store accepts opaque bytes from trusted adapter, not arbitrary client code.
- Explicit offline metadata-only V2-to-V3 fixture migration, refusing sealed or leased/provider state and unexpected tables. No automatic migration or operational restore claim. Stop all owners and retain verified backup before any migration.
- Combined isolated Matrix trial: age-encrypted media plus native Olm/Megolm room events, immutable outbound and return ciphertext, replay across database reopen, signed witness and recipient receipt, revocation and replacement worker recovery. Direct fixture pins, no production identity or remote exactly-once guarantee.
- Separate SDK encrypted-pickle custody trial: per-device random key held outside database, graceful recipient handoff to a new process, same identity keys, persisted inbound session used before sync, wrong-key rejection and encrypted reply. Not full database encryption, arbitrary crash recovery or production key custody. Only sanitized summaries and encrypted synthetic packets/receipts exported.
- Exact combined module lock retained and verified without modification. Independent local, SQLite, Matrix media and native room regressions use their existing locks.

Go 1.27.4. In v2 run go test -race ./... and python rdte/sql_contract_probe.py. In nested modules use the exact locks and required native dependencies. From artifact-integration, on a disposable Linux Docker host with SM_ARTIFACT_OUT set, run python ../run_matrix_fixture.py artifact or python ../verify_combined_modules.py followed by python ../run_matrix_fixture.py combined or custody. From matrix-e2ee-integration use python ../run_matrix_fixture.py e2ee. All Synapse endpoints remain inside a network-disabled container; never use operational data or credentials. Previous DOE evidence remains scoped to its exact source; no new performance default.
