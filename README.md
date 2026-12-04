# Secure Messaging V2 — RDTE v0.2.0-alpha.19

Sanitized synthetic qualification source snapshot, not an operational release. No real credentials, operational payloads, private development history or production endpoints. Exact source allowlist and module locks are verified before executing tests.

## DOE-004

Preregistered design: v2/rdte/doe/fault_design.json. Three native delivery commit phases (forward ciphertext staging, provider acceptance, witnessed return ACK), two process interruption boundaries (after transactional write but before commit, after commit before response), two registry conditions (same epoch, newer signed epoch). Four independently allocated standard Linux blocks; randomized 12 cells per block, 48 process exits. Actual SQLite WAL/FULL/immediate; fresh protected database per cell, synthetic opaque bytes and logical clock. TEMP SQLite trigger invokes a child-only process exit before commit; after-commit child exits separately. Exact exit codes, atomic state/journal/lease/receipt counts, immutable ciphertext recovery, identical replay, stale epoch denial and integrity check are hard gates. Recovery wall times are descriptive, not production SLO or statistical reliability rates. No remote effect is exercised by this local experiment.

From v2/rdte/sqlite-integration with Go 1.27.4, CGO_ENABLED=1 and GOMAXPROCS=2, set SM_DOE004_BLOCK=1..4, SM_DOE004_OUT to disposable output directory and GITHUB_SHA to exact source; run go test -mod=readonly -run '^TestDOE004FaultBoundaries$' -v -count=1 . . Aggregate with python v2/rdte/doe/analyze_fault.py --input blocks --output results --source exact_commit. Do not select production settings using these synthetic timings.

## Independent product qualification

Existing combined native Matrix/age artifact delivery plus a separate crash scenario: both forward and return publishers start in fresh processes, reopen protected application journal and encrypted SDK account/session store, reverify device pins/current synthetic registry, recover exact wire bytes and transaction ID, publish to isolated Synapse, abruptly exit before local acceptance. Test-only event-ID witness is read after replay, never used to recover. The parent test orchestrator survives; fixture credentials and pickle keys travel only over stdin, never output. Crypto custody separately interrupts a restored process after decryption, then a second fresh process recovers the same session and event before sync/new key sharing. Neither test is full arbitrary system power loss, real credential custody or whole database encryption.

Offline SQLite VACUUM INTO backup/restore rehearsal of active schema-3 native return state with exact backup bytes, external signed current epoch re-observation, stale guard denial and exact replay. Restored DB alone cannot detect rollback; this is not an autonomous restore service or active-schema migration.

Go 1.27.4. Nested modules use exact retained locks and readonly mode; combined graph verifier is required. Native Matrix disposable scenarios run python ../run_matrix_fixture.py combined, custody or crash from v2/rdte/artifact-integration. All real network effects stay in network-disabled local Synapse containers. Do not expose demo services beyond loopback. Existing independent correctness regressions remain gates.

## Targeted correction
This snapshot removes one unused test import found by alpha.18 combined build. Only the combined/custody/crash jobs run; DOE-004 and backup results are retained at their original source, not rerun or silently altered.
