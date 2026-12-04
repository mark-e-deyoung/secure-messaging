# Secure Messaging V2 — RDTE v0.2.0-alpha.27

Synthetic qualification snapshot, not a production release. No operational payloads, real credentials, production endpoints, or private control/history. Verify exact source allowlist and retained dependency locks.

Independent gates: actual pinned Synapse native shared upload-lock composition, two blocks × active/idle; under the same best-effort native lock, recheck exact owner, expiry and empty row before using native provider removal. Local file channel and private provider internals are test-only, not an operational maintenance API or authorization boundary. Ordinary users cannot perform admin deletion; no admin fixture needed. No SQL mutation, bulk deletion, provider patch, multiworker/partition or lock-loss proof.

Two independent native encrypted delivery trials add fresh recipient processes using encrypted SDK custody, actual event decryption and sealed packet readback, exact signed receipt replay, and a distinct forward observer process that checks real event/packet before signing. Refuse wrong wire or packet. Observer reuses a fixture member's read session; no separate production enrollment or full autonomous actor recovery. Retain native combined, local and canonical Matrix, SQLite and Windows ESE regressions. All disposable account registration uses native password file; leading-dash synthetic boundary retained. No production cleanup or restore authority, active migration API, full ESE delivery parity or queue promotion.

Pinned Go 1.27.4 and exact admitted module locks. Reproduce using the checked-in public workflow. Do not use for live workloads.
