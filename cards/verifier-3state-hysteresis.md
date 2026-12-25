id: verifier-3state-hysteresis
when: Building or fixing circuit breakers, kill-switches, device/account lockouts, quarantine guards, Play Integrity / X.509 / CRL / OCSP / JWT attestation verifiers, or resolving false positives and false negatives
concepts: guard_lockout, cert_expiry_crl
tools: [write_file, edit_file]
paths: ["attestation", "updateguard", "integrity_sweep", "circuit_breaker", "lockout", "quarantine", "revocation", "crl"]
code: ["not_valid_after", "revoked", "quarantine", "circuit_breaker"]
pinned: false
checked_by: infra_security_policy
---
AUTOMATED GUARD, CIRCUIT-BREAKER, VERIFIER COMPLETENESS & 3-STATE HYSTERESIS PROTOCOL (ZERO FP + ZERO FN): (1) 3-STATE VERDICT HYSTERESIS: Strictly separate `VERIFIED_OK`, `VERIFIED_BAD(reason)`, and `INCONCLUSIVE(reason)` - NEVER collapse timeouts, transient transport errors, or `0`-row empty probes into `""`/`True`/`False`! Require `VERIFIED_BAD` to quarantine/lock, `VERIFIED_OK` (non-empty verified artifact) to admit/unlock, and `INCONCLUSIVE` to preserve current state with bounded retry backoff; (2) 100% VERIFIER COMPLETENESS (`NOT IN REVOCATION LIST != VALID`): Verify physical non-empty credential/config presence, full trust chain + expected production/hardware root, validity windows (`not_before <= now + skew <= not_after`) on EVERY link (rejecting `0`/`null` sentinel wildcards in caches), all `REVOKED`/`SUSPENDED`/`EXPIRED` states, and live-oracle override; (3) CONJUNCTIVE SCOPING & EPOCH FENCING: Scope locks conjunctively to `(entity_identity AND immutable_artifact_digest/version)` (never `OR` across mutable shared tags onto upgraded entities) and epoch-fence persisted failure history across upgrades/rotations; (4) Ensure recovery parity across UI, API/CLI, and on-disk rotations, and invoke `principal-auditor` (`Model='inherit'`) before finishing.
