id: verifier-3state-hysteresis
when: Building or fixing circuit breakers, kill-switches, device/account lockouts, quarantine guards, Play Integrity / X.509 / CRL / OCSP / JWT attestation verifiers, or resolving false positives and false negatives
concepts: guard_lockout, cert_expiry_crl, causal_bug
tools: [write_file, edit_file]
paths: ["attestation", "updateguard", "integrity_sweep", "circuit_breaker", "lockout", "quarantine", "revocation", "crl"]
code: ["not_valid_after", "revoked", "quarantine", "circuit_breaker"]
pinned: false
checked_by: infra_security_policy
---
AUTOMATED GUARD, CIRCUIT-BREAKER, VERIFIER COMPLETENESS & 3-STATE HYSTERESIS PROTOCOL (ZERO FP + ZERO FN): (1) 3-STATE VERDICT HYSTERESIS: Separate `VERIFIED_OK`, `VERIFIED_BAD(reason)`, and `INCONCLUSIVE(reason)` - NEVER map swallowed timeouts or `0`-row empty probes to `""`/`True`! Require `VERIFIED_BAD` to lock, `VERIFIED_OK` (non-empty artifact) to unlock/admit, and `INCONCLUSIVE` to hold state with retry backoff; (2) 100% VERIFIER COMPLETENESS (`NOT IN CRL != VALID`): Check physical non-empty key/config presence, full chain + production/hardware root, `not_before <= now + skew <= not_after` on EVERY link (zero `not_after=0` cache wildcards), all `REVOKED`/`SUSPENDED`/`EXPIRED` states, and live-oracle override; (3) BOUNDED BLAST RADIUS & CONJUNCTIVE SCOPING: Scope locks by `(host/version AND artifact_digest)` (never `OR` across shared image names onto upgraded hosts) and fence keep-data SQLite history by pre-upgrade cutoff; (4) Recover across panel, external CLI, and in-place file rotations, and invoke `principal-auditor` (`Model='inherit'`) before finishing.
