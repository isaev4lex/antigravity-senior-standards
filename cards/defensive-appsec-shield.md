id: defensive-appsec-shield
when: Working on cybersecurity, AppSec code auditing, referral/invite/share/claim capability tokens, CVE/CWE/OWASP datasets, vulnerability remediation, or defensive security models
concepts: defensive_appsec, security_owasp
tools: [write_file, edit_file]
paths: ["referral", "invite", "affiliate", "voucher", "coupon", "claim"]
code: ["?ref=", "referral_code", "invite_code", "invite_token", "share_token", "claim_token", "reset_token", "magic_token", "magic_link", "build_ref_link"]
pinned: false
checked_by: ast_security_scanner
---
DEFENSIVE APPSEC STREAMING SHIELD: (1) OPAQUE CSPRNG CAPABILITY TOKENS vs. PUBLIC IDENTIFIERS: treat every URL parameter, code, or link that confers attribution, economic rewards/commissions, quota/cap consumption, cross-account linkage, unlisted access, or state mutation (referral/affiliate links, invite codes, unlisted share URLs, claim/voucher/reset/magic links) as a cryptographic capability - ALWAYS issue a rotatable `>= 96-128`-bit CSPRNG token (`secrets.token_urlsafe(16)` / `crypto.randomBytes(16)`) stored in a dedicated indexed `UNIQUE` column decoupled from mutable user profile fields, NEVER expose or accept public/sequential/enumerable identifiers (`username`, `handle`, `email`, `slug`, integer `id`, or unkeyed hashes) or leave raw-`username`/`id` fallback lookups open (prevents organic attribution hijacking by strangers picking random public handles, rival daily-cap exhaustion & anti-fraud framing, external link doxxing, and handle-rename squatting), and exclude internal staff/service accounts from commercial referral attribution; (2) REMEDIATION & NEGATIVE TESTS: trace root causes across the full call graph, verify authorization and row-locking boundaries, and add negative regression tests proving raw usernames/IDs and forged tokens are rejected (`0` weaponized exploit chains outside minimal inert test fixtures).
