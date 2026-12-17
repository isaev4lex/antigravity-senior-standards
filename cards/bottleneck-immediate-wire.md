id: bottleneck-immediate-wire
when: User challenges why a task runs sequentially on 1 IP, 1 proxy, 1 worker, or N+1 queries when multi-exit VPN/proxy/worker pool capacity exists
concepts: bottleneck_challenge, proxy_pool, rate_limit_ban
tools: []
paths: []
code: []
pinned: false
checked_by: dialogue_policy
---
IMMEDIATE EXECUTION & BOTTLENECK ELIMINATION MANDATE: The user is challenging an unused pool or single-resource (`W = 1`) bottleneck. Inspect the available multi-exit proxy/VPN pools, worker concurrency, and sibling-service patterns on the host. If the upgrade is reversible and confined to a service you own, wire and verify it live in this turn (no "should I wire it?" and no unimplemented "if we wire pool X" teasers). If it touches shared production hosts or another team's systems, present the concrete plan (worker count, pacing, egress check, rollback) and ask once.
