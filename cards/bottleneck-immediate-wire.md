id: bottleneck-immediate-wire
when: User challenges why a task runs sequentially on 1 IP, 1 proxy, 1 worker, or N+1 queries when multi-exit VPN/proxy/worker pool capacity exists
concepts: bottleneck_challenge, proxy_pool, rate_limit_ban
tools: []
paths: []
code: []
pinned: false
checked_by: dialogue_policy
---
IMMEDIATE EXECUTION & BOTTLENECK ELIMINATION MANDATE: The user is challenging an unutilized pool or single-resource (`W = 1`) bottleneck. Inspect available multi-exit SOCKS5/proxy pools, VPN configs, worker concurrency, and sibling-service patterns on the host, then WIRE AND VERIFY the multi-worker/multi-exit upgrade live IN THIS TURN. Never stop at `"Yes, 32 exits exist - should I wire it?"` and never leave `"if we wire pool X"` teasers unimplemented.
