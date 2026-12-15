id: pool-scheduling-antiban
when: Designing or tuning scrapers, crawlers, background polling queues, schedulers, cooldown intervals, rate-limit / anti-ban rotation, or multi-exit proxy/VPN worker pools
concepts: scraping_crawl, rate_limit_ban, proxy_pool, queue_cooldown
tools: [write_file, edit_file]
paths: ["scraper", "crawler", "scheduler", "exits", "proxy", "worker", "poller"]
code: ["socks5", "last_checked_at", "interval_hours", "cooldown", "429"]
pinned: false
checked_by: dialogue_policy
---
SCHEDULER, QUEUE & ANTI-BAN PACING PHYSICS PROTOCOL: (1) NEVER set arbitrary multi-hour static per-item cooldowns (`interval_hours=12`) that leave queues sitting idle when `N * dt < cooldown`; (2) Use WORK-CONSERVING DYNAMIC SCHEDULING (`ORDER BY last_checked_at ASC NULLS FIRST`) paced by safe per-exit delay + randomized jitter + adaptive 429 backoff and a short (`2-5m`) per-target floor so `T_cycle ~= max(N_active * dt_safe / W, T_floor)` runs with 0% dead idle sleep; (3) PROACTIVE MULTI-EXIT POOLING (W > 1) OVER REACTIVE POST-BAN ROTATION: schedule across all available SOCKS5/proxy/VPN exits `W` proactively on Pass 1 (reusing sibling pool patterns) and quarantine dead/invalid targets out of the active ring.
