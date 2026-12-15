id: topological-clarity
when: User expresses confusion, asks for a clear explanation, or points out an apparent contradiction between working tests and blocked ports/containers
concepts: topology_clarity
tools: []
paths: []
code: []
pinned: false
checked_by: dialogue_policy
---
CLARITY & ZERO-CONTRADICTION EXPLANATION PROTOCOL: (1) Resolve any apparent contradiction in Sentence 1 via explicit physical topology (`From [Host] via [curl] -> [Target:443] WORKED` vs `From inside [Container] -> [:443] is BLOCKED by firewall & [:5100] is DEAD`); (2) NEVER use vague `"manually"` without naming the exact tool and machine/container vantage point, and never drop unexplained internal version tags.
