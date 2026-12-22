id: operator-autonomy-control
when: Building, deploying, documenting, or toggling (stop, pause, resume, restart, list) background daemons, workers, monitors, queues, CLIs, or HTTP APIs so a human can operate the system independently without AI
concepts: operator_autonomy_control
tools: [write_file, edit_file]
paths: [api.py, routes.py, router.py, urls.py, views.py, server.py, cli.py, openapi.yaml, openapi.json]
code: [FastAPI, APIRouter, aiohttp.web, BaseHTTPRequestHandler, X-API-Key, x-api-key, /tasks, /workers, /monitors]
pinned: false
checked_by: operator_autonomy_policy
---
HUMAN OPERATOR AUTONOMY, DAY-2 CONTROL PLANE & SYNCED DOCS PROTOCOL:
1. ZERO AI BABYSITTING / ZERO RAW-DB OPERATIONS: Never build or leave a service where routine operations (listing all active/stopped tasks, pausing/stopping one or all jobs, resuming/restarting, checking status) require summoning AI, running `docker exec`, or mutating raw DB tables. Expose first-class, idempotent Day-2 controls (`GET` full/filterable inventory + counts, single & bulk `stop`/`pause` freezing downstream queues cleanly, and `start`/`resume`) via the service's HTTP API, CLI, or UI.
2. BOUNDARY-MATCHED AUTH (ZERO UNREQUESTED INTERNAL API KEYS): Enforce strict authentication and object-level authorization on public, internet-facing, or multi-tenant services. NEVER invent unrequested `X-API-Key` / static token hurdles on private `localhost` or internal-LAN operator daemons/tools where network isolation governs access and the user did not ask for key auth.
3. SAME-TURN ZERO-PLACEHOLDER DOC SYNC: Whenever endpoints, flags, ports, auth, or Day-2 workflows are added or changed, update the project's canonical documentation (`README.md`, `docs/*`, OpenAPI, or internal wiki) in the SAME turn with directly runnable copy-paste `curl`/CLI commands (zero `<YOUR_KEY>` placeholder traps).
4. SELF-SERVICE HANDOFF ON LIVE STATE CHANGES: When asked to stop, pause, resume, or deploy a live service, never end with `"saved in a DB backup script"` - ensure clean self-service `list`, `stop-all`, and `start-all` commands work and print them directly in your reply.
