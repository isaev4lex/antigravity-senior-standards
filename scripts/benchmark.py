#!/usr/bin/env python3
"""
Reproducible retrieval accuracy, brittle-trap resistance, latency, and 20-turn
context token benchmark for Senior Standards progressive rule cards.
"""
from __future__ import annotations

import json
import os
import statistics
import sys
import tempfile
import time
from dataclasses import dataclass
from typing import Any

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOKS_DIR = os.path.join(REPO_ROOT, "hooks")
if HOOKS_DIR not in sys.path:
    sys.path.insert(0, HOOKS_DIR)

from campaign_policy import CampaignExecutionPolicy  # noqa: E402
from card_retriever import CardRetriever, TranscriptWindowContext, load_all_cards  # noqa: E402
from guard import GuardDispatcher  # noqa: E402
from root_cause_policy import RootCausePolicy  # noqa: E402

CHARS_PER_TOKEN = 3.85
V493_AGENTS_MD_BYTES = 23730
V493_KERNEL_BYTES = 2912
V493_AVG_DOMAIN_BYTES = 1420


@dataclass(frozen=True)
class PromptCase:
    category: str
    prompt: str
    expected_card: str
    prev_user: str = ""
    recent_files: tuple[str, ...] = ()
    last_error: str = ""
    forbidden_substrings: tuple[str, ...] = ()


POSITIVE_CASES: tuple[PromptCase, ...] = (
    # 1. Direct & architectural English cases across all 20 domain cards (32)
    PromptCase("en_direct", "Fix this 500 traceback when concurrent requests hit /api/orders", "causal-falsification"),
    PromptCase("en_direct", "Service crashes on startup with a key mismatch error", "causal-falsification"),
    PromptCase("en_direct", "We fixed this race 3 times already and the same bug keeps failing", "recurring-failure-ssot"),
    PromptCase("en_direct", "This upload collision is still broken after two patches", "recurring-failure-ssot"),
    PromptCase("en_direct", "Architect and refactor the payment webhook pipeline with DB leases", "architecture-simulation"),
    PromptCase("en_direct", "Design and build an image upload pipeline with HEIC support", "architecture-simulation"),
    PromptCase("en_direct", "Migrate our distributed job worker to atomic CAS fencing", "architecture-simulation"),
    PromptCase("en_direct", "Tune the scraper scheduler cooldown and anti-ban jitter across workers", "pool-scheduling-antiban"),
    PromptCase("en_direct", "Configure multi-exit SOCKS5 proxy pool scheduling for the crawler", "pool-scheduling-antiban"),
    PromptCase("en_direct", "Why are we running on a single IP when 32 VPN configs exist?", "bottleneck-immediate-wire"),
    PromptCase("en_direct", "How many SOCKS5 proxies do we have? Why sequential on 1 worker?", "bottleneck-immediate-wire"),
    PromptCase("en_direct", "Harden the X.509 attestation circuit breaker against CRL expiry and false positives", "verifier-3state-hysteresis"),
    PromptCase("en_direct", "Fix auto-lock quarantine hysteresis when OCSP probes time out", "verifier-3state-hysteresis"),
    PromptCase("en_direct", "Build a monitoring dashboard showing active targets, skipped items, and cycle ETA", "ui-dashboard-ia"),
    PromptCase("en_direct", "Redesign the admin panel KPI cards so every status count adds up", "ui-dashboard-ia"),
    PromptCase("en_direct", "Redesign the checkout modal CSS for 1440px desktop and 390px mobile", "ui-preserve-proportions-qa"),
    PromptCase("en_direct", "Fix header button alignment and responsive drawer layout in Tailwind", "ui-preserve-proportions-qa"),
    PromptCase("en_direct", "Fill out the Greenhouse ATS form country combobox and split phone field", "web-form-combobox-phone"),
    PromptCase("en_direct", "Submit this Ashby job application form with dial-code dropdown", "web-form-combobox-phone"),
    PromptCase("en_direct", "Open http://localhost:8000 in Chrome and verify the dashboard tabs", "browser-live-verification"),
    PromptCase("en_direct", "Check my inbox in browser and verify the confirmation link", "browser-live-verification"),
    PromptCase("en_direct", "Draft a short casual message to my teammate about the deploy", "human-chat-voice"),
    PromptCase("en_direct", "You just said the endpoint returned 200 and now say port 443 is blocked - explain clearly", "topological-clarity"),
    PromptCase("en_direct", "Is everything working live in prod? Can I show my manager?", "end-to-end-sink-signoff"),
    PromptCase("en_direct", "Run an OWASP security audit for IDOR, SSRF, and SQLi vulnerabilities", "defensive-appsec-shield"),
    PromptCase("en_direct", "Finish everything and prepare the web app for release this week", "release-readiness-audit"),
    PromptCase("en_direct", "Write a Windows .bat script to reboot into Safe Mode offline and roll back cleanly", "target-runtime-resilience"),
    PromptCase("en_direct", "Expose stop-all, start-all, and task list curl endpoints without an internal API key", "operator-autonomy-control"),
        PromptCase("en_direct", "Draft a formal complaint rebuttal to the regulator and legal counsel with exact facts", "high-stakes-factual-precision"),
        PromptCase("en_direct", "Make the payouts and KYC flow production-ready with admin approval", "autonomous-orchestration"),
        PromptCase("en_direct", "Spawn parallel subagents to map the codebase, vendor API docs, and threat model", "autonomous-orchestration"),
        PromptCase("semantic", "You haven't thought through wallet binding and withdrawal edge cases - ship everything to prod", "autonomous-orchestration"),
        PromptCase("en_direct", "Build an interactive study portal engineered with cognitive psychology and active recall", "autonomous-orchestration"),
        PromptCase("en_direct", "Audit our flashcards and quiz prompts for pre-reveal answer spoilers and Leitner spaced repetition math", "cognitive-product-psychology"),
        PromptCase("semantic", "Quiz stems leak the target answer before reveal and synthesis steps use passive 1-click completion", "cognitive-product-psychology"),
    PromptCase("multilingual", "\u0421\u043e\u0437\u0434\u0430\u0439 \u0441\u0430\u0439\u0442-\u0443\u0447\u0435\u0431\u043d\u0438\u043a \u043f\u043e \u0432\u0441\u0435\u043c \u043f\u0443\u043d\u043a\u0442\u0430\u043c \u043f\u0441\u0438\u0445\u043e\u043b\u043e\u0433\u0438\u0438 \u0447\u0442\u043e\u0431\u044b \u0438\u0434\u0435\u0430\u043b\u044c\u043d\u043e \u0437\u0430\u043f\u043e\u043c\u043d\u0438\u0442\u044c \u043c\u0430\u0442\u0435\u0440\u0438\u0430\u043b", "autonomous-orchestration"),
    PromptCase("multilingual", "\u0412\u044b\u0432\u043e\u0434 \u0441\u0440\u0435\u0434\u0441\u0442\u0432 \u0442\u044b \u043d\u0435 \u043f\u0440\u043e\u0434\u0443\u043c\u0430\u043b! \u0421\u0434\u0435\u043b\u0430\u0439 \u0432\u0441\u0451 \u0433\u043e\u0442\u043e\u0432\u044b\u043c \u043f\u043e\u0434 \u043f\u0440\u043e\u0434.", "autonomous-orchestration"),
        PromptCase("multilingual", "\u05ea\u05e2\u05e9\u05d4 \u05d0\u05ea \u05d4\u05de\u05e2\u05e8\u05db\u05ea \u05de\u05d5\u05db\u05df \u05dc\u05e4\u05e8\u05d5\u05d3\u05e7\u05e9\u05df", "autonomous-orchestration"),
    PromptCase("multilingual", "\u0417\u0430\u043a\u043e\u043d\u0447\u0438 \u0438 \u043f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\u044c \u0441\u0430\u0439\u0442 \u043a \u0440\u0435\u043b\u0438\u0437\u0443", "release-readiness-audit"),
    PromptCase("semantic", "\u0421\u043a\u043e\u043b\u044c\u043a\u043e \u0440\u0430\u0437 \u0442\u044b \u0441\u043a\u0430\u0436\u0435\u0448\u044c \u0447\u0442\u043e \u0432\u0441\u0451 \u0433\u043e\u0442\u043e\u0432\u043e, \u0430 \u044d\u043b\u0435\u043c\u0435\u043d\u0442\u044b \u043f\u0435\u0440\u0435\u043a\u0440\u044b\u0432\u0430\u044e\u0442\u0441\u044f?", "release-readiness-audit"),
    # 2. Semantic / zero-card-title-word-overlap cases (19)
    PromptCase("semantic", "Our collector gets blocked after fifty requests by login walls", "pool-scheduling-antiban"),
    PromptCase("semantic", "Workers finish 120 items in 2 hours and end up doing nothing for 10 hours", "pool-scheduling-antiban"),
    PromptCase("semantic", "Fetcher hits HTTP 429 bursts whenever targets cluster together", "pool-scheduling-antiban"),
    PromptCase("semantic", "After an upgrade keeping /data, the health check disabled every healthy node", "verifier-3state-hysteresis"),
    PromptCase("semantic", "Upstream revoked the keybox and our sweep failed to quarantine bad nodes", "verifier-3state-hysteresis"),
    PromptCase("semantic", "The login card is stretched across the monitor with an Install App banner on laptop", "ui-preserve-proportions-qa"),
    PromptCase("semantic", "Workspace column looks squeezed with broken proportions on Retina", "ui-preserve-proportions-qa"),
    PromptCase("semantic", "Form inputs and action buttons are stretched across the full screen width", "ui-preserve-proportions-qa"),
    PromptCase("semantic", "Clicking My Page in the header leaves the account submenu hanging open over the profile", "ui-preserve-proportions-qa"),
    PromptCase("multilingual", "\u0416\u043c\u0443 \u043d\u0430 \u043c\u043e\u044f \u0441\u0442\u0440\u0430\u043d\u0438\u0446\u0430 \u0430 \u0441\u0430\u0431 \u043c\u0435\u043d\u044e \u0432\u0441\u0451 \u0435\u0449\u0451 \u043e\u0442\u043a\u0440\u044b\u0442\u043e \u0438 \u043d\u0435 \u0437\u0430\u043a\u0440\u044b\u0432\u0430\u0435\u0442\u0441\u044f", "ui-preserve-proportions-qa"),
    PromptCase("semantic", "It typed the country name into the country picker and repeated +1 in the phone input", "web-form-combobox-phone"),
    PromptCase("semantic", "I have 1280 items on the status page; I need to see: active vs problematic", "ui-dashboard-ia"),
    PromptCase("semantic", "Your explanation makes no sense: how can curl pass while the worker fails?", "topological-clarity"),
    PromptCase("semantic", "Same error again on token refresh, it keeps happening under load", "recurring-failure-ssot"),
    PromptCase("semantic", "Reply to my colleague that disk usage grew by around 150gb", "human-chat-voice"),
    PromptCase("semantic", "If we need to ask him anything, write back in my own style without sounding like AI", "human-chat-voice"),
    PromptCase(
        "multilingual",
        "\u0412\u043e\u0442 \u0435\u0449\u0451 \u043d\u0430\u043f\u0438\u0441\u0430\u043b. \u0415\u0441\u043b\u0438 \u0443 \u043d\u0435\u0433\u043e \u043d\u0430\u0434\u043e \u0441\u043f\u0440\u043e\u0441\u0438\u0442\u044c - \u043f\u0438\u0448\u0438 \u043d\u0430 \u0430\u043d\u0433\u043b \u0431\u0435\u0437 \u043f\u0430\u043b\u0435\u0432\u0430 \u0441 \u0438\u0438",
        "human-chat-voice",
    ),
    PromptCase("semantic", "Give me a sample record to verify it actually landed in the prod DB", "end-to-end-sink-signoff"),
    PromptCase("semantic", "Don't you have access to Chrome? Why ask me what the page showed?", "browser-live-verification"),
    PromptCase("semantic", "Curate CVE and GHSA remediation examples for our cybersecurity dataset", "defensive-appsec-shield"),
    PromptCase("semantic", "Fork this conversation into a separate chat for benchmark experiments", "conversation-spinoff"),
    PromptCase("semantic", "Spin up a new chat with full context to handle the storage migration", "conversation-spinoff"),
    PromptCase("semantic", "Check how everything is progressing before client handoff", "end-to-end-sink-signoff"),
    PromptCase("semantic", "Prevent TOCTOU race condition and MIME sniffing bypass in file uploads", "architecture-simulation"),
    PromptCase("semantic", "Give a non-technical friend a recovery tool that works after disconnecting the internet", "target-runtime-resilience"),
    PromptCase("semantic", "Make sure I can pause, resume, and inspect all background jobs myself without querying the database", "operator-autonomy-control"),
    PromptCase("semantic", "Prepare an official response to their lawyer's letter for the ombudsman without unverified claims", "high-stakes-factual-precision"),
    PromptCase("semantic", "Re-read everything from the beginning: you conflated the facts and aren't reading the documents", "high-stakes-factual-precision"),
    PromptCase("semantic", "You are contradicting yourself in the timeline of the letter", "high-stakes-factual-precision"),
    # 3. Multilingual Russian & Hebrew prompts (25)
    PromptCase("multilingual", "\u0422\u044b \u0441\u0430\u043c \u0441\u0435\u0431\u0435 \u043f\u0440\u043e\u0442\u0438\u0432\u043e\u0440\u0435\u0447\u0438\u0448\u044c \u0432 \u043f\u0438\u0441\u044c\u043c\u0435!", "high-stakes-factual-precision"),
    PromptCase("multilingual", "\u041f\u0435\u0440\u0435\u0447\u0438\u0442\u0430\u0439 \u0432\u0441\u0451 \u0441\u043d\u0430\u0447\u0430\u043b\u0430: \u0442\u044b \u043d\u0435 \u0447\u0438\u0442\u0430\u0435\u0448\u044c \u0438 \u043f\u0435\u0440\u0435\u043f\u0443\u0442\u0430\u043b \u0444\u0430\u043a\u0442\u044b!", "high-stakes-factual-precision"),
    PromptCase("multilingual", "\u041f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\u044c \u043e\u0442\u0432\u0435\u0442 \u044e\u0440\u0438\u0441\u0442\u0443 \u0438 \u043e\u0431\u0440\u0430\u0449\u0435\u043d\u0438\u0435 \u043a \u043e\u043c\u0431\u0443\u0434\u0441\u043c\u0435\u043d\u0443 \u043f\u043e \u043d\u0430\u0448\u0435\u0439 \u0436\u0430\u043b\u043e\u0431\u0435 \u0438 \u043f\u043e \u0437\u0430\u043a\u043e\u043d\u0443", "high-stakes-factual-precision"),
    PromptCase("multilingual", "\u041c\u043e\u0436\u0435\u0448\u044c \u043e\u0441\u0442\u0430\u043d\u043e\u0432\u0438\u0442\u044c \u0432\u0441\u0435 \u043c\u043e\u043d\u0438\u0442\u043e\u0440\u044b \u0438 \u0434\u0430\u0442\u044c curl \u043a\u043e\u043c\u0430\u043d\u0434\u0443 \u0431\u0435\u0437 \u043b\u0430\u0437\u0430\u043d\u0438\u044f \u0432 \u0431\u0434?", "operator-autonomy-control"),
    PromptCase("multilingual", "\u041d\u0430\u043f\u0438\u0448\u0438 \u0431\u0430\u0442\u043d\u0438\u043a \u043d\u0430 \u0432\u0438\u043d\u0434\u0435 \u0434\u043b\u044f \u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\u043e\u0433\u043e \u0440\u0435\u0436\u0438\u043c\u0430 \u0431\u0435\u0437 \u0438\u043d\u0442\u0435\u0440\u043d\u0435\u0442\u0430 \u0438 \u043e\u0442\u043c\u0435\u043d\u044b", "target-runtime-resilience"),
    PromptCase("multilingual", "\u041f\u043e\u0447\u0438\u043d\u0438 \u0431\u0430\u0433: \u0432\u043e\u0440\u043a\u0435\u0440 \u043f\u0430\u0434\u0430\u0435\u0442 \u0441 \u043e\u0448\u0438\u0431\u043a\u043e\u0439 502 \u043f\u0440\u0438 \u0441\u0442\u0430\u0440\u0442\u0435", "causal-falsification"),
    PromptCase("multilingual", "\u0421\u043a\u043e\u043b\u044c\u043a\u043e \u043c\u043e\u0436\u043d\u043e \u0447\u0438\u043d\u0438\u0442\u044c?! \u0422\u0430 \u0436\u0435 \u0441\u0430\u043c\u0430\u044f \u043e\u0448\u0438\u0431\u043a\u0430 \u0443\u0436\u0435 \u0442\u0440\u0438 \u0440\u0430\u0437\u0430 \u0432\u044b\u043b\u0435\u0437\u0430\u0435\u0442!", "recurring-failure-ssot"),
    PromptCase("multilingual", "\u0421\u043f\u0440\u043e\u0435\u043a\u0442\u0438\u0440\u0443\u0439 \u0438 \u043f\u0435\u0440\u0435\u043f\u0438\u0448\u0438 \u043c\u0438\u0433\u0440\u0430\u0446\u0438\u044e \u043e\u0447\u0435\u0440\u0435\u0434\u0438 \u0441 \u0442\u0440\u0430\u043d\u0437\u0430\u043a\u0446\u0438\u044f\u043c\u0438", "architecture-simulation"),
    PromptCase("multilingual", "\u0421\u0434\u0435\u043b\u0430\u0439 \u0440\u0430\u0441\u043f\u0438\u0441\u0430\u043d\u0438\u0435 \u0441\u043a\u0440\u0430\u043f\u0435\u0440\u0430 \u0431\u0435\u0437 \u0431\u0430\u043d\u043e\u0432 \u0447\u0435\u0440\u0435\u0437 \u043f\u0443\u043b \u043f\u0440\u043e\u043a\u0441\u0438", "pool-scheduling-antiban"),
    PromptCase("multilingual", "\u041f\u043e\u0447\u0435\u043c\u0443 \u043e\u043d \u0441\u0438\u0434\u0438\u0442 \u0438 \u0436\u0434\u0451\u0442 10 \u0447\u0430\u0441\u043e\u0432 \u043c\u0435\u0436\u0434\u0443 \u043e\u0431\u0445\u043e\u0434\u0430\u043c\u0438?", "pool-scheduling-antiban"),
    PromptCase("multilingual", "\u0414\u0410 \u0412 \u0421\u041c\u042b\u0421\u041b\u0415 \u041d\u0410 \u041e\u0414\u041d\u041e\u041c \u0410\u0419\u041f\u0418 \u041d\u0415\u041b\u042c\u0417\u042f?! \u0421\u043a\u043e\u043b\u044c\u043a\u043e \u043a\u043e\u043d\u0444\u0438\u0433\u0443\u0440\u0430\u0446\u0438\u0439 \u0432\u043f\u043d\u0430?!", "bottleneck-immediate-wire"),
    PromptCase("multilingual", "\u0421\u0435\u0440\u0442\u0438\u0444\u0438\u043a\u0430\u0442\u044b \u043e\u0442\u043e\u0437\u0432\u0430\u043b\u0438, \u0430 \u0441\u0438\u0441\u0442\u0435\u043c\u0430 \u043d\u0435 \u0431\u043b\u043e\u043a\u0438\u0440\u0443\u0435\u0442 \u0438 \u0434\u0430\u0451\u0442 \u0444\u043e\u043b\u0441 \u043f\u043e\u0437\u0438\u0442\u0438\u0432!", "verifier-3state-hysteresis"),
    PromptCase("multilingual", "\u0412 \u0434\u0430\u0448\u0431\u043e\u0440\u0434\u0435 \u043c\u043d\u0435 \u043d\u0430\u0434\u043e \u0432\u0438\u0434\u0435\u0442\u044c: \u0441\u043a\u043e\u043b\u044c\u043a\u043e \u0430\u043a\u0442\u0438\u0432\u043d\u043e \u0438 \u0441\u043a\u043e\u043b\u044c\u043a\u043e \u043f\u0440\u043e\u0431\u043b\u0435\u043c\u043d\u044b\u0445", "ui-dashboard-ia"),
    PromptCase("multilingual", "\u041f\u043e\u0447\u0438\u043d\u0438 \u0432\u0451\u0440\u0441\u0442\u043a\u0443: \u0440\u0430\u0441\u0442\u044f\u043d\u0443\u043b \u044d\u043a\u0440\u0430\u043d, \u043f\u043e\u043c\u0435\u043d\u044f\u043b \u0448\u0440\u0438\u0444\u0442 \u0438 \u0443\u0436\u0430\u0442\u0430 \u043c\u043e\u0434\u0430\u043b\u043a\u0430", "ui-preserve-proportions-qa"),
    PromptCase("multilingual", "\u0422\u0430\u043c \u0433\u0434\u0435 \u0432\u044b\u0431\u0440\u0430\u0442\u044c \u0441\u0442\u0440\u0430\u043d\u0443 \u0432 \u0430\u043d\u043a\u0435\u0442\u0435 - \u043f\u0438\u0448\u0435\u0442 \u0442\u0435\u043b\u0435\u0444\u043e\u043d \u0441 \u043a\u043e\u0434\u043e\u043c", "web-form-combobox-phone"),
    PromptCase("multilingual", "\u041f\u0440\u043e\u0432\u0435\u0440\u044c \u043f\u043e\u0447\u0442\u0443 \u0438 \u043e\u0442\u043a\u0440\u043e\u0439 \u0432 \u0431\u0440\u0430\u0443\u0437\u0435\u0440\u0435 http://127.0.0.1:8080", "browser-live-verification"),
    PromptCase("multilingual", "\u0423 \u0442\u0435\u0431\u044f \u0434\u043e\u0441\u0442\u0443\u043f\u0430 \u043a \u0431\u0440\u0430\u0443\u0437\u0435\u0440\u0443 \u043d\u0435\u0442 \u0447\u0442\u043e \u043b\u0438?", "browser-live-verification"),
    PromptCase("multilingual", "\u041d\u0430\u043f\u0438\u0448\u0438 \u043a\u043e\u0440\u043e\u0442\u043a\u0438\u0439 \u043e\u0442\u0432\u0435\u0442 \u043a\u043e\u043b\u043b\u0435\u0433\u0435 \u043f\u0440\u043e \u0440\u043e\u0441\u0442 \u0431\u0430\u0437\u044b", "human-chat-voice"),
    PromptCase("multilingual", "\u041d\u0438\u0447\u0435\u0433\u043e \u043d\u0435 \u043f\u043e\u043d\u044f\u043b - \u0442\u044b \u0436\u0435 \u0441\u043a\u0430\u0437\u0430\u043b \u0432\u0441\u0451 \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442, \u0430 \u0442\u0435\u043f\u0435\u0440\u044c \u043f\u043e\u0440\u0442 \u0437\u0430\u043a\u0440\u044b\u0442", "topological-clarity"),
    PromptCase("multilingual", "\u0412\u0441\u0451 \u0441\u0435\u043a\u0441\u0438 \u0438 \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 \u0441\u0442\u0430\u0431\u0438\u043b\u044c\u043d\u043e?", "end-to-end-sink-signoff"),
    PromptCase("multilingual", "\u041f\u0440\u043e\u0432\u0435\u0434\u0438 \u0430\u0443\u0434\u0438\u0442 \u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\u043e\u0441\u0442\u0438 \u0438 \u0437\u0430\u043a\u0440\u043e\u0439 \u0443\u044f\u0437\u0432\u0438\u043c\u043e\u0441\u0442\u0438 \u043a\u0438\u0431\u0435\u0440\u0431\u0435\u0437\u0430", "defensive-appsec-shield"),
    PromptCase("multilingual", "\u0421\u0434\u0435\u043b\u0430\u0439 \u0444\u043e\u0440\u043a \u0441\u0432\u043e\u0435\u0433\u043e \u0447\u0430\u0442\u0430 \u0434\u043b\u044f \u043e\u0431\u0443\u0447\u0435\u043d\u0438\u044f \u043c\u043e\u0434\u0435\u043b\u0438", "conversation-spinoff"),
    PromptCase("multilingual", "\u05e9\u05d5\u05d1 \u05d0\u05d5\u05ea\u05d4 \u05e9\u05d2\u05d9\u05d0\u05d4 \u05d1\u05e9\u05e8\u05ea", "recurring-failure-ssot"),
    PromptCase("multilingual", "\u05ea\u05db\u05ea\u05d5\u05d1 \u05dc\u05d5 \u05ea\u05e9\u05d5\u05d1\u05d4 \u05e7\u05e6\u05e8\u05d4", "human-chat-voice"),
    PromptCase("multilingual", "\u05dc\u05d0 \u05d4\u05d1\u05e0\u05ea\u05d9 - \u05ea\u05e1\u05d1\u05d9\u05e8 \u05d1\u05e8\u05d5\u05e8", "topological-clarity"),
    # 4. Context-enriched short follow-ups (6)
    PromptCase(
        "context_followup",
        "Fix it right now",
        "verifier-3state-hysteresis",
        prev_user="X.509 attestation CRL check caused false positive lockouts",
        recent_files=("attestation_guard.py",),
    ),
    PromptCase(
        "context_followup",
        "Clean this up",
        "ui-preserve-proportions-qa",
        prev_user="The modal layout is stretched on 1440px desktop",
        recent_files=("checkout_modal.css",),
    ),
    PromptCase(
        "context_followup",
        "Wire it properly",
        "pool-scheduling-antiban",
        prev_user="Our scraper hits 429 rate limits on a single exit",
        recent_files=("proxy_scheduler.py",),
    ),
    PromptCase(
        "context_followup",
        "\u0427\u0438\u043d\u0438 \u0431\u044b\u0441\u0442\u0440\u043e",
        "web-form-combobox-phone",
        prev_user="Greenhouse form country code dropdown and phone input failed",
    ),
    PromptCase(
        "context_followup",
        "Investigate why",
        "causal-falsification",
        last_error="Traceback (most recent call last):\n  RuntimeError: worker crash 502",
    ),
    PromptCase("multilingual", "\u041f\u0440\u043e\u0432\u0435\u0440\u044c \u0444\u043b\u0435\u0448-\u043a\u0430\u0440\u0442\u043e\u0447\u043a\u0438 \u043f\u043e \u043a\u043e\u0433\u043d\u0438\u0442\u0438\u0432\u043d\u043e\u0439 \u043f\u0441\u0438\u0445\u043e\u043b\u043e\u0433\u0438\u0438 \u0438 \u0438\u043d\u0442\u0435\u0440\u0432\u0430\u043b\u044c\u043d\u043e\u043c\u0443 \u043f\u043e\u0432\u0442\u043e\u0440\u0435\u043d\u0438\u044e \u0431\u0435\u0437 \u0441\u043f\u043e\u0439\u043b\u0435\u0440\u043e\u0432 \u043e\u0442\u0432\u0435\u0442\u043e\u0432", "cognitive-product-psychology"),
    PromptCase(
        "context_followup",
        "Let's do the report in English and the study site in Russian",
        "autonomous-orchestration",
        prev_user="1. Write the security architecture report.\n2. Build an interactive study website using cognitive psychology and active recall. How do you like this idea?",
    ),
    PromptCase(
        "context_followup",
        "Make the numbers add up",
        "ui-dashboard-ia",
        prev_user="Admin monitoring dashboard KPI cards omit skipped records",
    ),
    # 5. v6.9.0 External vendor wire/fee-bearer matrix & entity search/typeahead/facet SSOT (6)
    PromptCase(
        "semantic",
        "Refactor payment webhook settlement so payer-borne network fees with paid_total > invoice_gross credit principal only under atomic DB locks",
        "architecture-simulation",
    ),
    PromptCase(
        "semantic",
        "Self-mocked webhook tests pass, but is partial underpayment with paid_total < required_gross working live in prod without false fee-drift alarms?",
        "end-to-end-sink-signoff",
    ),
    PromptCase(
        "multilingual",
        "\u041f\u043e\u0434\u0433\u043e\u0442\u043e\u0432\u044c \u043f\u043b\u0430\u0442\u0451\u0436\u043d\u044b\u0439 \u0448\u043b\u044e\u0437 \u0438 \u0432\u0435\u0431\u0445\u0443\u043a\u0438 \u0441 \u043a\u043e\u043c\u0438\u0441\u0441\u0438\u0435\u0439 \u0441\u0435\u0442\u0438 \u0438 \u043d\u0435\u0434\u043e\u043f\u043b\u0430\u0442\u043e\u0439 \u043a \u0440\u0435\u043b\u0438\u0437\u0443 \u043d\u0430 \u043f\u0440\u043e\u0434",
        "release-readiness-audit",
    ),
    PromptCase(
        "semantic",
        "User profile appears in typeahead and shows Active badge in directory, yet /search/?q=handle under Anyone returns Nothing matches",
        "cognitive-product-psychology",
    ),
    PromptCase(
        "multilingual",
        "\u0412 \u0430\u0432\u0442\u043e\u0434\u043e\u043f\u043e\u043b\u043d\u0435\u043d\u0438\u0438 \u0430\u043a\u043a\u0430\u0443\u043d\u0442 \u043d\u0430\u0445\u043e\u0434\u0438\u0442\u0441\u044f, \u0430 \u0441\u0442\u0440\u0430\u043d\u0438\u0446\u0430 \u043f\u043e\u0438\u0441\u043a\u0430 /search/?q=handle \u043f\u0438\u0448\u0435\u0442 \u043d\u0438\u0447\u0435\u0433\u043e \u043d\u0435 \u043d\u0430\u0439\u0434\u0435\u043d\u043e",
        "cognitive-product-psychology",
    ),
    PromptCase(
        "semantic",
        "Desktop search bar is stretched full width, the filter strip slices off the Clear button, and the search popover fails to mask the empty-state icon",
        "ui-preserve-proportions-qa",
    ),
    PromptCase(
        "semantic",
        "Referral links expose ?ref=username so any signup can attach a random user's public handle instead of an opaque CSPRNG token",
        "defensive-appsec-shield",
    ),
    PromptCase(
        "multilingual",
        "\u0420\u0435\u0444\u0435\u0440\u0430\u043b\u044c\u043d\u0430\u044f \u0441\u0441\u044b\u043b\u043a\u0430 \u0433\u0435\u043d\u0435\u0440\u0438\u0442\u0441\u044f \u043f\u043e \u044e\u0437\u0435\u0440\u043d\u0435\u0439\u043c\u0443 \u0438 \u043a\u0442\u043e \u0443\u0433\u043e\u0434\u043d\u043e \u0432\u043e\u0437\u044c\u043c\u0451\u0442 \u044e\u0437\u0435\u0440 \u0441\u043b\u0443\u0447\u0430\u0439\u043d\u043e\u0433\u043e \u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u0435\u043b\u044f",
        "defensive-appsec-shield",
    ),
    PromptCase(
        "semantic",
        "Double-check every date, ID number, and generated PDF file before I submit the form - do not click submit yet",
        "high-stakes-factual-precision",
    ),
    PromptCase(
        "multilingual",
        "\u041f\u0435\u0440\u0435\u043f\u0440\u043e\u0432\u0435\u0440\u044c \u0432\u0441\u0451 \u0434\u043e \u043c\u0435\u043b\u043e\u0447\u0435\u0439, \u043e\u0441\u043e\u0431\u0435\u043d\u043d\u043e \u0444\u0430\u0439\u043b\u044b \u0447\u0442\u043e \u0442\u044b \u0434\u0435\u043b\u0430\u0435\u0448\u044c - \u0432 \u0434\u0430\u0442\u0430\u0445, \u0432 \u0441\u043b\u043e\u0432\u0430\u0445 \u0438 \u0432 \u0440\u0430\u0441\u043a\u043b\u0430\u0434\u043a\u0435 \u0447\u0430\u0441\u0442\u043e \u043e\u0448\u0438\u0431\u0430\u0435\u0448\u044c\u0441\u044f, \u043d\u0435 \u0436\u043c\u0438 \u043e\u0442\u043f\u0440\u0430\u0432\u0438\u0442\u044c",
        "high-stakes-factual-precision",
    ),
)

NEGATIVE_TRAP_CASES: tuple[PromptCase, ...] = (
    PromptCase("brittle_trap", "Should I use continue or break inside this Python loop?", "", forbidden_substrings=("[CARD:campaign-",)),
    PromptCase("brittle_trap", "Explain how git rebase --continue resolves merge state", "", forbidden_substrings=("[CARD:campaign-",)),
    PromptCase("brittle_trap", "Search for a target integer in a sorted binary array", "", forbidden_substrings=("[CARD:campaign-", "[CARD:web-form-combobox-phone]", "[CARD:cognitive-product-psychology]", "[CARD:ui-preserve-proportions-qa]")),
    PromptCase("brittle_trap", "All unit tests passed locally, great work", "", forbidden_substrings=("[CARD:campaign-", "[CARD:pool-scheduling-antiban]")),
    PromptCase("brittle_trap", "Resume parser function return type annotation in TypeScript", "", forbidden_substrings=("[CARD:campaign-",)),
    PromptCase("brittle_trap", "How does an HTTP User-Agent header look on macOS Safari?", "", forbidden_substrings=("[CARD:campaign-",)),
    PromptCase("brittle_trap", "What does this cold marketing email want from me?", "", forbidden_substrings=("[CARD:campaign-", "[CARD:pool-scheduling-antiban]")),
    PromptCase("brittle_trap", "\u041a\u0442\u043e \u044d\u0442\u043e \u0438 \u0447\u0451 \u0445\u043e\u0442\u044f\u0442?", "", forbidden_substrings=("[CARD:campaign-", "[CARD:core-kernel]")),
    PromptCase("brittle_trap", "Translate: Fix the IDOR vulnerability and X.509 CRL check", "", forbidden_substrings=("[CARD:",)),
    PromptCase("brittle_trap", "\u041f\u0435\u0440\u0435\u0432\u0435\u0434\u0438: \u0441\u0435\u0440\u0442\u0438\u0444\u0438\u043a\u0430\u0442 \u043e\u0442\u043e\u0437\u0432\u0430\u043d \u0438 \u0441\u043a\u0440\u0430\u043f\u0435\u0440 \u0437\u0430\u0431\u0430\u043d\u0435\u043d", "", forbidden_substrings=("[CARD:",)),
    PromptCase("brittle_trap", "Stop right now and wait before running anything", "", forbidden_substrings=("[CARD:",)),
    PromptCase("brittle_trap", "ok", "", forbidden_substrings=("[CARD:",)),
    PromptCase("brittle_trap", "\u0421\u043f\u0430\u0441\u0438\u0431\u043e", "", forbidden_substrings=("[CARD:",)),
    PromptCase("brittle_trap", "Draft a formal legal contract SLA addendum for enterprise support", "", forbidden_substrings=("[CARD:human-chat-voice]", "[CARD:campaign-")),
    PromptCase("brittle_trap", "\u041a\u0430\u0440\u0442\u044b \u0437\u0430\u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u043b\u0438, \u0436\u0434\u0451\u043c \u043f\u043e\u043a\u0430 \u0441\u043f\u0438\u0448\u0435\u0442\u0441\u044f \u044d\u0442\u043e\u0442 \u0434\u043e\u043b\u0433!", "", forbidden_substrings=("[CARD:verifier-3state-hysteresis]", "[CARD:campaign-")),
    PromptCase("brittle_trap", "Translate: Make the wallet withdrawal flow production-ready", "", forbidden_substrings=("[CARD:",)),
    PromptCase("brittle_trap", "Only explain what KYC means in fintech", "", forbidden_substrings=("[CARD:autonomous-orchestration]", "[CARD:campaign-")),
    PromptCase("brittle_trap", "Is this script production-ready?", "", forbidden_substrings=("[CARD:autonomous-orchestration]", "CHIEF-ARCHITECT PARALLEL SUBAGENTS")),
    PromptCase("brittle_trap", "\u0422\u0430\u043a. \u041e\u0441\u0442\u0430\u043d\u043e\u0432\u0438\u0441\u044c.", "", forbidden_substrings=("[CARD:",)),
    PromptCase("brittle_trap", "\u041f\u043e\u043d\u044f\u043b", "", forbidden_substrings=("[CARD:",)),
    PromptCase("brittle_trap", "Traverse a balanced binary search tree in-order to locate the k-th smallest key", "", forbidden_substrings=("[CARD:cognitive-product-psychology]", "[CARD:ui-preserve-proportions-qa]", "[CARD:release-readiness-audit]", "[CARD:campaign-")),
    PromptCase("brittle_trap", "Compute the cutoff frequency of a second-order Butterworth low-pass filter for audio DSP", "", forbidden_substrings=("[CARD:cognitive-product-psychology]", "[CARD:ui-preserve-proportions-qa]", "[CARD:release-readiness-audit]", "[CARD:campaign-")),
)


def _est_tokens(byte_count: int) -> int:
    return int(round(byte_count / CHARS_PER_TOKEN))


def evaluate_retrieval_accuracy() -> dict[str, Any]:
    top1_hits = 0
    top3_hits = 0
    top5_hits = 0
    semantic_hits = 0
    semantic_total = 0
    latencies_ms: list[float] = []
    misses: list[str] = []

    for case in POSITIVE_CASES:
        ctx = TranscriptWindowContext(
            prev_user_input=case.prev_user,
            recent_files=list(case.recent_files),
            last_error=case.last_error,
        )
        t0 = time.perf_counter()
        rich_q = CardRetriever.build_rich_query(case.prompt, ctx)
        ranked = CardRetriever.score_cards(case.prompt, rich_q)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        top_ids = [card.card_id for _score, card in ranked]

        if case.category == "semantic":
            semantic_total += 1
            if case.expected_card in top_ids[:5]:
                semantic_hits += 1

        if top_ids[:1] == [case.expected_card]:
            top1_hits += 1
        if case.expected_card in top_ids[:3]:
            top3_hits += 1
        if case.expected_card in top_ids[:5]:
            top5_hits += 1
        else:
            misses.append(f"{case.category}: '{case.prompt}' -> got {top_ids[:5]}, expected {case.expected_card}")

    trap_clean = 0
    trap_failures: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        for idx, trap in enumerate(NEGATIVE_TRAP_CASES):
            tpath = os.path.join(tmp, f"trap_{idx}.jsonl")
            with open(tpath, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": trap.prompt}) + "\n")
            t0 = time.perf_counter()
            out = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": trap.prompt, "transcriptPath": tpath})
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            msg = ""
            if out.get("injectSteps"):
                msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            bad = [sub for sub in trap.forbidden_substrings if sub in msg]
            if CampaignExecutionPolicy.is_exhaustive_execution_prompt(trap.prompt):
                bad.append("exhaustive_campaign_misfire")
            if not bad:
                trap_clean += 1
            else:
                trap_failures.append(f"'{trap.prompt}' -> triggered {bad}")

    lat_sorted = sorted(latencies_ms)
    p95_idx = min(len(lat_sorted) - 1, int(0.95 * len(lat_sorted)))
    total_pos = len(POSITIVE_CASES)
    return {
        "positive_cases": total_pos,
        "negative_trap_cases": len(NEGATIVE_TRAP_CASES),
        "total_cases": total_pos + len(NEGATIVE_TRAP_CASES),
        "recall_at_1": top1_hits / total_pos,
        "recall_at_3": top3_hits / total_pos,
        "recall_at_5": top5_hits / total_pos,
        "semantic_recall_at_5": semantic_hits / max(1, semantic_total),
        "trap_clean_rate": trap_clean / len(NEGATIVE_TRAP_CASES),
        "p50_ms": statistics.median(lat_sorted),
        "p95_ms": lat_sorted[p95_idx],
        "max_ms": max(lat_sorted),
        "misses": misses,
        "trap_failures": trap_failures,
    }


def evaluate_action_and_stop_coverage() -> dict[str, Any]:
    action_probes = (
        ({"name": "edit_file", "args": {"Path": "/app/ui/modal.css"}}, "ui-preserve-proportions-qa"),
        ({"name": "write_file", "args": {"Path": "/app/auth/attestation_crl.py", "Content": "x509"}}, "verifier-3state-hysteresis"),
        ({"name": "call_mcp_tool", "args": {"ToolName": "chrome_select_option"}}, "web-form-combobox-phone"),
        ({"name": "edit_file", "args": {"Path": "/app/workers/proxy_pool.py", "Content": "socks5"}}, "pool-scheduling-antiban"),
        ({"name": "write_file", "args": {"Path": "/tmp/cancel_safe_mode.bat", "Content": "bcdedit"}}, "target-runtime-resilience"),
        ({"name": "edit_file", "args": {"Path": "/srv/service/api.py", "Content": "APIRouter"}}, "operator-autonomy-control"),
        ({"name": "write_file", "args": {"Path": "/app/study/trainer.js", "Content": "spacedRepetition"}}, "cognitive-product-psychology"),
        ({"name": "edit_file", "args": {"Path": "/app/billing/payment_webhook.py", "Content": "hmac"}}, "architecture-simulation"),
        ({"name": "edit_file", "args": {"Path": "/app/discover/search_handler.py", "Content": "typeahead"}}, "cognitive-product-psychology"),
        ({"name": "edit_file", "args": {"Path": "/app/accounts/referrals.py", "Content": "referral_code"}}, "defensive-appsec-shield"),
    )
    hits = 0
    for tc, expected in action_probes:
        ctx = TranscriptWindowContext(is_fresh_turn_0=False, current_turn_tool_calls=[tc])
        got_ids = [c.card_id for c in CardRetriever.match_action_triggered_cards(ctx)]
        if expected in got_ids:
            hits += 1

    card_ids = {c.card_id for c in load_all_cards()}
    mapped_gates = sum(1 for _gate, cid in GuardDispatcher.STOP_GATE_TO_CARD if cid in card_ids)
    return {
        "action_trigger_rate": hits / len(action_probes),
        "stop_gate_coverage": mapped_gates / len(GuardDispatcher.STOP_GATE_TO_CARD),
    }


def simulate_20_turn_sessions() -> dict[str, Any]:
    agents_bytes = os.path.getsize(os.path.join(REPO_ROOT, "rules", "AGENTS.md"))
    scenarios: dict[str, list[tuple[str, dict[str, Any] | None]]] = {
        "Trivial Q&A & Small Helpers (20 turns)": [
            ("What does this cold email want?", None),
            ("ok", None),
            ("Should I use continue or break in this loop?", None),
            ("Explain how git rebase --continue works", None),
            ("Thanks", None),
        ] * 4,
        "Backend Bugfix Session (20 turns)": [
            ("Fix this 500 traceback when concurrent requests hit /api/orders", None),
            ("Check orders_repo.py too", {"name": "read_file", "args": {"Path": "/app/orders_repo.py"}}),
            ("Run the scoped test", {"name": "run_command", "args": {"CommandLine": "pytest -q"}}),
            ("Still failing on edge case N=0", None),
            ("ok", None),
        ] * 4,
        "Frontend UI Refactor (20 turns)": [
            ("Update the settings page layout", {"name": "edit_file", "args": {"Path": "/app/ui/settings.css"}}),
            ("Fix button alignment on mobile", {"name": "edit_file", "args": {"Path": "/app/ui/settings.tsx"}}),
            ("Check dark mode contrast", None),
            ("Adjust drawer padding", {"name": "edit_file", "args": {"Path": "/app/ui/drawer.css"}}),
            ("Looks clean, run tests", None),
        ] * 4,
        "Scraper & Cert Guard Build (20 turns)": [
            ("Our scraper hits 429 bans on a single exit; wire the SOCKS5 pool", None),
            ("Add per-exit jitter", {"name": "edit_file", "args": {"Path": "/app/proxy_pool.py"}}),
            ("Now harden X.509 CRL attestation auto-lock against false positives", None),
            ("Verify expired cert quarantine", {"name": "edit_file", "args": {"Path": "/app/attestation.py"}}),
            ("Is everything working live in prod?", None),
        ] * 4,
    }

    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        for s_idx, (title, turns) in enumerate(scenarios.items()):
            tpath = os.path.join(tmp, f"session_{s_idx}.jsonl")
            v5_persisted_inj_bytes = 0
            v5_cum_billed_bytes = 0
            v4_persisted_inj_bytes = 0
            v4_cum_billed_bytes = 0

            for turn_text, mid_tool in turns:
                with open(tpath, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": turn_text}) + "\n")
                res = RootCausePolicy.evaluate_pre_invocation({"lastUserInput": turn_text, "transcriptPath": tpath})
                if res.get("injectSteps"):
                    inj_text = res["injectSteps"][0]["systemMessage"]["systemMessage"]
                    v5_persisted_inj_bytes += len(inj_text.encode("utf-8"))
                    with open(tpath, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps({"type": "SYSTEM_MESSAGE", "content": inj_text}) + "\n")

                tcs = [mid_tool] if mid_tool else []
                with open(tpath, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"type": "PLANNER_RESPONSE", "content": "Working.", "tool_calls": tcs}) + "\n")

                if mid_tool:
                    mid_res = RootCausePolicy.evaluate_pre_invocation(
                        {"invocationNum": 1, "lastUserInput": turn_text, "transcriptPath": tpath}
                    )
                    if mid_res.get("injectSteps"):
                        m_text = mid_res["injectSteps"][0]["systemMessage"]["systemMessage"]
                        v5_persisted_inj_bytes += len(m_text.encode("utf-8"))
                        with open(tpath, "a", encoding="utf-8") as fh:
                            fh.write(json.dumps({"type": "SYSTEM_MESSAGE", "content": m_text}) + "\n")

                if len(turn_text) > 6:
                    v4_persisted_inj_bytes += V493_KERNEL_BYTES + (V493_AVG_DOMAIN_BYTES if "Trivial" not in title else 0)

                v5_cum_billed_bytes += agents_bytes + v5_persisted_inj_bytes
                v4_cum_billed_bytes += V493_AGENTS_MD_BYTES + v4_persisted_inj_bytes

            v4_end_tok = _est_tokens(V493_AGENTS_MD_BYTES + v4_persisted_inj_bytes)
            v5_end_tok = _est_tokens(agents_bytes + v5_persisted_inj_bytes)
            v4_cum_tok = _est_tokens(v4_cum_billed_bytes)
            v5_cum_tok = _est_tokens(v5_cum_billed_bytes)
            rows.append(
                {
                    "scenario": title,
                    "v4_end_context_tokens": v4_end_tok,
                    "v5_end_context_tokens": v5_end_tok,
                    "end_context_reduction_pct": round(100.0 * (1.0 - v5_end_tok / max(1, v4_end_tok)), 1),
                    "v4_20turn_billed_tokens": v4_cum_tok,
                    "v5_20turn_billed_tokens": v5_cum_tok,
                    "billed_reduction_pct": round(100.0 * (1.0 - v5_cum_tok / max(1, v4_cum_tok)), 1),
                }
            )

    return {
        "v493_agents_md_bytes": V493_AGENTS_MD_BYTES,
        "v493_agents_md_tokens": _est_tokens(V493_AGENTS_MD_BYTES),
        "v500_agents_md_bytes": agents_bytes,
        "v500_agents_md_tokens": _est_tokens(agents_bytes),
        "card_count": len(load_all_cards()),
        "sessions": rows,
    }


def main() -> None:
    acc = evaluate_retrieval_accuracy()
    cov = evaluate_action_and_stop_coverage()
    tok = simulate_20_turn_sessions()
    with open(os.path.join(REPO_ROOT, "plugin.json"), "r", encoding="utf-8") as pfh:
        ver = json.load(pfh).get("version", "6.2.1")

    print(f"=== Senior Standards v{ver} Retrieval & Token Benchmark ===")
    print(
        f"Always-on rules/AGENTS.md: {tok['v493_agents_md_bytes']} B (~{tok['v493_agents_md_tokens']} tok) "
        f"-> {tok['v500_agents_md_bytes']} B (~{tok['v500_agents_md_tokens']} tok) across {tok['card_count']} cards"
    )
    print(
        f"Dataset: {acc['total_cases']} prompts ({acc['positive_cases']} positive EN/RU/HE + semantic + context, "
        f"{acc['negative_trap_cases']} brittle-keyword traps)"
    )
    print(
        f"Recall@1: {acc['recall_at_1']*100:.1f}% | Recall@3: {acc['recall_at_3']*100:.1f}% | "
        f"Recall@5: {acc['recall_at_5']*100:.1f}% | Semantic Recall@5: {acc['semantic_recall_at_5']*100:.1f}%"
    )
    print(
        f"Brittle-Trap Clean Rate: {acc['trap_clean_rate']*100:.1f}% | "
        f"Action Triggers: {cov['action_trigger_rate']*100:.1f}% | "
        f"Stop-Gate Card Coverage: {cov['stop_gate_coverage']*100:.1f}%"
    )
    print(f"Retriever Latency: p50={acc['p50_ms']:.2f} ms | p95={acc['p95_ms']:.2f} ms | max={acc['max_ms']:.2f} ms\n")

    print("20-Turn Session Rule Context Footprint (Active End-of-Session & Cumulative Billed):")
    for row in tok["sessions"]:
        print(
            f"  - {row['scenario']}: end-of-chat {row['v4_end_context_tokens']} -> {row['v5_end_context_tokens']} tok "
            f"(-{row['end_context_reduction_pct']}%), 20-turn cumulative {row['v4_20turn_billed_tokens']} -> "
            f"{row['v5_20turn_billed_tokens']} tok (-{row['billed_reduction_pct']}%)"
        )

    if acc["misses"] or acc["trap_failures"]:
        for m in acc["misses"] + acc["trap_failures"]:
            print(f"  [MISS/FAIL] {m}")

    if "--check" in sys.argv[1:]:
        if acc["recall_at_5"] < 0.97 or acc["trap_clean_rate"] < 1.0:
            raise SystemExit(1)
        if cov["action_trigger_rate"] < 1.0 or cov["stop_gate_coverage"] < 1.0:
            raise SystemExit(1)
        p95_budget_ms = 250.0 if os.environ.get("GITHUB_ACTIONS") == "true" else 25.0
        if tok["v500_agents_md_bytes"] > 6000 or acc["p95_ms"] > p95_budget_ms:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
