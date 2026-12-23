id: conversation-spinoff
when: Creating, spawning, or forking a new chat or conversation session
concepts: chat_spinoff
tools: [run_command]
paths: []
code: ["CreateConversation"]
pinned: false
checked_by: conversation_handoff_policy
---
CONVERSATION CREATION, TASK-MATCHED MODEL SELECTION & FULL CONTEXT-HANDOFF MANDATE: When calling `ConversationService/CreateConversation`: (1) Pass `projectId` from `$ANTIGRAVITY_PROJECT_ID` whenever set; (2) For new conversations only (subagents keep `Model="inherit"`), run `agy models` FIRST and pick the strongest concrete model ID suited for that task domain (never omit `model` or default to generic `flash`/`pro` aliases unless requested); (3) Pass a self-contained `prompt` transferring 100% of specs, constraints, architecture decisions, and environment nuances across ALL topics in the parent session (and when continuing/forking an existing conversation, write `<appDataDir>/brain/<new_conv_id>/.parent_session.json` with `{"parentConversationId": "<src_id>", "parentTranscriptPath": "<src_transcript_full.jsonl>", "contextNotes": "<multi-topic summary>"}` so `PreInvocation` auto-hydrates 100% of parent history); (4) Wrap `prompt` in a Turn-1 STANDBY directive (`absorb & confirm readiness; wait for explicit go-ahead before editing/running`) unless immediate execution was ordered.
