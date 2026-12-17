---
name: audit
description: Show Atestra's recent signed receipts for tool calls and whether the receipt chain verifies. Use when the user asks what Atestra allowed, denied or recorded.
disable-model-invocation: true
allowed-tools: Bash(sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" *)
---
Atestra audit output:

!`sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" audit --data "${CLAUDE_PLUGIN_DATA}" ${CLAUDE_SESSION_ID} 25`

Summarize this for the user in a few lines: how many tool calls were allowed, denied or sent to the human, any denials and their reasons, and whether the chain is VALID. Mention that the full log across sessions is `/atestra:audit` with the `--all` flag via `sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" audit --all`, and `export` for an independently verifiable JSON bundle.
