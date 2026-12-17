---
name: policy
description: Show the Atestra policy that gates Claude Code's tool calls, and help the user change it.
disable-model-invocation: true
allowed-tools: Bash(sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" *)
---
!`sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" policy --data "${CLAUDE_PLUGIN_DATA}"`

Explain the active rules in plain language (what is denied, what is sent to the human for approval). Atestra blocks Claude from editing its own policy file, so if the user wants a change, show them the exact JSON to paste and tell them to edit the file themselves. Project-level additions go in `.claude/atestra.json` in the repository and can only add deny or ask rules, never loosen the user's policy. Setting `"revoked": true` is the kill switch: every tool call is denied.
