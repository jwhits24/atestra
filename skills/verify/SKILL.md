---
name: verify
description: Verify every Atestra receipt signature and the hash chain across all sessions.
disable-model-invocation: true
allowed-tools: Bash(sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" *)
---
!`sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" verify --data "${CLAUDE_PLUGIN_DATA}"`

Tell the user whether the Atestra receipt chain is VALID, and suggest they note the receipt count, head and key fingerprint somewhere Claude cannot write, so that later removal of receipts can be detected. If INVALID, say which sequence number failed and that receipts were altered, removed or reordered after signing.
