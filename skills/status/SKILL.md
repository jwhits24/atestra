---
name: status
description: Show whether Atestra is set up and running for this Claude Code session.
disable-model-invocation: true
allowed-tools: Bash(sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" *)
---
!`sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" status --data "${CLAUDE_PLUGIN_DATA}"`

Report the status to the user in two or three lines. If it says Python or the cryptography package is missing, tell them Atestra needs Python 3.9+ and installs `cryptography` into its own venv at session start, so restarting Claude Code after installing Python fixes it.
