---
name: report
description: Show Atestra's log backup, report and real-time alert settings and health, and queue a report and backup now. Use when the user asks whether Atestra's logs are backed up or reported.
disable-model-invocation: true
allowed-tools: Bash(sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" *)
---
Atestra log delivery status:

!`sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" delivery-status --data "${CLAUDE_PLUGIN_DATA}"`

!`sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" delivery-request --data "${CLAUDE_PLUGIN_DATA}"`

Summarize this for the user in a few lines: where the settings come from (their organization's managed settings, the plugin options, or a local setup file), which backup destinations, report channels (email, Slack) and real-time log level are on, when each last succeeded, how many receipts are waiting to be backed up, and any errors. Say that a report and backup were queued and go out at the next tool call or when the session ends (or were sent, if the output says OK).

If nothing is set up, explain the two ways to set it up: an admin sets Atestra's plugin options in Claude Code managed settings for everyone (see admin/REPORTING.md in the plugin), or the user opens /plugin, selects Atestra and chooses Configure options. Never ask the user to paste a password, key, SAS token or webhook URL into the chat, and never write credentials into any file yourself.
