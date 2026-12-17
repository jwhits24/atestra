---
name: update
description: Check whether a newer Atestra release is out and whether its Python packages have known security advisories, then explain how to update safely.
disable-model-invocation: true
allowed-tools: Bash(sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" *)
---
!`sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" update-check --data "${CLAUDE_PLUGIN_DATA}"`

Tell the user in a few lines what the check found. This check only reads: it contacts raw.githubusercontent.com for the latest version number and pypi.org for advisories, and it changes nothing.

- If an update is available, tell them to run `claude plugin marketplace update atestra` and then `claude plugin update atestra@atestra` in their shell (or use the `/plugin` menu), then `/reload-plugins` or restart Claude Code. Suggest turning on auto-update for the atestra marketplace in `/plugin` → Marketplaces so patch releases arrive on their own. If their organisation manages Atestra, updates follow the admin's settings and they don't need to do anything.
- If a package has an advisory, say which one and that the next Atestra release pins a fixed version; restarting Claude Code after updating rebuilds Atestra's private venv on the new pins.
- If a check failed (offline, proxy), say so plainly; don't guess.
- Don't run the update commands yourself.
