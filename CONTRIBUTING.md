# Contributing to Atestra

Thanks for looking. Atestra is a small open-source project, and outside eyes are the point: issues, threat-model critiques and pull requests are all welcome.

## Good first contributions

- **Policy rules.** Find a command that should be denied or asked about and isn't (or one that's blocked by mistake). Add the rule to `DEFAULT_POLICY` in `scripts/atestra.py` and a case to `tests/test_atestra.py`.
- **Bypasses.** If you can get a dangerous call past the default policy, open an issue with the exact tool input. Pattern rules are known to be incomplete; documenting the gaps is valuable.
- **Audit tooling.** Better `audit` output, an exporter, or an independent verifier in another language.
- **Docs.** Anything that confused you.

## Development

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r .github/requirements/ci.txt        # the same hash-locked packages CI uses
python -m unittest discover -s tests -v          # hook gateway
python -m unittest discover -s server/tests -v   # MCP gateway, end to end
python -m unittest discover -s maintenance/tests -v
pip install ruff && ruff check .                  # linter; CI fails on any finding
claude plugin validate .                          # if you have Claude Code
claude --plugin-dir .                             # try your changes live
```

## Ground rules

- Keep claims honest. Atestra uses software keys on one machine; don't describe it as hardware-backed, isolated or production-ready until that is true and tested.
- Atestra must never auto-approve. It can only deny, ask, or defer to Claude Code's own permission flow, and on any internal error it must ask rather than allow.
- No telemetry and no new network calls.
- Add or update a test with every behaviour change, and note it in `CHANGELOG.md`. Pull requests that change behaviour without a test won't be merged.
- Keep `ruff check .` clean. CodeQL also runs on every pull request; fix or explain any new finding.
- Report security problems privately, as described in [SECURITY.md](SECURITY.md), not in a public issue or pull request.

By contributing you agree your work is licensed under Apache-2.0.
