# Security

Atestra is a research prototype and has not had a security audit. Please don't rely on it as your only safeguard.

## Reporting

If you find a way to bypass the policy, forge or silently alter receipts, or make Atestra approve something it shouldn't, please report it privately through GitHub's **Report a vulnerability** button on this repository (Security tab), rather than a public issue. Known limitations listed below don't need a private report.

## Known limitations

- The hook gateway, the agent keys and Claude Code run as the same OS user. Anything with shell access as that user can read the keys and the receipt database. Atestra denies tool calls that name its data folder, but that is a guardrail, not an isolation boundary.
- Default rules are regular expressions over the command text. Obfuscated or indirect commands can get past them.
- Calls refused by Claude Code's own permission prompt are recorded as ALLOWED by Atestra (its decision) with no result receipt.
- Keys are software keys (`software_demo_only`, `software_persistent_key`). There is no TPM or remote attestation in this release.
