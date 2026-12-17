# Changelog

## 0.3.0 — 2026-12-17

First public prototype as a Claude Code plugin.

- PreToolUse hook signs every tool call with a per-session agent key, checks it against a policy the agent can't edit, and writes an ECDSA-signed, hash-linked receipt. It denies, asks, or defers; it never auto-approves.
- PostToolUse and PostToolUseFailure hooks bind the SHA-256 of each result (or the error) to its decision.
- Mock procurement MCP tools behind a separate gateway process over mutual TLS; only the gateway can reach the mock backend.
- Skills: `/atestra:audit`, `/atestra:verify`, `/atestra:policy`, `/atestra:status`.
- Kill switch, per-session call cap, project-level rules that can only tighten policy.
- Live-tested in Claude Code 2.1.144 on macOS.

## 0.1.0

Standalone Python proof of concept: challenge-bound signed requests, policy limits, signed receipt chain, 11 tests.
