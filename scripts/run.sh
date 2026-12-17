#!/bin/sh
# Atestra launcher: finds a Python 3.9+ with the `cryptography` package, or
# builds a private venv for it in the plugin's data directory (once, at session start).
# The `mcp` mode (the mock procurement MCP server) also needs the `mcp` package; it is
# installed separately so the hooks keep working if that install fails.
ROOT="${CLAUDE_PLUGIN_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
# Skills pass their data dir as `--data DIR` (inline skill commands don't inherit CLAUDE_PLUGIN_DATA).
MODE="$1"; [ $# -gt 0 ] && shift
if [ "$1" = "--data" ]; then
  case "$2" in ""|*'${'*) ;; *) CLAUDE_PLUGIN_DATA="$2" ;; esac
  shift 2
fi
set -- "$MODE" "$@"
if [ -z "$CLAUDE_PLUGIN_DATA" ]; then  # fall back to the single Atestra data dir Claude Code created, if any
  n=0
  for d in "$HOME"/.claude/plugins/data/atestra*; do [ -f "$d/atestra.db" ] && { n=$((n+1)); found="$d"; }; done
  [ "$n" -eq 1 ] && CLAUDE_PLUGIN_DATA="$found"
fi
DATA="${CLAUDE_PLUGIN_DATA:-$HOME/.atestra}"
export CLAUDE_PLUGIN_DATA="$DATA"
VENV="$DATA/venv"
MCP_SPEC="mcp>=2.3,<3"

ask() {  # never silently allow: if Atestra can't run, the human decides
  { [ "$MODE" = "post" ] || [ "$MODE" = "post-failure" ]; } && exit 0
  [ "$MODE" != "pre" ] && { echo "Atestra is not ready: $1."; exit 0; }
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"Atestra is not ready (%s), so it is asking you instead. Run /atestra:status for details."}}\n' "$1"
  exit 0
}

ok_python() { "$1" -c 'import sys, cryptography; sys.exit(0 if sys.version_info >= (3,9) else 1)' >/dev/null 2>&1; }
ok_mcp() { "$1" -c 'import sys, cryptography, mcp.server.mcpserver; sys.exit(0 if sys.version_info >= (3,10) else 1)' >/dev/null 2>&1; }

install_venv() {
  if ! ok_python "$VENV/bin/python"; then
    python3 -m venv "$VENV" >/dev/null 2>&1 \
      && "$VENV/bin/python" -m pip install -q --disable-pip-version-check "cryptography==50.0.2" >/dev/null 2>&1 || return 1
  fi
  ok_mcp "$VENV/bin/python" || "$VENV/bin/python" -m pip install -q --disable-pip-version-check "$MCP_SPEC" >/dev/null 2>&1 || return 2
  return 0
}

make_venv() {  # create the private venv with cryptography, then try mcp; serialised by a lock dir
  mkdir -p "$DATA" || return 1
  LOCK="$DATA/.setup.lock"; n=0
  while ! mkdir "$LOCK" 2>/dev/null; do
    n=$((n+1)); [ $n -gt 170 ] && return 1
    [ $n -eq 160 ] && rmdir "$LOCK" 2>/dev/null  # stale lock from a killed install
    sleep 1
  done
  install_venv; rc=$?
  rmdir "$LOCK" 2>/dev/null
  return $rc
}

if [ "$MODE" = "mcp" ]; then
  # The MCP server never falls back to anything: no Python with mcp means a clear error and no tools.
  MPY=""
  if [ -x "$VENV/bin/python" ] && ok_mcp "$VENV/bin/python"; then MPY="$VENV/bin/python"
  elif command -v python3 >/dev/null 2>&1 && ok_mcp python3; then MPY="python3"
  elif command -v python3 >/dev/null 2>&1; then make_venv && MPY="$VENV/bin/python"
  fi
  [ -n "$MPY" ] || { echo "Atestra MCP server: needs Python 3.10+ with the packages cryptography and $MCP_SPEC, and installing them into $VENV failed. Run /atestra:status for details." >&2; exit 1; }
  export CLAUDE_PLUGIN_DATA="$DATA"
  exec "$MPY" "$ROOT/server/atestra_mcp.py"
fi

PY=""
if [ -x "$VENV/bin/python" ] && ok_python "$VENV/bin/python"; then PY="$VENV/bin/python"
elif command -v python3 >/dev/null 2>&1 && ok_python python3; then PY="python3"
fi

if [ "$MODE" = "setup" ]; then
  command -v python3 >/dev/null 2>&1 || { echo "Atestra needs Python 3.9+ (python3 not found)." >&2; exit 0; }
  if [ -z "$PY" ] || ! { ok_mcp "$VENV/bin/python" 2>/dev/null || ok_mcp python3; }; then
    make_venv; rc=$?
    [ $rc -eq 1 ] && { echo "Atestra setup failed: could not create a venv with the cryptography package in $VENV." >&2; exit 0; }
    [ $rc -eq 2 ] && { echo "Atestra: hooks are ready, but installing $MCP_SPEC failed, so the mock procurement MCP tools are unavailable." >&2; exit 0; }
  fi
  exit 0
fi

[ -n "$PY" ] || ask "Python 3.9+ with the cryptography package was not found; it is installed automatically at session start"
if [ "$MODE" = "pre" ] || [ "$MODE" = "post" ] || [ "$MODE" = "post-failure" ]; then
  exec "$PY" "$ROOT/scripts/atestra.py" "$@"
fi
if [ "$MODE" = "status" ]; then
  echo "Python: $PY"
  if { [ -x "$VENV/bin/python" ] && ok_mcp "$VENV/bin/python"; } || ok_mcp python3; then echo "MCP tools: ready"; else echo "MCP tools: unavailable ($MCP_SPEC not installed)"; fi
fi
exec "$PY" "$ROOT/scripts/atestra.py" "$@"
