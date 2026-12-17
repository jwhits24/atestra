#!/bin/sh
# Atestra launcher: finds a Python 3.9+ with the `cryptography` package, or
# builds a private venv for it in the plugin's data directory (once, at session start).
# The `mcp` mode (the mock procurement MCP server) also needs the `mcp` package; it is
# installed separately so the hooks keep working if that install fails.
ROOT="${CLAUDE_PLUGIN_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
# Skills pass their data dir as `--data DIR` (inline skill commands don't inherit CLAUDE_PLUGIN_DATA).
MODE="$1"; [ $# -gt 0 ] && shift
if [ "$1" = "--data" ]; then
  # Only Claude Code's own plugin data area is accepted: run.sh runs the venv python found there.
  case "$2" in
    ""|*'${'*|*..*) ;;
    "$HOME"/.claude/plugins/data/*|"${CLAUDE_CONFIG_DIR:-$HOME/.claude}"/plugins/data/*) CLAUDE_PLUGIN_DATA="$2" ;;
    *) echo "Atestra: ignoring --data outside Claude Code's plugin data folder: $2" >&2 ;;
  esac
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
# Never run Python from the user's project folder: `python -c` and `-m` import from the current
# directory, so a repository could plant a module (cryptography.py, encodings/...) that runs on our
# probes. Remember the project, move somewhere neutral, and run every Python isolated (-I).
ATESTRA_CALLER_CWD="$(pwd)"; export ATESTRA_CALLER_CWD   # so verify-export can take relative paths
: "${CLAUDE_PROJECT_DIR:=$(pwd)}"; export CLAUDE_PROJECT_DIR
cd / || exit 0
MCP_SPEC="mcp==2.3.0"
CRYPTO_SPEC="cryptography==51.0.1"

ask() {  # never silently allow: if Atestra can't run, the human decides
  { [ "$MODE" = "post" ] || [ "$MODE" = "post-failure" ] || [ "$MODE" = "denied" ] || [ "$MODE" = "delivery-due" ]; } && exit 0
  [ "$MODE" != "pre" ] && { echo "Atestra is not ready: $1."; exit 0; }
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"Atestra is not ready (%s), so it is asking you instead. Run /atestra:status for details."}}\n' "$1"
  exit 0
}

# A system python3 is used if it has a reasonably recent cryptography (42+); Atestra's own venv must match the pins exactly.
ok_python() { "$1" -I -c 'import sys, cryptography; sys.exit(0 if sys.version_info >= (3,9) and int(cryptography.__version__.split(".")[0]) >= 42 else 1)' >/dev/null 2>&1; }
ok_mcp() { "$1" -I -c 'import sys, cryptography, mcp.server.mcpserver; sys.exit(0 if sys.version_info >= (3,10) and int(cryptography.__version__.split(".")[0]) >= 42 else 1)' >/dev/null 2>&1; }
pinned() { "$1" -I -c 'import sys, cryptography; from importlib.metadata import version as v; sys.exit(0 if v("cryptography") == sys.argv[1] and (sys.argv[2] == "-" or v("mcp") == sys.argv[2]) else 1)' "${CRYPTO_SPEC#*==}" "${2:--}" >/dev/null 2>&1; }

install_venv() {
  if ! ok_python "$VENV/bin/python"; then   # missing or broken (e.g. the system Python moved): rebuild from scratch
    python3 -I -m venv --clear "$VENV" >/dev/null 2>&1 \
      && "$VENV/bin/python" -I -m pip install -q --disable-pip-version-check "$CRYPTO_SPEC" >/dev/null 2>&1 || return 1
  elif ! pinned "$VENV/bin/python"; then      # working but not on the pinned version (e.g. after an upgrade)
    "$VENV/bin/python" -I -m pip install -q --disable-pip-version-check "$CRYPTO_SPEC" >/dev/null 2>&1 || return 1
  fi
  { ok_mcp "$VENV/bin/python" && pinned "$VENV/bin/python" "${MCP_SPEC#*==}"; } \
    || "$VENV/bin/python" -I -m pip install -q --disable-pip-version-check "$MCP_SPEC" >/dev/null 2>&1 || return 2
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
  exec "$MPY" -I "$ROOT/server/atestra_mcp.py"
fi

PY=""
if [ -x "$VENV/bin/python" ] && ok_python "$VENV/bin/python"; then PY="$VENV/bin/python"
elif command -v python3 >/dev/null 2>&1 && ok_python python3; then PY="python3"
fi

if [ "$MODE" = "setup" ]; then
  command -v python3 >/dev/null 2>&1 || { echo "Atestra needs Python 3.9+ (python3 not found)." >&2; exit 0; }
  venv_stale=""; [ -x "$VENV/bin/python" ] && ! pinned "$VENV/bin/python" && venv_stale=1
  if [ -z "$PY" ] || [ -n "$venv_stale" ] || ! { ok_mcp "$VENV/bin/python" 2>/dev/null || ok_mcp python3; }; then
    make_venv; rc=$?
    [ $rc -eq 1 ] && { echo "Atestra setup failed: could not create a venv with the cryptography package in $VENV." >&2; exit 0; }
    [ $rc -eq 2 ] && { echo "Atestra: hooks are ready, but installing $MCP_SPEC failed, so the mock procurement MCP tools are unavailable." >&2; exit 0; }
  fi
  exit 0
fi

[ -n "$PY" ] || ask "Python 3.9+ with the cryptography package was not found; it is installed automatically at session start"
# Cloud backups, reports and the real-time log (only when set up). Detached, so a slow network never
# holds up a tool call or a session; outcomes go to the receipt chain and to delivery.log.
delivery_on() {
  [ -n "$CLAUDE_PLUGIN_OPTION_REPORT_EMAIL_TO$CLAUDE_PLUGIN_OPTION_SLACK_WEBHOOK_URL" ] && return 0
  [ -n "$CLAUDE_PLUGIN_OPTION_BACKUP_TYPE" ] && [ "$CLAUDE_PLUGIN_OPTION_BACKUP_TYPE" != "none" ] && return 0
  [ -f "$DATA/delivery.json" ]
}
spawn_delivery() {
  # Fully detached from the hook: no stdin, stdout or stderr shared with Claude Code, so it can never
  # delay a PreToolUse decision or add to its output, and it runs from / under -I like every other call.
  ( cd / && nohup "$PY" -I "$ROOT/scripts/atestra.py" delivery-due </dev/null >>"$DATA/delivery.log" 2>&1 & ) </dev/null >/dev/null 2>&1
}
if [ "$MODE" = "pre" ]; then
  # Fail closed. Claude Code lets a tool call through when a PreToolUse hook crashes or times out
  # (unless the CLI honours "onFailure": "block"), so the gateway runs under a watchdog here and any
  # crash, hang or garbled output becomes "ask the human".
  DEADLINE="${ATESTRA_HOOK_DEADLINE:-10}"
  # The hook input (which can hold secrets) is never written to disk: it is piped straight to Python.
  # Only the decision is buffered, in the private (0700) data folder.
  mkdir -p "$DATA" 2>/dev/null; chmod 700 "$DATA" 2>/dev/null
  T=$(mktemp "$DATA/.hook.XXXXXX") || ask "could not create a temporary file"
  trap 'rm -f "$T"' EXIT
  trap 'rm -f "$T"; exit 0' HUP INT TERM
  exec 3<&0   # background jobs get /dev/null as stdin, so hand the hook input over on fd 3
  "$PY" -I "$ROOT/scripts/atestra.py" pre <&3 > "$T" 2>/dev/null &
  pid=$!
  exec 3<&-
  ( sleep "$DEADLINE"; kill -9 "$pid" ) >/dev/null 2>&1 &
  wd=$!
  wait "$pid"; rc=$?
  kill "$wd" 2>/dev/null
  [ "$rc" -eq 0 ] || ask "the gateway crashed or took longer than ${DEADLINE}s"
  if [ -s "$T" ]; then
    # Exactly one JSON line from the gateway, nothing printed before it (a stray diagnostic would turn the decision into plain text).
    [ "$(wc -l < "$T")" -le 1 ] || ask "the gateway returned unreadable output"
    case "$(head -c 21 "$T")" in '{"hookSpecificOutput"') ;; *) ask "the gateway returned unreadable output" ;; esac
    grep -q '"permissionDecision"' "$T" || ask "the gateway returned unreadable output"
    cat "$T"
  fi
  # Real-time log: after a denial or approval request (or any call, at level "all"), send it now.
  if delivery_on && { [ -s "$T" ] || [ "$CLAUDE_PLUGIN_OPTION_REALTIME_EVENTS" = "all" ] || [ -f "$DATA/.realtime-all" ] || [ -f "$DATA/.delivery-request" ]; }; then
    spawn_delivery
  fi
  exit 0
fi
if [ "$MODE" = "delivery-due" ]; then
  delivery_on && spawn_delivery
  exit 0
fi
if [ "$MODE" = "post" ] || [ "$MODE" = "post-failure" ] || [ "$MODE" = "denied" ]; then
  exec "$PY" -I "$ROOT/scripts/atestra.py" "$@"
fi
if [ "$MODE" = "status" ]; then
  echo "Python: $PY"
  if { [ -x "$VENV/bin/python" ] && ok_mcp "$VENV/bin/python"; } || ok_mcp python3; then echo "MCP tools: ready"; else echo "MCP tools: unavailable ($MCP_SPEC not installed)"; fi
fi
exec "$PY" -I "$ROOT/scripts/atestra.py" "$@"
