#!/bin/bash
# Holdshort.app. Double-click it and it:
#   1. the first time, asks you, then installs Holdshort into ~/.holdshort from the copy inside this app (nothing is downloaded)
#      and adds it to the AI apps on this Mac (Claude Code, Codex, Cursor, and apps that use MCP servers);
#   2. later, updates Holdshort if this app carries a newer version;
#   3. opens the dashboard in your browser. The dashboard keeps running quietly until you log out or stop it.
# Nothing is changed before you answer the first question. To remove everything: holdshort unwrap, then delete ~/.holdshort.
set -u
RES="$(cd "$(dirname "$0")/../Resources" && pwd)"
DATA="${HOLDSHORT_HOME:-${BELAY_HOME:-}}"
if [ -z "$DATA" ]; then
  DATA="$HOME/.holdshort"
  [ ! -e "$DATA" ] && [ -d "$HOME/.belay" ] && DATA="$HOME/.belay"     # installed when this was called Belay: keep using it
fi
APP="$DATA/app"
WANT="$(cat "$RES/version" 2>/dev/null)"
WHEEL="$(ls "$RES"/holdshort-"$WANT"-*.whl 2>/dev/null | head -1)"      # the copy that matches this app's version, not any older one left beside it
TEST="${HOLDSHORT_APP_TEST:-}"                 # set by the tests: no windows, no browser; "yes" or "no" answers the question
export HOLDSHORT_HOME="$DATA"

tell() {                                   # a message with one button
  if [ -n "$TEST" ]; then echo "TELL: $1"; return 0; fi
  osascript -e "display dialog \"$1\" with title \"Holdshort\" buttons {\"OK\"} default button 1" >/dev/null 2>&1
}
ask() {                                    # a question; true if the person picked the second button
  if [ -n "$TEST" ]; then echo "ASK: $1"; [ "$TEST" = "yes" ]; return; fi
  osascript -e "display dialog \"$1\" with title \"Holdshort\" buttons {\"Not now\", \"$2\"} default button 2" 2>/dev/null | grep -q "$2"
}
find_python() {                            # Python 3.11 or newer; an app started from Finder has almost no PATH
  local c
  for c in /opt/homebrew/bin/python3 /opt/homebrew/opt/python@3.14/bin/python3.14 /opt/homebrew/opt/python@3.13/bin/python3.13 \
           /opt/homebrew/opt/python@3.12/bin/python3.12 /opt/homebrew/opt/python@3.11/bin/python3.11 \
           /usr/local/bin/python3 /Library/Frameworks/Python.framework/Versions/Current/bin/python3 \
           "$HOME/.pyenv/shims/python3" "$(command -v python3.14 python3.13 python3.12 python3.11 python3 2>/dev/null | head -1)"; do
    [ -n "$c" ] && [ -x "$c" ] && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null && { echo "$c"; return 0; }
  done
  return 1
}
installed() { "$APP/bin/python" -P -c 'import holdshort; print(holdshort.__version__)' 2>/dev/null \
                || "$APP/bin/python" -P -c 'import belay; print(belay.__version__)' 2>/dev/null; }   # -P: never a "holdshort" folder from wherever we were started
put_in() { "$APP/bin/python" -P -m pip install --quiet --disable-pip-version-check --no-index --no-deps --force-reinstall "$WHEEL"; }

[ -f "$WHEEL" ] && [ -n "$WANT" ] || { tell "This copy of Holdshort is incomplete. Download it again."; exit 1; }
mkdir -p "$DATA" && chmod 700 "$DATA"
LOG="$DATA/app.log"
echo "---- $(date '+%Y-%m-%d %H:%M:%S %z') Holdshort.app $WANT" >> "$LOG"

# One of these at a time. Opened twice in a row, the second would try to update while the first was halfway, fail, and
# say so in a window.
# The lock is a symbolic link whose target is the number of the run that holds it: made in one step, so it is never
# there without its number, and in use exactly while that run is alive. A lock whose run has ended is claimed by moving
# it aside, which only one run can do; versions up to 0.35 made a folder with the number inside, which is read too.
LOCK="$DATA/app.lock"
STALE=""
lock_free() {                              # may the lock that is there be taken over? Notes what it was in STALE.
  local who
  if [ -L "$LOCK" ]; then
    who="$(readlink "$LOCK" 2>/dev/null)"; STALE="link:$who"
    case "$who" in ''|*[!0-9]*) return 0;; esac
    ! kill -0 "$who" 2>/dev/null
  elif [ -d "$LOCK" ]; then
    who="$(cat "$LOCK/pid" 2>/dev/null)"; STALE="dir"
    if [ -z "$who" ]; then sleep 1; who="$(cat "$LOCK/pid" 2>/dev/null)"; fi
    if [ -n "$who" ]; then ! kill -0 "$who" 2>/dev/null
    else [ -n "$(find "$LOCK" -maxdepth 0 -mmin +10 2>/dev/null)" ]; fi
  else
    STALE="gone"; return 0
  fi
}
take_lock() {
  # (a folder from 0.35 first: ln -s onto a folder would put the link inside it and report success)
  if [ -L "$LOCK" ] || [ ! -d "$LOCK" ]; then ln -s "$$" "$LOCK" 2>/dev/null && return 0; fi
  lock_free || return 1
  [ "$STALE" = "gone" ] && { ln -s "$$" "$LOCK" 2>/dev/null; return; }
  mv "$LOCK" "$LOCK.old.$$" 2>/dev/null || return 1        # another run claimed it first
  local moved=""
  if [ -L "$LOCK.old.$$" ]; then moved="link:$(readlink "$LOCK.old.$$" 2>/dev/null)"; elif [ -d "$LOCK.old.$$" ]; then moved="dir"; fi
  if [ "$moved" != "$STALE" ]; then
    # What was moved is a lock another run took after we looked: give it back (if nothing has taken its place) and leave.
    [ "${moved#link:}" != "$moved" ] && ln -s "${moved#link:}" "$LOCK" 2>/dev/null
    [ "$moved" = "dir" ] && mv "$LOCK.old.$$" "$LOCK" 2>/dev/null
    rm -f "$LOCK.old.$$" 2>/dev/null
    return 1
  fi
  rm -f "$LOCK.old.$$/pid" "$LOCK.old.$$" 2>/dev/null; rmdir "$LOCK.old.$$" 2>/dev/null
  ln -s "$$" "$LOCK" 2>/dev/null
}
take_lock || { echo "already running: left to the other one" >> "$LOG"; exit 0; }
trap '[ "$(readlink "$LOCK" 2>/dev/null)" = "$$" ] && rm -f "$LOCK"; echo "pid $$: done" >> "$LOG"' EXIT
echo "pid $$: has the lock" >> "$LOG"

HAVE="$(installed)"
was_set_up() {                             # this app's marker, or (installs from before 0.26) an AI app whose settings point here
  [ -f "$DATA/app-set-up" ] || grep -qsF "$APP/bin/python" "$HOME/.claude/settings.json" "$HOME/.codex/hooks.json" "$HOME/.cursor/hooks.json" \
    "$HOME/.gemini/settings.json" "$HOME/.copilot/settings.json" "$HOME/.factory/settings.json" "$HOME/.factory/hooks.json" "$HOME/.codeium/windsurf/hooks.json"
}
if [ -z "$HAVE" ] && [ -d "$APP" ] && was_set_up; then
  # It was installed and set up here, and now it does not start. The usual cause: the Python it was installed with has
  # been removed (a Homebrew update does this), and since then the AI apps on this Mac have been running unchecked.
  # Their settings still point here, so putting Holdshort back in the same place is the whole repair.
  echo "installed before but not starting: repairing" >> "$LOG"
  PY="$(find_python)" || { tell "Holdshort has stopped working: the Python it was installed with is no longer on this Mac, so it has NOT been checking your AI apps.\n\nInstall Python 3.11 or newer from python.org, then open Holdshort again to repair it."; exit 1; }
  { "$PY" -m venv --clear "$APP" && put_in; } >> "$LOG" 2>&1 \
    || { tell "Holdshort has stopped working and couldn't be repaired, so it is NOT checking your AI apps. The details are in $LOG"; exit 1; }
  mkdir -p "$HOME/.local/bin" && ln -sf "$APP/bin/holdshort" "$HOME/.local/bin/holdshort"
  echo "repaired with $PY" >> "$LOG"
  tell "Holdshort had stopped working: the Python it was installed with was removed from this Mac, so your AI apps were running unchecked. It has been repaired and is checking them again."
  HAVE="$(installed)"
fi
if [ -z "$HAVE" ]; then
  ask "Holdshort checks what AI agents do on this Mac before they do it: it refuses the dangerous things, holds the risky ones for your OK, and keeps a record.\n\nSetting it up installs Holdshort in your home folder and adds it to Claude Code, Codex, Cursor and other AI apps it finds here. Nothing is downloaded." "Set up Holdshort" \
    || { echo "not now" >> "$LOG"; exit 0; }
  PY="$(find_python)" || { tell "Holdshort needs Python 3.11 or newer, and this Mac doesn't have it yet.\n\nInstall Python from python.org, then open Holdshort again."; exit 1; }
  # --clear: a folder left by an install that did not finish (or whose Python has gone) is replaced, not built on
  { "$PY" -m venv --clear "$APP" && put_in; } >> "$LOG" 2>&1 || { tell "Holdshort couldn't be installed. The details are in $LOG"; exit 1; }
  FIRST=1
elif [ "$HAVE" != "$WANT" ]; then
  "$APP/bin/python" -P -m pip uninstall --yes --quiet --disable-pip-version-check belay-agent >> "$LOG" 2>&1   # its package name before 0.10
  put_in >> "$LOG" 2>&1 || { tell "Holdshort couldn't be updated from $HAVE to $WANT. The details are in $LOG"; exit 1; }
  mkdir -p "$HOME/.local/bin" && ln -sf "$APP/bin/holdshort" "$HOME/.local/bin/holdshort"
  echo "updated $HAVE -> $WANT" >> "$LOG"     # an update changes nothing else: which apps Holdshort is in stays as you set it
  : > "$DATA/app-set-up"
  "$APP/bin/holdshort" wrap --renamed >> "$LOG" 2>&1 || echo "wrap --renamed reported a problem" >> "$LOG"   # set up as Belay: start it under the new name
fi
if [ -n "${FIRST:-}" ]; then
  "$APP/bin/holdshort" wrap >> "$LOG" 2>&1 || echo "wrap reported a problem" >> "$LOG"
  mkdir -p "$HOME/.local/bin" && ln -sf "$APP/bin/holdshort" "$HOME/.local/bin/holdshort"
fi
[ -n "$(installed)" ] && : > "$DATA/app-set-up"     # from here on, "does not start" means broken, not "never installed"

# One dashboard at a time. Stop the one this app started before (only if that process really is it).
PIDFILE="$DATA/dashboard.pid"
OLD="$(cat "$PIDFILE" 2>/dev/null)"
if [ -n "$OLD" ] && ps -p "$OLD" -o command= 2>/dev/null | grep -Eq "(holdshort|belay).* dashboard"; then
  kill "$OLD" 2>/dev/null
  for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$OLD" 2>/dev/null || break; sleep 0.2; done
fi
if [ -n "$TEST" ]; then
  nohup "$APP/bin/holdshort" dashboard --no-browser --port "${HOLDSHORT_APP_PORT:-8791}" > "$DATA/dashboard.test" 2>&1 < /dev/null &
else
  nohup "$APP/bin/holdshort" dashboard > /dev/null 2>&1 < /dev/null &     # it opens your browser with its private link
fi
echo $! > "$PIDFILE"
echo "dashboard started (pid $!)" >> "$LOG"
exit 0
