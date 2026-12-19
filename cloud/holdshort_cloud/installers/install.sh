#!/bin/sh
# Holdshort installer for macOS and Linux (laptops, desktops and servers).
#   curl -fsSL __HOLDSHORT_CLOUD_URL__/install.sh | sh -s -- --connect XXXX-XXXX-XXXX-XXXX
# What it does: installs Holdshort into ~/.holdshort/app (no admin rights needed), checks the
# download's SHA-256, protects your AI apps, and connects this device to your account.
set -eu
CLOUD="__HOLDSHORT_CLOUD_URL__"
CODE=""
NO_WRAP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --connect) CODE="${2:-}"; shift 2 ;;
    --no-wrap) NO_WRAP=1; shift ;;
    *) echo "unknown option: $1"; exit 2 ;;
  esac
done

say() { printf '\033[1m%s\033[0m\n' "$*"; }
fail() { printf '\033[31mHoldshort install failed: %s\033[0m\n' "$*" >&2; exit 1; }

say "Installing Holdshort…"
PY=""
# HOLDSHORT_PYTHON picks the Python to use; otherwise the newest one found.
for c in ${HOLDSHORT_PYTHON:-} python3.13 python3.12 python3.11 python3; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then PY="$c"; break; fi
done
if [ -z "$PY" ]; then
  case "$(uname -s)" in
    Darwin) fail "Python 3.11 or newer is needed. Install it from https://www.python.org/downloads/ (or 'brew install python'), then run this again." ;;
    *) fail "Python 3.11 or newer is needed. Install it with your package manager (e.g. 'sudo apt install python3 python3-venv'), then run this again." ;;
  esac
fi

HOME_DIR="${HOLDSHORT_HOME:-$HOME/.holdshort}"
APP="$HOME_DIR/app"
mkdir -p "$HOME_DIR" && chmod 700 "$HOME_DIR"
# HOLDSHORT_VENV_ARGS (e.g. --system-site-packages) helps offline / air-gapped installs.
"$PY" -m venv ${HOLDSHORT_VENV_ARGS:-} "$APP" || fail "couldn't create a Python environment (on Debian/Ubuntu: sudo apt install python3-venv)"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
META="$(curl -fsSL --proto '=https' --tlsv1.2 "$CLOUD/api/v1/agent" 2>/dev/null || curl -fsSL "$CLOUD/api/v1/agent")" || fail "couldn't reach $CLOUD"
WHEEL="$(printf '%s' "$META" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["wheel"])')"
SHA="$(printf '%s' "$META" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["sha256"])')"
curl -fsSL "$CLOUD/download/$WHEEL" -o "$TMP/$WHEEL" || fail "download failed"
GOT="$("$PY" -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$TMP/$WHEEL")"
[ "$GOT" = "$SHA" ] || fail "the download's checksum didn't match; not installing it"
"$APP/bin/python" -m pip install --quiet --upgrade "$TMP/$WHEEL[cloud]" || fail "pip install failed"

# HOLDSHORT_SKIP_PATH=1 leaves your PATH and shell profiles alone (run it as ~/.holdshort/app/bin/holdshort).
if [ -z "${HOLDSHORT_SKIP_PATH:-}" ]; then
  BIN="$HOME/.local/bin"
  mkdir -p "$BIN"
  ln -sf "$APP/bin/holdshort" "$BIN/holdshort"
  case ":$PATH:" in *":$BIN:"*) ;; *)
    for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.profile"; do
      if [ -f "$rc" ] && ! grep -q 'Added by Holdshort' "$rc"; then
        printf '\nexport PATH="$HOME/.local/bin:$PATH"  # Added by Holdshort\n' >> "$rc"
      fi
    done ;;
  esac
fi

if [ "$NO_WRAP" = 0 ]; then "$APP/bin/holdshort" wrap || true; fi
if [ -n "$CODE" ]; then "$APP/bin/holdshort" connect "$CLOUD" "$CODE" || fail "couldn't connect this device (is the code still valid?)"; fi

say "Holdshort is installed."
echo "  • Restart your AI apps (Claude, Cursor, VS Code…) so protection takes effect."
echo "  • Check anytime with:  holdshort doctor"
[ -n "$CODE" ] && echo "  • Approve actions from your phone at $CLOUD/app/approvals"
exit 0
