#!/bin/sh
# Holdshort hardened install for macOS. Review, then run:  sudo sh macos.sh [--lock-configs]
# Root-owned install + organization policy; the gateway runs as the hidden '_holdshort' account.
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
LOCK=0; [ "${1:-}" = "--lock-configs" ] && LOCK=1
BASE="/Library/Application Support/Holdshort"

# HOLDSHORT_PYTHON picks the Python to use; otherwise the newest one found. (The python3 that comes
# with Apple's developer tools is too old.)
PY="${HOLDSHORT_PYTHON:-}"
if [ -z "$PY" ]; then
  for c in python3.13 python3.12 python3.11 python3 /opt/homebrew/bin/python3 /usr/local/bin/python3; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then PY="$(command -v "$c")"; break; fi
  done
fi
if [ -z "$PY" ] || ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "Python 3.11 or newer is required. Install it from https://www.python.org/downloads/ or with 'brew install python',"
  echo "or set HOLDSHORT_PYTHON to its path."; exit 1
fi

echo "1/5 hidden service account '_holdshort'"
if ! id _holdshort >/dev/null 2>&1; then
  uid=$(dscl . -list /Users UniqueID | awk '$2>=400 && $2<500 {print $2}' | sort -n | tail -1); uid=$(( ${uid:-400} + 1 ))
  dscl . -create /Users/_holdshort; dscl . -create /Users/_holdshort UniqueID "$uid"; dscl . -create /Users/_holdshort PrimaryGroupID 20
  dscl . -create /Users/_holdshort UserShell /usr/bin/false; dscl . -create /Users/_holdshort NFSHomeDirectory /var/holdshort
  dscl . -create /Users/_holdshort IsHidden 1
fi
install -d -m 700 -o _holdshort /var/holdshort

echo "2/5 root-owned install in $BASE"
install -d -m 755 -o root -g wheel "$BASE"
if [ ! -x "$BASE/app/bin/python" ]; then "$PY" -m venv "$BASE/app"; fi
# HOLDSHORT_WHEEL installs from a wheel file instead of PyPI (add [cloud] to keep the cloud extras).
"$BASE/app/bin/python" -m pip install --quiet --upgrade "${HOLDSHORT_WHEEL:-holdshort[cloud]}" || {
  echo "Couldn't install Holdshort. To install from a wheel file instead of PyPI:"
  echo "   sudo HOLDSHORT_WHEEL=/path/to/holdshort-X.Y.Z-py3-none-any.whl sh $0"; exit 1; }
chown -R root:wheel "$BASE" && chmod -R go-w "$BASE"
mkdir -p /usr/local/bin   # not there by default on Apple-silicon Macs
ln -sf "$BASE/app/bin/holdshort" /usr/local/bin/holdshort
# The service account has to be able to run it. A Python that lives in someone's home folder won't work.
sudo -u _holdshort "$BASE/app/bin/python" -c 'import holdshort' 2>/dev/null || {
  echo "The '_holdshort' account can't run $PY. Use a system-wide Python (python.org or Homebrew; set HOLDSHORT_PYTHON), then run this again."; exit 1; }

echo "3/5 organization policy (users can only make it stricter)"
[ -f "$BASE/policy.toml" ] || printf '[defaults]\nhigh = "ask"\ndangerous_args = "ask"\n[protect]\nenabled = true\n' > "$BASE/policy.toml"
chown root:wheel "$BASE/policy.toml"; chmod 644 "$BASE/policy.toml"

echo "4/5 gateway config (secrets) readable only by '_holdshort'"
install -d -m 700 -o _holdshort "$BASE/gateway"
[ -f "$BASE/gateway/gateway.toml" ] || "$BASE/app/bin/python" -c 'from holdshort.gateway import EXAMPLE; print(EXAMPLE)' > "$BASE/gateway/gateway.toml"
chown _holdshort "$BASE/gateway/gateway.toml"; chmod 600 "$BASE/gateway/gateway.toml"

echo "5/5 background service"
cat > /Library/LaunchDaemons/com.holdshort.gateway.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.holdshort.gateway</string>
  <key>UserName</key><string>_holdshort</string>
  <key>ProgramArguments</key><array><string>$BASE/app/bin/holdshort</string><string>gateway</string><string>serve</string></array>
  <key>EnvironmentVariables</key><dict><key>HOLDSHORT_HOME</key><string>/var/holdshort</string>
    <key>HOME</key><string>/var/holdshort</string><key>PYTHONUNBUFFERED</key><string>1</string>
    <key>HOLDSHORT_GATEWAY_CONFIG</key><string>$BASE/gateway/gateway.toml</string></dict>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/holdshort/gateway.log</string>
  <key>StandardErrorPath</key><string>/var/holdshort/gateway.log</string>
</dict></plist>
PLIST
chown root:wheel /Library/LaunchDaemons/com.holdshort.gateway.plist; chmod 644 /Library/LaunchDaemons/com.holdshort.gateway.plist
# Replace a copy that is already loaded (upgrades), and give launchd a moment to let go of it.
if launchctl print system/com.holdshort.gateway >/dev/null 2>&1; then
  launchctl bootout system/com.holdshort.gateway 2>/dev/null || true
  n=0; while launchctl print system/com.holdshort.gateway >/dev/null 2>&1 && [ "$n" -lt 20 ]; do sleep 0.5; n=$((n + 1)); done
fi
launchctl bootstrap system /Library/LaunchDaemons/com.holdshort.gateway.plist || {
  echo "launchd wouldn't load the service. Try: sudo launchctl bootstrap system /Library/LaunchDaemons/com.holdshort.gateway.plist"; exit 1; }
"$BASE/app/bin/holdshort" gateway check --config "$BASE/gateway/gateway.toml" --wait 30 || {
  echo "The gateway didn't start. The end of its log (/var/holdshort/gateway.log):"
  tail -n 20 /var/holdshort/gateway.log 2>/dev/null || echo "   (no log yet)"
  echo "More detail: sudo launchctl print system/com.holdshort.gateway"; exit 1; }

if [ "$LOCK" = 1 ]; then
  for f in /Users/*/Library/Application\ Support/Claude/claude_desktop_config.json /Users/*/.cursor/mcp.json /Users/*/.claude.json; do
    if [ -f "$f" ]; then chflags schg "$f" && echo "locked $f (undo: sudo chflags noschg)"; fi
  done
else
  echo "App configs left unlocked (pass --lock-configs so no user program can unwrap Holdshort)"
fi
echo "Done. Edit $BASE/gateway/gateway.toml, then: sudo -u _holdshort HOLDSHORT_HOME=/var/holdshort holdshort gateway token add <app>"
