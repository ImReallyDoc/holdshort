#!/bin/sh
# Holdshort hardened install for Linux (servers and workstations). Run as root:
#   sudo sh linux.sh [--lock-configs]
# Result: Holdshort lives in root-owned /opt/holdshort, the organization policy in root-owned
# /etc/holdshort, and the gateway runs as the unprivileged 'holdshort' account holding the MCP
# servers' secrets. Agents (running as normal users) can't edit, stop or bypass any of it.
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }
LOCK=0; [ "${1:-}" = "--lock-configs" ] && LOCK=1
# HOLDSHORT_PYTHON picks the Python to use; otherwise the newest one found.
PY="${HOLDSHORT_PYTHON:-}"
if [ -z "$PY" ]; then
  for c in python3.13 python3.12 python3.11 python3; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then PY="$(command -v "$c")"; break; fi
  done
fi
if [ -z "$PY" ] || ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "Python 3.11 or newer is required (set HOLDSHORT_PYTHON to its path)"; exit 1
fi

echo "1/6 service account 'holdshort' (no login shell)"
id holdshort >/dev/null 2>&1 || useradd --system --home-dir /var/lib/holdshort --create-home --shell /usr/sbin/nologin holdshort
chmod 700 /var/lib/holdshort

echo "2/6 root-owned install in /opt/holdshort"
install -d -m 755 -o root -g root /opt/holdshort
if [ ! -x /opt/holdshort/app/bin/python ]; then
  "$PY" -m venv /opt/holdshort/app || { echo "Couldn't create the Python environment (on Debian/Ubuntu: apt install python3-venv)"; exit 1; }
fi
# HOLDSHORT_WHEEL installs from a wheel file instead of PyPI (add [cloud] to keep the cloud extras).
SRC="${HOLDSHORT_WHEEL:-holdshort[cloud]}"
/opt/holdshort/app/bin/python -m pip install --quiet --upgrade "$SRC" || {
  echo "Couldn't install Holdshort. To install from a wheel file instead of PyPI:"
  echo "   sudo HOLDSHORT_WHEEL=/path/to/holdshort-X.Y.Z-py3-none-any.whl sh $0"; exit 1; }
chown -R root:root /opt/holdshort && chmod -R go-w /opt/holdshort
ln -sf /opt/holdshort/app/bin/holdshort /usr/local/bin/holdshort
# The service account has to be able to run it. A Python that lives in someone's home folder won't work.
as_holdshort() { if command -v runuser >/dev/null 2>&1; then runuser -u holdshort -- "$@"; else sudo -u holdshort "$@"; fi; }
as_holdshort /opt/holdshort/app/bin/python -c 'import holdshort' 2>/dev/null || {
  echo "The 'holdshort' account can't run $PY. Use a system-wide Python (set HOLDSHORT_PYTHON), then run this again."; exit 1; }

echo "3/6 organization policy in /etc/holdshort (users can only make it stricter)"
install -d -m 755 -o root -g root /etc/holdshort
[ -f /etc/holdshort/policy.toml ] || cat > /etc/holdshort/policy.toml <<'POL'
[defaults]
high = "ask"
dangerous_args = "ask"
[protect]
enabled = true
POL
chown root:root /etc/holdshort/policy.toml && chmod 644 /etc/holdshort/policy.toml

echo "4/6 gateway config (secrets) readable only by 'holdshort'"
install -d -m 750 -o holdshort -g holdshort /etc/holdshort/gateway
[ -f /etc/holdshort/gateway/gateway.toml ] || HOLDSHORT_HOME=/var/lib/holdshort /opt/holdshort/app/bin/python -c \
  'from holdshort.gateway import EXAMPLE; print(EXAMPLE)' > /etc/holdshort/gateway/gateway.toml
chown holdshort:holdshort /etc/holdshort/gateway/gateway.toml && chmod 600 /etc/holdshort/gateway/gateway.toml

echo "5/6 systemd service (sandboxed)"
cat > /etc/systemd/system/holdshort-gateway.service <<'UNIT'
[Unit]
Description=Holdshort gateway (AI agent tool firewall)
After=network-online.target

[Service]
User=holdshort
Group=holdshort
Environment=HOLDSHORT_HOME=/var/lib/holdshort
Environment=HOLDSHORT_GATEWAY_CONFIG=/etc/holdshort/gateway/gateway.toml
ExecStart=/opt/holdshort/app/bin/holdshort gateway serve
Restart=always
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
UNIT
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload && systemctl enable holdshort-gateway && systemctl restart holdshort-gateway
  /opt/holdshort/app/bin/holdshort gateway check --config /etc/holdshort/gateway/gateway.toml --wait 30 || {
    echo "   The gateway didn't start. See why with: journalctl -u holdshort-gateway -n 30"; exit 1; }
else
  echo "   (systemd not running here; start it with: sudo -u holdshort HOLDSHORT_HOME=/var/lib/holdshort holdshort gateway serve)"
fi

echo "6/6 lock AI-app configs"
if [ "$LOCK" = 1 ] && command -v chattr >/dev/null 2>&1; then
  for f in /home/*/.cursor/mcp.json /home/*/.claude.json /home/*/.config/Claude/claude_desktop_config.json \
           /home/*/.codeium/windsurf/mcp_config.json /home/*/.config/Code/User/mcp.json; do
    if [ -f "$f" ]; then chattr +i "$f" && echo "   locked $f (undo: chattr -i)"; fi
  done
else
  echo "   skipped (pass --lock-configs to make app configs immutable so no user process can unwrap Holdshort)"
fi
echo "Done. Add MCP servers to /etc/holdshort/gateway/gateway.toml, then create agent tokens:"
echo "   sudo -u holdshort HOLDSHORT_HOME=/var/lib/holdshort holdshort gateway token add <app-name>"
