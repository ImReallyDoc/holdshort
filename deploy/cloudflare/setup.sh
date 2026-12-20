#!/bin/sh
# One-time setup of Holdshort Cloud on a fresh Ubuntu or Debian server, behind Cloudflare Tunnel.
# Run it from this folder, as root:   sudo sh setup.sh
# It installs Docker if needed, asks for your domain and your Cloudflare Tunnel token, and starts
# the server. Run it again any time to update after a `git pull`. Nothing is opened to the internet:
# visitors reach Holdshort only through Cloudflare.
set -eu
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
cd "$(dirname "$0")"
umask 077

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "Installing Docker..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq docker.io docker-compose-v2 >/dev/null || {
    echo "Couldn't install Docker from this system's packages. Install Docker Engine with the compose plugin, then run this again."; exit 1; }
  systemctl enable --now docker >/dev/null 2>&1 || true
fi

# .env holds the two values the compose file needs. It is never printed and only root can read it.
if [ -f .env ]; then . ./.env; fi
if [ -z "${HOLDSHORT_DOMAIN:-}" ]; then
  printf "The web address for Holdshort (for example app.yourcompany.com): "; read -r HOLDSHORT_DOMAIN
fi
case "$HOLDSHORT_DOMAIN" in ""|*/*|*" "*) echo "That isn't a plain host name (no https://, no slashes)."; exit 1 ;; esac
if [ -z "${TUNNEL_TOKEN:-}" ]; then
  printf "Cloudflare Tunnel token (it won't show as you paste): "
  stty -echo 2>/dev/null || true; read -r TUNNEL_TOKEN; stty echo 2>/dev/null || true; echo
fi
[ -n "$TUNNEL_TOKEN" ] || { echo "The tunnel token is required."; exit 1; }
printf 'HOLDSHORT_DOMAIN=%s\nTUNNEL_TOKEN=%s\n' "$HOLDSHORT_DOMAIN" "$TUNNEL_TOKEN" > .env
chmod 600 .env
if [ ! -f holdshort.env ]; then cp holdshort.env.example holdshort.env; fi
chmod 600 holdshort.env

echo "Building and starting Holdshort (the first build takes a few minutes)..."
docker compose up -d --build

echo "Waiting for Holdshort to answer..."
i=0
until docker compose exec -T holdshort python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/server-key', timeout=3)" >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -ge 40 ]; then
    echo "Holdshort didn't start. The last lines of its log:"; docker compose logs --tail 30 holdshort; exit 1
  fi
  sleep 3
done

echo
echo "Holdshort is running. In Cloudflare, the tunnel's public hostname must point"
echo "   $HOLDSHORT_DOMAIN  ->  http://holdshort:8000"
echo "Then open https://$HOLDSHORT_DOMAIN"
if ! grep -q '^SMTP_HOST=.' holdshort.env; then
  echo
  echo "Email isn't set up yet, so sign-in codes can't be emailed. Until it is, read them here:"
  echo "   sudo docker compose exec holdshort holdshort-cloud outbox"
  echo "To set up email: edit holdshort.env, then run:  sudo docker compose up -d"
fi
echo
echo "Back up the 'holdshort-data' volume. It holds the database and the server's keys."
