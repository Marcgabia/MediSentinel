#!/usr/bin/env bash
# Pulls the latest code, installs dependencies, migrates and restarts MediSentinel.
# Usage (on the server): sudo bash /opt/medisentinel/deploy/update.sh
set -euo pipefail
APP_DIR=/opt/medisentinel
BRANCH="${BRANCH:-main}"
[ "$(id -u)" -eq 0 ] || { echo "Patakbuhin gamit ang sudo"; exit 1; }

/usr/local/bin/medisentinel-backup || echo "Babala: hindi nag-backup bago mag-update"
sudo -u medisentinel git -C "$APP_DIR" pull --ff-only origin "$BRANCH"
sudo -u medisentinel -H bash -c "cd '$APP_DIR' && npm ci --omit=dev --no-audit --no-fund && npm run migrate"
install -m 644 "$APP_DIR/deploy/medisentinel.service" /etc/systemd/system/medisentinel.service
systemctl daemon-reload
systemctl restart medisentinel
sleep 3
systemctl --no-pager --lines=5 status medisentinel
