#!/usr/bin/env bash
# Free HTTPS without buying a domain: uses <ip-with-dashes>.sslip.io (resolves to your IP)
# and a Let's Encrypt certificate. Pass your own domain instead once you have one.
# Usage: sudo bash /opt/medisentinel/deploy/enable-https.sh [hostname] [email]
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Patakbuhin gamit ang sudo"; exit 1; }
ENV_FILE=/opt/medisentinel/.env

HOST="${1:-}"
EMAIL="${2:-}"
if [ -z "$HOST" ]; then
  TOKEN="$(curl -fsS -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')"
  IP="$(curl -fsS -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4)"
  HOST="${IP//./-}.sslip.io"
fi
echo "Hostname: $HOST"

apt-get install -y certbot python3-certbot-nginx
sed -i "s/server_name .*;/server_name $HOST;/" /etc/nginx/sites-available/medisentinel
nginx -t && systemctl reload nginx

if [ -n "$EMAIL" ]; then
  certbot --nginx -d "$HOST" --non-interactive --agree-tos -m "$EMAIL" --redirect
else
  certbot --nginx -d "$HOST" --non-interactive --agree-tos --register-unsafely-without-email --redirect
fi

# Secure cookies now that the site is HTTPS-only.
sed -i 's/^COOKIE_SECURE=.*/COOKIE_SECURE=true/' "$ENV_FILE"
if grep -q '^PUBLIC_BASE_URL=' "$ENV_FILE"; then
  sed -i "s#^PUBLIC_BASE_URL=.*#PUBLIC_BASE_URL=https://$HOST#" "$ENV_FILE"
else
  echo "PUBLIC_BASE_URL=https://$HOST" >> "$ENV_FILE"
fi
systemctl restart medisentinel
echo "Tapos na. Buksan: https://$HOST"
