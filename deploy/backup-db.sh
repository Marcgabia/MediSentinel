#!/usr/bin/env bash
# Dumps the MediSentinel database to /var/backups/medisentinel and keeps 14 days.
set -euo pipefail
DIR=/var/backups/medisentinel
mkdir -p "$DIR"
chmod 700 "$DIR"
FILE="$DIR/medisentinel_audit-$(date +%Y%m%d-%H%M%S).sql.gz"
mysqldump --single-transaction --routines --triggers medisentinel_audit | gzip > "$FILE"
chmod 600 "$FILE"
find "$DIR" -name 'medisentinel_audit-*.sql.gz' -mtime +14 -delete
echo "$(date -Is) backup ok: $FILE"
