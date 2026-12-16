#!/usr/bin/env bash
# IntelFeed Database Restore Script
# Usage: ./scripts/ops/restore.sh <backup_file.sql.gz|backup_file.sql.gz.gpg>

set -euo pipefail

BACKUP_FILE="${1:-}"
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.prod.yml}"
# Keep the untracked prod override (if any) in play so these see the same stack
# update.sh deploys. Only for the prod file: COMPOSE_FILE=docker-compose.dev.yml is left alone.
COMPOSE=(docker compose -f "$COMPOSE_FILE")
if [ "$COMPOSE_FILE" = "docker-compose.prod.yml" ] && [ -f docker-compose.prod.override.yml ]; then
    COMPOSE+=(-f docker-compose.prod.override.yml)
fi
BACKUP_ENCRYPT_KEY="${BACKUP_ENCRYPT_KEY:-}"

if [ -z "$BACKUP_FILE" ]; then
    echo "Usage: $0 <backup_file.sql.gz|backup_file.sql.gz.gpg>"
    echo ""
    echo "Available backups:"
    ls -lt backups/intelfeed_*.sql.gz backups/intelfeed_*.sql.gz.gpg 2>/dev/null || echo "  (none found in ./backups/)"
    exit 1
fi

if [ ! -f "$BACKUP_FILE" ]; then
    echo "Error: Backup file not found: $BACKUP_FILE"
    exit 1
fi

echo "[restore] WARNING: This will overwrite the current database."
read -rp "[restore] Continue? (y/N) " confirm
if [ "$confirm" != "y" ] && [ "$confirm" != "Y" ]; then
    echo "[restore] Aborted."
    exit 0
fi

DB_USER="${POSTGRES_USER:-intelfeed}"
DB_NAME="${POSTGRES_DB:-intelfeed}"
# Everything that holds a database connection. One left running makes
# DROP DATABASE fail.
DB_SERVICES=(api celery-worker celery-worker-ai celery-worker-enrichment celery-beat telegram-listener)

echo "[restore] Stopping API and worker services..."
"${COMPOSE[@]}" stop "${DB_SERVICES[@]}" 2>/dev/null || true

echo "[restore] Dropping and recreating database..."
"${COMPOSE[@]}" exec -T db psql -U "$DB_USER" -d postgres \
    -c "DROP DATABASE IF EXISTS $DB_NAME;"
"${COMPOSE[@]}" exec -T db psql -U "$DB_USER" -d postgres \
    -c "CREATE DATABASE $DB_NAME OWNER $DB_USER;"

echo "[restore] Restoring from $BACKUP_FILE..."

if [[ "$BACKUP_FILE" == *.gpg ]]; then
    if [ -z "$BACKUP_ENCRYPT_KEY" ]; then
        echo "Error: BACKUP_ENCRYPT_KEY required to decrypt .gpg backup"
        exit 1
    fi
    gpg --batch --yes --decrypt --passphrase "$BACKUP_ENCRYPT_KEY" "$BACKUP_FILE" \
        | gunzip | "${COMPOSE[@]}" exec -T db \
        psql -U "$DB_USER" "$DB_NAME" \
        --quiet --single-transaction
else
    gunzip -c "$BACKUP_FILE" | "${COMPOSE[@]}" exec -T db \
        psql -U "$DB_USER" "$DB_NAME" \
        --quiet --single-transaction
fi

echo "[restore] Database restored successfully."
echo "[restore] Starting services..."
"${COMPOSE[@]}" start "${DB_SERVICES[@]}"
