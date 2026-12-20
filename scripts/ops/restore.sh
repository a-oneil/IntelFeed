#!/usr/bin/env bash
# IntelFeed Restore Script
# Usage: ./scripts/ops/restore.sh <backup_file.sql.gz|backup_file.sql.gz.gpg>
#            [--nodered <nodered_*.tar.gz|.tar.gz.gpg>]
#            [--automation-files <automation_files_*.tar.gz|.tar.gz.gpg>]
#
# Restores the database. The two options also restore what backup.sh
# archives next to the dump:
#   --nodered           replaces the Node-RED data volume (flows, stored
#                       credentials, context). Node-RED can read the stored
#                       credentials only if NODE_RED_CREDENTIAL_SECRET in
#                       .env is the value it had when the backup was taken.
#   --automation-files  unpacks the files that flows stored into the api
#                       container's automation files directory.
# A .gpg file needs BACKUP_ENCRYPT_KEY.

set -euo pipefail

BACKUP_FILE="${1:-}"
NODERED_ARCHIVE=""
AUTOMATION_FILES_ARCHIVE=""
if [ "$#" -gt 0 ]; then
    shift
fi
while [ "$#" -gt 0 ]; do
    case "$1" in
        --nodered) NODERED_ARCHIVE="${2:-}"; shift 2 || { echo "Error: --nodered needs a file"; exit 1; } ;;
        --automation-files) AUTOMATION_FILES_ARCHIVE="${2:-}"; shift 2 || { echo "Error: --automation-files needs a file"; exit 1; } ;;
        *) echo "Error: unknown argument: $1"; exit 1 ;;
    esac
done
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.prod.yml}"
# Keep the untracked prod override (if any) in play so these see the same stack
# update.sh deploys. Only for the prod file: COMPOSE_FILE=docker-compose.dev.yml is left alone.
COMPOSE=(docker compose -f "$COMPOSE_FILE")
if [ "$COMPOSE_FILE" = "docker-compose.prod.yml" ] && [ -f docker-compose.prod.override.yml ]; then
    COMPOSE+=(-f docker-compose.prod.override.yml)
fi
BACKUP_ENCRYPT_KEY="${BACKUP_ENCRYPT_KEY:-}"

if [ -z "$BACKUP_FILE" ]; then
    echo "Usage: $0 <backup_file.sql.gz|backup_file.sql.gz.gpg> [--nodered <archive>] [--automation-files <archive>]"
    echo ""
    echo "Available backups:"
    ls -lt backups/intelfeed_*.sql.gz backups/intelfeed_*.sql.gz.gpg 2>/dev/null || echo "  (none found in ./backups/)"
    ls -lt backups/nodered_*.tar.gz* backups/automation_files_*.tar.gz* 2>/dev/null || true
    exit 1
fi

# Check every file and the key before anything is stopped or dropped.
for f in "$BACKUP_FILE" "$NODERED_ARCHIVE" "$AUTOMATION_FILES_ARCHIVE"; do
    [ -n "$f" ] || continue
    if [ ! -f "$f" ]; then
        echo "Error: Backup file not found: $f"
        exit 1
    fi
    if [[ "$f" == *.gpg ]] && [ -z "$BACKUP_ENCRYPT_KEY" ]; then
        echo "Error: BACKUP_ENCRYPT_KEY required to decrypt $f"
        exit 1
    fi
done

# Print an archive to stdout, decrypting a .gpg one.
read_archive() {
    if [[ "$1" == *.gpg ]]; then
        gpg --batch --yes --decrypt --passphrase "$BACKUP_ENCRYPT_KEY" "$1"
    else
        cat "$1"
    fi
}

echo "[restore] WARNING: This will overwrite the current database."
if [ -n "$NODERED_ARCHIVE" ]; then
    echo "[restore] WARNING: It will also replace every Node-RED flow with the ones in $NODERED_ARCHIVE."
fi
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

if [ -n "$AUTOMATION_FILES_ARCHIVE" ]; then
    echo "[restore] Restoring automation files from $AUTOMATION_FILES_ARCHIVE..."
    read_archive "$AUTOMATION_FILES_ARCHIVE" | "${COMPOSE[@]}" exec -T api sh -c \
        'dir="${AUTOMATION_FILES_DIR:-/app/automation_files}"; mkdir -p "$dir" && tar -C "$dir" -xzf -'
    echo "[restore] Automation files restored."
fi

if [ -n "$NODERED_ARCHIVE" ]; then
    echo "[restore] Restoring the Node-RED data volume from $NODERED_ARCHIVE..."
    "${COMPOSE[@]}" stop node-red 2>/dev/null || true
    # A one-off container on the same volume: empty /data, then unpack.
    read_archive "$NODERED_ARCHIVE" | "${COMPOSE[@]}" run --rm --no-deps -T --entrypoint sh node-red -c \
        'find /data -mindepth 1 -delete && tar -C /data -xzf -'
    "${COMPOSE[@]}" up -d node-red
    echo "[restore] Node-RED restored. Its stored credentials are readable only if"
    echo "[restore] NODE_RED_CREDENTIAL_SECRET in .env is the value used when this backup was taken."
fi

# The database restore replaced api_tokens, so the node-red token in .env may
# be one the restored database does not know. update.sh leaves a token that
# is already set alone, so mint a new one by hand.
echo "[restore] The restore replaced api_tokens. If flows stop running, the Node-RED token in .env is not valid. Run:"
echo "[restore]   COMPOSE_FILE=$COMPOSE_FILE scripts/ops/nodered_token.sh && ${COMPOSE[*]} up -d node-red"
