#!/usr/bin/env bash
# IntelFeed Database Backup Script
# Usage: ./scripts/ops/backup.sh [backup_dir]
# Runs pg_dump against the Docker Compose PostgreSQL container.
# Deletes backups older than RETENTION_DAYS days (default 7).

set -euo pipefail

BACKUP_DIR="${1:-./backups}"
RETENTION_DAYS="${RETENTION_DAYS:-7}"
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.prod.yml}"
# Keep the untracked prod override (if any) in play so this sees the same stack
# update.sh deploys. Only for the prod file: COMPOSE_FILE=docker-compose.dev.yml is left alone.
COMPOSE=(docker compose -f "$COMPOSE_FILE")
if [ "$COMPOSE_FILE" = "docker-compose.prod.yml" ] && [ -f docker-compose.prod.override.yml ]; then
    COMPOSE+=(-f docker-compose.prod.override.yml)
fi
BACKUP_ENCRYPT_KEY="${BACKUP_ENCRYPT_KEY:-}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
if [ -n "$BACKUP_ENCRYPT_KEY" ]; then
    BACKUP_FILE="${BACKUP_DIR}/intelfeed_${TIMESTAMP}.sql.gz.gpg"
else
    BACKUP_FILE="${BACKUP_DIR}/intelfeed_${TIMESTAMP}.sql.gz"
fi

mkdir -p "$BACKUP_DIR"

# Dump to a name no retention glob matches, and rename it only once the dump
# has finished, so a failed dump never counts as a backup. The trap removes the
# partial file; the sweep removes ones a killed run left behind.
PARTIAL_FILE="${BACKUP_FILE}.partial"
trap 'rm -f "$PARTIAL_FILE"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
find "$BACKUP_DIR" -name "intelfeed_*.partial" -mtime +0 -delete

echo "[backup] Starting database backup..."

# Dump database from the running postgres container
if [ -n "$BACKUP_ENCRYPT_KEY" ]; then
    "${COMPOSE[@]}" exec -T db \
        pg_dump -U "${POSTGRES_USER:-intelfeed}" "${POSTGRES_DB:-intelfeed}" \
        --clean --if-exists --no-owner \
        | gzip | gpg --batch --yes --symmetric --cipher-algo AES256 \
            --passphrase "$BACKUP_ENCRYPT_KEY" -o "$PARTIAL_FILE"
else
    "${COMPOSE[@]}" exec -T db \
        pg_dump -U "${POSTGRES_USER:-intelfeed}" "${POSTGRES_DB:-intelfeed}" \
        --clean --if-exists --no-owner \
        | gzip > "$PARTIAL_FILE"
fi
mv "$PARTIAL_FILE" "$BACKUP_FILE"

SIZE=$(du -h "$BACKUP_FILE" | cut -f1)
echo "[backup] Created $BACKUP_FILE ($SIZE)"

# Create Meilisearch snapshot.
# Runs curl *inside* the meilisearch container: in prod the service is
# internal-only (no host port mapping), and the container already ships curl
# (used by its healthcheck) and has MEILI_MASTER_KEY in its environment, so
# this needs no host-side env. Snapshots are written to /meili_data/snapshots
# inside the meilidata volume.
echo "[backup] Creating Meilisearch snapshot..."
MEILI_SNAPSHOT_OK=false
HTTP_CODE=$("${COMPOSE[@]}" exec -T meilisearch sh -c \
    'curl -s -o /dev/null -w "%{http_code}" -X POST -H "Authorization: Bearer $MEILI_MASTER_KEY" http://localhost:7700/snapshots') \
    || HTTP_CODE="unreachable"
if [ "$HTTP_CODE" = "202" ]; then
    echo "[backup] Meilisearch snapshot requested (written asynchronously to meilidata volume: /meili_data/snapshots)"
    MEILI_SNAPSHOT_OK=true
else
    echo "[backup] ERROR: Meilisearch snapshot request failed (HTTP $HTTP_CODE)" >&2
fi

# Back up the Node-RED data volume (flows, credentials, context) when the
# automation profile is running. Flows are code the editor holds nowhere
# else, so they ride every backup; the optional automation_files volume
# (generated output) is included only with BACKUP_AUTOMATION_FILES=true.
if "${COMPOSE[@]}" ps --status running node-red 2>/dev/null | grep -q node-red; then
    echo "[backup] Archiving Node-RED data volume..."
    NODERED_FILE="$BACKUP_DIR/nodered_${TIMESTAMP}.tar.gz"
    if "${COMPOSE[@]}" exec -T node-red sh -c 'tar -C /data -czf - .' > "$NODERED_FILE"; then
        echo "[backup] Created $NODERED_FILE ($(du -h "$NODERED_FILE" | cut -f1))"
    else
        echo "[backup] ERROR: Node-RED volume archive failed" >&2
        rm -f "$NODERED_FILE"
    fi
    if [ "${BACKUP_AUTOMATION_FILES:-false}" = "true" ]; then
        AUTO_FILES_DIR=$("${COMPOSE[@]}" exec -T api sh -c 'echo "${AUTOMATION_FILES_DIR:-./automation_files}"' 2>/dev/null | tr -d '\r')
        echo "[backup] Archiving automation files ($AUTO_FILES_DIR)..."
        "${COMPOSE[@]}" exec -T api sh -c "tar -czf - -C \"${AUTO_FILES_DIR}\" . 2>/dev/null" \
            > "$BACKUP_DIR/automation_files_${TIMESTAMP}.tar.gz" || rm -f "$BACKUP_DIR/automation_files_${TIMESTAMP}.tar.gz"
    fi
fi

# Prune old backups
if [ "$RETENTION_DAYS" -gt 0 ]; then
    DELETED=$(find "$BACKUP_DIR" \( -name "intelfeed_*.sql.gz" -o -name "intelfeed_*.sql.gz.gpg" \) -mtime +"$RETENTION_DAYS" -delete -print | wc -l | tr -d ' ')
    if [ "$DELETED" -gt 0 ]; then
        echo "[backup] Pruned $DELETED backup(s) older than $RETENTION_DAYS days"
    fi
fi

if [ "$MEILI_SNAPSHOT_OK" != "true" ]; then
    echo "[backup] Done WITH ERRORS: database backup succeeded, but the Meilisearch snapshot FAILED (see above)." >&2
    exit 1
fi

echo "[backup] Done."
