#!/usr/bin/env bash
# IntelFeed Backup Script
# Usage: ./scripts/ops/backup.sh [backup_dir]
# Runs pg_dump against the Docker Compose PostgreSQL container, requests a
# Meilisearch snapshot, and archives the Node-RED data volume (flows and
# their stored credentials) and the files that flows store.
# Deletes backups older than RETENTION_DAYS days (default 7).
# With BACKUP_ENCRYPT_KEY set, the dump and both archives are gpg-encrypted.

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
PARTIALS=("$PARTIAL_FILE")
trap 'rm -f "${PARTIALS[@]}"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
find "$BACKUP_DIR" \( -name "intelfeed_*.partial" -o -name "nodered_*.partial" -o -name "automation_files_*.partial" \) -mtime +0 -delete

# What went wrong after the database dump; a non-empty list makes the script exit 1.
FAILED=()

service_running() {
    [ -n "$("${COMPOSE[@]}" ps --status running -q "$1" 2>/dev/null)" ]
}

# archive_dir <service> <dir> <name> [exclude]: tar a directory inside a running
# container to <backup_dir>/<name>_<timestamp>.tar.gz, with .gpg added and
# the archive encrypted when BACKUP_ENCRYPT_KEY is set. Written to a
# .partial name first, like the dump.
archive_dir() {
    local service="$1" dir="$2" name="$3" out partial
    local exclude=()
    if [ -n "${4:-}" ]; then
        exclude=(--exclude "$4")
    fi
    out="${BACKUP_DIR}/${name}_${TIMESTAMP}.tar.gz"
    if [ -n "$BACKUP_ENCRYPT_KEY" ]; then
        out="${out}.gpg"
    fi
    partial="${out}.partial"
    PARTIALS+=("$partial")
    if [ -n "$BACKUP_ENCRYPT_KEY" ]; then
        "${COMPOSE[@]}" exec -T "$service" tar -C "$dir" ${exclude[@]+"${exclude[@]}"} -czf - . \
            | gpg --batch --yes --symmetric --cipher-algo AES256 \
                --passphrase "$BACKUP_ENCRYPT_KEY" -o "$partial" || return 1
    else
        "${COMPOSE[@]}" exec -T "$service" tar -C "$dir" ${exclude[@]+"${exclude[@]}"} -czf - . > "$partial" || return 1
    fi
    mv "$partial" "$out" || return 1
    echo "[backup] Created $out ($(du -h "$out" | cut -f1))"
}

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
HTTP_CODE=$("${COMPOSE[@]}" exec -T meilisearch sh -c \
    'curl -s -o /dev/null -w "%{http_code}" -X POST -H "Authorization: Bearer $MEILI_MASTER_KEY" http://localhost:7700/snapshots') \
    || HTTP_CODE="unreachable"
if [ "$HTTP_CODE" = "202" ]; then
    echo "[backup] Meilisearch snapshot requested (written asynchronously to meilidata volume: /meili_data/snapshots)"
else
    echo "[backup] ERROR: Meilisearch snapshot request failed (HTTP $HTTP_CODE)" >&2
    FAILED+=("Meilisearch snapshot")
fi

# Archive the Node-RED data volume: the flows, their stored credentials and
# saved context. Nothing else holds a copy of the flows. The npm cache
# (/data/.npm) is left out: npm refills it. Restoring the
# archive needs the same NODE_RED_CREDENTIAL_SECRET that is in .env now.
if service_running node-red; then
    echo "[backup] Archiving the Node-RED data volume..."
    if ! archive_dir node-red /data nodered ./.npm; then
        echo "[backup] ERROR: Node-RED archive failed" >&2
        FAILED+=("Node-RED archive")
    fi
else
    echo "[backup] WARNING: node-red is not running; its flows are NOT in this backup." >&2
fi

# Archive the files that flows store (the Automation page's Files tab).
# The api container reads them at its automation_files_dir setting.
if service_running api; then
    AUTO_FILES_DIR=$("${COMPOSE[@]}" exec -T api sh -c 'echo "${AUTOMATION_FILES_DIR:-/app/automation_files}"' | tr -d '\r')
    if "${COMPOSE[@]}" exec -T api test -d "$AUTO_FILES_DIR"; then
        echo "[backup] Archiving automation files ($AUTO_FILES_DIR)..."
        if ! archive_dir api "$AUTO_FILES_DIR" automation_files; then
            echo "[backup] ERROR: automation files archive failed" >&2
            FAILED+=("automation files archive")
        fi
    else
        echo "[backup] No automation files directory yet ($AUTO_FILES_DIR); nothing to archive."
    fi
else
    echo "[backup] WARNING: api is not running; automation files are NOT in this backup." >&2
fi

# Prune old backups: the dumps and both kinds of archive, encrypted or not.
if [ "$RETENTION_DAYS" -gt 0 ]; then
    DELETED=$(find "$BACKUP_DIR" \( -name "intelfeed_*.sql.gz" -o -name "intelfeed_*.sql.gz.gpg" \
        -o -name "nodered_*.tar.gz" -o -name "nodered_*.tar.gz.gpg" \
        -o -name "automation_files_*.tar.gz" -o -name "automation_files_*.tar.gz.gpg" \) \
        -mtime +"$RETENTION_DAYS" -delete -print | wc -l | tr -d ' ')
    if [ "$DELETED" -gt 0 ]; then
        echo "[backup] Pruned $DELETED backup file(s) older than $RETENTION_DAYS days"
    fi
fi

if [ "${#FAILED[@]}" -gt 0 ]; then
    echo "[backup] Done WITH ERRORS: the database backup succeeded, but these FAILED (see above): $(IFS=,; echo "${FAILED[*]}")." >&2
    exit 1
fi

echo "[backup] Done."
