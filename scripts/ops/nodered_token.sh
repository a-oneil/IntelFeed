#!/usr/bin/env bash
# Set up Node-RED's two secrets in .env, without printing either:
#
#   NODE_RED_INTELFEED_TOKEN    the service token Node-RED calls IntelFeed with
#   NODE_RED_CREDENTIAL_SECRET  the key Node-RED encrypts stored credentials with
#
# Usage: ./scripts/ops/nodered_token.sh [--if-missing | --secret-only]
#
#   (no option)    mint a new token and revoke the account's earlier ones
#   --if-missing   do nothing when .env already has a token (update.sh uses
#                  this, so a deploy sets the token once and never rotates it)
#   --secret-only  write the credential secret when .env has none, and stop;
#                  needs no running container. It writes only for the prod
#                  stack: set COMPOSE_FILE=docker-compose.prod.yml (update.sh
#                  does), or have the prod stack's api running
#
# Run from the host that runs the stack, with the api container up. The
# script reads which compose file started the running api container and
# uses the same one; set COMPOSE_FILE to choose.
#
# The token belongs to the "node-red" account, which this script creates as
# an admin, so flows can call admin routes and receive admin events.
#
# Without an option, every run mints a new token and revokes the account's
# earlier ones, so running it again rotates the token. Node-RED keeps using
# the old, now revoked, token until it is recreated: run the command printed
# at the end.
#
# The credential secret is written once, for the prod stack, when .env has
# none. It is never changed after that: Node-RED cannot read its stored
# credentials with a different secret. The dev stack has its own default
# and the script leaves it alone.
set -euo pipefail

MODE="rotate"
case "${1:-}" in
    "") ;;
    --if-missing) MODE="if-missing" ;;
    --secret-only) MODE="secret-only" ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
esac

cd "$(dirname "$0")/../.."
ENV_FILE=".env"
[ -f "$ENV_FILE" ] || { echo "No .env in $(pwd)." >&2; exit 1; }
[ -f /.dockerenv ] && { echo "Run on the host, not in a container." >&2; exit 1; }

# Replace KEY's line in .env, or add one. The new file is built beside .env
# and moved over it in one step, so an interrupted run leaves .env whole.
# The copy holds every secret in .env: it starts with .env's own mode, and
# the trap removes it however the script ends. A last line with no newline
# is finished first.
ENV_TMP=""
trap '[ -z "$ENV_TMP" ] || rm -f "$ENV_TMP"' EXIT
trap 'exit 130' INT TERM HUP

set_env() {
    local key="$1" value="$2"
    ENV_TMP=$(mktemp "${ENV_FILE}.XXXXXX")
    cp -p "$ENV_FILE" "$ENV_TMP"
    grep -v "^${key}=" "$ENV_FILE" > "$ENV_TMP" || true
    if [ -s "$ENV_TMP" ] && [ -n "$(tail -c 1 "$ENV_TMP")" ]; then
        echo >> "$ENV_TMP"
    fi
    printf '%s=%s\n' "$key" "$value" >> "$ENV_TMP"
    if [ -L "$ENV_FILE" ]; then
        # A symlinked .env keeps its link: write through it.
        cat "$ENV_TMP" > "$ENV_FILE"
        rm -f "$ENV_TMP"
    else
        mv -f "$ENV_TMP" "$ENV_FILE"
    fi
    ENV_TMP=""
}

has_value() {
    grep -q "^$1=." "$ENV_FILE"
}

write_credential_secret() {
    has_value NODE_RED_CREDENTIAL_SECRET && return 0
    set_env NODE_RED_CREDENTIAL_SECRET "$(openssl rand -hex 32)"
    echo "Wrote NODE_RED_CREDENTIAL_SECRET to .env (not shown). Keep it: backups of Node-RED need the same value."
}

if [ "$MODE" = "if-missing" ] && has_value NODE_RED_INTELFEED_TOKEN; then
    exit 0
fi

# The compose command for one file, with the untracked prod override that
# update.sh also applies.
compose_for() {
    COMPOSE=(docker compose -f "$1")
    if [ "$1" = "docker-compose.prod.yml" ] && [ -f docker-compose.prod.override.yml ]; then
        COMPOSE+=(-f docker-compose.prod.override.yml)
    fi
}

api_container() {
    "${COMPOSE[@]}" ps --status running -q api 2>/dev/null | head -n 1
}

if [ -n "${COMPOSE_FILE:-}" ]; then
    compose_for "$COMPOSE_FILE"
    # --secret-only runs before the stack starts, so it needs no api.
    if [ "$MODE" != "secret-only" ] && [ -z "$(api_container)" ]; then
        echo "The api container of $COMPOSE_FILE is not running." >&2
        exit 1
    fi
else
    # Both compose files share one project name, so either one finds the
    # running api container. Its label says which file started it.
    compose_for docker-compose.dev.yml
    API_ID=$(api_container)
    if [ -z "$API_ID" ]; then
        if [ "$MODE" = "secret-only" ]; then
            echo "No running api container, so the stack is unknown. Set COMPOSE_FILE=docker-compose.prod.yml to write the credential secret for the prod stack." >&2
        else
            echo "No running api container found. Start the stack first." >&2
        fi
        exit 1
    fi
    STARTED_FROM=$(docker inspect --format '{{ index .Config.Labels "com.docker.compose.project.config_files" }}' "$API_ID" 2>/dev/null || true)
    case "$STARTED_FROM" in
        *docker-compose.prod.yml*) COMPOSE_FILE="docker-compose.prod.yml" ;;
        *docker-compose.dev.yml*) COMPOSE_FILE="docker-compose.dev.yml" ;;
        *) echo "Cannot tell which compose file started the api container. Set COMPOSE_FILE." >&2; exit 1 ;;
    esac
    compose_for "$COMPOSE_FILE"
fi

if [ "$MODE" = "secret-only" ]; then
    if [ "$COMPOSE_FILE" = "docker-compose.prod.yml" ]; then
        write_credential_secret
    else
        echo "The dev stack has its own credential secret. Nothing written."
    fi
    exit 0
fi

TOKEN=$("${COMPOSE[@]}" exec -T api python - <<'PY'
import asyncio
import secrets
import sys
from datetime import UTC, datetime

from sqlalchemy import select, update

from app.core.security import hash_password
from app.database import async_session
from app.models.api_token import ApiToken
from app.models.user import User
from app.services.api_tokens import create_token


async def main() -> None:
    async with async_session() as db:
        user = (await db.execute(select(User).where(User.username == "node-red"))).scalar_one_or_none()
        if user is None:
            user = User(
                username="node-red",
                password_hash=hash_password(secrets.token_urlsafe(32)),
                role="admin",
            )
            db.add(user)
            await db.flush()
        elif user.role != "admin":
            # A person's account that happens to have the name. IntelFeed
            # gives it no Node-RED standing, so a token for it would not work.
            sys.exit('An account named "node-red" exists and is not an admin. Rename it under Settings > Users, then run this again.')
        # Revoke the account's earlier tokens. create_token commits, so the
        # revocation and the new token land together.
        await db.execute(
            update(ApiToken)
            .where(ApiToken.user_id == user.id, ApiToken.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC))
        )
        _, token = await create_token(
            db,
            user_id=user.id,
            name="node-red service",
            scopes=["events:read", "api:read", "api:write", "ai:run", "tools:execute"],
            expires_at=None,
        )
        print(token)


asyncio.run(main())
PY
)
TOKEN=$(printf '%s' "$TOKEN" | tail -n 1 | tr -d '\r')
# Anything else on the last line (a warning the api printed, an error) must
# not be written to .env as the token.
case "$TOKEN" in
    ift_*) ;;
    *) echo "Minting failed: the api did not return a token. Nothing was written. Run the script again." >&2; exit 1 ;;
esac
if printf '%s' "$TOKEN" | grep -q '[^A-Za-z0-9_-]'; then
    echo "Minting failed: the api did not return a token. Nothing was written. Run the script again." >&2
    exit 1
fi

set_env NODE_RED_INTELFEED_TOKEN "$TOKEN"
echo "Wrote NODE_RED_INTELFEED_TOKEN to .env (not shown). Earlier node-red tokens are revoked."

if [ "$COMPOSE_FILE" = "docker-compose.prod.yml" ]; then
    write_credential_secret
fi

echo "Apply with: ${COMPOSE[*]} up -d node-red"
