#!/usr/bin/env bash
# Mint the Node-RED service account's personal access token and write it
# into .env as NODE_RED_INTELFEED_TOKEN, without printing the secret.
#
# Run from the repo root on the host that runs the stack, with the api
# container up. Idempotent: a re-run revokes nothing, it mints a fresh
# token and replaces the .env line (restart node-red to pick it up).
#
# The account is named "node-red" and is an admin, so flows can call admin
# routes and receive admin events. Tools a flow runs still act as the
# flow's owner (X-IntelFeed-Flow).
set -euo pipefail

cd "$(dirname "$0")/../.."
ENV_FILE=".env"
[ -f "$ENV_FILE" ] || { echo "No .env here; run from the repo root." >&2; exit 1; }

COMPOSE=(docker compose -f docker-compose.prod.yml)
[ -f /.dockerenv ] && { echo "Run on the host, not in a container." >&2; exit 1; }
if ! "${COMPOSE[@]}" ps --status running api >/dev/null 2>&1; then
    COMPOSE=(docker compose -f docker-compose.dev.yml)
fi

TOKEN=$("${COMPOSE[@]}" exec -T api python - <<'PY'
import asyncio
import secrets
import sys

from app.database import async_session
from app.models.user import User
from app.core.security import hash_password
from app.services.api_tokens import create_token
from sqlalchemy import select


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
            user.role = "admin"
        row, token = await create_token(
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
[ -n "$TOKEN" ] || { echo "Minting failed." >&2; exit 1; }

if grep -q '^NODE_RED_INTELFEED_TOKEN=' "$ENV_FILE"; then
    tmp=$(mktemp)
    grep -v '^NODE_RED_INTELFEED_TOKEN=' "$ENV_FILE" > "$tmp"
    mv "$tmp" "$ENV_FILE"
fi
printf 'NODE_RED_INTELFEED_TOKEN=%s\n' "$TOKEN" >> "$ENV_FILE"
echo "Wrote NODE_RED_INTELFEED_TOKEN to .env (token not shown). Restart node-red to apply."
