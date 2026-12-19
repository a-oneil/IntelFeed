#!/usr/bin/env bash
# Fill a fresh IntelFeed .env with generated secrets, without printing them.
#
# Usage: fill-env.sh <repo-dir> dev|prod [site]
#   dev   local trial on docker-compose.dev.yml (Redis without a password)
#   prod  docker-compose.prod.yml (Redis with a password)
#   site  prod only. "intelfeed.example.com" for Caddy with a Let's Encrypt
#         certificate, or "http://intelfeed.example.com" behind a Cloudflare
#         Tunnel (the edge terminates TLS; Caddy serves plain HTTP).
#
# Creates .env from .env.example if it's missing. A secret is generated only
# when its value is empty or still a "changeme" placeholder, so re-running never
# replaces a real one. Keep ENCRYPTION_KEY: stored API keys can't be read without it.
# Prints only which keys it set or kept. Works with GNU and BSD tools.
set -euo pipefail

dir=${1:?usage: fill-env.sh <repo-dir> dev|prod [site]}
mode=${2:?usage: fill-env.sh <repo-dir> dev|prod [site]}
site=${3:-}
case "$mode" in dev|prod) ;; *) echo "mode must be dev or prod" >&2; exit 2 ;; esac
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }

cd "$dir"
[ -f .env.example ] || { echo "no .env.example in $dir; is this the repo root?" >&2; exit 1; }
if [ ! -f .env ]; then cp .env.example .env; echo "created .env from .env.example"; fi
chmod 600 .env

get() { sed -n "s/^$1=//p" .env | tail -n 1; }
put() {  # replace KEY=... in place (first match), or append it
	awk -v k="$1" -v v="$2" 'BEGIN{d=0} !d && index($0, k"=")==1 {print k"="v; d=1; next} {print} END{if(!d) print k"="v}' .env > .env.tmp
	cat .env.tmp > .env && rm -f .env.tmp   # cat keeps .env's mode (600)
}
fill() {  # set a secret only if it's still empty or a placeholder
	case "$(get "$1")" in
		""|changeme*) put "$1" "$2"; echo "set  $1" ;;
		*) echo "kept $1 (already set)" ;;
	esac
}

fill SECRET_KEY        "$(openssl rand -hex 32)"
fill ENCRYPTION_KEY    "$(openssl rand -base64 32 | tr '+/' '-_')"
fill POSTGRES_PASSWORD "$(openssl rand -hex 24)"
fill MEILI_MASTER_KEY  "$(openssl rand -hex 24)"
# For the automation profile (Node-RED); unused until it is enabled.
fill NODE_RED_CREDENTIAL_SECRET "$(openssl rand -hex 24)"

if [ "$mode" = prod ]; then
	fill REDIS_PASSWORD "$(openssl rand -hex 24)"
	put REDIS_URL "redis://:$(get REDIS_PASSWORD)@redis:6379/0"; echo "set  REDIS_URL (uses REDIS_PASSWORD)"
	if [ -n "$site" ]; then
		host=${site#http://}; host=${host#https://}; host=${host%%/*}
		put SITE_DOMAIN "$site";                 echo "set  SITE_DOMAIN=$site"
		put CORS_ORIGINS "[\"https://$host\"]";  echo "set  CORS_ORIGINS=[\"https://$host\"]"
		put PUBLIC_BASE_URL "https://$host";     echo "set  PUBLIC_BASE_URL=https://$host"
	else
		echo "note SITE_DOMAIN not set: pass the site as the third argument" >&2
	fi
fi
