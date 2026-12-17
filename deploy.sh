#!/usr/bin/env bash
# Deploy this container to a host reachable through SSH.
#
#   ./deploy.sh <ssh-alias> [--root-alias <alias>] [--public-url <url>]
#
# <ssh-alias> is an SSH config host for a normal login; --root-alias names a
# root-capable entry (defaults to <ssh-alias>). The remote project directory is
# $HOME/proxy-gateway. --public-url (or PROXGATE_PUBLIC_URL in the environment)
# seeds PROXGATE_PUBLIC_URL in the remote .env on first run only; an existing
# value is never overwritten. No hosts, domains or credentials live in this
# script.
set -euo pipefail

ALIAS="${1:?usage: ./deploy.sh <ssh-alias> [--root-alias A] [--public-url URL]}"
shift
ROOT_ALIAS=""
PUBLIC_URL_IN="${PROXGATE_PUBLIC_URL:-}"

while [ $# -gt 0 ]; do
    case "$1" in
        --root-alias) ROOT_ALIAS="$2"; shift 2 ;;
        --public-url) PUBLIC_URL_IN="$2"; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done
ROOT_ALIAS="${ROOT_ALIAS:-$ALIAS}"

case "$PUBLIC_URL_IN" in
    ""|http://*|https://*) ;;
    *) echo "--public-url must start with http:// or https://" >&2; exit 2 ;;
esac

HERE="$(cd "$(dirname "$0")" && pwd)"
REMOTE_DIR="/home/$(ssh "$ALIAS" 'id -un')/proxy-gateway"
PROJECT=proxy-gateway
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

echo "==> packaging"
tar -czf "$STAGE/c.tgz" -C "$HERE" \
    --exclude=.git --exclude=__pycache__ --exclude=.pytest_cache \
    --exclude=.env --exclude=.env.example \
    proxgate tests go assets Dockerfile docker-compose.yml pyproject.toml sources.yaml README.md

echo "==> uploading to $ALIAS:$REMOTE_DIR"
scp -q "$STAGE/c.tgz" "$ALIAS:/tmp/pg-context.tgz"
ssh "$ALIAS" "mkdir -p '$REMOTE_DIR' && tar -xzf /tmp/pg-context.tgz -C '$REMOTE_DIR'"

echo "==> ensuring panel credentials in $REMOTE_DIR/.env"
PUBLIC_ESC="$(printf '%s' "$PUBLIC_URL_IN" | sed "s/'/'\\\\''/g")"
ssh "$ROOT_ALIAS" "cd '$REMOTE_DIR' && PUBLIC_URL_IN='$PUBLIC_ESC' && \
    if [ ! -f .env ] || ! grep -q '^PROXGATE_PANEL_PASSWORD=.' .env; then \
        printf 'PROXGATE_PANEL_PASSWORD=%s\n' \"\$(openssl rand -hex 16)\" >> .env; \
    fi; \
    grep -q '^PROXGATE_PANEL_USER=' .env || printf 'PROXGATE_PANEL_USER=admin\n' >> .env; \
    grep -q '^PROXGATE_PANEL_HOST_PORT=' .env || printf 'PROXGATE_PANEL_HOST_PORT=8790\n' >> .env; \
    grep -q '^PROXGATE_PROBE_TOKEN=' .env || printf 'PROXGATE_PROBE_TOKEN=%s\n' \"\$(openssl rand -hex 16)\" >> .env; \
    if ! grep -q '^PROXGATE_PUBLIC_URL=' .env && [ -n \"\$PUBLIC_URL_IN\" ]; then \
        printf 'PROXGATE_PUBLIC_URL=%s\n' \"\$PUBLIC_URL_IN\" >> .env; \
    fi; \
    chmod 600 .env"

echo "==> building + recreating (root docker)"
ssh "$ROOT_ALIAS" "cd $REMOTE_DIR && docker compose -p $PROJECT build && \
    docker compose -p $PROJECT up -d --force-recreate"

for asset in ProxGateLocal.exe ProxGateLocal-Setup.exe ProxGateLocal-Portable.zip latest.json ProxGateAndroid.apk; do
    if [ -f "$HERE/dist/$asset" ]; then
        echo "==> uploading $asset into the state volume"
        scp -q "$HERE/dist/$asset" "$ROOT_ALIAS:/tmp/$asset"
        ssh "$ROOT_ALIAS" "docker exec -u 0 $PROJECT mkdir -p /var/lib/proxgate/bin && \
            docker cp /tmp/$asset $PROJECT:/var/lib/proxgate/bin/$asset && \
            docker exec -u 0 $PROJECT chmod 644 /var/lib/proxgate/bin/$asset && \
            rm -f /tmp/$asset"
    fi
done

echo "==> waiting for the first cycle (it tests ~400 configs)"
status="starting"
for _ in $(seq 1 60); do
    status=$(ssh "$ROOT_ALIAS" "docker inspect -f '{{.State.Health.Status}}' $PROJECT 2>/dev/null || echo starting")
    [ "$status" = "healthy" ] && break
    sleep 15
done
echo "   health: $status"

if [ "$status" != "healthy" ]; then
    echo "!! not healthy yet — recent log:" >&2
    ssh "$ROOT_ALIAS" "docker logs $PROJECT 2>&1 | tail -40" >&2
    exit 1
fi

echo "==> proving egress"
ssh "$ROOT_ALIAS" "docker run --rm --network ${PROJECT}-net curlimages/curl:latest \
    -s -m 30 -x http://${PROJECT}:8080 https://api.ipify.org || true"
echo
echo "==> management panel:"
PUBLIC_URL_SHOW="$(ssh "$ROOT_ALIAS" "grep '^PROXGATE_PUBLIC_URL=' '$REMOTE_DIR/.env' | head -1 | cut -d= -f2-" 2>/dev/null || true)"
if [ -n "$PUBLIC_URL_SHOW" ]; then
    echo "    public: ${PUBLIC_URL_SHOW%/}/"
    echo "    public local-tester page: ${PUBLIC_URL_SHOW%/}/local-client/"
fi
echo "    ssh tunnel (alternative): ssh -N -L 8790:127.0.0.1:8790 $ALIAS && http://127.0.0.1:8790/"
echo "    admin user/password + probe token are in $REMOTE_DIR/.env"
echo "done."
