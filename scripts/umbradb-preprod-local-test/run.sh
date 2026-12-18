#!/usr/bin/env bash
# Runs projects/umbradb-preprod's compose stack locally, on scratch state, before packaging (docs/umbradb-preprod.md).
# Lives outside the project on purpose: files inside it change the measured application root.
#
#   scripts/umbradb-preprod-local-test/run.sh up       build the image, start the stack on a new scratch directory
#   scripts/umbradb-preprod-local-test/run.sh check    the API, docs and admin endpoints through Caddy, and the stored height
#   scripts/umbradb-preprod-local-test/run.sh restore  the snapshot restore's outcome (its done file) and its log
#   scripts/umbradb-preprod-local-test/run.sh logs     follow the logs
#   scripts/umbradb-preprod-local-test/run.sh down     stop the stack and delete its scratch directory and volumes
#
# `up` builds the image from an umbradb checkout (UMBRADB_REPO, default ../umbradb next to veritee-vm) as UMBRADB_IMAGE
# (default umbradb-veritee:local). With UMBRADB_BUILD=0 it uses UMBRADB_IMAGE as it is: a pulled published image, say.
# The node's URL, the startup secret node-url on the VM, is read from NODE_URL_FILE (default
# ~/.config/veritee/umbradb-preprod-node-url) and mounted at /run/secrets/node-url, as the guest does.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
VERITEE=$(cd "$HERE/../.." && pwd)
PROJECT=$VERITEE/projects/umbradb-preprod
STATE=$HERE/.state   # git-ignored: the scratch directory's path
UMBRADB_REPO=${UMBRADB_REPO:-$VERITEE/../umbradb}
export EGRESS_PROXY_SCRIPT=$VERITEE/scripts/umbradb-preview-local-test/egress-proxy.py   # shared with the preview test

export UMBRADB_IMAGE=${UMBRADB_IMAGE:-umbradb-veritee:local}
# Caddy's pin in veritee-vm's Earthfile (+dapp-appdisk); a stock Python stands in for guest-attestation's.
export CADDY_IMAGE=caddy@sha256:25cdc846626b62d05f6b633b9b40c2c9f6ef89b515dc76133cefd920f7dbe562
export PYTHON_IMAGE=python:3.12-slim-bookworm
NODE_URL_FILE=${NODE_URL_FILE:-$HOME/.config/veritee/umbradb-preprod-node-url}
HTTPS_PORT=${UMBRADB_TEST_HTTPS_PORT:-18444}

compose() {
  docker compose -p umbradb-veritee-preprod-test --project-directory "$PROJECT/run.d" \
    -f "$PROJECT/run.d/docker-compose.yml" -f "$HERE/compose.override.yml" "$@"
}

api_host() { awk '/^[^[:space:]#].* \{$/ && $1 != "{" { print $1 }' "$PROJECT/run.d/Caddyfile.template" | sed -n "${1}p"; }

scratch() {
  [[ -f $STATE ]] || { echo "not running: $0 up" >&2; exit 1; }
  export UMBRADB_SCRATCH; UMBRADB_SCRATCH=$(cat "$STATE")
}

case ${1:-} in
  up)
    [[ ! -f $STATE ]] || { echo "already up (scratch $(cat "$STATE")): $0 down first" >&2; exit 1; }
    [[ -s $NODE_URL_FILE ]] || { echo "no node URL in $NODE_URL_FILE" >&2; exit 1; }
    if [[ ${UMBRADB_BUILD:-1} != 0 ]]; then
      docker build -f "$UMBRADB_REPO/deploy/veritee/Dockerfile" -t "$UMBRADB_IMAGE" "$UMBRADB_REPO"
    fi
    # /var/tmp, not /tmp: the restore needs tens of GB, and /tmp is often in memory.
    export UMBRADB_SCRATCH; UMBRADB_SCRATCH=$(mktemp -d "${TMPDIR:-/var/tmp}/umbradb-veritee-preprod-test.XXXXXX")
    echo "$UMBRADB_SCRATCH" > "$STATE"
    # As the guest's launcher: a read-only copy that the app's uid can read (the scratch directory itself is 0700).
    mkdir "$UMBRADB_SCRATCH/secrets"
    install -m 0444 "$NODE_URL_FILE" "$UMBRADB_SCRATCH/secrets/node-url"
    # What the guest's run hook does in internal TLS mode.
    sed -e 's|{{ATTESTATION_TLS}}|tls internal|g' -e 's|{{APP_TLS}}|tls internal|g' \
      "$PROJECT/run.d/Caddyfile.template" > "$UMBRADB_SCRATCH/Caddyfile.generated"
    compose up -d
    compose ps
    ;;
  check)
    scratch
    host=$(api_host 2)
    get() { local path=$1; shift; curl -fsS -k --resolve "$host:$HTTPS_PORT:127.0.0.1" "$@" "https://$host:$HTTPS_PORT$path"; }
    echo "== /admin/health/live";  get /admin/health/live; echo
    # Whole responses first: `curl | head` fails under pipefail once head stops reading.
    body=$(get /admin/status)
    echo "== /admin/status";       echo "${body:0:1500}"
    echo "== /admin/config (expect 404)"
    curl -s -o /dev/null -w '%{http_code}\n' -k --resolve "$host:$HTTPS_PORT:127.0.0.1" "https://$host:$HTTPS_PORT/admin/config"
    body=$(get /openapi.json)
    echo "== /openapi.json";       echo "${body:0:200}"
    echo "== /docs";               get /docs -o /dev/null -w '%{http_code}\n'
    echo "== attested-proxy hop (loopback :${UMBRADB_TEST_PROXY_PORT:-18081} -> Caddy -> app)"
    curl -fsS -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:${UMBRADB_TEST_PROXY_PORT:-18081}/openapi.json"
    ;;
  restore)
    scratch
    echo "== restore log"; compose logs --no-log-prefix app | { grep -E '^(restore-snapshot|umbradb restore)' || true; } | tail -40
    # Both directories are 0700 and owned by the containers' users (uid 70 and 10001): read them from a container.
    docker run --rm --user 0 -v "$UMBRADB_SCRATCH/persist:/persist:ro" --entrypoint sh "$UMBRADB_IMAGE" -c '
      echo "== done file"; cat /persist/snapshot/done 2>/dev/null && echo || echo "(not yet)"
      echo "== disk"; du -sh /persist/postgres /persist/snapshot'
    ;;
  logs) scratch; compose logs -f --tail=100 ;;
  down)
    scratch
    compose down --volumes --remove-orphans
    # PostgreSQL's files belong to uid 999: delete them from a container.
    docker run --rm --user 0 -v "$UMBRADB_SCRATCH:/scratch" --entrypoint rm "$UMBRADB_IMAGE" -rf /scratch/persist
    rm -rf "$UMBRADB_SCRATCH" "$STATE"
    ;;
  *) sed -n '2,14p' "$0" >&2; exit 2 ;;
esac
