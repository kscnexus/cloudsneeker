#!/usr/bin/env bash
# Move the VM's data into the Container Apps platform built by provision.sh.
#
#   bash aca/migrate.sh sync      # copy scan outputs to Azure Files; site stays up
#   bash aca/migrate.sh cutover   # stop the VM app, final copy, copy the database
#
# Runs on the VM from cloudsneeker/deploy, signed in with `az login --identity`.
# `cutover` stops the API, workers and MCP on the VM (PostgreSQL keeps running
# for the dump) and leaves them stopped: from then on Container Apps serves the
# data. Nothing on the VM is deleted, so `docker compose ... start` rolls back.
set -euo pipefail
export MSYS2_ARG_CONV_EXCL="/subscriptions"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY="$(cd "$HERE/.." && pwd)"
ENV_FILE="${ENV_FILE:-$DEPLOY/.env}"
CONTEXT="$HERE/context.json"
MOUNT=/mnt/cloudsneeker-output
OUTPUT_VOLUME="${OUTPUT_VOLUME:-deploy_output}"
STEP="${1:?usage: migrate.sh sync|cutover}"

ctx() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$CONTEXT" "$1"; }
envval() {
  grep -E "^$1=" "$ENV_FILE" | head -1 | cut -d= -f2- |
    sed -E "s/^\"(.*)\"\$/\\1/; s/^'(.*)'\$/\\1/"
}
dc() { (cd "$DEPLOY" && docker compose -f docker-compose.yml -f vm/compose.yml "$@"); }
log() { printf '\n==> %s\n' "$*"; }

RG="$(ctx resource_group)"
STORAGE="$(ctx storage_account)"
PG_HOST="$(ctx postgres_host)"
DB="$(envval POSTGRES_DB)"
ADMIN="$(envval POSTGRES_ADMIN_USER)"
APP_USER="$(envval POSTGRES_USER)"

mount_share() {
  mountpoint -q "$MOUNT" && return
  command -v mount.cifs >/dev/null || sudo apt-get install -y -qq cifs-utils
  local creds
  creds="$(mktemp)"
  chmod 600 "$creds"
  printf 'username=%s\npassword=%s\n' "$STORAGE" \
    "$(az storage account keys list -g "$RG" -n "$STORAGE" --query '[0].value' -o tsv)" >"$creds"
  sudo mkdir -p "$MOUNT"
  sudo mount -t cifs "//$STORAGE.file.core.windows.net/output" "$MOUNT" \
    -o "vers=3.1.1,credentials=$creds,uid=1000,gid=1000,dir_mode=0770,file_mode=0660,serverino,mfsymlinks,nobrl"
  rm -f "$creds"
}

sync_outputs() {
  mount_share
  local source
  source="$(docker volume inspect "$OUTPUT_VOLUME" --format '{{.Mountpoint}}')"
  log "Copying scan outputs ($(sudo du -sh "$source" | cut -f1)) to the output share"
  # Times only: the share has no Unix owners, and nothing is ever deleted here.
  sudo rsync -rt --info=stats1 "$source/" "$MOUNT/"
}

# Runs a client command inside the VM's postgres container against the new server.
remote() {
  local envfile
  envfile="$(mktemp)"
  chmod 600 "$envfile"
  printf 'PGHOST=%s\nPGUSER=%s\nPGPASSWORD=%s\nPGSSLMODE=require\n' \
    "$PG_HOST" "$ADMIN" "$(envval POSTGRES_ADMIN_PASSWORD)" >"$envfile"
  local status=0
  dc exec -T --env-file "$envfile" postgres "$@" || status=$?
  rm -f "$envfile"
  return $status
}

count() {  # count <psql-target-args...>
  "$@" -At -c "select (select count(*) from tenants), (select count(*) from scans),
    (select count(*) from providers), (select count(*) from cloudsneeker_trivy_runs)"
}

case "$STEP" in
  sync)
    sync_outputs
    ;;
  cutover)
    log "Checking the new server's admin bypasses row-level security"
    bypass="$(remote psql -d postgres -At -c "select rolbypassrls from pg_roles where rolname = current_user")"
    [[ "$bypass" == "t" ]] || { echo "Admin $ADMIN lacks BYPASSRLS on $PG_HOST; stopping." >&2; exit 1; }
    tables="$(remote psql -d postgres -At -c "select count(*) from pg_database where datname = '$DB'")"
    if [[ "$tables" != "0" ]]; then
      existing="$(remote psql -d "$DB" -At -c "select count(*) from pg_tables where schemaname = 'public'")"
      if [[ "$existing" != "0" && "${FORCE:-}" != "1" ]]; then
        echo "$DB on $PG_HOST already has $existing tables; set FORCE=1 to replace it." >&2
        exit 1
      fi
    fi

    sync_outputs

    log "Stopping the VM app (PostgreSQL keeps running for the dump)"
    dc stop cloudsneeker-api cloudsneeker-worker cloudsneeker-worker-light \
      cloudsneeker-worker-beat cloudsneeker-mcp
    sync_outputs

    log "Dumping $DB"
    # shellcheck disable=SC2016 # expands inside the postgres container
    dc exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc -f /tmp/aca-migrate.dump'

    log "Preparing $DB on $PG_HOST"
    remote psql -d postgres -v ON_ERROR_STOP=1 -v app="$APP_USER" -v pw="$(envval POSTGRES_PASSWORD)" \
      -v db="$DB" -v admin="$ADMIN" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'app', :'pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app') \gexec
SELECT format('ALTER ROLE %I PASSWORD %L', :'app', :'pw') \gexec
SELECT format('DROP DATABASE IF EXISTS %I', :'db') \gexec
SELECT format('CREATE DATABASE %I OWNER %I', :'db', :'admin') \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'db', :'app') \gexec
SQL

    log "Restoring (several minutes)"
    # Managed PostgreSQL refuses a few owner-only statements (extension
    # comments); the row counts below decide whether the copy is good.
    remote pg_restore -d "$DB" --no-owner --no-comments --role="$ADMIN" -j 4 /tmp/aca-migrate.dump ||
      log "pg_restore reported errors; checking the row counts"
    dc exec -T postgres rm -f /tmp/aca-migrate.dump

    log "Comparing row counts (tenants, scans, providers, trivy runs)"
    # shellcheck disable=SC2016 # expands inside the postgres container
    before="$(count dc exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' _)"
    after="$(count remote psql -d "$DB")"
    echo "VM:  $before"
    echo "New: $after"
    [[ "$before" == "$after" ]] || { echo "Counts differ; do not switch over." >&2; exit 1; }
    log "Database copied. Next: TAG=<tag> bash aca/apps.sh"
    ;;
  *)
    echo "usage: migrate.sh sync|cutover" >&2
    exit 2
    ;;
esac
