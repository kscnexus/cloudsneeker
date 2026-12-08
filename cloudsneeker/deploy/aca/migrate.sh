#!/usr/bin/env bash
# Hand the VM's app over to the Container Apps platform built by provision.sh.
#
#   bash aca/migrate.sh sync      # copy scan outputs to Azure Files; site stays up
#   bash aca/migrate.sh cutover   # stop the VM app, final copy, open the databases
#
# Runs on the VM from cloudsneeker/deploy, signed in with `az login --identity`.
# The databases do not move: `cutover` stops the API, workers and MCP on the
# VM, republishes PostgreSQL, Valkey and Neo4j on the VM's private address for
# the apps, and points Caddy at the container apps (aca/Caddyfile), so the old
# API host keeps working. Nothing is deleted, so rolling back is
# `docker compose -f docker-compose.yml -f vm/compose.yml up -d`.
set -euo pipefail
export MSYS2_ARG_CONV_EXCL="/subscriptions"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY="$(cd "$HERE/.." && pwd)"
CONTEXT="$HERE/context.json"
MOUNT=/mnt/cloudsneeker-output
OUTPUT_VOLUME="${OUTPUT_VOLUME:-deploy_output}"
STEP="${1:?usage: migrate.sh sync|cutover}"

ctx() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$CONTEXT" "$1"; }
dc() { (cd "$DEPLOY" && docker compose -f docker-compose.yml -f vm/compose.yml "$@"); }
log() { printf '\n==> %s\n' "$*"; }

RG="$(ctx resource_group)"
STORAGE="$(ctx storage_account)"
DATA_HOST="$(ctx data_host)"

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

case "$STEP" in
  sync)
    sync_outputs
    ;;
  cutover)
    sync_outputs
    log "Stopping the VM app (the databases keep running)"
    dc stop cloudsneeker-api cloudsneeker-worker cloudsneeker-worker-light \
      cloudsneeker-worker-beat cloudsneeker-mcp
    sync_outputs
    log "Publishing the databases on $DATA_HOST; Caddy forwards to Container Apps"
    (cd "$DEPLOY" && DATA_HOST="$DATA_HOST" ACA_API_HOST="$(ctx api_host)" \
      ACA_MCP_HOST="$(ctx mcp_host)" docker compose -f docker-compose.yml \
      -f vm/compose.yml -f aca/vm-data.yml up -d --no-deps postgres valkey neo4j caddy)
    log "Next: TAG=<tag> bash aca/apps.sh"
    ;;
  *)
    echo "usage: migrate.sh sync|cutover" >&2
    exit 2
    ;;
esac
