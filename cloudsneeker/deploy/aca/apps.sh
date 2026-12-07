#!/usr/bin/env bash
# Create or update the Cloudsneeker container apps from .env and context.json.
#
#   TAG=<image tag> bash aca/apps.sh                 # every app and the scan job
#   TAG=<image tag> bash aca/apps.sh cloudsneeker-api  # only the named ones
#
# Runs on the VM next to the production .env (see provision.sh). The specs are
# written to a private temp directory and removed on exit, because they carry
# secret values. With CI_PRINCIPAL_ID set, the GitHub deploy identity gets
# AcrPush on the registry and Contributor on each app, so CI can roll out new
# images without the VM.
set -euo pipefail
export MSYS2_ARG_CONV_EXCL="/subscriptions"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY="$(cd "$HERE/.." && pwd)"
ENV_FILE="${ENV_FILE:-$DEPLOY/.env}"
: "${TAG:?set TAG to the image tag pushed to the registry}"
CONTEXT="$HERE/context.json"
[[ -f "$CONTEXT" ]] || { echo "Run aca/provision.sh first: $CONTEXT is missing" >&2; exit 1; }
RG="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["resource_group"])' "$CONTEXT")"

SPECS="$(mktemp -d)"
trap 'rm -rf "$SPECS"' EXIT
python3 "$HERE/aca_spec.py" --env "$ENV_FILE" --context "$CONTEXT" --tag "$TAG" --out "$SPECS" >/dev/null

# Dependencies first: the API and workers expect Valkey and Neo4j to answer.
ORDER=(cloudsneeker-valkey cloudsneeker-neo4j cloudsneeker-api cloudsneeker-worker-light
  cloudsneeker-mcp cloudsneeker-scan-job)
WANTED=("$@")
[[ ${#WANTED[@]} -gt 0 ]] || WANTED=("${ORDER[@]}")

for name in "${ORDER[@]}"; do
  [[ " ${WANTED[*]} " == *" $name "* ]] || continue
  kind=(containerapp)
  [[ "$name" == *-job ]] && kind=(containerapp job)
  if az "${kind[@]}" show -g "$RG" -n "$name" >/dev/null 2>&1; then
    echo "==> update $name"
    az "${kind[@]}" update -g "$RG" -n "$name" --yaml "$SPECS/$name.json" -o none
  else
    echo "==> create $name"
    az "${kind[@]}" create -g "$RG" -n "$name" --yaml "$SPECS/$name.json" -o none
  fi
done

if [[ -n "${CI_PRINCIPAL_ID:-}" ]]; then
  echo "==> deploy rights for the GitHub identity"
  acr_id="$(az acr show -n "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["acr_name"])' "$CONTEXT")" --query id -o tsv)"
  az role assignment create --assignee-object-id "$CI_PRINCIPAL_ID" \
    --assignee-principal-type ServicePrincipal --role AcrPush --scope "$acr_id" -o none
  for name in cloudsneeker-api cloudsneeker-worker-light cloudsneeker-mcp; do
    scope="$(az containerapp show -g "$RG" -n "$name" --query id -o tsv)"
    az role assignment create --assignee-object-id "$CI_PRINCIPAL_ID" \
      --assignee-principal-type ServicePrincipal --role Contributor --scope "$scope" -o none
  done
  scope="$(az containerapp job show -g "$RG" -n cloudsneeker-scan-job --query id -o tsv)"
  az role assignment create --assignee-object-id "$CI_PRINCIPAL_ID" \
    --assignee-principal-type ServicePrincipal --role Contributor --scope "$scope" -o none
fi
