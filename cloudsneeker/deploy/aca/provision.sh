#!/usr/bin/env bash
# Create the Azure Container Apps platform for the Cloudsneeker backend.
#
# Runs ON the current backend VM, from cloudsneeker/deploy, signed in with the
# VM's managed identity, so the production .env and the local images never
# leave the host:
#
#   az login --identity
#   TAG=<image tag already built on this VM> bash aca/provision.sh
#
# Creates in the VM's resource group (safe to re-run; existing resources are
# left as they are), in Central India by default because Free Trial
# subscriptions may not create PostgreSQL Flexible Server in South India:
#   - VNet with subnets aca (/23, Container Apps) and pg (/26, PostgreSQL),
#     peered with the VM's VNet so the VM can copy data in privately
#   - Log Analytics workspace with a 0.5 GB/day cap and 30-day retention
#   - container registry (Basic), and the api/mcp images from this VM plus the
#     pinned Valkey and Neo4j images
#   - user-assigned identity the apps pull images with (AcrPull)
#   - storage account (VNet-only) with the `output` and `vulndb` file shares
#   - PostgreSQL 16 Flexible Server, Burstable B2s, private access only
#   - Container Apps environment (Consumption profile only, so no management fee)
#     with both shares, and the Valkey and Neo4j apps
#   - aca/context.json for apps.sh and migrate.sh
#
# The API, workers, MCP and scan job are created by apps.sh after migrate.sh
# has copied the database, because the API runs migrations when it starts.
set -euo pipefail
export MSYS2_ARG_CONV_EXCL="/subscriptions"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY="$(cd "$HERE/.." && pwd)"
ENV_FILE="${ENV_FILE:-$DEPLOY/.env}"
: "${TAG:?set TAG to the image tag built on this VM (docker images cloudsneeker/api)}"
RG="${RG:-cloudsneeker-in-rg}"
LOCATION="${LOCATION:-centralindia}"
VNET="${VNET:-cloudsneeker-aca-vnet}"
VNET_PREFIX="${VNET_PREFIX:-10.30.0.0/16}"
ACA_PREFIX="${ACA_PREFIX:-10.30.0.0/23}"
PG_PREFIX="${PG_PREFIX:-10.30.2.0/26}"
VM_VNET="${VM_VNET:-cloudsneeker-vnet}"
VM_SUBNET="${VM_SUBNET:-app}"
PG_SKU="${PG_SKU:-Standard_B2s}"
PG_STORAGE_GB="${PG_STORAGE_GB:-32}"
OUTPUT_QUOTA_GB="${OUTPUT_QUOTA_GB:-200}"
TAGS=(app=cloudsneeker env=prod managed-by=aca-provision.sh)

log() { printf '\n==> %s\n' "$*"; }
exists() { "$@" >/dev/null 2>&1; }
envval() {
  grep -E "^$1=" "$ENV_FILE" | head -1 | cut -d= -f2- |
    sed -E "s/^\"(.*)\"\$/\\1/; s/^'(.*)'\$/\\1/"
}

az extension add -n containerapp --upgrade -y --only-show-errors
SUB_ID="$(az account show --query id -o tsv)"
SUFFIX="$(printf '%s' "$SUB_ID" | tr -d '-' | cut -c1-10)"
ACR="${ACR:-csacr$SUFFIX}"
STORAGE="${STORAGE:-csfiles$SUFFIX}"
PG="${PG:-cloudsneeker-pg-$SUFFIX}"
LAW="${LAW:-cloudsneeker-logs}"
ENV_NAME="${ENV_NAME:-cloudsneeker-env}"
IDENTITY="${IDENTITY:-cloudsneeker-apps}"
PG_ADMIN="$(envval POSTGRES_ADMIN_USER)"

log "VNet $VNET in $LOCATION, peered with $VM_VNET"
exists az network vnet show -g "$RG" -n "$VNET" ||
  az network vnet create -g "$RG" -n "$VNET" -l "$LOCATION" \
    --address-prefixes "$VNET_PREFIX" --tags "${TAGS[@]}" -o none
exists az network vnet peering show -g "$RG" --vnet-name "$VNET" -n to-vm ||
  az network vnet peering create -g "$RG" --vnet-name "$VNET" -n to-vm \
    --remote-vnet "$VM_VNET" --allow-vnet-access -o none
exists az network vnet peering show -g "$RG" --vnet-name "$VM_VNET" -n to-aca ||
  az network vnet peering create -g "$RG" --vnet-name "$VM_VNET" -n to-aca \
    --remote-vnet "$VNET" --allow-vnet-access -o none
exists az network vnet subnet show -g "$RG" --vnet-name "$VNET" -n aca ||
  az network vnet subnet create -g "$RG" --vnet-name "$VNET" -n aca \
    --address-prefixes "$ACA_PREFIX" --delegations Microsoft.App/environments \
    --service-endpoints Microsoft.Storage -o none
exists az network vnet subnet show -g "$RG" --vnet-name "$VNET" -n pg ||
  az network vnet subnet create -g "$RG" --vnet-name "$VNET" -n pg \
    --address-prefixes "$PG_PREFIX" \
    --delegations Microsoft.DBforPostgreSQL/flexibleServers -o none
# The VM copies scan outputs into the share during migrate.sh (South and
# Central India are paired regions, so its storage service endpoint applies).
az network vnet subnet update -g "$RG" --vnet-name "$VM_VNET" -n "$VM_SUBNET" \
  --service-endpoints Microsoft.Storage -o none
ACA_SUBNET_ID="$(az network vnet subnet show -g "$RG" --vnet-name "$VNET" -n aca --query id -o tsv)"
VM_SUBNET_ID="$(az network vnet subnet show -g "$RG" --vnet-name "$VM_VNET" -n "$VM_SUBNET" --query id -o tsv)"

log "Log Analytics $LAW (0.5 GB/day cap)"
exists az monitor log-analytics workspace show -g "$RG" -n "$LAW" ||
  az monitor log-analytics workspace create -g "$RG" -n "$LAW" -l "$LOCATION" \
    --retention-time 30 --quota 0.5 --tags "${TAGS[@]}" -o none
LAW_ID="$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query customerId -o tsv)"
LAW_KEY="$(az monitor log-analytics workspace get-shared-keys -g "$RG" -n "$LAW" --query primarySharedKey -o tsv)"

log "Container registry $ACR"
exists az acr show -n "$ACR" ||
  az acr create -g "$RG" -n "$ACR" -l "$LOCATION" --sku Basic --admin-enabled false \
    --tags "${TAGS[@]}" -o none
ACR_ID="$(az acr show -n "$ACR" --query id -o tsv)"
ACR_SERVER="$(az acr show -n "$ACR" --query loginServer -o tsv)"

log "Identity $IDENTITY (pulls images)"
exists az identity show -g "$RG" -n "$IDENTITY" ||
  az identity create -g "$RG" -n "$IDENTITY" -l "$LOCATION" --tags "${TAGS[@]}" -o none
IDENTITY_ID="$(az identity show -g "$RG" -n "$IDENTITY" --query id -o tsv)"
IDENTITY_PRINCIPAL="$(az identity show -g "$RG" -n "$IDENTITY" --query principalId -o tsv)"
az role assignment create --assignee-object-id "$IDENTITY_PRINCIPAL" \
  --assignee-principal-type ServicePrincipal --role AcrPull --scope "$ACR_ID" -o none

log "Images into $ACR_SERVER"
az acr login -n "$ACR"
for name in api mcp; do
  docker tag "cloudsneeker/$name:$TAG" "$ACR_SERVER/cloudsneeker/$name:$TAG"
  docker push "$ACR_SERVER/cloudsneeker/$name:$TAG"
done
# Import by the pinned digest; ACR rejects a source with both a tag and a digest.
pinned() { grep -oE "$1:[^@\"]+@sha256:[0-9a-f]+" "$DEPLOY/docker-compose.yml" | head -1 | sed -E 's/:[^@]+@/@/'; }
valkey_src="$(pinned valkey/valkey)"
neo4j_src="$(pinned graphstack/dozerdb)"
exists az acr repository show -n "$ACR" --image cloudsneeker/valkey:8-alpine ||
  az acr import -n "$ACR" --source "docker.io/$valkey_src" --image cloudsneeker/valkey:8-alpine -o none
exists az acr repository show -n "$ACR" --image cloudsneeker/neo4j:5.26.27.0 ||
  az acr import -n "$ACR" --source "docker.io/$neo4j_src" --image cloudsneeker/neo4j:5.26.27.0 -o none

log "Storage $STORAGE (VNet only) and file shares"
exists az storage account show -g "$RG" -n "$STORAGE" ||
  az storage account create -g "$RG" -n "$STORAGE" -l "$LOCATION" --sku Standard_LRS \
    --kind StorageV2 --access-tier Hot --min-tls-version TLS1_2 --https-only true \
    --allow-blob-public-access false --default-action Deny --bypass AzureServices \
    --tags "${TAGS[@]}" -o none
for subnet in "$ACA_SUBNET_ID" "$VM_SUBNET_ID"; do
  az storage account network-rule add -g "$RG" --account-name "$STORAGE" --subnet "$subnet" -o none
done
exists az storage share-rm show -g "$RG" --storage-account "$STORAGE" -n output ||
  az storage share-rm create -g "$RG" --storage-account "$STORAGE" -n output \
    --quota "$OUTPUT_QUOTA_GB" -o none
exists az storage share-rm show -g "$RG" --storage-account "$STORAGE" -n vulndb ||
  az storage share-rm create -g "$RG" --storage-account "$STORAGE" -n vulndb --quota 20 -o none
STORAGE_KEY="$(az storage account keys list -g "$RG" -n "$STORAGE" --query '[0].value' -o tsv)"

log "PostgreSQL $PG ($PG_SKU, private access)"
# The CLI only takes a zone that already exists (its error for a missing one
# blames the name). Both VNets resolve the server's private name through it.
zone="cloudsneeker.private.postgres.database.azure.com"
exists az network private-dns zone show -g "$RG" -n "$zone" ||
  az network private-dns zone create -g "$RG" -n "$zone" --tags "${TAGS[@]}" -o none
for link in "aca-vnet:$VNET" "vm-vnet:$VM_VNET"; do
  exists az network private-dns link vnet show -g "$RG" -z "$zone" -n "${link%%:*}" ||
    az network private-dns link vnet create -g "$RG" -z "$zone" -n "${link%%:*}" \
      -v "$(az network vnet show -g "$RG" -n "${link#*:}" --query id -o tsv)" -e false -o none
done
if ! exists az postgres flexible-server show -g "$RG" -n "$PG"; then
  az postgres flexible-server create -g "$RG" -n "$PG" -l "$LOCATION" \
    --tier Burstable --sku-name "$PG_SKU" --storage-size "$PG_STORAGE_GB" --version 16 \
    --admin-user "$PG_ADMIN" --admin-password "$(envval POSTGRES_ADMIN_PASSWORD)" \
    --vnet "$VNET" --subnet pg \
    --private-dns-zone "$(az network private-dns zone show -g "$RG" -n "$zone" --query id -o tsv)" \
    --backup-retention 7 --tags "${TAGS[@]}" --yes -o none
fi
az postgres flexible-server parameter set -g "$RG" -s "$PG" -n azure.extensions \
  --value HSTORE,PG_TRGM -o none
PG_HOST="$(az postgres flexible-server show -g "$RG" -n "$PG" --query fullyQualifiedDomainName -o tsv)"

log "Container Apps environment $ENV_NAME (Consumption profile only)"
exists az containerapp env show -g "$RG" -n "$ENV_NAME" ||
  az containerapp env create -g "$RG" -n "$ENV_NAME" -l "$LOCATION" \
    --enable-workload-profiles --infrastructure-subnet-resource-id "$ACA_SUBNET_ID" \
    --logs-workspace-id "$LAW_ID" --logs-workspace-key "$LAW_KEY" \
    --tags "${TAGS[@]}" -o none
for share in output vulndb; do
  az containerapp env storage set -g "$RG" -n "$ENV_NAME" --storage-name "$share" \
    --azure-file-account-name "$STORAGE" --azure-file-account-key "$STORAGE_KEY" \
    --azure-file-share-name "$share" --access-mode ReadWrite -o none
done
ENV_ID="$(az containerapp env show -g "$RG" -n "$ENV_NAME" --query id -o tsv)"
ENV_DOMAIN="$(az containerapp env show -g "$RG" -n "$ENV_NAME" --query properties.defaultDomain -o tsv)"

python3 - "$HERE/context.json" <<PY
import json, sys
json.dump({
    "location": "$LOCATION",
    "resource_group": "$RG",
    "environment_id": "$ENV_ID",
    "identity_id": "$IDENTITY_ID",
    "acr_server": "$ACR_SERVER",
    "acr_name": "$ACR",
    "storage_account": "$STORAGE",
    "postgres_server": "$PG",
    "postgres_host": "$PG_HOST",
    "api_host": "cloudsneeker-api.$ENV_DOMAIN",
    "mcp_host": "cloudsneeker-mcp.$ENV_DOMAIN",
}, open(sys.argv[1], "w"), indent=2)
PY

log "Valkey and Neo4j"
TAG="$TAG" bash "$HERE/apps.sh" cloudsneeker-valkey cloudsneeker-neo4j

log "Done. Next: bash aca/migrate.sh, then TAG=$TAG bash aca/apps.sh"
