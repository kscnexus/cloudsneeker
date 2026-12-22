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
# Creates in the VM's resource group and region (safe to re-run; existing
# resources are left as they are):
#   - subnet aca (/23) in the VM's VNet for the Container Apps environment;
#     PostgreSQL, Valkey and Neo4j stay on the VM (Free Trial subscriptions may
#     not create PostgreSQL Flexible Server), reached at its private address,
#     which is made static here
#   - Log Analytics workspace with a 0.5 GB/day cap and 30-day retention
#   - container registry (Basic) with the api/mcp images from this VM
#   - user-assigned identity the apps pull images with (AcrPull)
#   - storage account (VNet-only) with the `output` and `vulndb` file shares
#   - Container Apps environment (Consumption profile only, so no management
#     fee) with both shares
#   - aca/context.json for apps.sh and migrate.sh
#
# The apps themselves are created by apps.sh after migrate.sh cutover has
# stopped them on the VM.
set -euo pipefail
export MSYS2_ARG_CONV_EXCL="/subscriptions"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
: "${TAG:?set TAG to the image tag built on this VM (docker images cloudsneeker/api)}"
RG="${RG:-cloudsneeker-in-rg}"
LOCATION="${LOCATION:-southindia}"
VM="${VM:-cloudsneeker}"
VNET="${VNET:-cloudsneeker-vnet}"
VM_SUBNET="${VM_SUBNET:-app}"
ACA_PREFIX="${ACA_PREFIX:-10.20.2.0/23}"
OUTPUT_QUOTA_GB="${OUTPUT_QUOTA_GB:-200}"
TAGS=(app=cloudsneeker env=prod managed-by=aca-provision.sh)

log() { printf '\n==> %s\n' "$*"; }
exists() { "$@" >/dev/null 2>&1; }

az extension add -n containerapp --upgrade -y --only-show-errors
SUB_ID="$(az account show --query id -o tsv)"
SUFFIX="$(printf '%s' "$SUB_ID" | tr -d '-' | cut -c1-10)"
ACR="${ACR:-csacr$SUFFIX}"
# "si": the first account, csfiles$SUFFIX, sits in Central India from an earlier
# attempt and wrote at 2.6 MB/s from this region (90 MB/s in-region).
STORAGE="${STORAGE:-csfilessi$SUFFIX}"
LAW="${LAW:-cloudsneeker-logs}"
ENV_NAME="${ENV_NAME:-cloudsneeker-env}"
IDENTITY="${IDENTITY:-cloudsneeker-apps}"

log "Subnet aca in $VNET, next to the VM that keeps the databases"
exists az network vnet subnet show -g "$RG" --vnet-name "$VNET" -n aca ||
  az network vnet subnet create -g "$RG" --vnet-name "$VNET" -n aca \
    --address-prefixes "$ACA_PREFIX" --delegations Microsoft.App/environments \
    --service-endpoints Microsoft.Storage -o none
# The VM copies scan outputs into the share during migrate.sh.
az network vnet subnet update -g "$RG" --vnet-name "$VNET" -n "$VM_SUBNET" \
  --service-endpoints Microsoft.Storage -o none
# The apps reach the databases at the VM's private address; deallocating can
# hand a dynamic address to someone else, so pin it.
nic_id="$(az vm show -g "$RG" -n "$VM" --query 'networkProfile.networkInterfaces[0].id' -o tsv)"
DATA_HOST="$(az network nic show --ids "$nic_id" --query 'ipConfigurations[0].privateIPAddress' -o tsv)"
az network nic ip-config update -g "$RG" \
  --nic-name "$(az network nic show --ids "$nic_id" --query name -o tsv)" \
  -n "$(az network nic show --ids "$nic_id" --query 'ipConfigurations[0].name' -o tsv)" \
  --private-ip-address "$DATA_HOST" -o none
ACA_SUBNET_ID="$(az network vnet subnet show -g "$RG" --vnet-name "$VNET" -n aca --query id -o tsv)"
VM_SUBNET_ID="$(az network vnet subnet show -g "$RG" --vnet-name "$VNET" -n "$VM_SUBNET" --query id -o tsv)"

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
    "data_host": "$DATA_HOST",
    "api_host": "cloudsneeker-api.$ENV_DOMAIN",
    "mcp_host": "cloudsneeker-mcp.$ENV_DOMAIN",
}, open(sys.argv[1], "w"), indent=2)
PY

log "Done. Next: bash aca/migrate.sh sync, then cutover, then TAG=$TAG bash aca/apps.sh"
