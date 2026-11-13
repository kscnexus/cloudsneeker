#!/usr/bin/env bash
# Create the dedicated PostgreSQL VM for the Cloudsneeker app VM.
#
#   export AZURE_CONFIG_DIR="$HOME/.azure-cloudsneeker"   # or run in Cloud Shell
#   SUBSCRIPTION=<id> SSH_PUBLIC_KEY="$(cat ~/.ssh/cloudsneeker_azure.pub)" \
#     cloudsneeker/deploy/vm/azure/db-vm.sh
#
# The VM is in DB_LOCATION (centralindia) because the free account's 4-vCPU
# regional quota in southindia is used by the app VM, and the account may not
# create Azure Database for PostgreSQL in either region (SkuNotAvailable /
# "Subscriptions are restricted from provisioning in this region").
#
# It gets its own VNet there, peered both ways with the app VM's VNet, a
# subnet whose NSG allows only SSH and 5432 from the app subnet, and no public
# IP. Reach it with SSH through the app VM:
#   ssh -o ProxyCommand="ssh -i ~/.ssh/cloudsneeker_azure -W %h:%p azureuser@<api host>" \
#     -i ~/.ssh/cloudsneeker_azure azureuser@10.30.3.4
# Then set up PostgreSQL with ../db-host.sh.
set -euo pipefail

: "${SUBSCRIPTION:?set SUBSCRIPTION to the subscription id}"
: "${SSH_PUBLIC_KEY:?set SSH_PUBLIC_KEY to the admin public key}"
RG="${RG:-cloudsneeker-in-rg}"
APP_VNET="${APP_VNET:-cloudsneeker-vnet}"
APP_SUBNET="${APP_SUBNET:-10.20.1.0/24}"
DB_LOCATION="${DB_LOCATION:-centralindia}"
DB_VNET="${DB_VNET:-cloudsneeker-pg-vnet}"
DB_VM="${DB_VM:-cloudsneeker-db}"
DB_IP="${DB_IP:-10.30.3.4}"
SIZE="${SIZE:-Standard_B2as_v2}"

log() { printf '\n==> %s\n' "$*"; }
exists() { "$@" -o none 2>/dev/null; }

az account set --subscription "$SUBSCRIPTION"

log "VNet $DB_VNET in $DB_LOCATION, peered with $APP_VNET"
exists az network vnet show -g "$RG" -n "$DB_VNET" ||
  az network vnet create -g "$RG" -n "$DB_VNET" -l "$DB_LOCATION" \
    --address-prefixes 10.30.0.0/16 -o none
exists az network vnet peering show -g "$RG" --vnet-name "$APP_VNET" -n "to-$DB_VNET" ||
  az network vnet peering create -g "$RG" --vnet-name "$APP_VNET" -n "to-$DB_VNET" \
    --remote-vnet "$DB_VNET" --allow-vnet-access -o none
exists az network vnet peering show -g "$RG" --vnet-name "$DB_VNET" -n "to-$APP_VNET" ||
  az network vnet peering create -g "$RG" --vnet-name "$DB_VNET" -n "to-$APP_VNET" \
    --remote-vnet "$APP_VNET" --allow-vnet-access -o none

log "NSG and subnet db"
exists az network nsg show -g "$RG" -n "$DB_VM-nsg" || {
  az network nsg create -g "$RG" -n "$DB_VM-nsg" -l "$DB_LOCATION" -o none
  az network nsg rule create -g "$RG" --nsg-name "$DB_VM-nsg" -n app-vm-ssh-postgres \
    --priority 100 --source-address-prefixes "$APP_SUBNET" \
    --destination-port-ranges 22 5432 --protocol Tcp --access Allow -o none
  az network nsg rule create -g "$RG" --nsg-name "$DB_VM-nsg" -n deny-other-vnet \
    --priority 200 --source-address-prefixes VirtualNetwork --destination-address-prefixes '*' \
    --destination-port-ranges '*' --protocol '*' --access Deny -o none
}
exists az network vnet subnet show -g "$RG" --vnet-name "$DB_VNET" -n db ||
  az network vnet subnet create -g "$RG" --vnet-name "$DB_VNET" -n db \
    --address-prefixes 10.30.3.0/24 --nsg "$DB_VM-nsg" -o none

log "VM $DB_VM ($SIZE)"
exists az vm show -g "$RG" -n "$DB_VM" ||
  az vm create -g "$RG" -n "$DB_VM" -l "$DB_LOCATION" --image Ubuntu2404 --size "$SIZE" \
    --vnet-name "$DB_VNET" --subnet db --private-ip-address "$DB_IP" \
    --public-ip-address "" --nsg "" --admin-username azureuser \
    --ssh-key-values "$SSH_PUBLIC_KEY" --os-disk-size-gb 64 --storage-sku StandardSSD_LRS -o table
