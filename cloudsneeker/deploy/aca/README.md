# Cloudsneeker on Azure Container Apps

The API, light worker and MCP server run as container apps on the Consumption
plan, and each scan runs in its own job container that exists only while the
scan runs. PostgreSQL, Valkey and Neo4j stay on the existing VM, which becomes
a small always-on data host. The web app stays on Vercel.

The databases stay on the VM because Free Trial subscriptions are refused
PostgreSQL Flexible Server: South India lists it as restricted, and Central
India answers `SkuNotAvailable` for B1ms and B2s in every zone although
`list-skus` offers them. Moving to a managed
server later means a `pg_dump`/`pg_restore` and a new `data_host` in
`aca/context.json`; nothing else changes.

The environment sits in South India in the VM's own VNet (subnet `aca`), so the
apps reach the databases at the VM's private address with no peering and no
cross-region latency.

| Piece | Where | Size | Always on |
| --- | --- | --- | --- |
| API (`cloudsneeker-api`) | container app, public HTTPS | 1 vCPU, 2 GiB, 1 to 3 replicas | yes |
| Light worker + beat (`cloudsneeker-worker-light`) | container app | 0.75 vCPU, 1.5 GiB, exactly 1 | yes |
| Scans (`cloudsneeker-scan-job`) | event job, one per queued message | 4 vCPU, 8 GiB, up to 5 at once | no |
| MCP server (`cloudsneeker-mcp`) | container app, public HTTPS | 0.5 vCPU, 1 GiB, 0 to 2 | no |
| PostgreSQL 16, Valkey, Neo4j | the VM (`aca/vm-data.yml`), private address only | resize to B2ms after the switch | yes |
| Scan outputs, CVE database | Azure Files `output`, `vulndb` (VNet only) | 200 GB and 20 GB quota | — |
| Images | Azure Container Registry Basic | — | — |
| Logs | Log Analytics, 0.5 GB/day cap, 30 days | — | — |

The environment uses only the Consumption workload profile, so no plan
management fee applies. The VM keeps its nightly PostgreSQL backup to blob
storage. The scan job's queue rules watch each heavy queue's default
(priority 6) and priority 0 Redis lists, because Celery uses kombu priority
lists.

Known limits:
- A scan gets at most 8 GiB, the Consumption maximum. A larger scan is killed
  and marked failed by the orphan-scan sweep.
- The VM must stay on: the nightly pause skips once
  `CLOUDSNEEKER_DEPLOY_TARGET=aca` is set.
- Valkey has no password; only the VNet can reach it (see `vm-data.yml`).
- Until Vercel uses the Container Apps host, API traffic passes through the
  VM's Caddy (`aca/Caddyfile`), which keeps the old host name, its
  certificate, and the OAuth and SAML callback URLs working.

## One-time access (Azure Cloud Shell, as the subscription owner)

The scripts run on the current VM with its managed identity, so the
production `.env` and the images never leave it.

```bash
az provider register -n Microsoft.App --wait
az provider register -n Microsoft.OperationalInsights --wait
az provider register -n Microsoft.ContainerRegistry --wait
vm_id=$(az vm show -g cloudsneeker-in-rg -n cloudsneeker --query identity.principalId -o tsv)
az role assignment create --assignee-object-id "$vm_id" --assignee-principal-type ServicePrincipal \
  --role Owner --scope "$(az group show -n cloudsneeker-in-rg --query id -o tsv)"
```

Owner (not Contributor) is needed because the scripts give the app identity
AcrPull and the GitHub identity its deploy rights. Remove the VM's assignment
after the switch. The resource group's `cloudsneeker-no-delete` lock blocks
deleting a role assignment, so lift it for that one command:

```bash
az lock delete -g cloudsneeker-in-rg -n cloudsneeker-no-delete
az role assignment delete --assignee "$vm_id" --role Owner \
  --scope "$(az group show -n cloudsneeker-in-rg --query id -o tsv)"
az lock create -g cloudsneeker-in-rg -n cloudsneeker-no-delete --lock-type CanNotDelete \
  --notes "Remove before deleting the deployment"
```

## Build it (on the VM, from `~/cloudsneeker/cloudsneeker/deploy`)

```bash
curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash   # once
az login --identity
tag=$(sudo docker images cloudsneeker/api --format '{{.Tag}}' | head -1)
TAG=$tag bash aca/provision.sh        # subnet, registry, storage, environment
bash aca/migrate.sh sync              # copy scan outputs while the site is up (about 90 GB, 20 minutes)
```

## Switch over (about 15 minutes of downtime)

```bash
bash aca/migrate.sh cutover           # stops the VM app, opens the databases to the VNet, Caddy forwards
ci=$(az ad sp show --id <AZURE_CLIENT_ID repository variable> --query id -o tsv)
TAG=$tag CI_PRINCIPAL_ID=$ci bash aca/apps.sh
host=$(python3 -c 'import json;print(json.load(open("aca/context.json"))["api_host"])')
curl -s -o /dev/null -w '%{http_code}\n' "https://$host/health/live"
```

Then:
1. Run `cloudsneeker/qa/live_probe.py` against `https://$host` and walk the
   signed-in flows on the deployed web app.
2. Repository variables: `CLOUDSNEEKER_DEPLOY_TARGET=aca` and
   `CLOUDSNEEKER_ACR_NAME=<acr_name from context.json>`. Pushes to `main` now
   build, scan, push and roll out to Container Apps; the VM deploy and the VM
   schedule skip.
3. Later, to drop the hop through the VM: register `https://$host/...`
   callbacks with Google, GitHub and SAML tenants; in Vercel set
   `API_BASE_URL` and `UI_API_BASE_URL` to `https://$host/api/v1`,
   `UI_API_DOCS_URL` to the docs path on `$host` and `PROWLER_MCP_SERVER_URL`
   to the MCP host; set `"public_host": "<$host>"` in `aca/context.json`,
   re-run `apps.sh`, set `CLOUDSNEEKER_API_HOST=$host`, and stop Caddy.
4. Shrink the VM to the data host size (a few minutes of downtime), from
   Cloud Shell: `az vm deallocate -g cloudsneeker-in-rg -n cloudsneeker`,
   `az vm resize -g cloudsneeker-in-rg -n cloudsneeker --size Standard_B2ms`,
   `az vm start -g cloudsneeker-in-rg -n cloudsneeker`. The data services
   restart on their own.

## Settings changes later

The `.env` on the VM is the source for the app secrets. Change a value there
and re-run `TAG=<current tag> bash aca/apps.sh`, or use
`az containerapp secret set` / `az containerapp update --set-env-vars` on every
app that uses it.

## Roll back

The data never moved. Scale the container apps to zero first (two beat
schedulers would double the periodic tasks), then run
`docker compose -f docker-compose.yml -f vm/compose.yml up -d` in
`cloudsneeker/deploy` on the VM (resize it back to D4as_v5 first if it was
shrunk), point the Vercel variables back at the VM host if they were switched,
and delete `CLOUDSNEEKER_DEPLOY_TARGET`. Reports written on Container Apps are
in the `output` share.
