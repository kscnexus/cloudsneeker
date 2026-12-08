# Cloudsneeker on Azure Container Apps

The backend runs as container apps on the Consumption plan, and each scan runs
in its own job container that exists only while the scan runs. The web app
stays on Vercel. This replaces the single VM (`../vm`), which stays
deallocated as the rollback host for two weeks after the switch.

It runs in Central India. Free Trial subscriptions cannot create PostgreSQL
Flexible Server in South India (`az postgres flexible-server list-skus`
reports the restriction), and the database must sit in the same region as
the apps. A VNet peered with the VM's network carries the data copy.

| Piece | Where | Size | Always on |
| --- | --- | --- | --- |
| API (`cloudsneeker-api`) | container app, public HTTPS | 1 vCPU, 2 GiB, 1 to 3 replicas | yes |
| Light worker + beat (`cloudsneeker-worker-light`) | container app | 0.75 vCPU, 1.5 GiB, exactly 1 | yes |
| Scans (`cloudsneeker-scan-job`) | event job, one per queued message | 4 vCPU, 8 GiB, up to 5 at once | no |
| MCP server (`cloudsneeker-mcp`) | container app, public HTTPS | 0.5 vCPU, 1 GiB, 0 to 2 | no |
| Valkey (`cloudsneeker-valkey`) | container app, internal TCP | 0.25 vCPU, 0.5 GiB | yes |
| Neo4j (`cloudsneeker-neo4j`) | container app, internal TCP | 1 vCPU, 2 GiB | yes |
| PostgreSQL 16 Flexible Server | private subnet | Burstable B2s, 32 GB, 7-day backups | yes |
| Scan outputs, CVE database | Azure Files `output`, `vulndb` (VNet only) | 200 GB and 20 GB quota | — |
| Images | Azure Container Registry Basic | — | — |
| Logs | Log Analytics, 0.5 GB/day cap, 30 days | — | — |

The environment uses only the Consumption workload profile, so no plan
management fee applies (that fee covers Dedicated profiles, private endpoints
and planned maintenance). Estimated cost at December 2026 usage (about 40
scan-hours a month): $160 to $270 a month, most of it PostgreSQL and the
always-on API. The scan job's queue rules watch each heavy queue's default
(priority 6) and priority 0 Redis lists, because Celery uses kombu priority
lists.

Known limits:
- A scan gets at most 8 GiB, the Consumption maximum. A larger scan is killed
  and marked failed by the orphan-scan sweep.
- Neo4j keeps graphs on its container disk, so Attack Paths empties after a
  restart until the next AWS scan.
- Valkey keeps the queue in memory, so a restart drops queued tasks. Beat
  re-sends scheduled ones, and the stale-run sweep fails the rest after a day.
- The API has a new host name, so Google/GitHub OAuth apps and any tenant's
  SAML settings need the new callback URL.

## One-time access (Azure Cloud Shell, as the subscription owner)

The scripts run on the current VM with its managed identity, so the
production `.env` and the images never leave it.

```bash
az provider register -n Microsoft.App --wait
az provider register -n Microsoft.OperationalInsights --wait
az provider register -n Microsoft.ContainerRegistry --wait
az provider register -n Microsoft.DBforPostgreSQL --wait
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
TAG=$tag bash aca/provision.sh        # network, registry, storage, PostgreSQL, environment
bash aca/migrate.sh sync              # copy scan outputs while the site is up (about 84 GB)
```

## Switch over (30 to 60 minutes of downtime)

```bash
bash aca/migrate.sh cutover           # stops the VM app, final copy, database copy, row counts
ci=$(az ad sp show --id <AZURE_CLIENT_ID repository variable> --query id -o tsv)
TAG=$tag CI_PRINCIPAL_ID=$ci bash aca/apps.sh
host=$(python3 -c 'import json;print(json.load(open("aca/context.json"))["api_host"])')
curl -s -o /dev/null -w '%{http_code}\n' "https://$host/health/live"
```

Then:
1. Run `cloudsneeker/qa/live_probe.py` against `https://$host` and walk the
   signed-in flows on the deployed web app.
2. In the Vercel project set `API_BASE_URL` and `UI_API_BASE_URL` to
   `https://$host/api/v1`, `UI_API_DOCS_URL` to the docs path on `$host`, and
   `PROWLER_MCP_SERVER_URL` to the MCP host from `aca/context.json`. Redeploy.
3. Repository variables: `CLOUDSNEEKER_DEPLOY_TARGET=aca`,
   `CLOUDSNEEKER_ACR_NAME=<acr_name from context.json>`,
   `CLOUDSNEEKER_API_HOST=$host`. Pushes to `main` now build, scan, push and
   roll out to Container Apps; the VM deploy and the VM schedule skip.
4. Deallocate the VM: `az vm deallocate -g cloudsneeker-in-rg -n cloudsneeker`.

## Settings changes later

The `.env` on the VM disk was the source for the app secrets. After the VM is
gone, change a value with
`az containerapp secret set` or `az containerapp update --set-env-vars`, on
every app that uses it, or start the VM and re-run `apps.sh`.

## Roll back

Start the VM, run `docker compose -f docker-compose.yml -f vm/compose.yml start`
in `cloudsneeker/deploy`, point the Vercel variables and
`CLOUDSNEEKER_API_HOST` back at the VM host, and delete
`CLOUDSNEEKER_DEPLOY_TARGET`. Data written on Container Apps after the switch
stays in the Flexible Server; copy it back with `pg_dump` before rolling back
if it matters.
