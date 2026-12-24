# Local Runtime Profiles

Use Docker Compose 2.24.4 or newer and matching local images built from the reviewed revision. The primary production definition stays in `cloudsneeker/deploy/docker-compose.yml`. Existing deployments keep the full profile. The VM adds `vm/compose.yml` and serves its web application separately.

## Select a Profile

| Profile | Services | Intended use |
|---|---|---|
| Lightweight | UI, API, PostgreSQL, Valkey, one worker with concurrency one, Beat and volume initialization | Isolated, synthetic non-graph development. Add `--profile mcp` for MCP. |
| Full QA | Base stack with Neo4j, split workers and MCP | Graph workflows, representative integration tests and lifecycle operations |
| Production | Existing base and deployment overlay, independent web deployment where configured | Keep graph enabled and preserve volumes, backups and service limits |

Use separate private directories for light and full QA. Each directory needs its own provisioned `.env`, disposable fixtures and unused host ports. Relative bind mounts resolve under the project directory. A different Compose project name alone does not isolate bind mounts. Never reuse the production project directory. Keep database ports at their service defaults for the light network. Ensure local UI and API origins match the ports in the private environment.

From the repository root, substitute the path to the isolated private directory. Check the active service names before starting a local environment. These examples do not start containers.

```sh
docker compose --project-directory "$LIGHT" --env-file "$LIGHT/.env" -p cs-light \
  -f cloudsneeker/deploy/docker-compose.yml \
  -f cloudsneeker/deploy/compose.light.yml config --services

docker compose --project-directory "$FULL" --env-file "$FULL/.env" -p cs-full \
  -f cloudsneeker/deploy/docker-compose.yml config --services
```

To run a prepared isolated stack, replace `config --services` with `up -d --wait`. Use `stop` to pause that project. Return to the separate full QA project for graph testing. Never remove volumes as a profile switch. The light overlay removes the API dependency on graph storage and the UI dependency on MCP. Enabling the storage-only profile does not activate graph processing. Host access in light mode is limited to loopback UI, API and optional MCP ports.

## Availability Rules

The existing `CLOUDSNEEKER_ATTACK_PATHS_ENABLED` flag defaults to true. Explicit false, 0, no or off values opt out. The light overlay sets false on the API, UI, worker and Beat. For a separately hosted frontend the same value must reach the UI server at runtime. Restart those processes together after configuration changes. A flag alone does not change Compose dependency edges.

The provider gate stops graph ingestion. The deployment Beat scheduler filters the two graph maintenance entries in memory without changing database schedules. The light worker keeps ordinary queues and omits the graph queue. Delayed graph tasks have an additional entry guard. The full stack retains the existing graph queue and scheduler entries. The API checks ordinary authorization before explaining an unavailable graph route. Sidebar filtering also respects the existing plan.

Readiness checks PostgreSQL and Valkey in either profile. Disabled graph storage has `graphdb.enabled=false` and no graph timing. In a full deployment a graph outage still fails readiness. Liveness only reports process health.

Disabled deployments refuse provider and tenant deletion with HTTP 409 after normal authorization and before mutations. Queued jobs fail before cleanup begins and do not retry this configuration error automatically. Restore the original graph storage and full profile, verify readiness and reconcile any earlier pending operations before retrying. Keep these lifecycle operations on the full stack. Do not turn off graph for an existing dataset or during active ingestion. This development overlay does not implement historical data cleanup or a production transition.

## Resource and Reliability Evidence

The initial Docker engine check failed. A later local engine check succeeded and a disposable PostgreSQL 16 restore reproduced 318 synthetic rows. No application images were running for a comparable two-profile measurement. The table reports configured limits. CPU, resident memory, disk and latency savings remain unverified.

| Component | Configuration and role | Failure and monitoring considerations |
|---|---|---|
| Next.js and API | Light mode uses one API worker. The VM configuration defaults to six. UI and API expose separate process health checks. | Verify readiness and signed-in functional flows separately. |
| PostgreSQL | Persistent service data, Django results and database Beat schedules. The VM sets 2 GB shared buffers. | Keep verified backups. Track connection pressure, disk growth and transaction latency. |
| Valkey | Celery broker defaults to DB 0. The shared lockout cache defaults to DB 3. Default Django cache remains process-local. The shared client uses 0.5-second connection and socket timeouts. | The logical databases share capacity. Keep the persistent data mount, existing recovery settings and retry-on-startup. Monitor memory, evictions, queue age and persistence. Confirm durability with isolated restart tests before changing any persistence or eviction setting. |
| Worker and Beat | Full VM worker limits are 10 GB heavy and 2 GB light. The light profile serves eight non-graph queues with one worker. | A long scan can delay notifications. Monitor task wait time and worker availability. No concurrency recommendation for production follows from synthetic configuration. |
| Neo4j / DozerDB | Full defaults set a 1 GB heap and 1 GB page cache. Ingestion uses temporary graph databases even with an alternate sink. | Preserving graph volumes and maintenance jobs is essential. Configured sizes are not measured savings. |
| MCP, Caddy and separate UI hosting | MCP is optional in light development. The VM overlay retains reverse proxy routing. | Confirm endpoint health, routing, certificate renewal and configured frontend origin independently. |

The profile checks use synthetic settings and Docker Compose configuration rendering only. Run `python -m pytest --noconftest -o addopts= tests/cloudsneeker/runtime_profiles_test.py tests/cloudsneeker/compose_test.py` with PyYAML and Compose installed. Run the API deployment-switch suite and UI navigation suite in their normal dependency environments. For both live isolated profiles, record Docker stats and volume sizes at idle and during equivalent synthetic activity, then confirm normal scans, compliance, Application Security, governance, supported reports, Beat dispatch and Valkey restart behavior. Verify a graph outage fails only the enabled readiness check. Compare observations before tuning production.
