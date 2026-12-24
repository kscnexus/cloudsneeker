# Component Dependencies

## Runtime Contracts

The UI submits requests to the Django API. API services enforce tenant scope and work with PostgreSQL. Celery workers consume queued jobs through Valkey and invoke the SDK, provider integrations and report generation. Attack Paths uses a graph service. The Model Context Protocol server calls API contracts separately. The [runtime map](../../knowledge-base/architecture.md) and [scan lifecycle](../../knowledge-base/scan-lifecycle.md) describe these flows.

| Change | Check downstream effects | Minimum verification |
| --- | --- | --- |
| Search or filter | URL normalization, API filters, group counts and destination list pagination | Compare known records, a no-match query, Back, Forward, reload and See all. Exercise the actual signed-in router. |
| Scan, finding or triage | Provider identity, tenant scopes, muted state, timestamps, retries and report snapshots | Compare persisted identifiers with lists, exports and historical views. Test empty, partial and failed reads. |
| Task routing or cache | `config/celery.py`, worker queues, scheduling and API status | Exercise enqueue, pickup, retry and completion on synthetic jobs. Process health alone cannot establish delivery. |
| Graph availability | Attack Paths ingestion, graph-dependent pages, health and startup | Exercise enabled and unavailable states. Verify unaffected database workflows separately before changing service defaults. |
| Integration payload | Amazon S3, AWS Security Hub, Jira and Slack consumers | Run each affected integration suite with isolated fixtures and compare serialized content. |
| Schema or permissions | API and worker versions, migrations, tenant-aware models and client adapters | Rehearse migration on a disposable database and test authorized and denied reads. |
| MCP tool | API action, input validation, output schema and client handling | Run `mcp_server/tests/` and the affected API suite. |

## Build Coupling

* The root, `api/` and `mcp_server/` Python projects have separate dependency manifests. The UI pins its dependency graph in `ui/pnpm-lock.yaml`. Preserve lockfiles when moving build contexts.
* The frontend deployment script runs from `ui/` and reaches back into the repository for product build tooling. Container builds also depend on product source preparation. Review both paths whenever branding, build assets or ignore rules change.
* The product and root Compose files support different deployment contexts. Check the active release configuration and service revisions independently before changing either definition.
* Keep generated documentation inputs and discovery conventions stable. Static import counts cannot establish whether provider checks, migrations, task registration, filesystem routes or framework modules are unused.

Follow [feature verification](../../knowledge-base/feature-verification.md) for component-specific test commands and [coding standards](../../knowledge-base/coding-standards.md) for ownership boundaries.
