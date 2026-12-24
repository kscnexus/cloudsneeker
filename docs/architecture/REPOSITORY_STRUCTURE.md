# Repository Structure

Use this map to pick the implementation directory, reviewers and adjacent tests. It describes the Cloudsneeker monorepo at dev revision `9fa853050`. Owners below are review responsibilities. Consult the nearest `AGENTS.md` and repository review controls before making a change.

| Area | Implementation and boundaries | Review responsibility |
| --- | --- | --- |
| Product UI | `ui/app/(cloudsneeker)/` defines routes. Keep components, adapters and actions in `ui/cloudsneeker/`. Shared UI, auth and stores remain under `ui/`. | Frontend and affected feature owner |
| Backend | `api/src/backend/cloudsneeker_api/` owns product services, serializers, URLs and migrations. `api/src/backend/api/` owns common identity, tenant, scan and finding records. | API and data owners |
| Background work | `api/src/backend/config/celery.py`, `tasks/` under the backend and `cloudsneeker_api/tasks.py` coordinate execution. | API and worker owners |
| Assessment engine | `prowler/` supplies the SDK and provider implementations. `cloudsneeker/sdk.py` and product tools adapt it. Keep provider tests under `tests/`. | SDK and integration owners |
| Model Context Protocol | `mcp_server/prowler_mcp_server/` serves tools. Its own packaging, image and `mcp_server/tests/` travel together. | MCP and API owners |
| Integrations | Shared provider credentials and scan records stay in the backend. Product-specific connections and delivery contracts belong in product services. | Integration, backend and operations owners |
| Infrastructure | `cloudsneeker/deploy/` contains product packaging, provisioning and frontend build scripts. Root Compose files serve separate development and packaging uses. | Platform and release owners |
| Operations | `.github/workflows/`, `scripts/`, `cloudsneeker/tools/` and `cloudsneeker/qa/` cover automation, generation and checks. Keep operational evidence private. | Release and QA owners |
| Tests | Backend feature tests sit beside the relevant app. UI units sit beside source, browser coverage under `ui/tests/`. SDK and MCP use their own test roots. | Implementation owner and independent QA |
| Developer tools | `skills/` holds project skills. `claude_plugins/` contains plugin integrations. Use `tools/workstation/` for portable recovery tooling. | Developer experience and recovery owners |

## Documentation and Generated Material

Start with the [internal knowledge index](../../knowledge-base/README.md) for product behavior and the [upstream hook register](../../knowledge-base/upstream-hooks.md) before editing inherited files. The public product guides are in `cloudsneeker/docs/`. Keep the inherited documentation tree intact for synchronization. The engineering, architecture and recovery folders here cover repository operations.

`cloudsneeker/tools/gen_check_docs.py` generates check and compliance pages. Preserve unique handwritten changes before regenerating. Keep audit exports, local overrides, restore rehearsals, browser storage and operational logs outside the publishable tree.

See [component dependencies](COMPONENT_DEPENDENCIES.md) for change impact and [repository strategy](REPOSITORY_STRATEGY.md) for separation criteria.
