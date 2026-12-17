# Implementation Changelog

Branch `claude/cloudsneeker-integration-consistency-0376b7`, started from `main` at `ab35807eb` on 2026-11-11.

| Commit | Area | Issues | Summary |
| --- | --- | --- | --- |
| `feat(alerts): route alerts and mute rules by product area` | API | PI-001 to PI-012 | Area field in alert conditions; alert evaluation for application scans and governance runs; daily beat task (migration 0026); FAIL and unmuted only; per-module notification links; area-aware preview and seeding. Application scans apply the mutelist; rule changes reach every target and posture rows; `POST area-findings/mute`; governance read path honours mutes |
| `feat(ui): module-aware alerts, cross-module muting, provider-first compliance` | UI | PI-006, PI-013 to PI-015, PI-026 | Modules column and selector, New alert, Create alert links; Mute button; Single Scan provider, account, scan steps; sidebar opens Single Scan |
| `fix(governance): read access by provider visibility; paged, searchable lists` | API, UI | PI-017 to PI-019 | Governance RBAC fix and filters; list filter bar and pager; target list search, type filter and pagination |
| `feat(seeker-ai): read Application Security and Governance data` | MCP, UI | PI-020, PI-021 | Five read-only tools, allowlist, prompt section |
| `docs(platform): integration audit, matrix and reports` | API, docs | RC-001 | Governance report counts muted resources; executive governance open issues exclude them; the nine audit documents; hook list |
| `fix(platform): keep upstream mute tests and blank-argument guard green` | API, MCP | — | Mute-rule signal binds `on_commit` at import; unique rule names in tests; `area` tool argument defaults to `cloud` |

## Follow-up Pull Requests

| PR | Area | Issues | Summary |
| --- | --- | --- | --- |
| #4 | All | PI-001 to PI-021, PI-026, RC-001 | The commits above, merged 2026-11-11 |
| #5 | UI | PI-027, PI-028 | Single Scan skips scans whose compliance task failed (metadata 500) and shows a notice for a URL scan; Multiple Scans reads only providers with frameworks |
| #6 | UI | PI-028 | Multiple Scans names a side without compliance results instead of throwing |
| #7 | API, UI | PI-023 | Alert history: `AlertEvent` (migration `0027`), dedup per firing, `GET/PATCH alerts/events`, History tab on `/alerts` |
| #8 | UI | PI-028 | Multiple Scans default pair skips scans without results; a chosen one hides the misleading table |
| #9 | UI | PI-026 | Select all findings matching the filters (up to 500) across pages |
| #60 | API, deploy | 2026-12-07 audit | Stuck AppSec and Custodian runs fail on a heartbeat or age (`services/stale_runs.py`, run every 5 minutes by the orphan sweep); a run starts once (`claim_run`); uploaded archives go through `safe_extract` and OpenGrep gets a minimal environment; light and heavy workers in the deploy compose; `CLOUDSNEEKER_ATTACK_PATHS_ENABLED`; one-shot worker mode for scale-to-zero scan jobs. Live 2026-12-07: both workers up, sweep results stored, live probe 132 pass / 0 fail |
| next | API, UI | 2026-12-09 UX review item 1 | One number per metric: overall compliance is requirements passed over all requirements, pooled, ThreatScore excluded (`compliance_score`, same as Governance and each framework card); report text rounds scores half up like the score ring (`whole_percent`, fixed 36 vs 37); Overview's app findings come from `/appsec/overview` like the Application Security page; providers counted as cloud accounts apart from repositories (`iac`) and container images, across every page of providers; ⓘ tooltips (`InfoTip`, `lib/score-help.ts`) on the score ring, area tiles, compliance and account tiles; ThreatScore card says it is a risk score, not compliance |
| #75 | API, UI | EB-085 | Operator platform health: `GET /api/v1/operator/health` (operator-only, cross-tenant through the admin connection) and `/operator/health`: version, cloud scans and application security runs with stuck runs, workers, queue depth, failed tasks, database, customers and users, integrations. No migration |
| #76 | API | Deploy scan | Django 5.2.17 to 5.2.20 for CVE-2026-132092 (critical SQL injection), which blocked the backend deploy |

## New Files

| File | Purpose |
| --- | --- |
| `api/.../services/alert_evaluation.py` | Areas of a rule, governance evaluator, links, notification body, seeding and preview |
| `api/.../services/alert_dispatch.py` | Rule selection per trigger, delivery, after-commit enqueue |
| `api/.../services/area_mute.py` | Shared mutelist for application and governance findings |
| `api/.../migrations/0026_alert_daily_periodic_task.py` | Daily alert beat task |
| `api/.../tests/test_alert_areas.py`, `test_area_mute.py`, `test_governance_access.py` | Tests |
| `ui/cloudsneeker/lib/alert-areas.ts`, `components/alert-area-field.tsx` | Alert modules |
| `ui/cloudsneeker/components/mute-findings-button.tsx` | Mute action |
| `ui/cloudsneeker/compliance/single-scan-scope.ts`, `compliance-scope-filters.tsx` | Provider-first Single Scan |
| `ui/cloudsneeker/lib/list-filters.ts`, `components/list-filter-bar.tsx` | Shared list filters and pager |
| `mcp_server/prowler_mcp_server/cloudsneeker/tools/area_findings.py` | Seeker AI tools |
| `ui/cloudsneeker/compliance/scan-availability.ts`, `load-compliance-metadata.ts`, `compliance-unavailable.tsx` | Single Scan default and notice for scans without compliance results |
| `api/.../migrations/0027_alert_events.py`, `services/alert_events.py`, `tests/test_alert_events.py` | Alert history |
| `ui/cloudsneeker/lib/alert-history.ts`, `actions/alert-events.ts`, `components/alert-history.tsx`, `alert-event-actions.tsx`, `alerts-tabs.tsx` | Alert history UI |
| `ui/cloudsneeker/lib/matching-selection.ts` | Select all matching |
