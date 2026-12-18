# Specs Intake and AI-Ready Plan

**Date:** 2026-12-18 · **Status:** proposed, waiting for owner approval · **Backlog items:** EB-088 to EB-119

This page answers one request: add the services described in the `cloudsneeker-specs` set (v1.0 draft, 2026-12-18, 15 files) and make the product AI-ready in every area. It records what the specs ask for, how that maps onto the code we have, the phased plan, and the decisions only the owner can make. Nothing here is built yet. Each piece is a row in [`enterprise-backlog.md`](enterprise-backlog.md); the order is in [`saas-launch-plan.md`](saas-launch-plan.md).

The specs were read as data. They include their own agent rules (`CLAUDE.md` in the zip: branch names like `feat/FR-PRV-004-…`, a repository map with `apps/` and `services/`). Those rules describe a different repository and were not adopted. This repository's `AGENTS.md` and `cloudsneeker-*` skills still apply.

## 1. What the Specs Describe

The specs describe **a multi-tenant GRC (governance, risk and compliance) platform built on Claude agents**, launched for Indian mid-market companies preparing for the DPDP Act deadline of 13 May 2027. Agents read customer cloud and SaaS metadata through read-only connectors, assess it against a control library, and produce findings, drafts and evidence that a human reviewer approves.

| File | Service or topic | Scope |
| --- | --- | --- |
| 01 Product requirements | Platform (PLT), Privacy/DPDP (PRV), Trust (TRC); later Controls, Vendor Risk, AI Governance, Agent Guard, Partner | 13 platform, 23 privacy and 23 trust requirements with acceptance criteria; 13 non-functional requirements |
| 02 Architecture | FastAPI core API, Temporal workflows, connector workers, Redaction Service, agent workers, ModelRouter, control library, S3 Object Lock evidence, Keycloak, static Trust Center | 11 ADRs; ADR-006 (model access path) and ADR-009 (identity) open |
| 03 Data model | About 40 tables: tenancy, connectors and inventory, controls, findings, evidence, documents, consent, rights requests, breaches, trust center, questionnaires, agent runs, hash-chained audit | UUIDv7, RLS per tenant, Alembic |
| 04 API | REST, RFC 9457 errors, cursor pagination, idempotency keys, outbound HMAC webhooks, public Trust Center and rights-portal endpoints | About 70 endpoints |
| 05 Agent design | 15 agents (AGT-DISCOVERY … AGT-AIREG), model tiers in config, Skills, structured output, provenance, human-review rules, safety limits | Claude Agent SDK, Python |
| 06 Connectors | Every connector an MCP server; SaaS mode and a customer-side Collector for databases | AWS, Google Workspace, M365, PostgreSQL, MySQL, file upload, GitHub, scanner ingest |
| 07 Security and privacy | Threat model T1–T11, RBAC matrix, redaction rules, secure development, own certification roadmap | Fail-closed redaction is "the most important control" |
| 08 Control library | YAML frameworks → obligations → controls → tests → evidence; DPDP starter map, every item `[VERIFY]` | Compliance Lead verifies before customers see it |
| 09 Engineering standards | Layout, style, testing levels, CI, definition of done | — |
| 10 QA and evals | Release gates, synthetic Indian PII corpus, per-agent eval sets and thresholds | ≥ 50 cases per agent, 30 injection cases each |
| 11 Operations runbook | SLOs, alerts, on-call, DR | RPO 15 min, RTO 4 h |
| 12 Delivery plan | M0 Jan 2027 → M3 Apr 2027 launch → M4 Dec 2027 → M5 2028 | Assumes a CTO, two engineers and a Compliance Lead |
| 13 Glossary, README | Terms and conventions | — |

## 2. Where the Specs Conflict With the Current App

| # | Spec says | Cloudsneeker today | Plan |
| --- | --- | --- | --- |
| C1 | DPDP privacy GRC is the launch product | A cloud, application and governance security platform built on Prowler | **Owner decision (Q1).** The plan adds GRC as modules beside the security product, reusing its findings |
| C2 | FastAPI, SQLAlchemy, Alembic, Temporal, EKS, Argo CD | Django/DRF with JSON:API, Celery and Beat, Vercel UI plus Azure VMs | Build in the current stack. Temporal clocks become Celery Beat tasks with stored deadlines. Rewriting the platform is not proposed |
| C3 | AWS Mumbai primary, Hyderabad DR | Azure South India backend VM, Central India database VM, no standby | India residency already holds for data at rest. DR stays EB-011/EB-030. Model inference region is Q3 |
| C4 | RFC 9457 errors, cursor pagination, `snake_case` JSON | JSON:API v1.1 with page numbers | Keep JSON:API. Public endpoints for portals follow the same rules |
| C5 | Keycloak, roles `tenant_admin / analyst / reviewer / auditor / partner` | Prowler users, roles and permissions; MFA, SAML, API keys | Keep Prowler identity. Reviewer and auditor become Cloudsneeker permission presets (EB-027, EB-092) without changing the upstream `Role` model |
| C6 | Every connector is a new MCP server | Prowler providers (AWS, Azure, GCP, GitHub, M365, Google Workspace, Kubernetes …) plus AppSec targets | Reuse providers for cloud and SaaS evidence. Only the database Collector (EB-116) is new. The MCP server exposes the data to agents (EB-081) |
| C7 | ADR-011: never build a code scanner; import others | Application Security runs OpenGrep, Trivy and secret scanning | Keep our scanner. Add import of external scanners (EB-110) |
| C8 | Agents on the Claude Agent SDK, Claude models | Seeker AI is a LangChain agent in the web app; the policy drafter calls the tenant's own OpenAI, Bedrock or OpenAI-compatible key | A provider-neutral runtime in the API (EB-089). The Agent SDK ties the product to one vendor: Q11 |
| C9 | Evidence in S3 Object Lock; hash-chained audit log | `AuditEvent` table without a hash chain; evidence collection not built (EB-035) | EB-103 adds the chain; EB-035 holds evidence with SHA-256; object lock waits for a storage decision |
| C10 | Reads customer database rows (sampled) | We never read customer data; EB-065 (DSPM) is blocked on the same legal decision | EB-116 stays blocked with EB-065 (Q7) |
| C11 | Regulatory text only from a verified control library, signed by a Compliance Lead | No compliance reviewer on the team | Any DPDP content stays `draft` and hidden from customers until a named reviewer signs it (EB-101, Q6) |
| C12 | Delivery plan dates (launch-ready 30 April 2027) | One developer working with AI sessions | The phases below are ordered by dependency, not by those dates. Q12 asks what to cut |
| C13 | Public Trust Center and rights portal on customer domains with managed TLS | No product domain (EB-001), no platform email sender (EB-029) | Pages ship on the app host first; custom domains, OTP and gated-document email wait for EB-001 and EB-029 |

## 3. What Already Covers a Spec Requirement

Reuse first. These existing pieces meet a spec requirement or most of it:

| Spec requirement | Existing piece |
| --- | --- |
| FR-PLT-001 tenant isolation | Prowler RLS on every tenant table, tested in CI |
| FR-PLT-002 SSO and MFA | SAML (EB-009), TOTP MFA (EB-008); OIDC is EB-028 |
| FR-PLT-005, FR-PLT-006 findings inbox, review | Area findings and triage (EB-010), risk acceptance (EB-019). AI-output review is new (EB-092) |
| FR-PLT-007 tasks and Jira | Jira integration; two-way sync is EB-031 |
| FR-PLT-008 evidence store | EB-035 |
| FR-PLT-009 audit log | `AuditEvent`, `GET /audit-events`, CSV export (EB-007). Hash chain is EB-103 |
| FR-PLT-011 audit room | EB-027 auditor preset; time-limited room is EB-104 |
| FR-PLT-012 notifications | Email, Slack; Teams is EB-024, webhooks EB-023 |
| FR-TRC-002, FR-TRC-005 control monitoring, code and change controls | Prowler checks over AWS, Azure, GCP, GitHub (branch protection, reviews), M365, Google Workspace; ISO 27001:2022, SOC 2, PCI DSS 4.0 and RBI framework mappings |
| FR-TRC-003 scanner findings | Own AppSec scanner and OCSF import (`services/ocsf_import.py`); external SARIF import is EB-110 |
| FR-TRC-004 remediation SLAs | EB-021 |
| FR-TRC-006 policy generator | Governance policy drafting exists for Cloud Custodian; security policy documents are new (EB-109) |
| FR-PRV-041 security safeguards | The same Prowler checks, once mapped to DPDP controls (EB-100, EB-102) |
| EP-AIG AI governance | EB-068 AI-SPM covers cloud AI resources; the AI system register is new (EB-118) |
| EP-PTR partner workspace | EB-032 |
| NFR-AI-002 AI cost | Assistant requests are metered against the plan (`POST /seeker-ai/requests`); token cost is not recorded (EB-089, EB-090) |

## 4. What AI-Ready Means Here

The product is AI-ready when all six hold:

1. **AI in the product.** An assistant, triage, remediation and summaries help on every module, and every AI output a customer relies on is a draft until a person approves it.
2. **Agent surface.** An outside agent can do through the API and MCP server what a person does in the web app, under the same role checks plus key scopes (EB-081, EB-082, EB-095).
3. **Data and permissions.** Tools take the tenant from the run, never from model output; customer content is redacted before it leaves for a model and is treated as untrusted input.
4. **Model choice and cost.** Model names live in config, tenants can bring their own key or use a platform model, and every call is costed and capped per tenant.
5. **Evaluation and safety.** Every agent has an eval set, a prompt-injection set and thresholds that gate changes and model upgrades.
6. **Operator view.** The operator sees AI usage, cost, errors and approval rates per tenant and can switch an agent off.

Rule for every new module in this plan: it ships its MCP read tools and OpenAPI entries in the same pull request, so the agent surface never falls behind the web app again.

## 5. Phased Plan

Effort per item uses the backlog scale (S up to 2 days, M up to 2 weeks, L more than 2 weeks). Phase totals assume one developer working with AI sessions; they are estimates, not commitments.

### Phase A: AI foundation (about 8–10 weeks)

Every later AI feature depends on this. EB-081, EB-082 and EB-084 from the existing AI-Ready phase run alongside.

| Order | Item | Code goes in | Depends on | Effort | Main risk |
| --- | --- | --- | --- | --- | --- |
| A1 | EB-088 Model provider, region and data terms | decision record in `knowledge-base/` | owner | S | Claude or other models may not be served in an Indian region; zero-retention terms must be confirmed |
| A2 | EB-089 Agent runtime and AI run ledger | `api/src/backend/cloudsneeker_api/ai/`, `cloudsneeker/config/ai_models.yaml` | — | L | Getting the runtime too big. Keep it a thin wrapper over the provider clients already used by the policy drafter |
| A3 | EB-092 Draft and review workflow for AI output | `cloudsneeker_api/`, `ui/app/(cloudsneeker)/review/` | EB-089 | M | Reviewer permission must not change upstream `Role` |
| A4 | EB-090 Tenant AI settings, budgets and kill switch | `cloudsneeker_api/`, Settings page | EB-089 | M | Fail open versus fail closed when the ledger is down: budgets fail closed |
| A5 | EB-091 Redaction before model calls | `cloudsneeker_api/ai/redaction/` | EB-089 | M | Presidio and its language model add about 500 MB to the API image and memory on a single VM |
| A6 | EB-093 AI evaluation harness | `cloudsneeker/evals/`, a workflow in `.github/workflows/` | EB-089 | M | Model-graded evals cost money on every run: deterministic graders on PRs, model graders nightly with a spend cap |
| A7 | EB-094 Operator AI usage panel | operator console (`views_operator.py`, operator pages) | EB-089, EB-085 | S | — |
| A8 | EB-095 Agent API keys with scopes | `cloudsneeker_api/`, `mcp_server/prowler_mcp_server/cloudsneeker/` | EB-081 | M | Upstream MCP write tools must stay hidden from read-only keys |

### Phase B: AI features on the modules we have (about 5–6 weeks)

| Order | Item | Code goes in | Depends on | Effort | Main risk |
| --- | --- | --- | --- | --- | --- |
| B1 | EB-096 AI finding triage suggestions | `cloudsneeker_api/ai/agents/triage.py`, area findings UI | EB-089, EB-092, EB-093 | M | Wrong priority advice; suggestions never change triage without a click |
| B2 | EB-097 AI remediation drafts | `cloudsneeker_api/ai/agents/remediation.py` | EB-089, EB-091, EB-092 | M | A destructive command in a snippet; the eval set checks for it |
| B3 | EB-098 AI report summaries | `cloudsneeker_api/reports/` | EB-089, EB-092 | M | Numbers in prose that differ from the data; summaries are dropped when a number does not match |
| B4 | EB-099 Seeker AI on a platform model | `ui/lib/lighthouse-v1/` via recorded hooks, `cloudsneeker_api/` | EB-088, EB-089, EB-090 | M | Upstream Lighthouse merges; every edit recorded in `upstream-hooks.md` |

### Phase C: Compliance foundation (about 7–8 weeks)

The spec'd services (Trust and Privacy) stand on the control library.

| Order | Item | Code goes in | Depends on | Effort | Main risk |
| --- | --- | --- | --- | --- | --- |
| C1 | EB-100 Control library as data | `cloudsneeker/control-library/`, loader and global tables in `cloudsneeker_api/` | — | L | Copying licensed standard text; only clause references and our own summaries |
| C2 | EB-103 Tamper-evident audit log | `cloudsneeker_api/audit.py`, migration | — | S | A migration on a large audit table: backfill in batches |
| C3 | EB-102 Continuous control monitoring | `cloudsneeker_api/services/controls.py`, framework pages | EB-100 | M | Status computed from stale scans; show "last evaluated" |
| C4 | EB-104 Auditor evidence room | `cloudsneeker_api/`, `ui/app/(cloudsneeker)/` | EB-027, EB-035, EB-102 | M | Scoped access leaking other frameworks; isolation tests |
| C5 | EB-101 DPDP control content verified | `cloudsneeker/control-library/` | EB-100, a qualified reviewer | M | Blocked until someone qualified signs the legal mapping |
| C6 | EB-105 Readiness gap assessment | `cloudsneeker_api/ai/agents/gap.py` | EB-102, EB-089, EB-092 | M | — |

### Phase D: Trust module (about 8–9 weeks)

| Order | Item | Code goes in | Depends on | Effort | Main risk |
| --- | --- | --- | --- | --- | --- |
| D1 | EB-110 External scanner import | `cloudsneeker_api/services/` beside `ocsf_import.py` | — | M | Secrets in imported snippets; strip by default |
| D2 | EB-106 Public Trust Center | `ui/app/(cloudsneeker-public)/trust/`, snapshot tables in `cloudsneeker_api/` | EB-102 | L | A public page reading live tables; it reads published snapshots only |
| D3 | EB-108 Security questionnaire automation | `cloudsneeker_api/ai/agents/questionnaire.py`, questionnaire pages | EB-089, EB-091, EB-092, EB-100 | L | Over-claiming a control; zero over-claims is a release gate |
| D4 | EB-107 Gated trust documents | `cloudsneeker_api/`, public pages | EB-106, EB-029 | M | Blocked on a platform email sender |
| D5 | EB-109 Security policy set generator | `cloudsneeker_api/ai/agents/policy_set.py` | EB-089, EB-092, EB-100 | M | Policy text presented as legal advice; drafts only |

### Phase E: Privacy module, DPDP (about 10–12 weeks)

| Order | Item | Code goes in | Depends on | Effort | Main risk |
| --- | --- | --- | --- | --- | --- |
| E1 | EB-111 Record of processing and processors | `cloudsneeker_api/privacy/` | EB-100 | M | — |
| E2 | EB-112 Breach register and 72-hour clock | `cloudsneeker_api/privacy/`, Beat task | EB-111 | M | A missed escalation is a missed legal deadline; Beat runs every minute and alerts on lag |
| E3 | EB-113 Rights request portal and SLA workflow | `ui/app/(cloudsneeker-public)/rights/`, `cloudsneeker_api/privacy/` | EB-111, EB-029 | L | Public abuse; rate limits, OTP, no disclosure of whether data exists |
| E4 | EB-114 Consent register API | `cloudsneeker_api/privacy/` | EB-111, EB-023 | L | Volume from customer apps on one VM |
| E5 | EB-115 AI drafting for notices, DPIAs, breach and rights letters | `cloudsneeker_api/ai/agents/` | EB-101, EB-092, EB-093, EB-111 | L | Unverified legal content; blocked behind EB-101 |
| E6 | EB-116 Personal-data discovery with a customer-side collector | new `cloudsneeker/collector/` | EB-065, EB-091, EB-093 | L | Reading customer personal data; blocked on the EB-065 decision |

### Phase F: Later modules (2027 H2 onward, by demand)

EB-117 Vendor risk reviews, EB-118 AI governance register, EB-119 Agent Guard. Trust Center visitor analytics, pen-test tracking, Hindi and other Indian languages, Slack and Teams in privacy workflows, and the consent-manager adapter (standard not published) are not backlogged yet.

### Recommended first slice

If the owner approves only part of this, start with **EB-089 → EB-092 → EB-090 → EB-094 → EB-096**: the runtime, review, budgets, operator view and one visible AI feature on today's findings. It is about 6–7 weeks, needs no owner decision (it uses tenants' own model keys), and every later item reuses it.

## 6. Open Questions for the Owner

| # | Question | Blocks | Recommendation |
| --- | --- | --- | --- |
| Q1 | Is the DPDP privacy GRC product now the lead offer, or modules added to the security platform? | Order of Phases C–E | Add as modules; the security findings become the evidence behind the controls |
| Q2 | Adopt the specs' stack (FastAPI, Temporal, EKS, AWS) or build in the current Django, Celery, Azure stack? | Everything | Current stack. A rewrite costs months and loses the Prowler base |
| Q3 | Which model access path: Anthropic API, Amazon Bedrock, Claude on Azure, another vendor, or tenant keys only? Which inference region is acceptable for Indian customer data? | EB-088, EB-099 | Tenant keys now (already built); decide the platform path before EB-099. Region and zero-retention terms to be confirmed with the vendor |
| Q4 | Who pays for model usage, and what monthly AI budget comes with each plan? The specs cap model cost at 12% of subscription revenue | EB-090, EB-018 | Per-plan token budget plus bring-your-own-key for heavy users |
| Q5 | Data residency: keep Azure India, or move to AWS Mumbai as the specs assume? | EB-011, EB-036 | Keep Azure India; it already meets in-country storage |
| Q6 | Who verifies DPDP and other regulatory content before customers see it? | EB-101, EB-115, every DPDP claim | A named compliance reviewer or partner firm; nothing DPDP-specific is shown as verified until then |
| Q7 | May the product read samples of customer personal data (Collector, DSPM)? | EB-065, EB-116 | Defer; start with metadata and records the customer enters |
| Q8 | Should outside agents with an API key be read-only by default? | EB-095 | Yes; write and admin scopes opt-in per key |
| Q9 | Platform email (and SMS) sender for OTP, gated documents and rights portal | EB-029, EB-107, EB-113 | Needed before any public portal |
| Q10 | Product domain for Trust Centers and portals, and whether customers may use their own domains | EB-001, EB-106 | Product domain first; customer domains later |
| Q11 | Use the Claude Agent SDK (Claude only) or a provider-neutral runtime? | EB-089 | Provider-neutral; tenants already bring OpenAI and Bedrock keys |
| Q12 | The specs' dates (launch-ready April 2027) assume a team of four. With one developer, which phases matter before 13 May 2027? | Order | First slice, then C1–C3 and E1–E2 for a DPDP readiness story |
| Q13 | SIG questionnaire template licensing | EB-108 | Start with CAIQ and customer uploads; license SIG only on demand |

## 7. How This Page Stays Current

Each phase is worked one backlog item at a time with `skills/cloudsneeker-backlog/SKILL.md`. When an owner decision is taken, record it in Section 6 with the date and unblock the matching rows. When the specs change, compare the new version with Section 2 before building.
