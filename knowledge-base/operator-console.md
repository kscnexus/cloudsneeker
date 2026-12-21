# Operator Console and SaaS Operations

Design for running Cloudsneeker as a business: managing customers, plans and
licences; seeing platform health, upgrades and alerts; observability; shipping
into customer environments; and selling through the AWS and Azure
marketplaces. Written 2026-10-31.

## Decision: same codebase, separate surface

The operator console lives in this repository, not a separate app:

- It needs cross-tenant reads of the same database (tenants, users, scans,
  findings counts), which the API already reaches through the admin database
  alias (`MainRouter.admin_db`).
- One deploy and one upgrade path keep operations simple.

It is still isolated from customer use:

| Concern | Control |
| --- | --- |
| Who can use it | A `PlatformOperator` table (user, role: `owner`, `support`, `billing`, `read_only`). A tenant role, even an admin one, never grants operator access. |
| Where it is served | API under `/api/v1/operator/*`; UI under a separate route group `ui/app/(operator)/operator/*` with its own layout (no tenant sidebar). |
| Network | WAF rule limits `/operator*` and `/api/v1/operator/*` to an allow-listed IP set (office or VPN). Later: a separate hostname such as `ops.kscnexus.com`. |
| Authentication | Operator endpoints require MFA once EB-008 lands; until then the IP allow-list is mandatory. Short operator sessions. |
| Accountability | Every operator action writes an `OperatorAuditEvent` (actor, tenant affected, action, before/after field names). Customers can be shown operator access to their tenant in their own audit log. |
| Least privilege | `support` can view and impersonate read-only; `billing` manages plans and subscriptions; only `owner` can suspend or delete a tenant. |

## Phase 1: Customers, plans, licences, usage

Status: built (pending deploy). Code: `api/src/backend/cloudsneeker_api/`
(`models.py` operator section, `services/plan_catalog.py`,
`services/entitlements.py`, `subscriptions.py` middleware,
`views_operator.py`, `management/commands/cloudsneeker_operator.py`,
migration `0014_operator_console.py`, task `cloudsneeker-operator-daily`),
`ui/app/(operator)/operator/*`, and `ui/cloudsneeker/` (`actions/operator.ts`,
`actions/entitlements.ts`, `lib/entitlements.ts`, `lib/operator.ts`,
`lib/plan-store.ts`, operator and plan components). Upstream hooks are listed
in [Upstream Hooks](upstream-hooks.md).

### Bootstrap the first operator

There are no default operator accounts or passwords. Two ways to get the
first owner:

- **Environment.** Set `CLOUDSNEEKER_BOOTSTRAP_OPERATOR_EMAILS` (comma
  separated) on the API, worker, and beat. While no active `owner` operator
  exists, a listed user becomes `owner` when they sign up
  (`cloudsneeker_api/signals.py`), or on the next `cloudsneeker-operator-daily`
  run if they already exist. Once an owner exists the variable does nothing,
  and a revoked operator is never reactivated
  (`services/bootstrap_operators.py`). Sign-up does not verify email
  ownership, so the listed user signs up right after the variable is set.
- **CLI.** The user must already exist (sign up or accept an invitation
  first), then an owner is granted from the API container:

```bash
python manage.py cloudsneeker_operator grant you@company.com --role owner
python manage.py cloudsneeker_operator list
python manage.py cloudsneeker_operator revoke someone@company.com
```

On ECS, a command override on the API task definition does not work: the
image's entrypoint is `docker-entrypoint.sh prod`, which ignores extra
arguments and starts Gunicorn. Use a one-off task definition instead, copied
from the API one with `manage.py` as the entrypoint. The API image's working
directory is the Django project.

1. Register the one-off task definition (family `cloudsneeker-api-oneoff`).
   Register it again after the API image tag changes, so it runs the same
   code as the API service:

   ```powershell
   $td = aws ecs describe-task-definition --profile kscnexus --region us-east-1 `
     --task-definition cloudsneeker-api --query taskDefinition | ConvertFrom-Json
   $c = $td.containerDefinitions[0]
   $c | Add-Member -Force entryPoint @("uv","run","python","manage.py")
   $c | Add-Member -Force command @("cloudsneeker_operator","list")
   $c.PSObject.Properties.Remove("healthCheck")
   $c.PSObject.Properties.Remove("portMappings")
   $c.logConfiguration.options."awslogs-stream-prefix" = "oneoff"
   $keep = "containerDefinitions","taskRoleArn","executionRoleArn","networkMode",
     "requiresCompatibilities","cpu","memory","volumes","runtimePlatform","ephemeralStorage"
   $out = @{ family = "cloudsneeker-api-oneoff" }
   foreach ($k in $keep) { if ($td.$k) { $out[$k] = $td.$k } }
   $out | ConvertTo-Json -Depth 20 | Out-File -Encoding ascii td-oneoff.json
   aws ecs register-task-definition --profile kscnexus --region us-east-1 `
     --cli-input-json file://td-oneoff.json
   ```

2. Run the command with the API service's subnets and security group (read
   them with `aws ecs describe-services --cluster cloudsneeker --services api
   --query 'services[0].networkConfiguration'`). The override is only the
   `manage.py` arguments:

   ```powershell
   aws ecs run-task --profile kscnexus --region us-east-1 `
     --cluster cloudsneeker --task-definition cloudsneeker-api-oneoff `
     --launch-type FARGATE `
     --network-configuration "awsvpcConfiguration={subnets=[<subnet-a>,<subnet-b>],securityGroups=[<api-sg>],assignPublicIp=DISABLED}" `
     --overrides '{"containerOverrides":[{"name":"api","command":["cloudsneeker_operator","grant","you@company.com","--role","owner"]}]}'
   ```

3. Wait for the task to stop (`aws ecs wait tasks-stopped`), then read log
   group `/ecs/cloudsneeker/api`, stream `oneoff/api/<task id>`. In Git Bash,
   set `MSYS_NO_PATHCONV=1` first or the log group path is rewritten.

Look for "is an operator with role owner", then sign in again: the sidebar
shows **Operator console** under Organization and `/operator` opens. Every
grant and revoke is in the operator audit log with the actor `cli`. The same
task definition runs `list`, `revoke` and other `manage.py` commands.

### What was built

- Tables (not row-level security protected, read through the admin
  connection): `cloudsneeker_platform_operators`, `cloudsneeker_plans`,
  `cloudsneeker_subscriptions`, `cloudsneeker_subscription_events`,
  `cloudsneeker_usage_snapshots`, `cloudsneeker_operator_audit_events`. The
  tenant database user only has SELECT and DELETE on the tables that point at
  a tenant or user, so deleting either still cascades.
- The migration seeds the plans below and gives every existing tenant an
  active `legacy` subscription. A tenant created later gets a subscription on
  first use, on `CLOUDSNEEKER_DEFAULT_PLAN` (default `legacy`, so nothing
  changes until the owner picks another default). An unrecognized code
  falls back to Starter and logs a warning. Set the default explicitly for
  a paid deployment. Existing subscriptions keep their assigned plan.
- The customer editor previews the selected plan, enabled features and
  current usage against proposed limits before saving. A user override
  takes precedence over seats, then the plan limit.
- `GET /api/v1/entitlements`: plan, status, effective status, read-only flag,
  features, limits, usage, over-limit keys, dates. Cached 60 seconds per
  tenant; operator changes invalidate the cache of the API process that made
  them (other processes catch up within the cache time).
- Enforcement (`SubscriptionEnforcementMiddleware`, before the view, headers
  only, fails open): `subscription_inactive` for writes while `suspended`,
  `expired` (including an end date that passed before the daily task ran) or
  `cancelled` (sign-in, token refresh and switch, `/entitlements`, the
  user's own `PATCH /users/<id>`, invitation accept and the operator API stay
  open); `feature_not_in_plan` for paths of a missing feature (attack paths,
  compliance overviews, application security, governance, reports, report
  schedules, assistant, finding triage, audit log, integrations, SAML, API
  keys, and any API-key request without `api_access`); `plan_limit_reached`
  on create of providers, invitations (members plus pending invitations count
  against users), application security targets and report schedules, and on
  the two monthly allowances (EB-080): a scan start (`POST /scans`,
  `POST /trivy-targets/<id>/scan`) once `scans_per_month` is used, and an
  assistant request (`POST /seeker-ai/requests`) once
  `seeker_ai_requests_per_month` is used. Usage is the count since the first
  instant of the current UTC month, the same number the usage bars show; a
  limit of none is never refused. All are JSON:API 403 errors with `meta`
  (`limit`, `max`, `usage` for limits).
- Assistant requests: the chat runs in the web app, so its route
  (`ui/app/api/lighthouse/analyst/route.ts`, hook) calls
  `POST /api/v1/seeker-ai/requests` before each chat request
  (`views_seeker_ai.py`). A 201 is written to the audit log as
  `seeker_ai.request`, and the monthly count is the number of those
  successful events; there is no other counter. A 403 is shown in the chat
  as an error and the model is not called. Any other answer lets the chat
  run (fail open).
- Operator API (`CLOUDSNEEKER_OPERATOR_ENABLED=false` turns it off; non
  operators and API keys get 404): `operator/me`, `operator/tenants` (filters
  search, status, plan, expiring_within_days, over_limit; `meta.summary`),
  `operator/tenants/{id}`, `operator/tenants/{id}/usage-snapshots`,
  `operator/subscriptions/{tenant_id}` (GET, PATCH), `operator/plans` and
  `operator/plans/{code}` (CRUD; legacy, the default plan and plans in use
  cannot be deleted), `operator/operators` (owner), `operator/audit-events`.
  Roles: every role reads; `owner` and `billing` change subscriptions and
  plans; only `owner` sets `suspended` or `cancelled` and lists operators.
  A subscription change writes a `SubscriptionEvent`, an `OperatorAuditEvent`
  (field names only) and `operator.subscription_update` in the customer's own
  audit log. Operator requests are not written to the operator's own tenant
  audit log.
- Customer onboarding (`services/customers.py`): `POST operator/tenants`
  (`owner` or `billing`) creates, in one transaction, the tenant, an `admin`
  role with every permission, a pending invitation for `admin_email` linked
  to that role, and the subscription (plan, `trial` or `active`, dates,
  external id, notes; default plan when none is given). The operator does not
  become a member. The response carries `meta.invitation.token`; the UI turns
  it into the accept link (`/invitation/accept?invitation_token=...`) for the
  operator to send, because nothing is emailed. Self sign-up being closed
  does not block it: sign-up with an invitation token stays open.
  `POST operator/tenants/{id}/invitations` revokes pending invitations and
  invites the admin again (same or another email), only while the tenant has
  no members (409 after). `operator/tenants/{id}` lists
  `pending_invitations`, with the token only while nobody has joined. Both
  write an `OperatorAuditEvent` (`tenant.create`, `tenant.invitation_resend`;
  no email in the metadata) and creation writes `operator.tenant_create` in
  the customer's audit log.
- First owner: invited users join upstream as members. A `post_save`
  receiver on `Invitation` (`signals.py`, connected in
  `CloudsneekerApiConfig.ready`, no upstream edit) makes the accepting user
  the owner when a platform operator sent the invitation (active or since
  revoked), they are the tenant's only member, and their email matches the
  invitation. Every other invitation, including upstream flows that accept
  into an empty tenant, keeps the member role.
- User password reset (`services/password_reset.py`):
  `POST operator/tenants/{tenant_id}/users/{user_id}/password-reset`
  (`owner` or `support`; capability `reset_passwords` in `operator/me`).
  The user must be a member of that tenant (404 otherwise). The API
  generates a random 20-character temporary password that passes
  `AUTH_PASSWORD_VALIDATORS`, saves only its hash with `set_password`, and
  returns it once in `meta.temporary_password` with `Cache-Control:
  no-store`. It is never logged or stored in clear text. The reset also
  blacklists every outstanding refresh token of the user (simplejwt
  `token_blacklist`), so no session can refresh, and clears the per-account
  sign-in lockout (`login_guard.clear_failures`, `cloudsneeker-shared`
  cache; a cache outage does not stop the reset and the response says
  `lockout_cleared: false`). It writes `user.password_reset` to the operator
  audit log (`changed_fields: ["password"]`, revoked session count, method;
  no email and no secret) and `operator.password_reset` to the customer's
  audit log. The operator's own account and accounts of active platform
  operators answer 409, so an operator cannot take over another operator's
  role. Non-operators, including tenant admins, get 404 like every other
  operator route (the console does not advertise itself); operators with
  the `billing` or `read_only` role get 403. UI: a "Reset password" button
  on each member of `/operator/customers/[tenantId]` (hidden for the
  operator's own row and for roles without the capability) opens a
  confirmation dialog, then shows the temporary password once; closing the
  dialog discards it.
  Why a temporary password and not a reset link: there is no password-reset
  token flow in the codebase, and email delivery (`EmailDeliveryConfig`) is
  configured per tenant for alerts, not for platform mail. The operator
  sends the password over a trusted channel.
  Limits: access tokens already issued stay valid until they expire
  (`DJANGO_ACCESS_TOKEN_LIFETIME`, 30 minutes by default); with
  `CLOUDSNEEKER_REFRESH_GRACE_SECONDS` a refresh that ran in the last 60
  seconds can be replayed from the cache within that window. The user is
  not forced to change the temporary password at next sign-in (no such flag
  exists on the upstream `User`); they change it from their profile. The
  password applies to every organization the user belongs to, and MFA
  enrolment is kept.
- Daily task `cloudsneeker-operator-daily` (Celery beat, registered by the
  migration): expires subscriptions whose `ends_at` (or trial end) passed and
  writes one `UsageSnapshot` per tenant and day.
- UI: `/operator` overview, `/operator/customers` (filters in the URL; New
  customer button for `owner` and `billing`), `/operator/customers/new`
  (organization, admin email, plan, status, dates; shows the invitation link
  on success), `/operator/customers/[tenantId]` (administrator invitation
  card with a new-link form while nobody has joined, subscription editor
  with feature toggles and limit overrides, usage bars, daily usage, members
  with a password reset action, recent scans, history), `/operator/plans`, `/operator/audit`. Tenant app: sidebar hides
  features outside the plan, a banner for read-only subscriptions and plans
  ending within 7 days, and a plan card on the profile page.

Known gaps: scheduled scans started by Celery beat count towards
`scans_per_month` but are not stopped at the limit (only API scan starts are
refused); the limit check and the record are two steps, so parallel requests
can pass the limit by a few; assistant requests are counted from audit
events, so `AUDIT_LOG_RETENTION_DAYS` below 31 undercounts them; the hosted
chat (sessions API, cloud builds only) and server-side AI features (policy
drafting, report narrative) are not metered;
SAST is a feature key but application security targets are gated as a whole;
the entitlement cache is per process (no shared cache is configured); no
MFA or IP allow-list on the operator routes yet (WAF rule and EB-008 below);
scheduled jobs (scan, report and application security schedules run by
Celery beat) are not paused for read-only tenants, only API writes are
refused; operators are granted only from the command line (no console page
to grant roles); invitation links are not emailed (the operator sends them)
and expire after 7 days (send a new one from the customer page).

### Design

Data (Cloudsneeker app, non-RLS operator tables plus a per-tenant snapshot):

- `Plan`: `code`, `name`, `features` (list), `limits` (providers, users,
  application security targets, scans per month, report schedules, Seeker AI
  requests per month), `is_public`, `sort_order`.
- `Subscription` (one per tenant): plan, `status` (`trial`, `active`,
  `past_due`, `suspended`, `expired`, `cancelled`), `starts_at`, `ends_at`,
  `trial_ends_at`, `seats`, `feature_overrides`, `limit_overrides`,
  `billing_source` (`manual`, `aws_marketplace`, `azure_marketplace`,
  `self_hosted_licence`), `external_customer_id`, notes.
- `SubscriptionEvent`: history of plan, status and date changes.
- `UsageSnapshot`: daily per-tenant counts computed from existing tables
  (providers, users, scans this month, findings, application security
  targets, reports generated, Seeker AI calls).

Feature keys: `cloud_posture`, `attack_paths`, `compliance`,
`application_security`, `sast`, `governance`, `reports`, `report_schedules`,
`seeker_ai`, `finding_triage`, `audit_log`, `sso`, `api_access`,
`integrations`.

Enforcement:

- `entitlements.for_tenant(tenant_id)` returns the effective features and
  limits (plan plus overrides), cached briefly.
- `GET /api/v1/entitlements` lets the UI hide navigation and show an upgrade
  prompt for features not in the plan.
- A DRF permission on Cloudsneeker viewsets refuses disabled features with a
  clear message. Upstream endpoints are gated by a Cloudsneeker middleware
  that maps paths to features, so upstream views stay untouched.
- Limits are checked when creating providers, users (invitations),
  application security targets and report schedules.
- `suspended` and `expired` tenants become read-only: sign-in works, mutating
  requests return a clear "subscription inactive" error, and the UI shows a
  banner.
- Existing tenants are migrated to a "Legacy (unlimited)" plan so nothing
  changes for them.

Operator UI: customer list (plan, status, expiry, usage against limits,
last activity), customer detail (subscription editor, feature toggles, limit
overrides, usage chart, members, recent scans, subscription history), plan
catalogue editor, expiring-soon and over-limit views.

## Phase 2: Platform status, upgrades and alerts

### Built: platform health page (EB-085)

Status: built (pending deploy), 2026-12-16. Code:
`cloudsneeker_api/services/platform_health.py`, `OperatorHealthView` in
`views_operator.py`, tests in `tests/test_operator_health.py`; UI page
`ui/app/(operator)/operator/health/page.tsx`, helpers
`ui/cloudsneeker/lib/platform-health.ts`. No migration and no upstream file
changed.

Pages and endpoints:

| Page | Endpoint | Shows |
| --- | --- | --- |
| `/operator/health` (new, second in the console nav) | `GET /api/v1/operator/health` (new) | API version and release tag; cloud scans and application security runs across all tenants: queued, running, stuck, completed and failed in 24 hours, failure rate, average and p95 run time, failures by cause, and a list of stuck runs with their customer; Celery workers and active tasks, waiting messages per queue, failed tasks in 24 hours by task; database round trip, size and connections; customers and users (totals, sign-ups over 7 and 30 days, sign-ins over 7 days); integrations per type (enabled, last connection test failing); a link to Content versions |
| `/operator`, `/operator/customers`, `/operator/customers/[id]` (Phase 1) | `operator/tenants*` | Customers, usage against limits, last activity, members, recent scans |
| `/operator/audit` (Phase 1) | `operator/audit-events` | Operator audit trail |

Stuck means: a cloud scan `available` or `scheduled` and past due for more
than 30 minutes, or `executing` with no row update (progress) for 2 hours; an
application security run `pending` for more than 30 minutes, or `running`
past the engine's heartbeat timeout (`appsec.engine.stale_after_seconds`).
Application security runs also write a `Scan` (`scanner_args.source` is
`trivy_hub`); those are counted only as runs, not as cloud scans.

Access model (the same as every operator route, enforced by the API):

- `IsPlatformOperator` on `OperatorAPIView`: an active `PlatformOperator`
  row for the signed-in user, read by every operator role. Tenant users,
  tenant administrators, inactive operators and API keys get 404; signed-out
  requests get 401; `CLOUDSNEEKER_OPERATOR_ENABLED=false` gives 404.
- Cross-tenant reads go through `MainRouter.admin_db`, which bypasses
  row-level security on purpose. Only this operator-gated view calls
  `platform_health`; it reads counts, states, times and names, never
  findings, secrets or credentials.
- The page is read-only, so it writes no operator audit event. The UI layout
  shows "Not available" when `operator/me` is not 200, but the API check is
  the control.
- Each section is computed on its own; one that fails (for example the
  broker is down) returns `{"error": "<exception class>"}` and the rest of the
  page still loads. Worker discovery waits at most 1.5 seconds.

Not built yet: API request and 5xx rates and latency (no request metrics are
recorded in the application; EB-087), the per-service container status of
the VM, alert states, and actions such as cancelling a stuck run from the
console.

- Version panel: running image tag per service, last deploy time, CI status of
  that commit, pending migrations.
- Health: ECS desired vs running tasks per service, recent task stops, RDS and
  cache status (read-only IAM `ecs:Describe*`, `rds:Describe*`,
  `cloudwatch:GetMetricData` on the task role; infra change through
  `deploy.ps1`).
- Workload: Celery queue depth, scans running or stuck, scan failure rate,
  Application Security and governance run failures, report failures.
- API: request rate, 4xx/5xx rates and latency from load balancer metrics;
  WAF blocks, including sign-in rate-limit hits.
- Alerts (EB-005): CloudWatch alarms to an SNS topic (email and Slack) for
  5xx rate, unhealthy targets, task crash loops, RDS CPU and storage, queue
  backlog, certificate expiry. Alarm states are shown in the console.

## Phase 3: Observability

- Logs: JSON logs already go to CloudWatch; add saved Logs Insights queries
  (errors by endpoint, slow requests, failed sign-ins) and 30 to 90 day
  retention.
- Metrics: CloudWatch Container Insights for ECS; application metrics through
  CloudWatch Embedded Metric Format (scans per hour, findings ingested, report
  generation time).
- Traces: OpenTelemetry for Django and Celery through the AWS Distro for
  OpenTelemetry collector as a sidecar, exported to X-Ray. Upstream already
  supports Sentry for errors; set `SENTRY_DSN` to use it.
- Synthetic checks: a CloudWatch Synthetics canary signs in with a dedicated
  monitoring account every 5 minutes and opens Overview (needs a
  monitoring-only user created by the owner).
- Public status page on `status.kscnexus.com` fed by the canary (EB-037).
- Dashboards as code in the CloudFormation template.

## Phase 4: Customer-environment deployment

Delivery options:

| Option | Packaging | Fits |
| --- | --- | --- |
| Single-tenant in the customer's AWS account | The existing ECS CloudFormation stack (`cloudsneeker/deploy/ecs/`), parameterised for the customer's VPC, domain and certificate | Regulated customers that refuse SaaS |
| Kubernetes (EKS, AKS, GKE, on-premises) | The Helm chart in `cloudsneeker/deploy/helm/cloudsneeker-app` | Customers with a platform team |
| Azure | Azure Managed Application (Bicep) running the same containers on AKS or Container Apps | Azure Marketplace buyers |

Requirements for a customer install:

- Licence file: a signed token (Ed25519) holding customer, plan, features,
  limits and expiry. The app checks it offline with an embedded public key;
  no call home is needed. Grace period after expiry, then read-only.
- Images: published to a customer-pull registry, signed (cosign), with an
  SBOM and a vulnerability report per release. Semantic versions and release
  notes (EB-049).
- Upgrades: the customer runs the same stack or chart update with a new tag;
  database migrations run on start. Supported N-1 upgrade path and a rollback
  runbook.
- Optional usage report: a monthly signed usage file, or opt-in telemetry, for
  metered contracts.
- Hardening defaults: private subnets, HTTPS only, encrypted storage,
  customer-managed KMS keys optional, no outbound access except the cloud APIs
  being scanned and the vulnerability DB mirror (an offline DB bundle for
  air-gapped sites).

## Selling on AWS and Azure marketplaces

AWS Marketplace:

1. Register as a seller (legal entity, bank account, tax forms) and accept the
   seller terms: owner task.
2. SaaS product (for the hosted service):
   - Pricing: contract (annual tiers matching the plans) and/or usage
     dimensions (for example providers per month).
   - Integration: a registration landing page that resolves the marketplace
     token (`ResolveCustomer`), creates or links a tenant and a
     `Subscription` with `billing_source=aws_marketplace`; an SQS/SNS
     subscriber for subscribe, unsubscribe and entitlement-updated events;
     `GetEntitlements` for contracts; `BatchMeterUsage` hourly for metered
     dimensions.
3. Container product (for customer installs): images scanned by AWS, a
   deployment template, and AWS License Manager or the metering API for
   entitlement checks.
4. Listing review: EULA, support terms, security questionnaire, architecture
   description.

Azure Marketplace:

1. Partner Center account and publisher verification: owner task.
2. SaaS offer: plans in Partner Center, a landing page that resolves the
   purchase token through the SaaS Fulfillment API v2 (`resolve`, then
   `activate`), a webhook for change-plan, suspend, reinstate and unsubscribe,
   and the metered billing API for usage dimensions. Requires a Microsoft
   Entra ID app registration for the publisher API.
3. Managed Application (for installs into the customer's subscription) built
   from Bicep templates.

Both marketplaces map onto the Phase 1 `Subscription` model, so the console
shows marketplace and direct customers the same way.

## Security of the business platform

- Identity: MFA for all users and mandatory for operators (EB-008), SSO for
  customers (SAML hardening EB-009, OIDC EB-028), close open sign-up
  (EB-002) once marketplace and invitation onboarding exist.
- Network: HTTPS only (done), WAF managed rules and sign-in rate limit
  (done), operator IP allow-list, HSTS (EB-015).
- Data: encryption at rest (RDS, EFS, S3), encrypted credentials (in place),
  encryption key rotation (EB-016), backups with a tested restore (EB-030),
  retention and deletion per contract (EB-025).
- Supply chain: pinned engine versions, CI image vulnerability gate (EB-017),
  signed images and SBOMs for customer installs, Dependabot-style dependency
  updates weekly.
- Detection: audit log (done), operator audit log, CloudTrail and GuardDuty on
  the hosting account, alarms (Phase 2).
- Assurance: external penetration test and SOC 2 readiness (EB-013) before
  large enterprise deals; a security page and `security.txt` (website).
- Keeping current: the cadence in
  [Keeping Security Content Current](security-content-updates.md), plus
  monthly patching of base images and quarterly access reviews of operators.

## Owner decisions needed

- Plan names, feature bundles and limits for Starter, Professional,
  Enterprise and Managed (defaults are proposed in Phase 1 and editable in the
  console).
- Which operator accounts exist, and the office/VPN IP ranges for the
  allow-list.
- Marketplace seller registration (AWS, Microsoft), pricing, EULA and support
  terms.
- Whether open self sign-up stays (trials) or onboarding is invitation and
  marketplace only.
