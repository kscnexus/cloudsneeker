import Link from "next/link";
import type { ReactNode } from "react";

import { getOperatorHealth } from "@/cloudsneeker/actions/operator";
import { EmptyState } from "@/cloudsneeker/components/empty-state";
import { OperatorLoadError } from "@/cloudsneeker/components/operator-shell";
import { PageHeader } from "@/cloudsneeker/components/page-header";
import { SectionCard } from "@/cloudsneeker/components/section-card";
import { STAT_TILE_TONE, StatTile } from "@/cloudsneeker/components/stat-tile";
import { responseError, responseResource } from "@/cloudsneeker/lib/operator";
import {
  connectionTone,
  failureRateTone,
  formatBytes,
  formatRate,
  formatSeconds,
  INTEGRATION_LABEL,
  RUN_KIND_LABEL,
  sectionData,
  sectionErrorText,
  zeroIsGood,
} from "@/cloudsneeker/lib/platform-health";
import {
  TABLE_BODY_CLASS,
  TABLE_CLASS,
  TABLE_FRAME_CLASS,
  TABLE_HEAD_CLASS,
  TABLE_HEADER_CELL_CLASS,
} from "@/cloudsneeker/lib/ui-classes";
import {
  OPERATOR_ROUTE,
  operatorCustomerHref,
  PRODUCT_ROUTE,
} from "@/cloudsneeker/routes";
import type {
  HealthDatabase,
  HealthFailedTasks,
  HealthIntegrations,
  HealthQueues,
  HealthRuns,
  HealthStuckRun,
  HealthTenants,
  HealthWorkers,
  PlatformHealthAttributes,
} from "@/cloudsneeker/types/operator";
import { Button } from "@/components/shadcn";

const formatTime = (value: string | null): string =>
  value
    ? `${new Date(value).toLocaleString("en-GB", { timeZone: "UTC" })} UTC`
    : "—";

const TILE_GRID = "grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6";

export default async function OperatorHealthPage() {
  const response = await getOperatorHealth();
  const health = responseResource<{ attributes: PlatformHealthAttributes }>(
    response,
  )?.attributes;

  if (!health) {
    return (
      <>
        <PageHeader title="Health" />
        <OperatorLoadError
          title="Health unavailable"
          message={responseError(
            response,
            "Platform health could not be loaded.",
          )}
          retryHref={OPERATOR_ROUTE.HEALTH}
        />
      </>
    );
  }

  const cloud = sectionData<HealthRuns>(health.cloud_scans);
  const appsec = sectionData<HealthRuns>(health.appsec_runs);
  const queues = sectionData<HealthQueues>(health.queues);
  const version = sectionData(health.version);
  const workers = sectionData<HealthWorkers>(health.workers);
  const database = sectionData<HealthDatabase>(health.database);
  const stuck: HealthStuckRun[] = [
    ...(cloud?.stuck ?? []),
    ...(appsec?.stuck ?? []),
  ];
  const stuckTotal =
    (cloud ? cloud.stuck_queued + cloud.stuck_executing : 0) +
    (appsec ? appsec.stuck_queued + appsec.stuck_executing : 0);

  return (
    <>
      <PageHeader
        title="Health"
        description={`Scans, workers, queues, database and integrations across every customer. API ${version ? `${version.api_version}${version.release ? `, release ${version.release}` : ""}` : "version unknown"}. Read at ${formatTime(health.generated_at)}.`}
        actions={
          <>
            <Button asChild size="sm" variant="outline">
              <Link href={PRODUCT_ROUTE.CONTENT_VERSIONS}>
                Content versions
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline">
              <Link href={OPERATOR_ROUTE.HEALTH}>Refresh</Link>
            </Button>
          </>
        }
      />

      <div className={TILE_GRID}>
        <StatTile
          label="Stuck runs"
          value={cloud || appsec ? stuckTotal : "—"}
          tone={zeroIsGood(stuckTotal)}
          info="Queued for more than 30 minutes, or running with no progress (cloud scans: 2 hours; application security: the run's heartbeat timeout)."
        />
        <StatTile
          label="Failed in 24 h"
          value={(cloud?.failed_24h ?? 0) + (appsec?.failed_24h ?? 0)}
          tone={zeroIsGood(
            (cloud?.failed_24h ?? 0) + (appsec?.failed_24h ?? 0),
          )}
        />
        <StatTile
          label="Queued tasks"
          value={queues ? queues.total : "—"}
          tone={queues ? STAT_TILE_TONE.NEUTRAL : STAT_TILE_TONE.DANGER}
          info="Messages waiting in the broker across all worker queues."
        />
        <StatTile
          label="Workers online"
          value={workers ? workers.online : "—"}
          tone={
            workers && workers.online > 0
              ? STAT_TILE_TONE.SUCCESS
              : STAT_TILE_TONE.DANGER
          }
        />
        <StatTile
          label="Database connections"
          value={
            database
              ? `${database.connections} / ${database.max_connections}`
              : "—"
          }
          tone={
            database
              ? connectionTone(database.connection_usage)
              : STAT_TILE_TONE.DANGER
          }
        />
        <StatTile
          label="Database size"
          value={database ? formatBytes(database.size_bytes) : "—"}
          hint={database ? `${database.latency_ms} ms round trip` : undefined}
        />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <RunsCard title="Cloud scans" section={health.cloud_scans} />
        <RunsCard
          title="Application security runs"
          section={health.appsec_runs}
        />
      </div>

      <SectionCard
        title="Stuck runs"
        description="Oldest first. They hold a target until they finish or are cancelled."
      >
        {stuck.length === 0 ? (
          <EmptyState title="No stuck runs" />
        ) : (
          <StuckTable runs={stuck} />
        )}
      </SectionCard>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <WorkersCard
          workers={health.workers}
          queues={health.queues}
          failed={health.failed_tasks}
        />
        <DatabaseCard section={health.database} />
        <TenantsCard section={health.tenants} />
        <IntegrationsCard section={health.integrations} />
      </div>
    </>
  );
}

const SectionError = ({ section }: { section: object | undefined }) => (
  <p className="text-text-error-primary text-sm">{sectionErrorText(section)}</p>
);

const KeyValues = ({
  rows,
  label,
}: {
  rows: [string, ReactNode][];
  label: string;
}) => (
  <dl
    className="grid grid-cols-[1fr_auto] gap-x-4 gap-y-1.5 text-sm"
    aria-label={label}
  >
    {rows.map(([key, value]) => (
      <div key={key} className="contents">
        <dt className="text-text-neutral-secondary truncate">{key}</dt>
        <dd className="text-text-neutral-primary text-right tabular-nums">
          {value}
        </dd>
      </div>
    ))}
  </dl>
);

const RunsCard = ({
  title,
  section,
}: {
  title: string;
  section: PlatformHealthAttributes["cloud_scans"];
}) => {
  const runs = sectionData<HealthRuns>(section);
  if (!runs) {
    return (
      <SectionCard title={title}>
        <SectionError section={section} />
      </SectionCard>
    );
  }
  const failures = Object.entries(runs.failures_by_class_24h ?? {});
  return (
    <SectionCard title={title} description="Last 24 hours, all customers.">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        <StatTile label="Queued" value={runs.queued} />
        <StatTile label="Running" value={runs.executing} />
        <StatTile
          label="Stuck"
          value={runs.stuck_queued + runs.stuck_executing}
          tone={zeroIsGood(runs.stuck_queued + runs.stuck_executing)}
          hint={`${runs.stuck_queued} queued, ${runs.stuck_executing} running`}
        />
        <StatTile label="Completed" value={runs.completed_24h} />
        <StatTile
          label="Failed"
          value={runs.failed_24h}
          tone={failureRateTone(runs.failure_rate_24h)}
          hint={`${formatRate(runs.failure_rate_24h)} failure rate`}
        />
        <StatTile
          label="Run time"
          value={formatSeconds(runs.duration_24h.avg_seconds)}
          hint={`p95 ${formatSeconds(runs.duration_24h.p95_seconds)}`}
        />
      </div>
      {failures.length > 0 ? (
        <div className="mt-4">
          <KeyValues label={`${title} failures by cause`} rows={failures} />
        </div>
      ) : null}
    </SectionCard>
  );
};

const STUCK_COLUMNS = ["Kind", "Customer", "Target", "State", "Since"] as const;

const StuckTable = ({ runs }: { runs: HealthStuckRun[] }) => (
  <div className={TABLE_FRAME_CLASS}>
    <table className={TABLE_CLASS}>
      <thead className={TABLE_HEAD_CLASS}>
        <tr>
          {STUCK_COLUMNS.map((header) => (
            <th key={header} scope="col" className={TABLE_HEADER_CELL_CLASS}>
              {header}
            </th>
          ))}
        </tr>
      </thead>
      <tbody className={TABLE_BODY_CLASS}>
        {runs.map((run) => (
          <tr key={`${run.kind}-${run.id}`} data-testid="stuck-run-row">
            <td className="text-text-neutral-primary px-3 py-2 whitespace-nowrap">
              {RUN_KIND_LABEL[run.kind]}
            </td>
            <td className="px-3 py-2">
              <Link
                href={operatorCustomerHref(run.tenant_id)}
                className="text-text-neutral-primary hover:underline"
              >
                {run.tenant_name || run.tenant_id.slice(0, 8)}
              </Link>
            </td>
            <td className="text-text-neutral-secondary max-w-64 truncate px-3 py-2">
              {[run.target, run.name].filter(Boolean).join(" · ") || "—"}
            </td>
            <td className="text-text-neutral-secondary px-3 py-2">
              {run.state}
            </td>
            <td className="text-text-neutral-secondary px-3 py-2 text-xs whitespace-nowrap">
              {formatTime(run.since)}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  </div>
);

const WorkersCard = ({
  workers,
  queues,
  failed,
}: {
  workers: PlatformHealthAttributes["workers"];
  queues: PlatformHealthAttributes["queues"];
  failed: PlatformHealthAttributes["failed_tasks"];
}) => {
  const workerData = sectionData<HealthWorkers>(workers);
  const queueData = sectionData<HealthQueues>(queues);
  const failedData = sectionData<HealthFailedTasks>(failed);
  return (
    <SectionCard title="Workers and queues">
      <div className="flex flex-col gap-4">
        {workerData ? (
          workerData.workers.length === 0 ? (
            <p className="text-text-error-primary text-sm">
              No worker answered. Scans and tasks are not being processed.
            </p>
          ) : (
            <KeyValues
              label="Active tasks per worker"
              rows={workerData.workers.map((worker) => [
                worker.name,
                `${worker.active_tasks} active`,
              ])}
            />
          )
        ) : (
          <SectionError section={workers} />
        )}
        {queueData ? (
          <KeyValues
            label="Waiting messages per queue"
            rows={Object.entries(queueData.queues).map(([name, depth]) => [
              `Queue ${name}`,
              depth,
            ])}
          />
        ) : (
          <SectionError section={queues} />
        )}
        {failedData ? (
          <KeyValues
            label="Failed tasks in 24 hours"
            rows={[
              ["Failed tasks, 24 h", failedData.total],
              ...failedData.by_task.map((row): [string, ReactNode] => [
                row.task_name,
                row.count,
              ]),
            ]}
          />
        ) : (
          <SectionError section={failed} />
        )}
      </div>
    </SectionCard>
  );
};

const DatabaseCard = ({
  section,
}: {
  section: PlatformHealthAttributes["database"];
}) => {
  const database = sectionData<HealthDatabase>(section);
  return (
    <SectionCard title="Database">
      {database ? (
        <KeyValues
          label="Database"
          rows={[
            ["Round trip", `${database.latency_ms} ms`],
            ["Size", formatBytes(database.size_bytes)],
            [
              "Connections",
              `${database.connections} of ${database.max_connections} (${formatRate(database.connection_usage)})`,
            ],
            ...Object.entries(database.connections_by_state).map(
              ([state, count]): [string, ReactNode] => [
                `Connections ${state}`,
                count,
              ],
            ),
          ]}
        />
      ) : (
        <SectionError section={section} />
      )}
    </SectionCard>
  );
};

const TenantsCard = ({
  section,
}: {
  section: PlatformHealthAttributes["tenants"];
}) => {
  const tenants = sectionData<HealthTenants>(section);
  return (
    <SectionCard
      title="Customers and users"
      actions={
        <Button asChild size="sm" variant="outline">
          <Link href={OPERATOR_ROUTE.CUSTOMERS}>Usage per customer</Link>
        </Button>
      }
    >
      {tenants ? (
        <KeyValues
          label="Customers and users"
          rows={[
            ["Organizations", tenants.tenants],
            [
              "New organizations, 7 / 30 days",
              `${tenants.tenants_new_7d} / ${tenants.tenants_new_30d}`,
            ],
            ["Users", tenants.users],
            [
              "New users, 7 / 30 days",
              `${tenants.users_new_7d} / ${tenants.users_new_30d}`,
            ],
            ["Users signed in, 7 days", tenants.users_signed_in_7d],
          ]}
        />
      ) : (
        <SectionError section={section} />
      )}
    </SectionCard>
  );
};

const IntegrationsCard = ({
  section,
}: {
  section: PlatformHealthAttributes["integrations"];
}) => {
  const integrations = sectionData<HealthIntegrations>(section);
  if (!integrations) {
    return (
      <SectionCard title="Integrations">
        <SectionError section={section} />
      </SectionCard>
    );
  }
  const rows = Object.entries(integrations.by_type).map(
    ([type, counts]): [string, ReactNode] => [
      INTEGRATION_LABEL[type] ?? type,
      counts.disconnected === null
        ? `${counts.enabled} of ${counts.total} enabled`
        : `${counts.enabled} of ${counts.total} enabled, ${counts.disconnected} failing`,
    ],
  );
  return (
    <SectionCard
      title="Integrations"
      description="Failing means the last connection test failed."
    >
      <KeyValues label="Integrations" rows={rows} />
    </SectionCard>
  );
};
