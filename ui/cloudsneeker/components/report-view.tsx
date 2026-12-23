// Interactive report body shared by the in-app page (/reports/<runId>) and
// the public share page (/shared-reports/<token>). Renders the JSON payload
// from `ReportData.to_dict()`; holds no state itself so it renders on the
// server, with chart and paging islands on the client.

import type { ReactNode } from "react";

import { countNoun } from "@/cloudsneeker/lib/count-noun";
import { problemTitle } from "@/cloudsneeker/lib/problem-title";
import { humanizeCheckId } from "@/cloudsneeker/lib/readable-id";
import {
  reportTitle,
  STATUS_SCOPE_LABEL,
} from "@/cloudsneeker/lib/report-catalog";
import {
  formatCell,
  formatKpi,
  formatReportDate,
  formatReportDay,
  frameworkLabel,
  humanizeKey,
  reportPercent,
  severityChartData,
  severityLabel,
  sourceColumns,
  sourceRowLabel,
} from "@/cloudsneeker/lib/report-view";
import {
  TABLE_BODY_CLASS,
  TABLE_CLASS,
  TABLE_HEADER_CELL_CLASS,
} from "@/cloudsneeker/lib/ui-classes";
import {
  REPORT_TYPE_ID,
  type ReportPayload,
} from "@/cloudsneeker/types/reports";
import { HorizontalBarChart, LineChart } from "@/components/graphs";

import { ReportDetailTable } from "./report-detail-table";
import { ReportScoreRing } from "./report-score-ring";
import { ReportSeverityBadge } from "./report-severity-badge";

interface ReportViewProps {
  report: ReportPayload;
  /** Controls shown in the header (downloads, share, print). */
  actions?: ReactNode;
  /** Product wordmark row for the public page. */
  brandHeader?: ReactNode;
}

const formatRate = (passed: number, denominator: number) =>
  `${passed}/${denominator} (${reportPercent(passed, denominator)}%)`;

// Older executive reports embedded a rounded integer in this generated action.
// Use only the matching saved framework and keep custom text untouched.
const reportAction = (report: ReportPayload, action: string) => {
  if (
    report.report_type !== REPORT_TYPE_ID.EXECUTIVE ||
    report.extra?.compliance_rates_version
  )
    return action;
  const match = /^Close compliance gaps in (.+) \(\d{1,3}% passing\)\.$/.exec(
    action,
  );
  if (!match) return action;

  const rows = report.compliance?.filter(
    (row) => row.compliance_id === match[1],
  );
  if (rows?.length !== 1) return action;
  const { passed, failed, compliance_id } = rows[0];
  const assessed = passed + failed;
  if (
    !Number.isSafeInteger(passed) ||
    !Number.isSafeInteger(failed) ||
    passed < 0 ||
    failed < 0 ||
    !assessed
  )
    return action;

  return `Close compliance gaps in ${compliance_id}. ${passed}/${assessed} assessed requirements pass (${reportPercent(passed, assessed)}%).`;
};

const TREND_LINES = [
  { dataKey: "fail", label: "Open issues", color: "var(--bg-fail-primary)" },
  {
    dataKey: "critical",
    label: "Critical",
    color: "var(--color-bg-data-critical)",
  },
  { dataKey: "high", label: "High", color: "var(--color-bg-data-high)" },
  { dataKey: "pass", label: "Passed", color: "var(--bg-pass-primary)" },
];

const Section = ({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children: ReactNode;
}) => (
  <section className="border-border-neutral-secondary bg-bg-neutral-secondary flex break-inside-avoid-page flex-col gap-4 rounded-xl border p-5 print:border-0 print:p-0">
    <div className="flex flex-col gap-1">
      <h2 className="text-text-neutral-primary text-lg font-semibold">
        {title}
      </h2>
      {description ? (
        <p className="text-text-neutral-secondary text-sm">{description}</p>
      ) : null}
    </div>
    {children}
  </section>
);

const filterSummary = (report: ReportPayload): string[] => {
  const { filters } = report;
  const parts: string[] = [];
  const providers = filters.provider_ids?.length ?? 0;
  parts.push(providers === 0 ? "All sources" : countNoun(providers, "source"));
  if (filters.date_from || filters.date_to) {
    parts.push(
      `${formatReportDay(filters.date_from) || "Start"} – ${formatReportDay(filters.date_to) || "today"}`,
    );
  }
  if (filters.severity_floor) {
    parts.push(`${severityLabel(filters.severity_floor)} and above`);
  }
  if (filters.compliance_id) {
    parts.push(frameworkLabel(filters.compliance_id));
  }
  if (filters.status_scope) {
    parts.push(
      STATUS_SCOPE_LABEL[filters.status_scope] ?? filters.status_scope,
    );
  }
  return parts;
};

export const ReportView = ({
  report,
  actions,
  brandHeader,
}: ReportViewProps) => {
  const kpis = Object.entries(report.kpis ?? {});
  const severityData = severityChartData(report.severity_totals ?? {});
  const hasSeverity = severityData.some((item) => item.value > 0);
  const trend = report.trend ?? [];
  const risks = report.top_risks ?? [];
  const sources = report.sources ?? [];
  const sourceKeys = sourceColumns(sources);
  const compliance = report.compliance ?? [];
  const framework =
    report.report_type === REPORT_TYPE_ID.COMPLIANCE && compliance.length === 1
      ? compliance[0]
      : undefined;
  const assessedCount = framework ? framework.passed + framework.failed : 0;
  const assessedPct = framework
    ? reportPercent(framework.passed, assessedCount)
    : null;
  // Only the original compliance template needs a presentation correction.
  const headline =
    framework && !report.extra?.compliance_rates_version
      ? report.headline?.replace(
          /(?:\d+(?:\.\d+)?%|no scored) of requirements pass/,
          assessedPct === null
            ? "Not assessed"
            : `${framework.passed}/${assessedCount} assessed requirements pass (${assessedPct}%)`,
        )
      : report.headline;
  const actionsList = report.remediation ?? [];
  const tables = report.tables ?? [];
  // Reports read from inventories (licenses, SBOM, remediation) have no
  // pass/fail totals; an all-zero caption would contradict the bars.
  const status =
    report.status_totals &&
    Object.values(report.status_totals).some((count) => Number(count) > 0)
      ? report.status_totals
      : undefined;

  return (
    <article
      className="flex flex-col gap-6 print:gap-4"
      data-report-view=""
      data-report-type={report.report_type}
    >
      {brandHeader}

      <header className="border-border-neutral-secondary bg-bg-neutral-secondary flex flex-col gap-6 rounded-xl border p-6 md:flex-row md:items-center print:border-0 print:p-0">
        <ReportScoreRing
          score={report.score}
          grade={report.grade}
          assessed={!!framework}
        />
        <div className="flex min-w-0 flex-1 flex-col gap-2">
          <p className="text-text-neutral-tertiary text-xs font-semibold tracking-wider uppercase">
            {reportTitle(report.report_type, report.title)}
          </p>
          <h1 className="text-text-neutral-primary text-2xl font-bold">
            {report.title}
          </h1>
          {report.report_type === REPORT_TYPE_ID.COMPLIANCE &&
          compliance.length > 0 ? (
            <p className="text-text-neutral-secondary text-sm">
              The score and grade use assessed requirements only. Manual
              requirements count toward the overall total.
            </p>
          ) : null}
          {headline ? (
            <p className="text-text-neutral-secondary text-base">{headline}</p>
          ) : null}
          <p className="text-text-neutral-tertiary text-xs">
            Generated {formatReportDate(report.generated_at)} ·{" "}
            {filterSummary(report).join(" · ")}
          </p>
        </div>
        {actions ? (
          <div className="flex flex-wrap gap-2 print:hidden">{actions}</div>
        ) : null}
      </header>

      {report.empty_state ? (
        <Section title="Nothing to report yet">
          <p className="text-text-neutral-secondary text-sm">
            {report.empty_state}
          </p>
        </Section>
      ) : null}

      {kpis.length > 0 ? (
        <ul
          aria-label="Key figures"
          className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-4"
        >
          {kpis.map(([key, value]) => (
            <li
              key={key}
              className="border-border-neutral-secondary bg-bg-neutral-secondary flex break-inside-avoid flex-col gap-1 rounded-xl border p-4"
            >
              <span className="text-text-neutral-secondary text-xs">
                {key === "pass_pct" ? "Assessed pass rate" : humanizeKey(key)}
              </span>
              <span className="text-text-neutral-primary text-2xl font-semibold">
                {framework && key === "pass_pct"
                  ? assessedPct === null
                    ? "Not assessed"
                    : `${assessedPct}%`
                  : formatKpi(key, value)}
              </span>
            </li>
          ))}
        </ul>
      ) : null}

      {!report.empty_state ? (
        <div className="grid gap-6 lg:grid-cols-2">
          <Section
            title="Open issues by severity"
            description={
              status
                ? `${formatCell(status.fail)} failing · ${formatCell(status.pass)} passing · ${formatCell(status.muted)} muted`
                : undefined
            }
          >
            {hasSeverity ? (
              <HorizontalBarChart data={severityData} />
            ) : (
              <p className="text-text-neutral-secondary text-sm">
                No open issues in scope.
              </p>
            )}
          </Section>

          <Section title="Trend" description="Open issues across recent scans.">
            {trend.length > 1 ? (
              <LineChart
                data={trend.map((point) => ({ ...point }))}
                lines={TREND_LINES}
                height={280}
              />
            ) : (
              <p className="text-text-neutral-secondary text-sm">
                A trend appears after two or more scans.
              </p>
            )}
          </Section>
        </div>
      ) : null}

      {risks.length > 0 ? (
        <Section
          title="Top risks"
          description="Ranked by severity and how many resources each affects."
        >
          <ol className="flex flex-col gap-3">
            {risks.map((risk, index) => (
              <li
                key={`${risk.check_id}-${index}`}
                className="border-border-neutral-secondary flex break-inside-avoid flex-col gap-2 rounded-lg border p-4"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-text-neutral-tertiary text-xs font-semibold">
                    #{index + 1}
                  </span>
                  <ReportSeverityBadge severity={risk.severity} />
                  <span className="text-text-neutral-primary font-medium">
                    {problemTitle(
                      risk.title || humanizeCheckId(risk.check_id),
                      risk.check_id,
                    )}
                  </span>
                  <span className="text-text-neutral-tertiary ml-auto text-xs">
                    {countNoun(risk.resources ?? 0, "resource")} ·{" "}
                    {countNoun(risk.findings ?? 0, "finding")}
                  </span>
                </div>
                {risk.impact ? (
                  <p className="text-text-neutral-secondary text-sm">
                    <span className="text-text-neutral-primary font-medium">
                      Business impact:{" "}
                    </span>
                    {risk.impact}
                  </p>
                ) : null}
                {risk.remediation ? (
                  <p className="text-text-neutral-secondary text-sm">
                    <span className="text-text-neutral-primary font-medium">
                      Recommended fix:{" "}
                    </span>
                    {risk.remediation}
                  </p>
                ) : null}
              </li>
            ))}
          </ol>
        </Section>
      ) : null}

      {sources.length > 0 ? (
        <Section title="Breakdown by source">
          <div className="overflow-x-auto">
            <table className={TABLE_CLASS}>
              <thead>
                <tr className="border-border-neutral-secondary border-b">
                  <th scope="col" className={TABLE_HEADER_CELL_CLASS}>
                    Source
                  </th>
                  {sourceKeys.map((key) => (
                    <th
                      key={key}
                      scope="col"
                      className="text-text-neutral-secondary px-3 py-2 text-right text-xs font-semibold whitespace-nowrap"
                    >
                      {humanizeKey(key)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className={TABLE_BODY_CLASS}>
                {sources.map((row, index) => (
                  <tr key={`source-${index}`}>
                    <td className="text-text-neutral-primary px-3 py-2 font-medium">
                      {sourceRowLabel(row)}
                    </td>
                    {sourceKeys.map((key) => (
                      <td
                        key={key}
                        className="text-text-neutral-primary px-3 py-2 text-right tabular-nums"
                      >
                        {formatCell(row[key])}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      ) : null}

      {compliance.length > 0 ? (
        <Section
          title="Compliance posture"
          description="Overall includes manual requirements. Assessed counts only passes and failures."
        >
          <ul className="flex flex-col gap-3">
            {compliance.map((item) => {
              // Saved reports use pass_pct for assessed requirements. Derive
              // both rates from the snapshot without changing its stored score.
              const assessed = item.passed + item.failed;
              const overall = reportPercent(item.passed, item.total);
              const overallText =
                overall === null
                  ? "No requirements"
                  : "Overall " + formatRate(item.passed, item.total);
              return (
                <li
                  key={item.compliance_id}
                  className="flex break-inside-avoid flex-col gap-1"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
                    <span className="text-text-neutral-primary font-medium">
                      {frameworkLabel(item.compliance_id)}
                    </span>
                    <div className="text-text-neutral-secondary flex flex-wrap gap-x-3 tabular-nums">
                      <span>{overallText}</span>
                      <span>
                        {assessed
                          ? "Assessed " + formatRate(item.passed, assessed)
                          : "Not assessed"}
                      </span>
                      <span>{item.manual} manual</span>
                    </div>
                  </div>
                  {overall !== null && (
                    <div
                      className="bg-bg-neutral-tertiary h-2 w-full overflow-hidden rounded-full"
                      role="progressbar"
                      aria-label={`${frameworkLabel(item.compliance_id)} pass rate`}
                      aria-valuemin={0}
                      aria-valuemax={100}
                      aria-valuenow={overall}
                      aria-valuetext={overallText}
                    >
                      <div
                        className="bg-bg-pass-primary h-full rounded-full"
                        style={{
                          width: `${Math.max(0, Math.min(100, overall))}%`,
                        }}
                      />
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        </Section>
      ) : null}

      {actionsList.length > 0 ? (
        <Section title="Next actions" description="What to do first.">
          <ol className="flex flex-col gap-2">
            {actionsList.map((item) => (
              <li
                key={`action-${item.priority}`}
                className="flex break-inside-avoid gap-3 text-sm"
              >
                <span className="bg-button-primary flex size-6 shrink-0 items-center justify-center rounded-full text-xs font-bold text-black">
                  {item.priority}
                </span>
                <div className="flex flex-col gap-0.5">
                  <span className="text-text-neutral-primary">
                    {reportAction(report, item.action) || item.title}
                  </span>
                  {item.why || (item.title && item.action) ? (
                    <span className="text-text-neutral-tertiary text-xs">
                      {item.why ?? item.title}
                      {item.severity
                        ? ` · ${severityLabel(item.severity)}`
                        : ""}
                      {item.resources
                        ? ` · ${countNoun(item.resources, "resource")}`
                        : ""}
                    </span>
                  ) : null}
                </div>
              </li>
            ))}
          </ol>
        </Section>
      ) : null}

      {tables.map((table) => (
        <ReportDetailTable key={table.key} table={table} />
      ))}
    </article>
  );
};
