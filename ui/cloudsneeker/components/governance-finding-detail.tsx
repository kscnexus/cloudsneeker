"use client";

import Link from "next/link";
import type { ReactNode } from "react";

import { FindingTriageStatusBadge } from "@/cloudsneeker/components/finding-triage-status-badge";
import { MuteFindingsButton } from "@/cloudsneeker/components/mute-findings-button";
import { ReadableId } from "@/cloudsneeker/components/readable-id";
import { SectionCard } from "@/cloudsneeker/components/section-card";
import { StandardSeverityBadge } from "@/cloudsneeker/components/standard/standard-severity-badge";
import { AREA_CONFIG } from "@/cloudsneeker/lib/area-findings";
import { formatAuditTime } from "@/cloudsneeker/lib/audit-log";
import { ISSUE_SECTION } from "@/cloudsneeker/lib/issue-sections";
import {
  humanizeCheckId,
  humanizeResourceType,
  shortResourceName,
} from "@/cloudsneeker/lib/readable-id";
import { PRODUCT_ROUTE } from "@/cloudsneeker/routes";
import {
  type AreaFindingAttributes,
  FINDING_AREA,
} from "@/cloudsneeker/types/area-findings";
import { InfoField } from "@/components/shadcn";
import { Badge } from "@/components/shadcn/badge/badge";

interface GovernanceFindingDetailProps {
  finding: AreaFindingAttributes;
  canTriage: boolean;
}

const Field = ({ label, children }: { label: string; children: ReactNode }) => (
  <InfoField label={label}>
    <span className="break-words">{children}</span>
  </InfoField>
);

const LINK_CLASS = "underline underline-offset-2";

/** One resource a governance policy matched: what, where, which policy and
 * run, triage and mute state, and the resource as the run reported it. */
export const GovernanceFindingDetail = ({
  finding,
  canTriage,
}: GovernanceFindingDetailProps) => {
  const policyHref = finding.source_id
    ? `${PRODUCT_ROUTE.GOVERNANCE}/${finding.source_id}`
    : null;
  const runHref =
    policyHref && finding.run_id
      ? `${policyHref}/runs/${finding.run_id}`
      : null;
  const resource = finding.resource_details;

  const hasResource = Boolean(resource && Object.keys(resource).length > 0);

  // Shared issue order (T10): headline, why it matters, how to fix,
  // affected item, evidence, context.
  return (
    <div className="flex flex-col gap-4">
      <SectionCard title={finding.title || humanizeCheckId(finding.check_id)}>
        <div className="flex flex-wrap items-center gap-2">
          <StandardSeverityBadge severity={finding.severity} />
          {finding.muted ? (
            <Badge variant="tag">Muted</Badge>
          ) : (
            <FindingTriageStatusBadge status={finding.triage_status} />
          )}
          {canTriage && !finding.muted ? (
            <MuteFindingsButton
              findingUids={[finding.uid]}
              label="Governance finding"
            />
          ) : null}
        </div>
        {finding.muted ? (
          <p className="text-text-neutral-secondary mt-3 text-sm">
            Muted by a mutelist rule
            {finding.muted_reason ? `: ${finding.muted_reason}` : ""}.{" "}
            <Link href="/mutelist" className={LINK_CLASS}>
              Open the mutelist
            </Link>
          </p>
        ) : null}
      </SectionCard>

      {finding.description ? (
        <SectionCard title={ISSUE_SECTION.why}>
          <p className="text-text-neutral-secondary text-sm">
            {finding.description}
          </p>
        </SectionCard>
      ) : null}

      <SectionCard title={ISSUE_SECTION.fix}>
        <p className="text-text-neutral-secondary text-sm">
          Fix the resource so the policy no longer matches it; the next dry run
          of the policy closes the finding. Track the work with a triage status,
          or mute the resource with a reason when it is an accepted exception.
        </p>
        <div className="mt-3 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <Field label="Policy">
            {policyHref ? (
              <Link href={policyHref} className={LINK_CLASS}>
                Open the policy and its filters
              </Link>
            ) : (
              "—"
            )}
          </Field>
          <Field label="Dry run">
            {runHref ? (
              <Link href={runHref} className={LINK_CLASS}>
                Open the run that reported it
              </Link>
            ) : (
              "—"
            )}
          </Field>
          <Field label="Triage">
            <Link
              href={AREA_CONFIG[FINDING_AREA.GOVERNANCE].triageHref}
              className={LINK_CLASS}
            >
              {finding.triage_notes_count > 0
                ? `${finding.triage_notes_count} note(s) · open triage`
                : "Open triage"}
            </Link>
          </Field>
        </div>
      </SectionCard>

      <SectionCard title={ISSUE_SECTION.affected}>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <Field label="Resource">
            {finding.resource_name ||
              shortResourceName(finding.resource_id) ||
              "—"}
          </Field>
          <Field label="Resource type">
            {finding.resource_type
              ? humanizeResourceType(finding.resource_type)
              : "—"}
          </Field>
          <Field label="Region">{finding.region || "—"}</Field>
        </div>
      </SectionCard>

      <SectionCard title={ISSUE_SECTION.evidence}>
        {hasResource ? (
          <details>
            <summary className="text-text-neutral-secondary cursor-pointer text-sm">
              The resource as the policy run reported it
            </summary>
            <pre className="bg-bg-neutral-tertiary mt-2 max-h-[480px] overflow-auto rounded-md p-3 text-xs">
              {JSON.stringify(resource, null, 2)}
            </pre>
          </details>
        ) : (
          <p className="text-text-neutral-secondary text-sm">
            The run did not report resource details.
          </p>
        )}
      </SectionCard>

      <SectionCard title={ISSUE_SECTION.context}>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <Field label="Policy">
            {policyHref ? (
              <Link href={policyHref} className={LINK_CLASS}>
                {finding.source_name || "Policy"}
              </Link>
            ) : (
              finding.source_name || "—"
            )}
          </Field>
          <Field label="Rule">
            {finding.check_id ? humanizeCheckId(finding.check_id) : "—"}
          </Field>
          <Field label="First seen">
            {finding.first_seen_at
              ? formatAuditTime(finding.first_seen_at)
              : "—"}
          </Field>
          <Field label="Last seen">
            {finding.last_seen_at ? formatAuditTime(finding.last_seen_at) : "—"}
          </Field>
          <Field label="Resource ID">
            <ReadableId
              value={finding.resource_id || ""}
              label={shortResourceName(finding.resource_id || "") || "—"}
            />
          </Field>
          <Field label="Finding ID">
            <ReadableId value={finding.uid} label="Hover to see or copy" />
          </Field>
        </div>
      </SectionCard>
    </div>
  );
};
