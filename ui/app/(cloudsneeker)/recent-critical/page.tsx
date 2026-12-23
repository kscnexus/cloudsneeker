import { AlertTriangle } from "lucide-react";
import Link from "next/link";

import { listAreaFindings } from "@/cloudsneeker/actions/finding-triage";
import { LocalDate } from "@/cloudsneeker/components/local-date";
import { PageHeader } from "@/cloudsneeker/components/page-header";
import { PageNav } from "@/cloudsneeker/components/page-nav";
import { SectionCard } from "@/cloudsneeker/components/section-card";
import { areaFindingHref } from "@/cloudsneeker/lib/area-findings";
import {
  isListResponse,
  responseCount,
  responseList,
} from "@/cloudsneeker/lib/findings-links";
import { plural } from "@/cloudsneeker/lib/format";
import {
  criticalVisitQuery,
  readVisit,
  recentCriticalHref,
  unavailableVisitSource,
  VISIT_AREAS,
  VISIT_LIMIT,
} from "@/cloudsneeker/lib/recent-critical";
import {
  type AreaFindingResource,
  FINDING_AREA,
} from "@/cloudsneeker/types/area-findings";
import { ContentLayout } from "@/components/shadcn/content-layout";

interface PageProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

export default async function RecentCriticalPage({ searchParams }: PageProps) {
  const visit = readVisit(await searchParams);
  const back = (
    <Link href="/" className="text-sm underline underline-offset-2">
      Back to Home
    </Link>
  );
  if (!visit) {
    return (
      <ContentLayout title="New critical issues" icon={<AlertTriangle />}>
        <PageHeader
          description="Invalid visit window. Open this list again from Home."
          actions={back}
        />
      </ContentLayout>
    );
  }
  const results = await Promise.all(
    VISIT_AREAS.map(async (area) => {
      const response = await listAreaFindings(
        criticalVisitQuery(area, visit),
      ).catch(unavailableVisitSource);
      const count = isListResponse(response) ? responseCount(response) : null;
      const rows = responseList<AreaFindingResource>(response);
      return { area, count, rows };
    }),
  );

  return (
    <ContentLayout title="New critical issues" icon={<AlertTriangle />}>
      <PageHeader
        description="Currently open, unmuted critical occurrences from the latest Cloud and Code results. Resolved issues can drop off this list."
        actions={back}
        meta={[
          {
            label: "First seen after",
            value: visit.since ?? "First visit · no lower limit",
          },
          { label: "Through", value: visit.through },
        ]}
      />
      {results.every(({ count }) => count === 0) ? (
        <p>No new critical issues.</p>
      ) : (
        <div className="flex flex-col gap-6">
          {results.map(({ area, count, rows }) => {
            const cloud = area === FINDING_AREA.CLOUD;
            const name = cloud ? "Cloud" : "Code";
            const key = cloud ? "cloud" : "code";
            const page = visit[key] ?? 1;
            const hrefFor = (number: number) =>
              recentCriticalHref({ ...visit, [key]: number });
            return (
              <SectionCard
                key={area}
                title={name}
                description={
                  count === null ? undefined : plural(count, "occurrence")
                }
              >
                {count === null ? (
                  <p role="status">
                    {name} results are unavailable. Try again later.
                  </p>
                ) : count === 0 ? (
                  <p>No new critical issues in {name}.</p>
                ) : !rows.length ? (
                  <Link href={hrefFor(1)} className="underline">
                    Return to the first {name} page
                  </Link>
                ) : (
                  <>
                    <ul className="divide-border-neutral-secondary divide-y">
                      {rows.map(({ id, attributes: item }) => (
                        <li
                          key={id}
                          className="flex flex-wrap items-center justify-between gap-3 py-3 text-sm"
                        >
                          <div className="flex min-w-0 flex-1 basis-64 flex-col gap-1 break-words">
                            <span className="font-medium">
                              {item.title || item.check_id}
                            </span>
                            <span className="text-text-neutral-secondary">
                              {[
                                item.source_name,
                                item.resource_name || item.resource_id,
                                item.location,
                              ]
                                .filter(Boolean)
                                .join(" · ")}
                            </span>
                            <span className="text-text-neutral-tertiary">
                              First seen{" "}
                              <LocalDate value={item.first_seen_at} />
                            </span>
                          </div>
                          <Link
                            href={areaFindingHref(area, {
                              uid: item.uid,
                              checkId: item.check_id,
                            })}
                            className="underline underline-offset-2"
                          >
                            {cloud ? "View check group" : "View rule findings"}
                          </Link>
                        </li>
                      ))}
                    </ul>
                    <PageNav
                      page={page}
                      pages={Math.ceil(count / VISIT_LIMIT)}
                      hrefFor={hrefFor}
                      noun={name + " occurrences"}
                    />
                  </>
                )}
              </SectionCard>
            );
          })}
        </div>
      )}
    </ContentLayout>
  );
}
