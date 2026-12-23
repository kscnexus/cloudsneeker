import { cookies } from "next/headers";
import Link from "next/link";
import { Suspense } from "react";

import {
  listAreaFindings,
  listFindingTriages,
} from "@/cloudsneeker/actions/finding-triage";
import { areaTriagePageHref } from "@/cloudsneeker/lib/area-findings";
import {
  loadCloudScans,
  loadCriticalFindings,
} from "@/cloudsneeker/lib/dashboard-data";
import {
  isListResponse,
  openFindingsHref,
  responseCount,
  responseList,
} from "@/cloudsneeker/lib/findings-links";
import { formatShortRelative, plural } from "@/cloudsneeker/lib/format";
import {
  countSince,
  FIX_FIRST_LIMIT,
  fixFirstSentence,
  gradeSentence,
  LAST_VISIT_COOKIE,
  parseLastVisit,
  sinceLabel,
  unrankedSentence,
} from "@/cloudsneeker/lib/home-today";
import {
  criticalVisitQuery,
  recentCriticalHref,
  unavailableVisitSource,
  VISIT_AREAS,
  VISIT_LIMIT,
} from "@/cloudsneeker/lib/recent-critical";
import { TERMS } from "@/cloudsneeker/terms";
import { HOME_TOUR_TARGETS, homeTour } from "@/cloudsneeker/tours/home.tour";
import { FINDING_AREA } from "@/cloudsneeker/types/area-findings";
import type { FindingTriageResource } from "@/cloudsneeker/types/finding-triage";
import { Button } from "@/components/shadcn";
import { Skeleton } from "@/components/shadcn/skeleton/skeleton";

import { HomeTour } from "./home-tour";
import { LastVisitMarker } from "./last-visit-marker";
import { loadRiskOverview } from "./risk-overview";
import { gradeTone } from "./risk-overview-panel";
import { SectionCard } from "./section-card";
import { StandardSeverityBadge } from "./standard/standard-severity-badge";
import { StatTile } from "./stat-tile";
import { TermHint } from "./term-hint";

const tourId = (target: string) => `${homeTour.id}-${target}`;

const ASK_AI_FIX_FIRST_HREF = `/lighthouse?${new URLSearchParams({
  prompt: "What should I fix first, and why?",
}).toString()}`;

/** Items read per list for "Since your last visit"; more shows as "N+". */
const SINCE_LIMIT = 50;

export const HomeTodaySSR = async () => {
  // Start the next window here, so a slow render cannot skip new findings.
  const through = new Date().toISOString();
  const cookieStore = await cookies();
  const lastVisit = parseLastVisit(cookieStore.get(LAST_VISIT_COOKIE)?.value);
  const since =
    lastVisit && lastVisit.toISOString() <= through ? lastVisit : null;
  const visit = { since: since?.toISOString() ?? null, through };
  const [{ model }, scans, criticalCounts, fixedResponse] = await Promise.all([
    loadRiskOverview(),
    loadCloudScans(SINCE_LIMIT),
    Promise.all(
      VISIT_AREAS.map(async (area) => {
        const result = await listAreaFindings({
          ...criticalVisitQuery(area, visit),
          "page[size]": "1",
        }).catch(unavailableVisitSource);
        return isListResponse(result) ? responseCount(result) : null;
      }),
    ),
    listFindingTriages({
      "filter[status]": "resolved",
      sort: "-status_changed_at",
      "page[size]": String(SINCE_LIMIT),
    }),
  ]);
  const now = Date.now();

  const lastScan = (scans ?? []).find(
    (scan) => scan.attributes.state === "completed",
  );
  const nextScan = (scans ?? [])
    .filter(
      (scan) =>
        scan.attributes.state === "scheduled" &&
        scan.attributes.scheduled_at &&
        new Date(scan.attributes.scheduled_at).getTime() > now,
    )
    .sort((a, b) =>
      String(a.attributes.scheduled_at).localeCompare(
        String(b.attributes.scheduled_at),
      ),
    )[0];

  const [cloudCount, codeCount] = criticalCounts;
  const complete = cloudCount !== null && codeCount !== null;
  const incomplete =
    cloudCount === null && codeCount === null
      ? "Cloud and Code unavailable"
      : cloudCount === null
        ? `${codeCount} in Code, Cloud unavailable`
        : `${cloudCount} in Cloud, Code unavailable`;
  const recentCount = criticalCounts.reduce<number>(
    (total, count) => total + (count ?? 0),
    0,
  );
  const fixed = isListResponse(fixedResponse)
    ? responseList<FindingTriageResource>(fixedResponse)
    : [];
  const failedScans = (scans ?? []).filter(
    (scan) => scan.attributes.state === "failed",
  );
  const sinceItems = [
    {
      label: complete
        ? sinceLabel(
            Math.min(recentCount, VISIT_LIMIT),
            "new critical issue",
            "new critical issues",
            recentCount > VISIT_LIMIT,
          )
        : `New critical issues · incomplete data (${incomplete})`,
      href: recentCriticalHref(visit),
    },
    {
      label: sinceLabel(
        countSince(fixed, (item) => item.attributes.status_changed_at, since),
        "fixed issue",
        "fixed issues",
        fixed.length >= SINCE_LIMIT,
      ),
      href: areaTriagePageHref(FINDING_AREA.CLOUD, "resolved"),
    },
    {
      label: sinceLabel(
        countSince(
          failedScans,
          (scan) => scan.attributes.completed_at ?? scan.attributes.inserted_at,
          since,
        ),
        "failed scan",
        "failed scans",
        false,
      ),
      href: "/scans",
    },
  ];

  const fixFirst = (model?.topRisks ?? []).slice(0, FIX_FIRST_LIMIT);
  const grade = model ? gradeSentence(model.grade, model.score) : null;
  // All-clear only when the report and both live critical lists agree.
  const allClear =
    model !== null &&
    fixFirst.length === 0 &&
    model.domains.every((domain) => domain.openIssues === 0) &&
    complete &&
    recentCount === 0 &&
    // Older open issues cannot be ruled out by a zero in this window.
    (
      await Promise.all(
        VISIT_AREAS.map((area) =>
          loadCriticalFindings(area, 1).catch(unavailableVisitSource),
        ),
      )
    ).every((rows) => rows?.length === 0);
  const scanText = [
    lastScan?.attributes.completed_at
      ? `Last scan finished ${formatShortRelative(lastScan.attributes.completed_at)}.`
      : "No finished scan yet.",
    nextScan?.attributes.scheduled_at
      ? `Next scan ${formatShortRelative(nextScan.attributes.scheduled_at)}.`
      : "",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <div className="flex flex-col gap-6">
      {complete ? <LastVisitMarker through={through} /> : null}
      <SectionCard
        title="What to do today"
        actions={
          <>
            <Button asChild size="sm" variant="outline">
              <Link
                href={ASK_AI_FIX_FIRST_HREF}
                data-tour-id={tourId(HOME_TOUR_TARGETS.ASK_AI)}
              >
                {TERMS.askAi}
              </Link>
            </Button>
            {fixFirst.length > 0 ? <HomeTour /> : null}
          </>
        }
      >
        <p
          className="text-text-neutral-primary text-base"
          data-tour-id={tourId(HOME_TOUR_TARGETS.GRADE)}
        >
          {grade ? (
            <>
              <strong>{grade}</strong> <TermHint label="Grade" />
            </>
          ) : null}{" "}
          {fixFirst.length > 0 || allClear ? (
            fixFirstSentence(fixFirst.length)
          ) : (
            <>
              {unrankedSentence(model !== null)}{" "}
              <Link
                className="underline underline-offset-2"
                href={openFindingsHref()}
              >
                See live findings
              </Link>
            </>
          )}
        </p>
        <p className="text-text-neutral-secondary text-sm">{scanText}</p>
      </SectionCard>

      {fixFirst.length > 0 ? (
        <SectionCard
          title="Fix these first"
          description="The open issues that carry the most risk in your latest report."
        >
          <ul
            className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3"
            data-tour-id={tourId(HOME_TOUR_TARGETS.FIX_FIRST)}
          >
            {fixFirst.map((risk, index) => (
              <li
                key={risk.checkId}
                className="border-border-neutral-secondary flex flex-col gap-2 rounded-lg border p-3"
                data-tour-id={
                  index === 0 ? tourId(HOME_TOUR_TARGETS.FIX_CARD) : undefined
                }
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="text-text-neutral-primary text-sm font-medium">
                    {risk.title}
                  </span>
                  <StandardSeverityBadge severity={risk.severity} />
                </div>
                {risk.resources !== null ? (
                  <span className="text-text-neutral-secondary text-xs">
                    {plural(risk.resources, "affected item", "affected items")}
                  </span>
                ) : null}
                <div className="mt-auto">
                  <Button asChild size="xs">
                    <Link href={risk.href}>See how to fix</Link>
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        </SectionCard>
      ) : null}

      <SectionCard
        title="Since your last visit"
        description={
          since
            ? `Changes after ${formatShortRelative(since)}. Critical issues include Cloud and Code.`
            : "Your first visit here. Critical issues include all currently open Cloud and Code occurrences with a first-seen time."
        }
      >
        <ul className="flex flex-wrap gap-x-6 gap-y-2 text-sm">
          {sinceItems.map((item) => (
            <li key={item.href}>
              <Link className="underline underline-offset-2" href={item.href}>
                {item.label}
              </Link>
            </li>
          ))}
        </ul>
      </SectionCard>

      {model && model.domains.some((domain) => domain.hasData) ? (
        <ul
          aria-label="Areas"
          className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4"
        >
          {model.domains
            .filter((domain) => domain.hasData)
            .map((domain) => (
              <li key={domain.domain} className="min-w-0">
                <StatTile
                  label={domain.label}
                  value={domain.grade || "—"}
                  tone={gradeTone(domain.score)}
                  hint={plural(domain.openIssues, "open issue", "open issues")}
                  href={domain.href}
                />
              </li>
            ))}
        </ul>
      ) : null}
    </div>
  );
};

const HomeTodaySkeleton = () => (
  <div className="flex flex-col gap-6">
    <Skeleton className="h-24 rounded-xl" />
    <Skeleton className="h-48 rounded-xl" />
  </div>
);

/** Home's first screen: what to fix today and what changed. */
export const HomeToday = () => (
  <Suspense fallback={<HomeTodaySkeleton />}>
    <HomeTodaySSR />
  </Suspense>
);
