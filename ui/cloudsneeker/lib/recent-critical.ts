import { unstable_rethrow } from "next/navigation";

import { FINDING_AREA } from "@/cloudsneeker/types/area-findings";

export const VISIT_AREAS = [
  FINDING_AREA.CLOUD,
  FINDING_AREA.APPLICATION_SECURITY,
] as const;
export type VisitArea = (typeof VISIT_AREAS)[number];
export const VISIT_LIMIT = 50;

export interface VisitWindow {
  since: string | null;
  through: string;
}

export interface VisitView extends VisitWindow {
  cloud?: number;
  code?: number;
}

export const recentCriticalHref = ({
  since,
  through,
  cloud,
  code,
}: VisitView): string => {
  const query = new URLSearchParams({ through });
  if (since) query.set("since", since);
  if (cloud && cloud > 1) query.set("cloud", String(cloud));
  if (code && code > 1) query.set("code", String(code));
  return `/recent-critical?${query.toString()}`;
};

const isInstant = (value: unknown): value is string =>
  typeof value === "string" &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value) &&
  Number.isFinite(Date.parse(value)) &&
  new Date(value).toISOString() === value;

const pageNumber = (value: unknown) =>
  typeof value === "string" && /^[1-9]\d{0,6}$/.test(value) ? Number(value) : 1;

/** Invalid or incomplete links must never silently broaden the time window. */
export const readVisit = (
  params: Record<string, string | string[] | undefined>,
): VisitView | null => {
  const { since, through } = params;
  if (
    !isInstant(through) ||
    (since !== undefined && (!isInstant(since) || since > through))
  )
    return null;
  return {
    since: since ?? null,
    through,
    cloud: pageNumber(params.cloud),
    code: pageNumber(params.code),
  };
};

export const criticalVisitQuery = (area: VisitArea, visit: VisitView) => ({
  "filter[area]": area,
  "filter[severity__in]": "critical",
  "filter[first_seen_at__gt]": visit.since ?? undefined,
  "filter[first_seen_at__lte]": visit.through,
  "page[number]": String(
    (area === FINDING_AREA.CLOUD ? visit.cloud : visit.code) ?? 1,
  ),
  "page[size]": String(VISIT_LIMIT),
  sort: "-first_seen_at",
});

/** Keep a failed area distinct from a healthy empty list. */
export const unavailableVisitSource = (error: unknown): null => {
  unstable_rethrow(error);
  return null;
};
