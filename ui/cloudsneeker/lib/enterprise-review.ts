import type { PlanLimits } from "../types/operator";

import {
  APPSEC_SEGMENT,
  appSecFindingsHref,
  appSecFindingsQuery,
  DEFAULT_APPSEC_FINDING_FILTERS,
  type AppSecFindingFilters,
} from "./appsec";
import { PLAN_LIMITS } from "./entitlements";

export const queueLinks = () => {
  const entries: [string, Partial<AppSecFindingFilters>][] = [
    ["Overdue", { overdue: true }],
    ["Urgent", { priorities: ["urgent"] }],
    ["High", { priorities: ["high"] }],
    ["Medium", { priorities: ["medium"] }],
    ["Remediating", { triage: "remediating" }],
  ];
  return entries.map(([label, selection]) => ({
    label,
    href: appSecFindingsHref(APPSEC_SEGMENT.FINDINGS, selection),
    query: appSecFindingsQuery(null, {
      ...DEFAULT_APPSEC_FINDING_FILTERS,
      ...selection,
    }),
  }));
};

export const previewLimits = (
  plan: PlanLimits,
  seats: string,
  overrides: Record<string, string>,
): PlanLimits => {
  const limits = { ...plan };
  if (seats.trim()) limits.users = Number(seats);
  for (const key of PLAN_LIMITS) {
    const value = overrides[key]?.trim().toLowerCase();
    if (value) limits[key] = value === "unlimited" ? null : Number(value);
  }
  return limits;
};

export async function mapBounded<T, U>(
  items: T[],
  limit: number,
  read: (item: T) => Promise<U>,
): Promise<U[]> {
  if (!Number.isInteger(limit) || limit < 1)
    throw new RangeError("Invalid concurrency");
  const results: U[] = [];
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(items.length, limit) }, async () => {
      while (next < items.length) {
        const index = next++;
        results[index] = await read(items[index]);
      }
    }),
  );
  return results;
}
