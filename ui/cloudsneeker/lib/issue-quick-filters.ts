// Quick filter chips and saved views above the cloud Issues table (T15).
// Chips toggle values in the same URL filters the full filter panel uses.

export interface QuickFilter {
  id: string;
  label: string;
  hint: string;
  param: string;
  value: string;
}

export const QUICK_FILTERS: readonly QuickFilter[] = [
  {
    id: "critical",
    label: "Critical",
    hint: "Critical severity",
    param: "filter[severity__in]",
    value: "critical",
  },
  {
    id: "high",
    label: "High",
    hint: "High severity",
    param: "filter[severity__in]",
    value: "high",
  },
  {
    id: "new",
    label: "New",
    hint: "First found in the latest scan",
    param: "filter[delta__in]",
    value: "new",
  },
  {
    id: "internet",
    label: "Internet-facing",
    hint: "Resources reachable from the internet",
    param: "filter[category__in]",
    value: "internet-exposed",
  },
];

const csv = (value: string | null): string[] =>
  (value ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);

export const isQuickFilterOn = (
  params: URLSearchParams,
  filter: QuickFilter,
): boolean => csv(params.get(filter.param)).includes(filter.value);

/** The query with the chip switched; paging restarts at page 1. */
export const toggleQuickFilter = (
  params: URLSearchParams,
  filter: QuickFilter,
): URLSearchParams => {
  const next = new URLSearchParams(params);
  const values = csv(next.get(filter.param));
  const updated = values.includes(filter.value)
    ? values.filter((value) => value !== filter.value)
    : [...values, filter.value];
  if (updated.length > 0) next.set(filter.param, updated.join(","));
  else next.delete(filter.param);
  next.delete("page");
  return next;
};

// Filters the page sets on its own; they are not the user's choice.
const DEFAULT_FILTERS = new Set(["filter[muted]", "filter[status__in]"]);

/** How many filters the user has set, for the "All filters" button. */
export const activeFilterCount = (params: URLSearchParams): number =>
  Array.from(new Set(params.keys())).filter(
    (key) => key.startsWith("filter[") && !DEFAULT_FILTERS.has(key),
  ).length;

export interface SavedView {
  name: string;
  query: string;
}

export const SAVED_VIEWS_KEY = "cs_issue_views";
export const SAVED_VIEWS_LIMIT = 10;

/** Saved views from storage; anything malformed is dropped. */
export const parseSavedViews = (raw: string | null): SavedView[] => {
  try {
    const value: unknown = JSON.parse(raw ?? "[]");
    return Array.isArray(value)
      ? value.filter(
          (item): item is SavedView =>
            typeof item?.name === "string" && typeof item?.query === "string",
        )
      : [];
  } catch {
    return [];
  }
};

/** Adds or replaces a view by name; newest first, at most 10. */
export const addSavedView = (
  views: SavedView[],
  view: SavedView,
): SavedView[] =>
  [view, ...views.filter((item) => item.name !== view.name)].slice(
    0,
    SAVED_VIEWS_LIMIT,
  );
