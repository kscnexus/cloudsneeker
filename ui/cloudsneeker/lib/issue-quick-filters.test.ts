import { describe, expect, it } from "vitest";

import {
  activeFilterCount,
  addSavedView,
  isQuickFilterOn,
  parseSavedViews,
  QUICK_FILTERS,
  toggleQuickFilter,
} from "./issue-quick-filters";

const [critical, high] = QUICK_FILTERS;

describe("issue quick filters", () => {
  it("adds and removes a value in the shared filter and resets paging", () => {
    const start = new URLSearchParams("page=3&filter[severity__in]=critical");
    const both = toggleQuickFilter(start, high);
    expect(both.get("filter[severity__in]")).toBe("critical,high");
    expect(both.get("page")).toBeNull();
    expect(isQuickFilterOn(both, high)).toBe(true);

    const none = toggleQuickFilter(toggleQuickFilter(both, high), critical);
    expect(none.has("filter[severity__in]")).toBe(false);
  });

  it("counts only filters the user chose", () => {
    expect(
      activeFilterCount(
        new URLSearchParams(
          "filter[muted]=false&filter[region__in]=eu&filter[severity__in]=high&sort=x",
        ),
      ),
    ).toBe(2);
  });

  it("keeps saved views valid, unique by name and newest first", () => {
    expect(parseSavedViews("not json")).toEqual([]);
    expect(parseSavedViews('[{"name":1},{"name":"A","query":"q"}]')).toEqual([
      { name: "A", query: "q" },
    ]);
    expect(
      addSavedView([{ name: "A", query: "1" }], { name: "A", query: "2" }),
    ).toEqual([{ name: "A", query: "2" }]);
  });
});
