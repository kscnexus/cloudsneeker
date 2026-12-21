import { describe, expect, it } from "vitest";

import { parseAppSecFindingFilters, appSecFindingsQuery } from "./appsec";
import { queueLinks, previewLimits, mapBounded } from "./enterprise-review";
describe("enterprise workflows", () => {
  it("uses identical app filters for totals and destinations", () => {
    const links = queueLinks();
    expect(links).toHaveLength(5);
    for (const { href, query } of links) {
      const filters = parseAppSecFindingFilters(
        Object.fromEntries(new URL(href, "https://example.org").searchParams),
      );
      expect(appSecFindingsQuery(null, filters)).toEqual(query);
      expect(href).toContain("?");
    }
  });
  it("shows overrides before seats, preserves zero and unlimited", () => {
    expect(
      previewLimits({ users: 5, providers: 10 }, "8", {
        users: "0",
        providers: "unlimited",
      }),
    ).toMatchObject({ users: 0, providers: null });
    expect(previewLimits({ users: 5 }, "8", { users: "" }).users).toBe(8);
    expect(previewLimits({ users: 5 }, "", {}).users).toBe(5);
  });
  it("bounds concurrent work and preserves order", async () => {
    let active = 0,
      peak = 0;
    const result = await mapBounded([1, 2, 3, 4, 5], 2, async (n) => {
      peak = Math.max(peak, ++active);
      await new Promise((r) => setTimeout(r, 6 - n));
      active--;
      return n * 2;
    });
    expect(peak).toBe(2);
    expect(result).toEqual([2, 4, 6, 8, 10]);
  });
});
