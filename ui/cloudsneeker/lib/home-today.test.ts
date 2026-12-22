import { describe, expect, it } from "vitest";

import {
  countSince,
  fixFirstSentence,
  gradeSentence,
  parseLastVisit,
  sinceLabel,
  unrankedSentence,
} from "./home-today";

describe("home today", () => {
  it("states the grade from the report score", () => {
    expect(gradeSentence("F", 38.4)).toBe("Your grade is F (38/100).");
    expect(gradeSentence("", null)).toBeNull();
  });

  it("says how many issues to start with", () => {
    expect(fixFirstSentence(3)).toBe(
      "Start with these 3 issues: they carry the most risk.",
    );
    expect(fixFirstSentence(1)).toContain("this issue");
    expect(fixFirstSentence(0)).toBe(
      "No recommendations available. Check the full issue lists for open findings.",
    );
  });

  it("never reads as an all-clear when issues could not be ruled out", () => {
    expect(unrankedSentence(false)).toContain("unavailable");
    expect(unrankedSentence(true)).toContain("open issues remain");
  });

  it("counts only what happened after the last visit", () => {
    const items = [
      { at: "2026-12-10T10:00:00Z" },
      { at: "2026-12-08T10:00:00Z" },
      { at: null },
    ];
    const since = new Date("2026-12-09T00:00:00Z");
    expect(countSince(items, (item) => item.at, since)).toBe(1);
    expect(countSince(items, (item) => item.at, null)).toBe(2);
  });

  it("reads the cookie safely and caps long lists", () => {
    expect(parseLastVisit("nope")).toBeNull();
    expect(parseLastVisit("2026-12-09T00:00:00Z")?.toISOString()).toBe(
      "2026-12-09T00:00:00.000Z",
    );
    expect(sinceLabel(1, "failed scan", "failed scans", false)).toBe(
      "1 failed scan",
    );
    expect(sinceLabel(50, "fixed issue", "fixed issues", true)).toBe(
      "50+ fixed issues",
    );
  });
});
