import { describe, expect, it } from "vitest";

import { formatCount, formatShortRelative, pageTitle, plural } from "./format";

describe("format", () => {
  it("adds thousands separators", () => {
    expect(formatCount(47825)).toBe("47,825");
    expect(formatCount("39930")).toBe("39,930");
    expect(formatCount("n/a")).toBe("n/a");
    expect(formatCount(null)).toBe("");
  });

  it("pluralizes with the count", () => {
    expect(plural(1, "issue")).toBe("1 issue");
    expect(plural(2400, "issue")).toBe("2,400 issues");
    expect(plural(2, "policy", "policies")).toBe("2 policies");
  });

  it("shows compact relative time", () => {
    const now = new Date("2026-12-10T12:00:00Z");
    expect(formatShortRelative("2026-12-10T11:59:50Z", now)).toBe("just now");
    expect(formatShortRelative("2026-12-10T10:00:00Z", now)).toBe("2 h ago");
    expect(formatShortRelative("2026-12-07T12:00:00Z", now)).toBe("3 d ago");
    expect(formatShortRelative("2026-12-10T12:05:00Z", now)).toBe("in 5 min");
    expect(formatShortRelative("bad", now)).toBe("");
  });

  it("names the browser tab", () => {
    expect(pageTitle("Issues")).toBe("Issues · Cloudsneeker");
  });
});
