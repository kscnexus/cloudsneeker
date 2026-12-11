import { describe, expect, it } from "vitest";

import { formatApproxDuration, typicalDuration } from "./scan-duration";

describe("scan duration", () => {
  it("takes the median of known durations", () => {
    expect(typicalDuration([5400, null, 3600, 7200])).toBe(5400);
    expect(typicalDuration([600, 1200])).toBe(900);
    expect(typicalDuration([null, 0])).toBeNull();
  });

  it.each([
    [30, "under a minute"],
    [100, "about 5 min"],
    [600, "about 10 min"],
    [3500, "about 55 min"],
    [5400, "about 1.5 h"],
    [7300, "about 2 h"],
  ])("%i seconds reads %s", (seconds, expected) => {
    expect(formatApproxDuration(seconds)).toBe(expected);
  });
});
