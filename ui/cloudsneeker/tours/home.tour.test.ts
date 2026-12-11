import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { HOME_TOUR_TARGETS, homeTour } from "./home.tour";

// The upstream alignment script only scans `ui/lib/tours`; this keeps the
// Home tour's anchors from drifting.
const homeToday = readFileSync(
  join(__dirname, "../components/home-today.tsx"),
  "utf-8",
);

describe("homeTour", () => {
  it("has four steps: grade, fix first, fix card, Ask AI", () => {
    expect(homeTour.steps.map((step) => step.target)).toEqual([
      "grade",
      "fix-first",
      "fix-card",
      "ask-ai",
    ]);
  });

  it.each(Object.entries(HOME_TOUR_TARGETS))("anchors %s on Home", (key) => {
    expect(homeToday).toContain(`tourId(HOME_TOUR_TARGETS.${key})`);
  });
});
