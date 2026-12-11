import { describe, expect, it } from "vitest";

import {
  GETTING_STARTED_STEP,
  gettingStartedSteps,
  parseOpenedSteps,
} from "./getting-started";

const none = { connections: 0, completedScans: 0, alerts: 0, people: 1 };

describe("gettingStartedSteps", () => {
  it("lists six steps, none done for a new workspace", () => {
    const steps = gettingStartedSteps(none, []);
    expect(steps.map((step) => step.label)).toEqual([
      "Connect an account",
      "Run the first scan",
      "Review the top 3 issues",
      "Assign one issue",
      "Set up an alert",
      "Invite your team",
    ]);
    expect(steps.every((step) => !step.done)).toBe(true);
  });

  it("ticks steps from data and from opened steps", () => {
    const steps = gettingStartedSteps(
      { connections: 2, completedScans: 1, alerts: 1, people: 3 },
      [GETTING_STARTED_STEP.REVIEW],
    );
    expect(steps.filter((step) => !step.done).map((step) => step.id)).toEqual([
      GETTING_STARTED_STEP.ASSIGN,
    ]);
  });

  it("keeps unknown facts open", () => {
    expect(
      gettingStartedSteps(
        { connections: null, completedScans: null, alerts: null, people: null },
        [],
      ).some((step) => step.done),
    ).toBe(false);
  });

  it("reads stored opened steps safely", () => {
    expect(parseOpenedSteps('["review"]')).toEqual(["review"]);
    expect(parseOpenedSteps("not json")).toEqual([]);
    expect(parseOpenedSteps(null)).toEqual([]);
  });
});
