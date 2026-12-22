import { describe, expect, it } from "vitest";

import { isInactiveSchedule, isStuckScan, notifiesNoOne } from "./guardrails";

const now = new Date("2026-12-10T12:00:00Z");

describe("isStuckScan", () => {
  it("flags a scan queued for more than 2 hours", () => {
    expect(
      isStuckScan(
        { state: "available", inserted_at: "2026-12-10T09:00:00Z" },
        now,
      ),
    ).toBe(true);
  });

  it("counts from the scheduled time when there is one", () => {
    expect(
      isStuckScan(
        {
          state: "available",
          inserted_at: "2026-12-01T00:00:00Z",
          scheduled_at: "2026-12-10T11:00:00Z",
        },
        now,
      ),
    ).toBe(false);
  });

  it("ignores running and finished scans", () => {
    expect(
      isStuckScan(
        { state: "executing", inserted_at: "2026-12-01T00:00:00Z" },
        now,
      ),
    ).toBe(false);
  });
});

describe("isInactiveSchedule", () => {
  it("is inactive without a schedule or a next run", () => {
    expect(isInactiveSchedule(undefined)).toBe(true);
    expect(isInactiveSchedule({ nextScanAt: null })).toBe(true);
    expect(isInactiveSchedule({ nextScanAt: "2026-01-02T10:00:00Z" })).toBe(
      false,
    );
  });
});

describe("notifiesNoOne", () => {
  it("is true only with no recipients and no channels", () => {
    expect(notifiesNoOne({ recipient_emails: [], slack_channels: [] })).toBe(
      true,
    );
    expect(notifiesNoOne({})).toBe(true);
    expect(notifiesNoOne({ recipient_emails: ["a@example.com"] })).toBe(false);
    expect(notifiesNoOne({ slack_channels: [{ id: "C1" }] })).toBe(false);
  });
});
