import { describe, expect, it } from "vitest";

import { attentionItems } from "./attention";

const now = new Date("2026-12-11T12:00:00Z");

describe("attentionItems", () => {
  it("is empty when nothing needs a look", () => {
    expect(
      attentionItems({ newCritical: 0, scans: [], alerts: [], now }),
    ).toEqual([]);
    expect(
      attentionItems({ newCritical: null, scans: null, alerts: null, now }),
    ).toEqual([]);
  });

  it("lists new critical issues, recent failed scans and silent alerts", () => {
    const items = attentionItems({
      newCritical: 3,
      scans: [
        { state: "failed", inserted_at: "2026-12-10T00:00:00Z" },
        { state: "failed", inserted_at: "2026-11-01T00:00:00Z" },
        { state: "completed", inserted_at: "2026-12-10T00:00:00Z" },
      ],
      alerts: [
        { enabled: true, recipient_emails: [], slack_channels: [] },
        { enabled: false, recipient_emails: [] },
        { enabled: true, recipient_emails: ["a@example.com"] },
      ],
      now,
    });
    expect(items.map((item) => item.title)).toEqual([
      "3 new critical issues",
      "1 scan failed this week",
      "1 alert won't notify anyone",
    ]);
    expect(items[0].href).toContain("filter%5Bseverity__in%5D=critical");
    expect(items[0].href).toContain("filter%5Bdelta__in%5D=new");
  });
});
