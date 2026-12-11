import { describe, expect, it } from "vitest";

import { INTEGRATION_STATE, integrationStatus } from "./integration-status";

const now = new Date("2026-12-11T12:00:00Z");

describe("integrationStatus", () => {
  it("is not connected without an entry", () => {
    expect(integrationStatus([], "jira", now)).toEqual({
      state: INTEGRATION_STATE.NOT_CONNECTED,
      checked: null,
    });
  });

  it("is connected when any entry connects, with the latest check", () => {
    const status = integrationStatus(
      [
        {
          integration_type: "amazon_s3",
          connected: false,
          connection_last_checked_at: "2026-12-01T12:00:00Z",
        },
        {
          integration_type: "amazon_s3",
          connected: true,
          connection_last_checked_at: "2026-12-11T10:00:00Z",
        },
        {
          integration_type: "jira",
          connected: true,
          connection_last_checked_at: "2026-12-11T11:59:00Z",
        },
      ],
      "amazon_s3",
      now,
    );
    expect(status.state).toBe(INTEGRATION_STATE.CONNECTED);
    expect(status.checked).toMatch(/^Last checked /);
    expect(status.checked).toBe("Last checked 2 h ago");
  });

  it("flags entries that never connect", () => {
    expect(
      integrationStatus(
        [
          {
            integration_type: "jira",
            connected: false,
            connection_last_checked_at: null,
          },
        ],
        "jira",
        now,
      ).state,
    ).toBe(INTEGRATION_STATE.FAILING);
  });
});
