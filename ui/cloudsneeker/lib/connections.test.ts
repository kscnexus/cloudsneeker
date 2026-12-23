import { describe, it, expect } from "vitest";

import type { ProviderProps } from "@/types/providers";

import {
  identity,
  health,
  category,
  displayId,
  inventoryRows,
  filterRows,
} from "./connections";

const repo = "git@bitbucket.org:team/app.git";
const p = {
  id: "1",
  attributes: {
    uid: repo,
    provider: "iac",
    alias: "team/app",
    connection: { connected: false, last_checked_at: null },
  },
  relationships: { secret: { data: null } },
} as unknown as ProviderProps;
describe("connection inventory", () => {
  it("matches repository transports without merging different hosts or owners", () => {
    expect(identity("iac", repo)).toBe(
      identity("iac", "https://bitbucket.org/team/app.git/"),
    );
    expect(identity("iac", repo)).not.toBe(
      identity("iac", "https://github.com/team/app"),
    );
    expect(identity("iac", repo)).not.toBe(
      identity("iac", "git@bitbucket.org:another/app.git"),
    );
    expect(
      displayId("iac", "https://user:secret@example.com/team/app.git?token=x"),
    ).toBe("example.com/team/app");
    expect(identity("aws", "123")).not.toBe(identity("gcp", "123"));
  });
  it("does not turn missing checks into credential failures", () => {
    expect(health(false, null, false)).toBe("Setup required");
    expect(health(false, null, true)).toBe("Never tested");
    expect(health(false, "2026-01-01", true)).toBe("Connection unavailable");
    expect(health(true, null, true)).toBe("Connected");
    expect(health(false, null, true, "disabled")).toBe("Disabled");
    expect(health(false, "y", true, "authentication_failed")).toBe(
      "Authentication failed",
    );
  });
  it("separates hosting accounts from repositories and registries", () => {
    expect(category("iac")).toBe("Repositories");
    expect(category("image")).toBe("Container registries");
    expect(category("aws")).toBe("Cloud accounts");
    expect(category("github")).toBe("SaaS applications");
  });
  it("matches names, hosts and groups and preserves both candidates", () => {
    const rows = inventoryRows(
      [
        p,
        {
          ...p,
          id: "2",
          attributes: {
            ...p.attributes,
            uid: "https://bitbucket.org/team/app",
          },
        },
      ],
      {},
      {},
    );
    expect(rows.map((r) => r.name)).toEqual(["app", "app"]);
    expect(rows.every((r) => r.duplicate)).toBe(true);
    expect(filterRows(rows, "BITBUCKET", "Repositories", "", "")).toHaveLength(
      2,
    );
    expect(filterRows(rows, "team/app", "", "Connected", "")).toHaveLength(0);
    expect(filterRows(rows, "", "", "", "missing")).toHaveLength(0);
  });
});
