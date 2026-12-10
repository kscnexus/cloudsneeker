import { describe, expect, it } from "vitest";

import { duplicatesBuiltInConnection } from "./connection-types";

describe("duplicatesBuiltInConnection", () => {
  it.each([
    ["microsoft365", "M365"],
    ["m365x", "Microsoft 365"],
    ["google-cloud", undefined],
  ])("hides %s / %s", (type, label) => {
    expect(duplicatesBuiltInConnection(type, label)).toBe(true);
  });

  it("keeps a new connection type", () => {
    expect(duplicatesBuiltInConnection("snowflake", "Snowflake")).toBe(false);
  });
});
