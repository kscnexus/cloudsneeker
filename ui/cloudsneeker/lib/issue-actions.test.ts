import { describe, expect, it } from "vitest";

import { askAiHref, needsReason, ownerName } from "./issue-actions";

describe("issue actions", () => {
  it("names the owner, or says assigned when the name is not visible", () => {
    expect(ownerName("u1", { u1: "Ana" })).toBe("Ana");
    expect(ownerName("u2", { u1: "Ana" })).toBe("Assigned");
    expect(ownerName(null, {})).toBe("—");
  });

  it("asks for a reason only when closing an issue as accepted or not a problem", () => {
    expect(needsReason("risk_accepted")).toBe(true);
    expect(needsReason("false_positive")).toBe(true);
    expect(needsReason("resolved")).toBe(false);
  });

  it("builds an Ask AI link with the issue as the question", () => {
    const href = askAiHref("S3 bucket is public", "logs");
    expect(href.startsWith("/lighthouse?prompt=")).toBe(true);
    expect(new URL(href, "https://x.test").searchParams.get("prompt")).toBe(
      'Explain this issue and how to fix it: "S3 bucket is public" on logs.',
    );
  });
});
