import { describe, expect, it } from "vitest";

import { ISSUE_VIEW, issueSourceLinks } from "./issue-sources";

describe("issueSourceLinks", () => {
  it("links the three issue lists", () => {
    const links = issueSourceLinks(ISSUE_VIEW.ISSUES);
    expect(links.map((link) => link.label)).toEqual([
      "Cloud",
      "Code",
      "Policy",
    ]);
    expect(links[0].href).toMatch(/^\/findings\?/);
    expect(links[1].href).toBe("/application-security/findings");
    expect(links[2].href).toBe("/governance/findings");
  });

  it("links the three triage queues", () => {
    expect(
      issueSourceLinks(ISSUE_VIEW.TRIAGE).map((link) => link.href),
    ).toEqual([
      "/triage",
      "/application-security/triage",
      "/governance/triage",
    ]);
  });
});
