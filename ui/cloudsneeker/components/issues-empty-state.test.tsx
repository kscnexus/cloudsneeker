import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { IssuesEmptyState } from "./issues-empty-state";

describe("IssuesEmptyState", () => {
  it("keeps severity when clearing a failed search", () => {
    render(
      <IssuesEmptyState
        filters={{ "filter[search]": "bad", "filter[severity__in]": "high" }}
      />,
    );
    expect(screen.getByRole("link", { name: "Clear search" })).toHaveAttribute(
      "href",
      "/findings?filter%5Bseverity__in%5D=high",
    );
  });
  it("offers a scan when nothing is filtered", () => {
    render(
      <IssuesEmptyState
        filters={{ "filter[muted]": "false", "filter[status__in]": "FAIL" }}
      />,
    );
    expect(screen.getByText("No open issues")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Run a scan" })).toHaveAttribute(
      "href",
      "/scans?launchScan=true",
    );
  });

  it("offers to clear filters that hide everything", () => {
    render(
      <IssuesEmptyState
        filters={{
          "filter[muted]": "false",
          "filter[status__in]": "FAIL",
          "filter[severity__in]": "critical",
        }}
      />,
    );
    expect(
      screen.getByText("No issues match these filters"),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Clear filters" })).toBeVisible();
  });
});
