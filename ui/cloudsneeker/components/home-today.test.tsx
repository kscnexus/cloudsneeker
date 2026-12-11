import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: () => ({ value: "2026-12-09T00:00:00Z" }),
  }),
}));
vi.mock("./risk-overview", () => ({
  loadRiskOverview: async () => ({
    refreshing: false,
    model: {
      grade: "F",
      score: 38,
      topRisks: [
        {
          checkId: "s3_bucket_public_access",
          title: "S3 bucket is public",
          severity: "critical",
          findings: 4,
          resources: 3,
          service: "s3",
          href: "/findings?filter[check_id__in]=s3_bucket_public_access",
        },
      ],
      domains: [
        {
          domain: "cloud",
          label: "Cloud security",
          score: 38,
          grade: "F",
          openIssues: 120,
          critical: 4,
          high: 10,
          coverage: "",
          href: "/cloud-security",
          hasData: true,
        },
      ],
    },
  }),
}));
vi.mock("./risk-overview-panel", () => ({ gradeTone: () => "neutral" }));
vi.mock("@/cloudsneeker/lib/dashboard-data", () => ({
  loadCloudScans: async () => [
    {
      id: "s1",
      attributes: {
        state: "completed",
        completed_at: "2026-12-10T08:00:00Z",
        inserted_at: "2026-12-10T07:00:00Z",
        scheduled_at: null,
      },
    },
    {
      id: "s2",
      attributes: {
        state: "failed",
        completed_at: "2026-12-10T09:00:00Z",
        inserted_at: "2026-12-10T09:00:00Z",
        scheduled_at: null,
      },
    },
  ],
  loadCriticalFindings: async (area: string) =>
    area === "cloud"
      ? [
          { attributes: { first_seen_at: "2026-12-10T01:00:00Z" } },
          { attributes: { first_seen_at: "2026-12-01T01:00:00Z" } },
        ]
      : [],
}));
vi.mock("@/cloudsneeker/actions/finding-triage", () => ({
  listFindingTriages: async () => ({
    data: [{ attributes: { status_changed_at: "2026-12-10T02:00:00Z" } }],
    meta: { pagination: { count: 1 } },
  }),
}));

import { HomeTodaySSR } from "./home-today";

describe("HomeToday", () => {
  it("leads with the grade, what to fix first and what changed", async () => {
    render(await HomeTodaySSR());

    expect(screen.getByText("Your grade is F (38/100).")).toBeInTheDocument();
    expect(screen.getByText("S3 bucket is public")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "See how to fix" }),
    ).toHaveAttribute(
      "href",
      "/findings?filter[check_id__in]=s3_bucket_public_access",
    );
    expect(screen.getByText("1 new critical issue")).toBeInTheDocument();
    expect(screen.getByText("1 fixed issue")).toBeInTheDocument();
    expect(screen.getByText("1 failed scan")).toBeInTheDocument();
    expect(screen.getByText("Cloud security")).toBeInTheDocument();
  });
});
