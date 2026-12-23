import { render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  noReport: false,
  previous: "2026-12-09T00:00:00Z",
  list: vi.fn(),
  codeCount: 0 as number | null,
  cloudCount: 1,
}));

vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: () => ({ value: mocks.previous }),
  }),
}));
vi.mock("./risk-overview", () => ({
  loadRiskOverview: async () => ({
    refreshing: false,
    model: mocks.noReport
      ? null
      : {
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
  loadCriticalFindings: async () => [],
}));
vi.mock("@/cloudsneeker/actions/finding-triage", () => ({
  listAreaFindings: mocks.list,
  listFindingTriages: async () => ({
    data: [{ attributes: { status_changed_at: "2026-12-10T02:00:00Z" } }],
    meta: { pagination: { count: 1 } },
  }),
}));

import { HomeTodaySSR } from "./home-today";

describe("HomeToday", () => {
  beforeEach(() => {
    mocks.noReport = false;
    mocks.previous = "2026-12-09T00:00:00Z";
    vi.setSystemTime(new Date("2026-12-12T00:00:00Z"));
    mocks.codeCount = 0;
    mocks.cloudCount = 1;
    mocks.list.mockImplementation(async (params: Record<string, string>) => {
      const count =
        params["filter[area]"] === "cloud" ? mocks.cloudCount : mocks.codeCount;
      return count === null
        ? { error: "offline" }
        : { data: [], meta: { pagination: { count } } };
    });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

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

  it("says the report is unavailable instead of giving an all-clear", async () => {
    mocks.noReport = true;
    mocks.codeCount = 1;
    render(await HomeTodaySSR());

    expect(
      screen.queryByText(/No open issues need attention/),
    ).not.toBeInTheDocument();
    expect(screen.getByText(/risk report is unavailable/)).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "See live findings" }),
    ).toHaveAttribute("href", expect.stringMatching(/^\/findings\?/));
  });

  it("keeps the previous cutoff on the two-area link after recording this visit", async () => {
    mocks.previous = "2026-12-09T05:30:00+05:30";
    mocks.codeCount = 1;
    render(await HomeTodaySSR());
    const link = screen.getByRole("link", { name: "2 new critical issues" });
    const url = new URL(link.getAttribute("href")!, "http://localhost");
    expect(url.pathname).toBe("/recent-critical");
    expect(url.searchParams.get("since")).toBe("2026-12-09T00:00:00.000Z");
    expect(url.searchParams.get("through")).toBe("2026-12-12T00:00:00.000Z");
    for (const area of ["cloud", "application_security"]) {
      expect(mocks.list).toHaveBeenCalledWith(
        expect.objectContaining({
          "filter[area]": area,
          "filter[first_seen_at__gt]": url.searchParams.get("since"),
          "filter[first_seen_at__lte]": url.searchParams.get("through"),
          "filter[severity__in]": "critical",
          "page[size]": "1",
        }),
      );
    }
    expect(decodeURIComponent(document.cookie)).toContain(
      "cs_home_last_visit=" + url.searchParams.get("through"),
    );
  });

  it("retains zero as a bounded link even with older open findings", async () => {
    mocks.cloudCount = 0;
    render(await HomeTodaySSR());
    const link = screen.getByRole("link", { name: "0 new critical issues" });
    expect(link.getAttribute("href")).toContain("since=");
    expect(screen.getByText("S3 bucket is public")).toBeInTheDocument();
  });

  it("starts the first visit without a lower bound", async () => {
    mocks.previous = "";
    render(await HomeTodaySSR());
    expect(screen.getByText(/Your first visit here/)).toBeInTheDocument();
    expect(
      screen
        .getByRole("link", { name: "1 new critical issue" })
        .getAttribute("href"),
    ).not.toContain("since=");
    expect(
      mocks.list.mock.calls[0][0]["filter[first_seen_at__gt]"],
    ).toBeUndefined();
  });

  it.each([
    [49, "50 new critical issues"],
    [50, "50+ new critical issues"],
  ] as const)(
    "caps only totals above 50 with %i Code occurrences",
    async (count, label) => {
      mocks.codeCount = count;
      render(await HomeTodaySSR());
      expect(screen.getByRole("link", { name: label })).toBeInTheDocument();
    },
  );

  it("preserves the last visit when one area is unavailable", async () => {
    mocks.codeCount = null;
    document.cookie = "cs_home_last_visit=previous; path=/";
    render(await HomeTodaySSR());
    expect(screen.getByText(/incomplete data/)).toBeInTheDocument();
    expect(document.cookie).toContain("cs_home_last_visit=previous");
  });

  it("keeps the visit cutoff and Cloud count when Code rejects", async () => {
    // Given
    document.cookie = "cs_home_last_visit=previous; path=/";
    mocks.list
      .mockResolvedValueOnce({ data: [], meta: { pagination: { count: 3 } } })
      .mockRejectedValueOnce(new Error("Code offline"));

    // When
    render(await HomeTodaySSR());

    // Then
    expect(
      screen.getByRole("link", {
        name: /New critical issues .* incomplete data .*3 in Cloud, Code unavailable/i,
      }),
    ).toBeInTheDocument();
    expect(document.cookie).toContain("cs_home_last_visit=previous");
    expect(screen.getByText("1 fixed issue")).toBeInTheDocument();
  });

  it("never reports an empty window when both sources reject", async () => {
    // Given
    mocks.list.mockRejectedValue(new Error("offline"));

    // When
    render(await HomeTodaySSR());

    // Then
    expect(
      screen.getByRole("link", {
        name: /new critical issues .* incomplete data/i,
      }),
    ).toBeInTheDocument();
    expect(screen.queryByText("0 new critical issues")).not.toBeInTheDocument();
  });

  it("reports the Code count when Cloud rejects", async () => {
    // Given
    mocks.list
      .mockRejectedValueOnce(new Error("Cloud offline"))
      .mockResolvedValueOnce({ data: [], meta: { pagination: { count: 2 } } });

    // When
    render(await HomeTodaySSR());

    // Then
    expect(
      screen.getByRole("link", { name: /2 in Code, Cloud unavailable/ }),
    ).toBeInTheDocument();
  });
});
