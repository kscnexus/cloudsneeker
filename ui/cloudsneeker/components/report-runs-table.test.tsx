import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh: vi.fn() }) }));
vi.mock("@/cloudsneeker/actions/reports", () => ({ deleteReportRun: vi.fn() }));
vi.mock("./report-share-dialog", () => ({ ReportShareDialog: () => null }));
vi.mock("@/components/scans/auto-refresh", () => ({ AutoRefresh: () => null }));

import {
  REPORT_RESOURCE_TYPE,
  type ReportRunAttributes,
  type ReportRunResource,
} from "@/cloudsneeker/types/reports";

import { ReportRunsTable } from "./report-runs-table";

const HOUR = 60 * 60 * 1000;

const run = (
  id: string,
  attributes: Partial<ReportRunAttributes>,
): ReportRunResource => ({
  type: REPORT_RESOURCE_TYPE.REPORT_RUNS,
  id,
  attributes: {
    inserted_at: new Date().toISOString(),
    report_type: "executive_summary",
    report_name: `Report ${id}`,
    params: {},
    formats: ["pdf"],
    available_formats: ["pdf"],
    status: "completed",
    trigger: "manual",
    error: "",
    started_at: null,
    finished_at: null,
    size_bytes: 2048,
    ...attributes,
  },
});

const rowOf = (name: string) => screen.getByText(name).closest("tr")!;

describe("ReportRunsTable empty state", () => {
  it("says no report matches when filters are applied", () => {
    render(<ReportRunsTable runs={[]} canShare filtered />);
    expect(screen.getByText("No reports match")).toBeInTheDocument();
  });

  it("invites a first report when nothing is filtered", () => {
    render(<ReportRunsTable runs={[]} canShare />);
    expect(screen.getByText("No reports yet")).toBeInTheDocument();
  });
});

describe("ReportRunsTable run state", () => {
  it("offers View only for completed runs whose files exist", () => {
    render(
      <ReportRunsTable
        canShare
        runs={[
          run("a", {}),
          run("b", { available_formats: [], size_bytes: 2048 }),
        ]}
      />,
    );
    expect(within(rowOf("Report a")).getByText("Ready")).toBeInTheDocument();
    expect(within(rowOf("Report a")).getByText("View")).toBeInTheDocument();

    const expired = rowOf("Report b");
    expect(within(expired).getByText("Files expired")).toBeInTheDocument();
    expect(within(expired).queryByText("View")).not.toBeInTheDocument();
    expect(within(expired).queryByText(/2 KB/)).not.toBeInTheDocument();
    expect(within(expired).queryByRole("link")).not.toBeInTheDocument();
  });

  it("marks runs queued for over a day as stalled", () => {
    render(
      <ReportRunsTable
        canShare
        runs={[
          run("old", {
            status: "pending",
            inserted_at: new Date(Date.now() - 48 * HOUR).toISOString(),
          }),
          run("new", { status: "pending" }),
        ]}
      />,
    );
    expect(
      within(rowOf("Report old")).getByText("Stalled"),
    ).toBeInTheDocument();
    expect(within(rowOf("Report new")).getByText("Queued")).toBeInTheDocument();
  });
});
