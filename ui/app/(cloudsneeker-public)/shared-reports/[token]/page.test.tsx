import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  EXECUTIVE_REPORT_FIXTURE,
  LEGACY_COMPLIANCE_REPORT,
  LEGACY_EXECUTIVE_REPORT,
} from "@/cloudsneeker/components/report-view.fixture";
import {
  SHARED_REPORT_STATUS,
  type SharedReportResult,
} from "@/cloudsneeker/lib/shared-report";

import SharedReportPage from "./page";

const getSharedReportMock =
  vi.fn<(token: string) => Promise<SharedReportResult>>();

vi.mock("@/cloudsneeker/actions/shared-reports", () => ({
  getSharedReport: (token: string) => getSharedReportMock(token),
}));

vi.mock("@/components/graphs", () => ({
  HorizontalBarChart: () => <div data-testid="severity-chart" />,
  LineChart: () => <div data-testid="trend-chart" />,
}));

const renderPage = async (token: string) => {
  render(await SharedReportPage({ params: Promise.resolve({ token }) }));
};

describe("SharedReportPage", () => {
  beforeEach(() => {
    getSharedReportMock.mockReset();
  });

  it("clarifies historical executive actions on read-only links", async () => {
    // Given the original rounded action
    getSharedReportMock.mockResolvedValue({
      status: SHARED_REPORT_STATUS.OK,
      report: LEGACY_EXECUTIVE_REPORT,
    });

    // When opening the shared snapshot
    await renderPage("legacy-executive-0123456789");

    // Then the action agrees with the framework breakdown
    expect(
      screen.getByText(
        "Close compliance gaps in technical_review. 1/12 assessed requirements pass (8.33%).",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Assessed 1/12 (8.33%)")).toBeInTheDocument();
  });

  it("clarifies the assessed basis of a pre-v2 shared report", async () => {
    getSharedReportMock.mockResolvedValue({
      status: SHARED_REPORT_STATUS.OK,
      report: LEGACY_COMPLIANCE_REPORT,
    });
    await renderPage("legacy-token-0123456789");
    expect(
      screen.getByText(/903\/1507 assessed requirements pass/),
    ).toBeInTheDocument();
    expect(screen.getByText("Overall 903/1679 (53.78%)")).toBeInTheDocument();
    expect(screen.queryByText(LEGACY_COMPLIANCE_REPORT.headline)).toBeNull();
  });

  it("shows a clear expired state", async () => {
    getSharedReportMock.mockResolvedValue({
      status: SHARED_REPORT_STATUS.EXPIRED,
    });

    await renderPage("expired-token-0123456789");

    expect(getSharedReportMock).toHaveBeenCalledWith(
      "expired-token-0123456789",
    );
    expect(
      screen.getByRole("heading", { name: "This link has expired" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveAttribute("data-state", "expired");
    expect(
      screen.getByRole("img", { name: "Cloudsneeker" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Key figures" })).toBeNull();
  });

  it("shows the revoked state", async () => {
    getSharedReportMock.mockResolvedValue({
      status: SHARED_REPORT_STATUS.REVOKED,
    });

    await renderPage("revoked-token-0123456789");

    expect(
      screen.getByRole("heading", { name: "This link was revoked" }),
    ).toBeInTheDocument();
  });

  it("renders the read-only report with the brand header", async () => {
    getSharedReportMock.mockResolvedValue({
      status: SHARED_REPORT_STATUS.OK,
      report: EXECUTIVE_REPORT_FIXTURE,
    });

    await renderPage("active-token-0123456789");

    expect(
      screen.getByRole("heading", { level: 1, name: "Executive summary" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/Shared report · read only/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Print/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Share/ })).toBeNull();
    expect(screen.queryByRole("link", { name: /Download/ })).toBeNull();
  });
});
