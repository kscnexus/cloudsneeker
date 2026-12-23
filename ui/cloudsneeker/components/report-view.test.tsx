import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { ReportView } from "./report-view";
import {
  EXECUTIVE_REPORT_FIXTURE,
  LEGACY_COMPLIANCE_REPORT,
  LEGACY_EXECUTIVE_REPORT,
  LEGACY_PCI,
} from "./report-view.fixture";

// Charts need layout measurements jsdom does not provide; assert the data
// handed to them instead.
vi.mock("@/components/graphs", () => ({
  HorizontalBarChart: ({
    data,
  }: {
    data: { name: string; value: number }[];
  }) => (
    <ul data-testid="severity-chart">
      {data.map((item) => (
        <li key={item.name}>{`${item.name}: ${item.value}`}</li>
      ))}
    </ul>
  ),
  LineChart: ({ data }: { data: unknown[] }) => (
    <div data-testid="trend-chart">{data.length} points</div>
  ),
}));

describe("ReportView", () => {
  it("uses the matching assessed count for a legacy executive action after remount", () => {
    // Given a saved report with more than one framework
    const first = render(<ReportView report={LEGACY_EXECUTIVE_REPORT} />);
    first.unmount();

    // When reopened from the same snapshot
    render(<ReportView report={LEGACY_EXECUTIVE_REPORT} />);

    // Then the original action remains stored and only the presentation changes
    expect(
      screen.getByText(
        "Close compliance gaps in technical_review. 1/12 assessed requirements pass (8.33%).",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Overall 1/45 (2.22%)")).toBeInTheDocument();
    expect(LEGACY_EXECUTIVE_REPORT.remediation[0].action).toContain(
      "(8% passing)",
    );
  });

  it("preserves custom actions and those without valid assessed counts", () => {
    // Given legacy action text without an unambiguous assessed basis
    const actions = [
      "Close compliance gaps in malformed (60% passing).",
      "Close compliance gaps in empty (0% passing).",
      "Close compliance gaps in missing (10% passing).",
      "Close compliance gaps in technical_review (8% passing). Ask the owner.",
    ];
    const report = {
      ...LEGACY_EXECUTIVE_REPORT,
      compliance: [
        ...LEGACY_EXECUTIVE_REPORT.compliance,
        { ...LEGACY_PCI, compliance_id: "malformed", passed: 902.5 },
        {
          ...LEGACY_PCI,
          compliance_id: "empty",
          passed: 0,
          failed: 0,
          manual: 1679,
          pass_pct: null,
        },
      ],
      remediation: actions.map((action, index) => ({
        priority: index + 1,
        action,
      })),
    };

    // When the report is opened
    render(<ReportView report={report} />);

    // Then the report never guesses a denominator
    for (const action of actions)
      expect(screen.getByText(action)).toBeInTheDocument();
  });

  it("leaves versioned executive actions untouched", () => {
    // Given a versioned snapshot
    const report = {
      ...LEGACY_EXECUTIVE_REPORT,
      extra: { compliance_rates_version: 2 },
    };

    // When the report is opened
    render(<ReportView report={report} />);

    // Then the saved text is used
    expect(screen.getByText(report.remediation[0].action)).toBeInTheDocument();
  });

  it("clarifies a saved compliance headline without rewriting the snapshot", () => {
    render(<ReportView report={LEGACY_COMPLIANCE_REPORT} />);
    expect(
      screen.getByText(/PCI: 903\/1507 assessed requirements pass \(59.92%\)/),
    ).toBeInTheDocument();
    expect(screen.getByText("59.92%")).toBeInTheDocument();
    expect(screen.getByText("59.9 / 100")).toBeInTheDocument();
    expect(screen.getByText("Overall 903/1679 (53.78%)")).toBeInTheDocument();
    expect(LEGACY_COMPLIANCE_REPORT.headline).toContain(
      "59.9% of requirements pass",
    );
  });

  it("recalculates the assessed column of pre-v2 executive tables", () => {
    render(
      <ReportView
        report={{
          ...EXECUTIVE_REPORT_FIXTURE,
          compliance: [LEGACY_PCI],
          tables: [
            {
              key: "compliance",
              title: "Compliance posture",
              columns: [{ field: "pass_pct", header: "Passing %" }],
              rows: [LEGACY_PCI],
              total: 1,
              truncated: false,
            },
          ],
        }}
      />,
    );
    expect(screen.getByRole("cell", { name: "59.92" })).toBeInTheDocument();
    expect(LEGACY_PCI.pass_pct).toBe(59.9);
  });

  it("pairs both rates with their own counts on a saved executive report", () => {
    render(
      <ReportView
        report={{
          ...EXECUTIVE_REPORT_FIXTURE,
          compliance: [
            {
              compliance_id: "asd",
              passed: 3,
              failed: 21,
              manual: 24,
              total: 48,
              pass_pct: 12.5,
            },
          ],
        }}
      />,
    );

    expect(screen.getByText("Overall 3/48 (6.25%)")).toBeInTheDocument();
    expect(screen.getByText("Assessed 3/24 (12.5%)")).toBeInTheDocument();
    expect(screen.getByText("24 manual")).toBeInTheDocument();
    const bar = screen.getByRole("progressbar");
    expect(bar).toHaveAttribute("aria-valuenow", "6.25");
    expect(bar).toHaveAttribute("aria-valuetext", "Overall 3/48 (6.25%)");
  });

  it.each([
    [903, 604, 172, "Overall 903/1679 (53.78%)", "Assessed 903/1507 (59.92%)"],
    [51, 50, 0, "Overall 51/101 (50.5%)", "Assessed 51/101 (50.5%)"],
    [0, 0, 24, "Overall 0/24 (0%)", "Not assessed"],
    [0, 0, 0, "No requirements", "Not assessed"],
    [0, 7, 0, "Overall 0/7 (0%)", "Assessed 0/7 (0%)"],
    [5, 0, 0, "Overall 5/5 (100%)", "Assessed 5/5 (100%)"],
  ] as const)(
    "shows the appropriate basis with %i passed, %i failed, %i manual",
    (passed, failed, manual, overall, assessed) => {
      const total = passed + failed + manual;
      render(
        <ReportView
          report={{
            ...EXECUTIVE_REPORT_FIXTURE,
            compliance: [
              {
                compliance_id: "test",
                passed,
                failed,
                manual,
                total,
                pass_pct: null,
              },
            ],
          }}
        />,
      );
      expect(screen.getByText(overall)).toBeInTheDocument();
      expect(screen.getByText(assessed)).toBeInTheDocument();
      if (!total)
        expect(screen.queryByRole("progressbar")).not.toBeInTheDocument();
    },
  );

  it("renders the headline, grade, KPIs and charts", () => {
    render(<ReportView report={EXECUTIVE_REPORT_FIXTURE} />);

    expect(
      screen.getByRole("heading", { level: 1, name: "Executive summary" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("42 open issue(s) across 3 source(s), 5 critical."),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("img", { name: /Security score 72 of 100, grade C/ }),
    ).toBeInTheDocument();

    const kpis = screen.getByRole("list", { name: "Key figures" });
    expect(within(kpis).getByText("Open issues")).toBeInTheDocument();
    expect(within(kpis).getByText("42")).toBeInTheDocument();
    expect(within(kpis).getByText("81%")).toBeInTheDocument();

    expect(screen.getByTestId("severity-chart")).toHaveTextContent(
      "Critical: 5",
    );
    expect(screen.getByTestId("trend-chart")).toHaveTextContent("2 points");
    expect(screen.getByText(/High and above/)).toBeInTheDocument();
    expect(
      screen.getByText("42 failing · 310 passing · 3 muted"),
    ).toBeInTheDocument();
  });

  it("leaves out the pass/fail caption when a report has no totals", () => {
    render(
      <ReportView
        report={{
          ...EXECUTIVE_REPORT_FIXTURE,
          status_totals: { pass: 0, fail: 0, muted: 0, manual: 0 },
        }}
      />,
    );

    expect(screen.getByTestId("severity-chart")).toHaveTextContent(
      "Critical: 5",
    );
    expect(screen.queryByText(/failing ·/)).not.toBeInTheDocument();
  });

  it("shows risks with business impact, posture and next actions", () => {
    render(<ReportView report={EXECUTIVE_REPORT_FIXTURE} />);

    expect(screen.getByText("S3 bucket is public")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Customer data could be read by anyone on the internet.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Cloud posture")).toBeInTheDocument();
    expect(
      screen.getByRole("progressbar", { name: "CIS 2.0 AWS pass rate" }),
    ).toHaveAttribute("aria-valuenow", "81.25");
    expect(
      screen.getByText("Fix the 5 critical issue(s) this week."),
    ).toBeInTheDocument();
  });

  it("paginates detail tables", async () => {
    const user = userEvent.setup();
    render(<ReportView report={EXECUTIVE_REPORT_FIXTURE} />);

    expect(screen.getByText("Area 1")).toBeInTheDocument();
    expect(screen.queryByText("Area 26")).not.toBeInTheDocument();
    expect(screen.getByText("Page 1 of 2")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Go to next page" }));

    expect(screen.getByText("Area 26")).toBeInTheDocument();
    expect(screen.getByText("Page 2 of 2")).toBeInTheDocument();
  });

  it("shows the empty state instead of charts", () => {
    render(
      <ReportView
        report={{
          ...EXECUTIVE_REPORT_FIXTURE,
          empty_state: "No static analysis scans yet.",
          kpis: {},
          top_risks: [],
          tables: [],
        }}
      />,
    );

    expect(
      screen.getByText("No static analysis scans yet."),
    ).toBeInTheDocument();
    expect(screen.queryByTestId("severity-chart")).not.toBeInTheDocument();
  });

  it("renders header actions and never names an engine", () => {
    const { container } = render(
      <ReportView
        report={EXECUTIVE_REPORT_FIXTURE}
        actions={<button type="button">Print</button>}
      />,
    );

    expect(screen.getByRole("button", { name: "Print" })).toBeInTheDocument();
    expect(container.textContent).not.toMatch(
      /prowler|trivy|custodian|opengrep|semgrep/i,
    );
  });
});
