import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import {
  formatProfileDate,
  ScanProfilesSummary,
} from "./scan-profiles-summary";

const tile = (label: string) =>
  screen.getByText(label).closest("[data-slot='stat-tile']") as HTMLElement;

describe("ScanProfilesSummary", () => {
  it("shows profiles, covered providers, defaults and the last edit", () => {
    render(
      <ScanProfilesSummary
        profiles={[
          {
            attributes: {
              providers: ["p1"],
              updated_at: "2026-10-20T08:30:00Z",
            },
          },
        ]}
        coverage={{ connected: 3, covered: 1 }}
      />,
    );

    expect(
      screen.getByRole("list", { name: "Scan profile figures" }),
    ).toBeInTheDocument();
    expect(within(tile("Scan profiles")).getByText("1")).toBeInTheDocument();
    expect(
      within(tile("Providers with a profile")).getByText("1"),
    ).toBeInTheDocument();
    expect(screen.getByText("Of 3 connected")).toBeInTheDocument();
    expect(within(tile("Using defaults")).getByText("2")).toBeInTheDocument();
    expect(
      within(tile("Last edited")).getByText("Oct 20, 2026"),
    ).toBeInTheDocument();
  });

  it("marks the page as the scan profiles surface for the scoped styles", () => {
    render(<ScanProfilesSummary profiles={[]} coverage={null} />);

    expect(
      screen.getByRole("list", { name: "Scan profile figures" }),
    ).toHaveAttribute("data-cloudsneeker-surface", "scan-profiles");
  });
});

describe("ScanProfilesSummary provider counts", () => {
  it("counts connected providers beyond the first page", () => {
    render(
      <ScanProfilesSummary
        profiles={[]}
        coverage={{ connected: 1234, covered: 0 }}
      />,
    );

    expect(screen.getByText("Of 1,234 connected")).toBeInTheDocument();
    expect(
      within(tile("Using defaults")).getByText("1234"),
    ).toBeInTheDocument();
  });

  it("shows a dash when the counts could not be loaded", () => {
    render(<ScanProfilesSummary profiles={[]} coverage={null} />);

    expect(screen.getByText("Connected count unavailable")).toBeInTheDocument();
    expect(within(tile("Using defaults")).getByText("—")).toBeInTheDocument();
  });
});

describe("formatProfileDate", () => {
  it("formats in UTC and falls back to a dash", () => {
    expect(formatProfileDate("2026-01-02T23:59:00Z")).toBe("Jan 2, 2026");
    expect(formatProfileDate(null)).toBe("—");
    expect(formatProfileDate("not a date")).toBe("—");
  });
});
