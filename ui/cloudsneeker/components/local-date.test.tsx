import { render, screen } from "@testing-library/react";
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { formatReportDate } from "@/cloudsneeker/lib/report-view";

import { LocalDate } from "./local-date";

const AT = "2026-12-15T07:44:00Z";

describe("LocalDate", () => {
  it("leaves the zone-dependent text out of the server HTML", () => {
    const html = renderToString(<LocalDate value={AT} />);
    expect(html).toBe(`<time dateTime="${AT}"></time>`);
  });

  it("shows the date in the browser's zone", () => {
    render(<LocalDate value={AT} />);
    expect(screen.getByText(formatReportDate(AT))).toBeInTheDocument();
  });

  it("shows a dash for a missing date", () => {
    render(<LocalDate value={null} />);
    expect(screen.getByText("—")).toBeInTheDocument();
  });
});
