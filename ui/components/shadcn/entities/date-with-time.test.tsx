import { render, screen } from "@testing-library/react";
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { DateWithTime } from "./date-with-time";

describe("DateWithTime", () => {
  it("uses a single dash placeholder when date is empty", () => {
    render(<DateWithTime dateTime="" />);

    expect(screen.getByText("-")).toBeInTheDocument();
    expect(screen.queryByText("--")).not.toBeInTheDocument();
  });

  // cloudsneeker-hook: the server does not know the viewer's zone
  it("leaves the local date and time out of the server HTML", () => {
    const html = renderToString(
      <DateWithTime dateTime="2026-12-15T07:44:00Z" />,
    );

    expect(html).not.toMatch(/Dec|2026|AM|PM|ago/);
  });

  it("shows the local date in the browser", () => {
    render(<DateWithTime dateTime="2026-12-15T12:00:00Z" />);

    expect(screen.getByText(/Dec 15, 2026/)).toBeInTheDocument();
  });
});
