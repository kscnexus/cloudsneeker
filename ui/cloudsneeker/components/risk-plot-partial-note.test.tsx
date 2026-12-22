import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { RiskPlotPartialNote } from "./risk-plot-partial-note";

describe("RiskPlotPartialNote", () => {
  it("says how many providers failed to load", () => {
    render(
      <RiskPlotPartialNote
        data={[{ fetchFailed: true }, { fetchFailed: false }, {}]}
      />,
    );

    expect(screen.getByRole("status")).toHaveTextContent(
      "Partial data: 1 provider of 3 could not be loaded.",
    );
  });

  it("renders nothing when every provider loaded", () => {
    const { container } = render(
      <RiskPlotPartialNote data={[{ fetchFailed: false }]} />,
    );

    expect(container).toBeEmptyDOMElement();
  });
});
