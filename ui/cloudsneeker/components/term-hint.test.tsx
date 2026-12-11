import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { TooltipProvider } from "@/components/shadcn/tooltip";

import { termHint } from "../terms";

import { TermHint } from "./term-hint";

describe("TermHint", () => {
  it("explains known labels, old and new names alike", () => {
    expect(termHint("Severity")).toMatch(/harm/);
    expect(termHint("Impacted Resources")).toBe(termHint("Affected items"));
    expect(termHint("Finding Groups")).toBe(termHint("Issue types"));
    expect(termHint("Region")).toBeUndefined();
  });

  it("shows the hint on hover and renders nothing for plain labels", async () => {
    const user = userEvent.setup();
    const { container } = render(
      <TooltipProvider>
        <TermHint label="Region" />
      </TooltipProvider>,
    );
    expect(container).toBeEmptyDOMElement();

    render(
      <TooltipProvider>
        <TermHint label="Owner" />
      </TooltipProvider>,
    );
    await user.hover(screen.getByRole("button", { name: "What is owner?" }));
    expect(
      (await screen.findAllByText(/responsible for fixing/)).length,
    ).toBeGreaterThan(0);
  });
});
