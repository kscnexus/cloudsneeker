import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";

import {
  GETTING_STARTED_DISMISSED_KEY,
  GETTING_STARTED_OPENED_KEY,
} from "@/cloudsneeker/lib/getting-started";

import { GettingStartedChecklist } from "./getting-started-checklist";

const facts = { connections: 1, completedScans: 0, alerts: 0, people: 1 };

describe("GettingStartedChecklist", () => {
  beforeEach(() => window.localStorage.clear());

  it("shows progress and stays dismissed", async () => {
    const user = userEvent.setup();
    const { unmount } = render(<GettingStartedChecklist facts={facts} />);

    expect(await screen.findByText("1 of 6 done")).toBeInTheDocument();
    await user.click(
      screen.getByRole("button", { name: "Dismiss getting started" }),
    );
    expect(screen.queryByText("Getting started")).not.toBeInTheDocument();
    expect(window.localStorage.getItem(GETTING_STARTED_DISMISSED_KEY)).toBe(
      "1",
    );

    unmount();
    render(<GettingStartedChecklist facts={facts} />);
    expect(screen.queryByText("Getting started")).not.toBeInTheDocument();
  });

  it("ticks the review step once opened from the checklist", async () => {
    window.localStorage.setItem(
      GETTING_STARTED_OPENED_KEY,
      JSON.stringify(["review"]),
    );
    render(<GettingStartedChecklist facts={facts} />);
    expect(await screen.findByText("2 of 6 done")).toBeInTheDocument();
  });
});
