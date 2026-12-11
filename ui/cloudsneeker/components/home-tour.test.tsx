import { render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { HomeTour } from "./home-tour";

vi.mock("@/lib/tours/use-driver-tour", () => ({
  useDriverTour: () => ({ start: vi.fn() }),
}));

const observers: ResizeObserverCallback[] = [];

const shiftLayout = () =>
  observers.forEach((callback) => callback([], {} as ResizeObserver));

describe("HomeTour", () => {
  beforeEach(() => {
    observers.length = 0;
    vi.stubGlobal(
      "ResizeObserver",
      class {
        constructor(callback: ResizeObserverCallback) {
          observers.push(callback);
        }
        observe() {}
        disconnect() {}
      },
    );
  });

  afterEach(() => {
    document.querySelector(".driver-popover")?.remove();
  });

  it("re-measures an open tour when the page layout shifts", () => {
    render(<HomeTour />);
    const resized = vi.fn();
    window.addEventListener("resize", resized);
    const popover = document.createElement("div");
    popover.className = "driver-popover";
    document.body.append(popover);

    shiftLayout();

    expect(resized).toHaveBeenCalledTimes(1);
    window.removeEventListener("resize", resized);
  });

  it("does nothing when no tour is open", () => {
    render(<HomeTour />);
    const resized = vi.fn();
    window.addEventListener("resize", resized);

    shiftLayout();

    expect(resized).not.toHaveBeenCalled();
    window.removeEventListener("resize", resized);
  });
});
