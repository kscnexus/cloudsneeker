import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { GlobalSearchBox, SEARCH_DEBOUNCE_MS } from "./global-search-box";

const replaceMock = vi.fn();
const pushMock = vi.fn();

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: replaceMock, push: pushMock }),
}));

const type = (text: string) =>
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: text } });

describe("GlobalSearchBox", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    replaceMock.mockReset();
    pushMock.mockReset();
  });
  afterEach(() => vi.useRealTimers());

  it("live box searches once typing pauses", () => {
    render(<GlobalSearchBox live />);
    type("s3");
    type("s3  public ");
    expect(replaceMock).not.toHaveBeenCalled();
    act(() => vi.advanceTimersByTime(SEARCH_DEBOUNCE_MS));
    expect(replaceMock).toHaveBeenCalledTimes(1);
    expect(replaceMock).toHaveBeenCalledWith("/search?q=s3+public");
  });

  it("live box clears the query below the minimum length", () => {
    render(<GlobalSearchBox live defaultValue="s3" />);
    act(() => vi.advanceTimersByTime(SEARCH_DEBOUNCE_MS));
    expect(replaceMock).not.toHaveBeenCalled();
    type("s");
    act(() => vi.advanceTimersByTime(SEARCH_DEBOUNCE_MS));
    expect(replaceMock).toHaveBeenCalledWith("/search");
  });

  it("header box does not navigate while typing", () => {
    render(<GlobalSearchBox />);
    type("bucket");
    act(() => vi.advanceTimersByTime(SEARCH_DEBOUNCE_MS));
    expect(replaceMock).not.toHaveBeenCalled();
  });

  it("Ctrl+K focuses the search page box", () => {
    render(
      <>
        <GlobalSearchBox shortcut />
        <GlobalSearchBox live />
      </>,
    );
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(document.activeElement?.id).toBe("global-search-page-input");
  });

  it("Cmd+K opens the search page when no box is shown", () => {
    // jsdom has no layout, so the header box counts as hidden.
    render(<GlobalSearchBox shortcut />);
    fireEvent.keyDown(window, { key: "K", metaKey: true });
    expect(pushMock).toHaveBeenCalledWith("/search");
  });
});
