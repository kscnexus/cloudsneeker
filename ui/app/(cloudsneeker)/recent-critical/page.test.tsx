import { render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

const { list } = vi.hoisted(() => ({ list: vi.fn() }));
vi.mock("@/cloudsneeker/actions/finding-triage", () => ({
  listAreaFindings: list,
}));
vi.mock("@/components/shadcn/content-layout", () => ({
  ContentLayout: ({ children }: { children: ReactNode }) => (
    <main>{children}</main>
  ),
}));

import RecentCriticalPage from "./page";

const since = "2026-12-09T00:00:00.000Z";
const through = "2026-12-10T00:00:00.000Z";
const response = (titles: string[], count = titles.length) => ({
  data: titles.map((title) => ({
    id: title,
    attributes: { title, uid: title, check_id: "rule", first_seen_at: through },
  })),
  meta: { pagination: { count } },
});
const openPage = async (params: Record<string, string>) =>
  render(await RecentCriticalPage({ searchParams: Promise.resolve(params) }));

describe("Recent critical issues", () => {
  it("uses the Home window for Cloud and Code, retaining both bounds while paging", async () => {
    list
      .mockResolvedValueOnce(response(["Cloud Alpha"], 51))
      .mockResolvedValueOnce(response(["Code Alpha", "Code Beta"]));
    await openPage({ since, through });
    const shared = {
      "filter[severity__in]": "critical",
      "filter[first_seen_at__gt]": since,
      "filter[first_seen_at__lte]": through,
      sort: "-first_seen_at",
      "page[size]": "50",
      "page[number]": "1",
    };
    expect(list).toHaveBeenCalledWith({ ...shared, "filter[area]": "cloud" });
    expect(list).toHaveBeenCalledWith({
      ...shared,
      "filter[area]": "application_security",
    });
    for (const title of ["Cloud Alpha", "Code Alpha", "Code Beta"]) {
      expect(screen.getByText(title)).toBeInTheDocument();
    }
    const next = screen.getByRole("link", { name: "Go to next page" });
    const query = new URL(next.getAttribute("href")!, "http://localhost")
      .searchParams;
    expect(Object.fromEntries(query)).toEqual({ since, through, cloud: "2" });
  });
  it("does not send a lower bound for the first visit and shows an honest empty state", async () => {
    list.mockResolvedValue(response([]));
    await openPage({ through });
    expect(list).toHaveBeenCalledTimes(2);
    expect(list.mock.calls[0][0]["filter[first_seen_at__gt]"]).toBeUndefined();
    expect(screen.getByText("No new critical issues.")).toBeInTheDocument();
  });
  it("never treats an unavailable area as zero", async () => {
    list
      .mockResolvedValueOnce(response([]))
      .mockResolvedValueOnce({ error: "offline" });
    await openPage({ since, through });
    expect(
      screen.getByText(/Code results are unavailable/),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("No new critical issues."),
    ).not.toBeInTheDocument();
  });
  it("rejects an invalid interval without requesting a broader list", async () => {
    await openPage({ since: through, through: since });
    expect(list).not.toHaveBeenCalled();
    expect(screen.getByText(/invalid visit/i)).toBeInTheDocument();
  });

  it("shows Cloud occurrences when Code rejects", async () => {
    // Given
    list
      .mockResolvedValueOnce(response(["Cloud Alpha"]))
      .mockRejectedValueOnce(new Error("Code offline"));

    // When
    await openPage({ since, through });

    // Then
    expect(screen.getByText("Cloud Alpha")).toBeInTheDocument();
    expect(
      screen.getByText(/Code results are unavailable/),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("No new critical issues."),
    ).not.toBeInTheDocument();
  });
  it("keeps framework redirects intact", async () => {
    // Given
    const redirect = Object.assign(new Error("NEXT_REDIRECT"), {
      digest: "NEXT_REDIRECT;replace;/sign-in;307;",
    });
    list.mockRejectedValueOnce(redirect).mockResolvedValueOnce(response([]));

    // When / Then
    await expect(openPage({ since, through })).rejects.toBe(redirect);
  });
});
