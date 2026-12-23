import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

import SearchPage from "./page";

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }));
vi.mock("@/components/shadcn/content-layout", () => ({
  ContentLayout: ({ children }: { children: ReactNode }) => children,
}));
vi.mock("@/cloudsneeker/actions/global-search", () => ({
  searchEverything: async (query: string) => ({
    data:
      query === "encryption"
        ? [
            {
              id: "applications",
              attributes: {
                count: 6,
                hits: [{ id: "a1", title: "Encryption service" }],
              },
            },
          ]
        : [],
  }),
}));

const page = (q: string) =>
  SearchPage({ searchParams: Promise.resolve({ q }) });
const field = () =>
  screen.getByRole("searchbox", { name: "Search everything" });

describe("Search page", () => {
  it("follows a suggestion and the committed query on Back and Forward", async () => {
    const absent = "csqaabsent934";
    const { rerender } = render(await page(absent));
    const suggestion = screen.getByRole("link", { name: "encryption" });
    expect(suggestion).toHaveAttribute("href", "/search?q=encryption");

    rerender(await page("encryption"));
    expect(field()).toHaveValue("encryption");
    expect(screen.getByRole("heading", { name: "Applications" })).toBeVisible();
    expect(
      screen.getByRole("link", { name: "Encryption service" }),
    ).toHaveAttribute("href", "/application-security/applications/a1");

    rerender(await page(absent));
    expect(field()).toHaveValue(absent);
    expect(
      screen.getByRole("heading", { name: /Nothing matches/ }),
    ).toBeVisible();
    rerender(await page("encryption"));
    expect(field()).toHaveValue("encryption");
  });

  it("keeps drafts across equivalent queries and restores the committed value on reload", async () => {
    const user = userEvent.setup();
    const initial = render(await page("encryption"));
    await user.type(field(), " audit");
    initial.rerender(await page(" encryption "));
    expect(field()).toHaveValue("encryption audit");
    initial.unmount();
    render(await page("encryption"));
    expect(field()).toHaveValue("encryption");
  });

  it("carries the committed query to See all while the user edits a draft", async () => {
    const user = userEvent.setup();
    render(await page("encryption"));
    await user.type(field(), " audit");
    expect(screen.getByRole("link", { name: "See all 6" })).toHaveAttribute(
      "href",
      "/application-security/applications?filter%5Bsearch%5D=encryption",
    );
  });
});
