import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

const { searchMock, pushMock } = vi.hoisted(() => ({
  searchMock: vi.fn(),
  pushMock: vi.fn(),
}));

vi.mock("@/cloudsneeker/actions/global-search", () => ({
  searchEverything: searchMock,
}));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock }),
}));

import { GlobalSearchBox, isSearchShortcut } from "./global-search-box";

describe("GlobalSearchBox", () => {
  it("shows results while typing, without pressing Enter", async () => {
    searchMock.mockResolvedValue({
      data: [
        {
          id: "cloud_findings",
          attributes: {
            count: 1,
            hits: [
              {
                id: "f-1",
                title: "S3 bucket has public access blocked",
                check_id: "s3_bucket_public_access",
                subtitle: "logs-bucket",
              },
            ],
          },
        },
      ],
    });
    const user = userEvent.setup();
    render(<GlobalSearchBox />);

    await user.type(screen.getByLabelText("Search everything"), "s3 public");

    expect(await screen.findByText("logs-bucket")).toBeInTheDocument();
    expect(searchMock).toHaveBeenLastCalledWith("s3 public");
    expect(
      screen.getByRole("link", { name: "See all results" }),
    ).toHaveAttribute("href", "/search?q=s3+public");
  });

  it("opens with Ctrl+K or Cmd+K", () => {
    const key = { key: "k", altKey: false, metaKey: false, ctrlKey: false };
    expect(isSearchShortcut({ ...key, ctrlKey: true })).toBe(true);
    expect(isSearchShortcut({ ...key, metaKey: true })).toBe(true);
    expect(isSearchShortcut(key)).toBe(false);
    expect(isSearchShortcut({ ...key, key: "j", ctrlKey: true })).toBe(false);
  });
});
