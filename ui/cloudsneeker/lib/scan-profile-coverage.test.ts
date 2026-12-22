import { beforeEach, describe, expect, it, vi } from "vitest";

const { getProvidersMock } = vi.hoisted(() => ({ getProvidersMock: vi.fn() }));

vi.mock("@/actions/providers", () => ({ getProviders: getProvidersMock }));

import { loadScanProfileCoverage } from "./scan-profile-coverage";

const countResponse = (count: number) => ({
  data: [],
  meta: { pagination: { page: 1, pages: count, count } },
});

const profile = (providers: string[]) => ({
  attributes: { providers, updated_at: "2026-10-01T10:00:00Z" },
});

describe("loadScanProfileCoverage", () => {
  beforeEach(() => {
    getProvidersMock.mockReset();
  });

  it("counts connected providers across all pages, not the first 100", async () => {
    // Given
    getProvidersMock.mockImplementation(
      async ({ filters }: { filters: Record<string, string> }) =>
        filters["filter[id__in]"] ? countResponse(2) : countResponse(101),
    );

    // When
    const coverage = await loadScanProfileCoverage([
      profile(["p1", "p2"]),
      profile(["p2", "p3"]),
    ]);

    // Then
    expect(coverage).toEqual({ connected: 101, covered: 2 });
    expect(getProvidersMock).toHaveBeenCalledWith({
      pageSize: 1,
      filters: { "filter[connected]": "true" },
    });
    expect(getProvidersMock).toHaveBeenCalledWith({
      pageSize: 1,
      filters: { "filter[connected]": "true", "filter[id__in]": "p1,p2,p3" },
    });
  });

  it("is zero with no connected providers and skips the covered query without profiles", async () => {
    getProvidersMock.mockResolvedValue(countResponse(0));

    await expect(loadScanProfileCoverage([])).resolves.toEqual({
      connected: 0,
      covered: 0,
    });
    expect(getProvidersMock).toHaveBeenCalledTimes(1);
  });

  it("is null when a count fails", async () => {
    getProvidersMock.mockResolvedValue(undefined);

    await expect(loadScanProfileCoverage([profile(["p1"])])).resolves.toBe(
      null,
    );
  });
});
