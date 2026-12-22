import { beforeEach, describe, expect, it, vi } from "vitest";

import type { ProviderProps } from "@/types/providers";

const { getThreatScoreMock, getFindingsBySeverityMock } = vi.hoisted(() => ({
  getThreatScoreMock: vi.fn(),
  getFindingsBySeverityMock: vi.fn(),
}));

vi.mock("@/actions/overview/threat-score", () => ({
  getThreatScore: getThreatScoreMock,
}));
vi.mock("@/actions/overview/findings", () => ({
  getFindingsBySeverity: getFindingsBySeverityMock,
}));

import { getProvidersRiskData } from "./risk-plot";

const makeProvider = (id: string) =>
  ({
    id,
    attributes: { provider: "aws", alias: id, uid: id },
  }) as unknown as ProviderProps;

describe("getProvidersRiskData", () => {
  let inFlight = 0;
  let maxInFlight = 0;

  const track = async <T>(value: T): Promise<T> => {
    inFlight += 1;
    maxInFlight = Math.max(maxInFlight, inFlight);
    await new Promise((resolve) => setTimeout(resolve, 1));
    inFlight -= 1;
    return value;
  };

  beforeEach(() => {
    inFlight = 0;
    maxInFlight = 0;
    getThreatScoreMock.mockReset();
    getFindingsBySeverityMock.mockReset();
  });

  it("keeps at most 8 requests in flight (4 providers x 2) for many providers", async () => {
    // Given
    getThreatScoreMock.mockImplementation(() =>
      track({ data: [{ attributes: { overall_score: "80" } }] }),
    );
    getFindingsBySeverityMock.mockImplementation(() =>
      track({ data: { attributes: { critical: 1 } } }),
    );
    const providers = Array.from({ length: 40 }, (_, i) =>
      makeProvider(`p${i}`),
    );

    // When
    const result = await getProvidersRiskData(providers);

    // Then
    expect(result).toHaveLength(40);
    expect(result.map((item) => item.providerId)).toEqual(
      providers.map((provider) => provider.id),
    );
    expect(getThreatScoreMock).toHaveBeenCalledTimes(40);
    expect(maxInFlight).toBeLessThanOrEqual(8);
    expect(result.every((item) => !item.fetchFailed)).toBe(true);
  });

  it("marks providers whose requests failed and keeps the rest", async () => {
    // Given
    getThreatScoreMock.mockImplementation(
      async ({ filters }: { filters: { provider_id: string } }) =>
        filters.provider_id === "broken"
          ? undefined
          : { data: [{ attributes: { overall_score: "50" } }] },
    );
    getFindingsBySeverityMock.mockImplementation(
      async ({ filters }: { filters: Record<string, string> }) =>
        filters["filter[provider_id]"] === "denied"
          ? { error: "Forbidden", status: 403 }
          : { data: { attributes: { critical: 0 } } },
    );

    // When
    const result = await getProvidersRiskData([
      makeProvider("ok"),
      makeProvider("broken"),
      makeProvider("denied"),
    ]);

    // Then
    expect(result.map((item) => [item.providerId, item.fetchFailed])).toEqual([
      ["ok", false],
      ["broken", true],
      ["denied", true],
    ]);
    expect(result[0].overallScore).toBe(50);
  });
});
