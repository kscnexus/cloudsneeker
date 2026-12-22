import { getProviders } from "@/actions/providers";

import type { ProviderCoverage, ScanProfileSummaryInput } from "./ops-summary";

// Shortcut: the covered count sends every profile provider id in one
// filter[id__in] query string; batch it if profiles ever hold thousands of ids.
const countConnectedProviders = async (
  filters: Record<string, string> = {},
): Promise<number | undefined> => {
  const response = await getProviders({
    pageSize: 1,
    filters: { "filter[connected]": "true", ...filters },
  });
  return response?.meta?.pagination?.count;
};

/** Connected providers across every page, and how many of them have a scan
 * profile. Count-only requests, so the page never crawls the provider list.
 * Null when a count could not be loaded. */
export const loadScanProfileCoverage = async (
  profiles: ScanProfileSummaryInput[],
): Promise<ProviderCoverage | null> => {
  const profileProviderIds = Array.from(
    new Set(profiles.flatMap((profile) => profile.attributes.providers)),
  );
  const [connected, covered] = await Promise.all([
    countConnectedProviders(),
    profileProviderIds.length > 0
      ? countConnectedProviders({
          "filter[id__in]": profileProviderIds.join(","),
        })
      : 0,
  ]);
  if (connected === undefined || covered === undefined) return null;
  return { connected, covered };
};
