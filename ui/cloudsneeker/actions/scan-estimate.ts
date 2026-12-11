"use server";

import { typicalDuration } from "@/cloudsneeker/lib/scan-duration";
import { apiBaseUrl, getAuthHeaders } from "@/lib";

const HISTORY = 5;

/** Median duration (seconds) of the connection's last completed scans. */
export const getTypicalScanDuration = async (
  providerId: string,
): Promise<number | null> => {
  if (!providerId) return null;
  const headers = await getAuthHeaders({ contentType: false });
  const url = new URL(`${apiBaseUrl}/scans`);
  url.searchParams.set("filter[provider]", providerId);
  url.searchParams.set("filter[state]", "completed");
  url.searchParams.set("sort", "-inserted_at");
  url.searchParams.set("page[size]", String(HISTORY));
  url.searchParams.set("fields[scans]", "duration");
  try {
    const response = await fetch(url.toString(), { headers });
    if (!response.ok) return null;
    const body = (await response.json()) as {
      data?: { attributes?: { duration?: number | null } }[];
    };
    return typicalDuration(
      (body.data ?? []).map((scan) => scan.attributes?.duration),
    );
  } catch {
    return null;
  }
};
