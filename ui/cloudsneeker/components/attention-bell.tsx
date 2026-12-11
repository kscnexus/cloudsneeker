import { getLatestFindings } from "@/actions/findings";
import { getScans } from "@/actions/scans";
import { listAlerts } from "@/app/(prowler)/alerts/_actions";
import {
  type AttentionAlert,
  attentionItems,
  type AttentionScan,
  NEW_CRITICAL_FILTERS,
} from "@/cloudsneeker/lib/attention";
import { responseCount } from "@/cloudsneeker/lib/findings-links";
import { applyFailNonMutedFilters } from "@/lib/findings-filters";

import { AttentionBellMenu } from "./attention-bell-menu";

interface ApiResource<T> {
  attributes?: T;
}

const attributesOf = <T,>(response: unknown): T[] | null => {
  const data = (response as { data?: unknown } | undefined)?.data;
  if (!Array.isArray(data)) return null;
  return data
    .map((entry: ApiResource<T>) => entry.attributes)
    .filter((entry): entry is T => entry !== undefined);
};

const failNonMutedFilters = (): Record<string, string> => {
  const params = new URLSearchParams();
  applyFailNonMutedFilters(params);
  return Object.fromEntries(params);
};

/** Bell in the top bar: things that need attention, nothing else. */
export const AttentionBell = async () => {
  const [findings, scans, alerts] = await Promise.all([
    getLatestFindings({
      pageSize: 1,
      filters: { ...failNonMutedFilters(), ...NEW_CRITICAL_FILTERS },
    }).catch(() => null),
    getScans({ page: 1, pageSize: 50, sort: "-inserted_at" }).catch(() => null),
    listAlerts({ "page[size]": "100" }).catch(() => null),
  ]);
  return (
    <AttentionBellMenu
      items={attentionItems({
        newCritical: responseCount(findings),
        scans: attributesOf<AttentionScan>(scans),
        alerts: attributesOf<AttentionAlert>(alerts),
      })}
    />
  );
};
