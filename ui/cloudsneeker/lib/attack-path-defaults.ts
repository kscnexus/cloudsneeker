// Attack paths opens ready to read (T20): the newest scan with a graph is
// picked and one featured question runs, unless the URL already says more.

import {
  ATTACK_PATH_QUERY_IDS,
  type AttackPathQuery,
  type AttackPathScan,
} from "@/types/attack-paths";

/** Newest scan whose graph is ready. */
export const latestReadyScan = (
  scans: readonly AttackPathScan[],
): AttackPathScan | undefined =>
  scans
    .filter((scan) => scan.attributes.graph_data_ready)
    .sort((a, b) =>
      (b.attributes.completed_at ?? b.attributes.inserted_at).localeCompare(
        a.attributes.completed_at ?? a.attributes.inserted_at,
      ),
    )[0];

export const isAdvancedQuery = (query: AttackPathQuery): boolean =>
  query.id === ATTACK_PATH_QUERY_IDS.CUSTOM;

/** Questions first; the custom openCypher query is kept for "Advanced". */
export const splitAdvancedQueries = (
  queries: readonly AttackPathQuery[],
): { questions: AttackPathQuery[]; advanced: AttackPathQuery[] } => ({
  questions: queries.filter((query) => !isAdvancedQuery(query)),
  advanced: queries.filter(isAdvancedQuery),
});
