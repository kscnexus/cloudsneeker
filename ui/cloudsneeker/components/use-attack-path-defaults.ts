"use client";

import { useEffect, useRef } from "react";

import { latestReadyScan } from "@/cloudsneeker/lib/attack-path-defaults";
import { pickDemoQuery } from "@/lib/tours/attack-paths.tour";
import type { AttackPathQuery, AttackPathScan } from "@/types/attack-paths";

interface AttackPathDefaultsInput {
  /** Off while a product tour drives the page. */
  enabled: boolean;
  scans: readonly AttackPathScan[];
  scanId: string | null;
  queries: readonly AttackPathQuery[];
  queriesLoading: boolean;
  selectedQuery: string | null;
  selectScan: (scanId: string) => void;
  selectQuery: (queryId: string) => void;
  runQuery: () => void;
}

/** Picks the newest ready scan, then selects and runs one featured question
 * once per scan. Anything the user picked wins. */
export const useAttackPathDefaults = ({
  enabled,
  scans,
  scanId,
  queries,
  queriesLoading,
  selectedQuery,
  selectScan,
  selectQuery,
  runQuery,
}: AttackPathDefaultsInput) => {
  const pickedFor = useRef<string | null>(null);
  const autoQuery = useRef<string | null>(null);

  useEffect(() => {
    if (!enabled || scanId) return;
    const latest = latestReadyScan(scans);
    if (latest) selectScan(latest.id);
  }, [enabled, scanId, scans]); // eslint-disable-line react-hooks/exhaustive-deps -- selectScan is a fresh closure each render

  useEffect(() => {
    if (!enabled || !scanId || queriesLoading || selectedQuery) return;
    if (pickedFor.current === scanId) return;
    const featured = pickDemoQuery(queries);
    if (!featured) return;
    pickedFor.current = scanId;
    autoQuery.current = featured.id;
    selectQuery(featured.id);
  }, [enabled, scanId, queries, queriesLoading, selectedQuery]); // eslint-disable-line react-hooks/exhaustive-deps -- selectQuery is a fresh closure each render

  useEffect(() => {
    if (!autoQuery.current || selectedQuery !== autoQuery.current) return;
    autoQuery.current = null;
    runQuery();
  }, [selectedQuery]); // eslint-disable-line react-hooks/exhaustive-deps -- run once, with this render's handler
};
