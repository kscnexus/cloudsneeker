import { describe, expect, it } from "vitest";

import {
  ATTACK_PATH_QUERY_IDS,
  type AttackPathQuery,
  type AttackPathScan,
} from "@/types/attack-paths";

import { latestReadyScan, splitAdvancedQueries } from "./attack-path-defaults";

const scan = (
  id: string,
  ready: boolean,
  completed: string | null,
): AttackPathScan =>
  ({
    id,
    attributes: {
      graph_data_ready: ready,
      completed_at: completed,
      inserted_at: "2026-01-01T00:00:00Z",
    },
  }) as unknown as AttackPathScan;

const query = (id: string): AttackPathQuery =>
  ({ id, attributes: { parameters: [] } }) as unknown as AttackPathQuery;

describe("attack path defaults", () => {
  it("picks the newest scan with a ready graph", () => {
    expect(
      latestReadyScan([
        scan("old", true, "2026-12-01T00:00:00Z"),
        scan("not-ready", false, "2026-12-10T00:00:00Z"),
        scan("new", true, "2026-12-09T00:00:00Z"),
      ])?.id,
    ).toBe("new");
    expect(latestReadyScan([scan("x", false, null)])).toBeUndefined();
  });

  it("keeps the custom query apart as advanced", () => {
    const { questions, advanced } = splitAdvancedQueries([
      query(ATTACK_PATH_QUERY_IDS.CUSTOM),
      query("a"),
      query("b"),
    ]);
    expect(questions.map((item) => item.id)).toEqual(["a", "b"]);
    expect(advanced.map((item) => item.id)).toEqual([
      ATTACK_PATH_QUERY_IDS.CUSTOM,
    ]);
  });
});
