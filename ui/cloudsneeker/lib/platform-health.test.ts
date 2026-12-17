import { describe, expect, it } from "vitest";

import { STAT_TILE_TONE } from "@/cloudsneeker/components/stat-tile";

import {
  connectionTone,
  failureRateTone,
  formatBytes,
  formatRate,
  formatSeconds,
  sectionData,
  sectionErrorText,
  zeroIsGood,
} from "./platform-health";

describe("platform health helpers", () => {
  it("separates a section from its error", () => {
    expect(sectionData({ total: 1 })).toEqual({ total: 1 });
    expect(sectionData({ error: "ConnectionError" })).toBeNull();
    expect(sectionData(undefined)).toBeNull();
    expect(sectionErrorText({ error: "ConnectionError" })).toContain(
      "ConnectionError",
    );
    expect(sectionErrorText({ total: 1 })).toBeNull();
    expect(sectionErrorText(undefined)).toBe("Not reported.");
  });

  it("formats sizes, durations and rates", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(5 * 1024 * 1024 * 1024)).toBe("5.0 GB");
    expect(formatSeconds(null)).toBe("—");
    expect(formatSeconds(42)).toBe("42 s");
    expect(formatSeconds(90)).toBe("1.5 min");
    expect(formatSeconds(7200)).toBe("2.0 h");
    expect(formatRate(null)).toBe("—");
    expect(formatRate(0.125)).toBe("12.5%");
  });

  it("picks tones from thresholds", () => {
    expect(zeroIsGood(0)).toBe(STAT_TILE_TONE.SUCCESS);
    expect(zeroIsGood(2)).toBe(STAT_TILE_TONE.DANGER);
    expect(failureRateTone(null)).toBe(STAT_TILE_TONE.NEUTRAL);
    expect(failureRateTone(0.05)).toBe(STAT_TILE_TONE.SUCCESS);
    expect(failureRateTone(0.1)).toBe(STAT_TILE_TONE.WARNING);
    expect(failureRateTone(0.3)).toBe(STAT_TILE_TONE.DANGER);
    expect(connectionTone(0.5)).toBe(STAT_TILE_TONE.SUCCESS);
    expect(connectionTone(0.75)).toBe(STAT_TILE_TONE.WARNING);
    expect(connectionTone(0.95)).toBe(STAT_TILE_TONE.DANGER);
  });
});
