import {
  STAT_TILE_TONE,
  type StatTileTone,
} from "@/cloudsneeker/components/stat-tile";
import type { HealthSectionError } from "@/cloudsneeker/types/operator";

/** A health section the API read, or `null` when it holds `error`. */
export const sectionData = <T extends object>(
  section: T | HealthSectionError | undefined,
): T | null => (section && !("error" in section) ? (section as T) : null);

export const sectionErrorText = (section: object | undefined): string | null =>
  section && "error" in section
    ? `Could not be read (${String((section as HealthSectionError).error)}).`
    : section
      ? null
      : "Not reported.";

const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB"] as const;

export const formatBytes = (bytes: number): string => {
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${unit === 0 ? value : value.toFixed(1)} ${BYTE_UNITS[unit]}`;
};

export const formatSeconds = (seconds: number | null): string => {
  if (seconds === null) return "—";
  if (seconds < 60) return `${Math.round(seconds)} s`;
  if (seconds < 3600) return `${(seconds / 60).toFixed(1)} min`;
  return `${(seconds / 3600).toFixed(1)} h`;
};

export const formatRate = (rate: number | null): string =>
  rate === null ? "—" : `${(rate * 100).toFixed(1)}%`;

/** Red above zero, green at zero: for counts that should stay at zero. */
export const zeroIsGood = (count: number): StatTileTone =>
  count > 0 ? STAT_TILE_TONE.DANGER : STAT_TILE_TONE.SUCCESS;

/** Failure rate: warning from 10%, danger from 25%. */
export const failureRateTone = (rate: number | null): StatTileTone => {
  if (rate === null) return STAT_TILE_TONE.NEUTRAL;
  if (rate >= 0.25) return STAT_TILE_TONE.DANGER;
  if (rate >= 0.1) return STAT_TILE_TONE.WARNING;
  return STAT_TILE_TONE.SUCCESS;
};

/** Connection use: warning from 70% of `max_connections`, danger from 90%. */
export const connectionTone = (usage: number | null): StatTileTone => {
  if (usage === null) return STAT_TILE_TONE.NEUTRAL;
  if (usage >= 0.9) return STAT_TILE_TONE.DANGER;
  if (usage >= 0.7) return STAT_TILE_TONE.WARNING;
  return STAT_TILE_TONE.SUCCESS;
};

export const INTEGRATION_LABEL: Record<string, string> = {
  amazon_s3: "Amazon S3",
  aws_security_hub: "AWS Security Hub",
  jira: "Jira",
  slack: "Slack (webhook)",
  slack_app: "Slack app",
  email: "Email (SMTP)",
};

export const RUN_KIND_LABEL = {
  cloud_scan: "Cloud scan",
  appsec_run: "Application security run",
} as const;
