// The bell lists only what needs attention now (T19): new critical issues,
// failed scans and alerts that notify no one. Product news lives on Profile.

import { openFindingsHref } from "./findings-links";
import { notifiesNoOne } from "./guardrails";

export const FAILED_SCAN_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;

export const NEW_CRITICAL_FILTERS = {
  "filter[severity__in]": "critical",
  "filter[delta__in]": "new",
} as const;

export interface AttentionItem {
  id: string;
  title: string;
  href: string;
}

export interface AttentionScan {
  state: string;
  inserted_at: string;
  completed_at?: string | null;
}

export interface AttentionAlert {
  enabled?: boolean;
  recipient_emails?: string[] | null;
  slack_channels?: unknown[] | null;
}

export interface AttentionInput {
  newCritical: number | null;
  scans: AttentionScan[] | null;
  alerts: AttentionAlert[] | null;
  now?: Date;
}

const plural = (count: number, one: string, many: string) =>
  `${count.toLocaleString("en-US")} ${count === 1 ? one : many}`;

/** Attention items, most urgent first; empty when nothing needs a look. */
export const attentionItems = ({
  newCritical,
  scans,
  alerts,
  now = new Date(),
}: AttentionInput): AttentionItem[] => {
  const items: AttentionItem[] = [];
  if (newCritical && newCritical > 0) {
    items.push({
      id: "new-critical",
      title: `${plural(newCritical, "new critical issue", "new critical issues")}`,
      href: openFindingsHref(NEW_CRITICAL_FILTERS),
    });
  }
  const failed = (scans ?? []).filter(
    (scan) =>
      scan.state === "failed" &&
      now.getTime() -
        new Date(scan.completed_at ?? scan.inserted_at).getTime() <=
        FAILED_SCAN_WINDOW_MS,
  ).length;
  if (failed > 0) {
    items.push({
      id: "failed-scans",
      title: `${plural(failed, "scan", "scans")} failed this week`,
      href: "/scans",
    });
  }
  const silent = (alerts ?? []).filter(
    (alert) => alert.enabled !== false && notifiesNoOne(alert),
  ).length;
  if (silent > 0) {
    items.push({
      id: "silent-alerts",
      title: `${plural(silent, "alert won't", "alerts won't")} notify anyone`,
      href: "/alerts",
    });
  }
  return items;
};
