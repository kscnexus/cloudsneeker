// Warnings for setups that look fine but quietly do nothing.

export const STUCK_SCAN_AFTER_MS = 2 * 60 * 60 * 1000;

const QUEUED_STATES = new Set(["available", "queued"]);

interface ScanTiming {
  state: string;
  inserted_at?: string | null;
  scheduled_at?: string | null;
}

/** A scan still queued 2 h after it was due is stuck. */
export const isStuckScan = (scan: ScanTiming, now: Date = new Date()) => {
  if (!QUEUED_STATES.has(scan.state)) return false;
  const due = new Date(scan.scheduled_at || scan.inserted_at || "");
  if (Number.isNaN(due.getTime())) return false;
  return now.getTime() - due.getTime() > STUCK_SCAN_AFTER_MS;
};

/** A scheduled scan whose provider has no next run (no active beat task)
 * will not fire, whatever its stale fire time says. */
export const isInactiveSchedule = (
  schedule?: { nextScanAt?: string | null } | null,
): boolean => !schedule?.nextScanAt;

interface AlertDestinations {
  recipient_emails?: string[] | null;
  slack_channels?: unknown[] | null;
}

/** An alert with no email recipient and no Slack channel notifies no one. */
export const notifiesNoOne = (alert: AlertDestinations): boolean =>
  (alert.recipient_emails?.length ?? 0) === 0 &&
  (alert.slack_channels?.length ?? 0) === 0;

export const GUARDRAIL_COPY = {
  noDestination: "Won't notify anyone",
  addDestination: "Add destination",
  stuckScan: "Stuck",
  stuckScanHint: "Queued for more than 2 hours. Retry starts a new scan.",
  retry: "Retry",
  notScheduled: "Not scheduled",
  notScheduledHint:
    "This provider has no active schedule, so the scan will not run. Set a schedule to resume.",
  expiredCredentials: "Credentials invalid or expired",
} as const;
