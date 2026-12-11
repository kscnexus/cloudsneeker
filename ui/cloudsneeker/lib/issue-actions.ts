// Sticky action bar on issue pages (T11, T12): what each action does, the
// statuses that need a reason, and the Ask AI link.

import type { FindingTriageStatus } from "@/types/findings-triage";

export const REASON_STATUSES: readonly FindingTriageStatus[] = [
  "risk_accepted",
  "false_positive",
];

export const needsReason = (status: FindingTriageStatus): boolean =>
  REASON_STATUSES.includes(status);

/** One line under each action, so nobody has to guess. */
export const ISSUE_ACTION_HINT = {
  assign: "Who is fixing it. Shown in the Owner column.",
  status: "Where the fix stands, for your team and reports.",
  hide: "Still scanned, but left out of scores and lists.",
  jira: "Opens a Jira ticket with the issue details.",
  askAi: "Explains the issue and the fix for your setup.",
  recheck: "Checks just this resource again, to confirm a fix.",
} as const;

export interface AssignableUser {
  id: string;
  name: string;
}

/** Ask AI with the issue as the question. */
export const askAiHref = (title: string, where: string): string =>
  `/lighthouse?${new URLSearchParams({
    prompt: `Explain this issue and how to fix it: "${title}"${where ? ` on ${where}` : ""}.`,
  }).toString()}`;

/** Owner column text: the person's name, "Assigned" when the name is not
 * visible to this role, or "—". */
export const ownerName = (
  assigneeId: string | null | undefined,
  owners: Record<string, string>,
): string => (assigneeId ? (owners[assigneeId] ?? "Assigned") : "—");
