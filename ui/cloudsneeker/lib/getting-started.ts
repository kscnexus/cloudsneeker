// Getting started on Home (T22): six steps for a new workspace or user.
// Steps backed by data tick themselves; the two reading steps tick when
// opened from the checklist. Dismissed or finished, the card stays away.

import { FINDING_AREA } from "../types/area-findings";

import { openFindingsHref } from "./findings-links";
import { ISSUE_VIEW, issueSourceLinks } from "./issue-sources";

export const GETTING_STARTED_DISMISSED_KEY = "cs_getting_started_dismissed";
export const GETTING_STARTED_OPENED_KEY = "cs_getting_started_opened";

export const GETTING_STARTED_STEP = {
  CONNECT: "connect",
  SCAN: "scan",
  REVIEW: "review",
  ASSIGN: "assign",
  ALERT: "alert",
  INVITE: "invite",
} as const;

export type GettingStartedStepId =
  (typeof GETTING_STARTED_STEP)[keyof typeof GETTING_STARTED_STEP];

/** What the server could read; null means unknown (the step stays open). */
export interface GettingStartedFacts {
  connections: number | null;
  completedScans: number | null;
  alerts: number | null;
  /** Users plus pending invitations. */
  people: number | null;
}

export interface GettingStartedStep {
  id: GettingStartedStepId;
  label: string;
  href: string;
  done: boolean;
}

const triageHref =
  issueSourceLinks(ISSUE_VIEW.TRIAGE).find(
    (link) => link.area === FINDING_AREA.CLOUD,
  )?.href ?? "/triage";

/** The six steps in order, with done state from facts and opened steps. */
export const gettingStartedSteps = (
  facts: GettingStartedFacts,
  opened: readonly string[],
): GettingStartedStep[] => [
  {
    id: GETTING_STARTED_STEP.CONNECT,
    label: "Connect an account",
    href: "/providers",
    done: (facts.connections ?? 0) > 0,
  },
  {
    id: GETTING_STARTED_STEP.SCAN,
    label: "Run the first scan",
    href: "/scans",
    done: (facts.completedScans ?? 0) > 0,
  },
  {
    id: GETTING_STARTED_STEP.REVIEW,
    label: "Review the top 3 issues",
    href: openFindingsHref({ sort: "severity" }),
    done: opened.includes(GETTING_STARTED_STEP.REVIEW),
  },
  {
    id: GETTING_STARTED_STEP.ASSIGN,
    label: "Assign one issue",
    href: triageHref,
    done: opened.includes(GETTING_STARTED_STEP.ASSIGN),
  },
  {
    id: GETTING_STARTED_STEP.ALERT,
    label: "Set up an alert",
    href: "/alerts",
    done: (facts.alerts ?? 0) > 0,
  },
  {
    id: GETTING_STARTED_STEP.INVITE,
    label: "Invite your team",
    href: "/invitations",
    done: (facts.people ?? 0) > 1,
  },
];

export const parseOpenedSteps = (value: string | null): string[] => {
  try {
    const parsed: unknown = JSON.parse(value ?? "[]");
    return Array.isArray(parsed)
      ? parsed.filter((item): item is string => typeof item === "string")
      : [];
  } catch {
    return [];
  }
};
