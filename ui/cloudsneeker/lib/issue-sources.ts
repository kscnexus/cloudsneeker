// One Issues place (T18): chips switch between the cloud, code and policy
// lists (or their triage queues) instead of separate sidebar entries.

import {
  appSecurityHref,
  governanceHref,
  PRODUCT_ROUTE,
  AREA_PAGE_SEGMENT,
} from "../routes";
import { FINDING_AREA, type FindingArea } from "../types/area-findings";

import { APPSEC_SEGMENT } from "./appsec";
import { openFindingsHref } from "./findings-links";

export const ISSUE_VIEW = {
  ISSUES: "issues",
  TRIAGE: "triage",
} as const;

export type IssueView = (typeof ISSUE_VIEW)[keyof typeof ISSUE_VIEW];

export interface IssueSourceLink {
  area: FindingArea;
  label: string;
  href: string;
}

const LABEL: Record<FindingArea, string> = {
  [FINDING_AREA.CLOUD]: "Cloud",
  [FINDING_AREA.APPLICATION_SECURITY]: "Code",
  [FINDING_AREA.GOVERNANCE]: "Policy",
};

const HREF: Record<IssueView, Record<FindingArea, () => string>> = {
  [ISSUE_VIEW.ISSUES]: {
    [FINDING_AREA.CLOUD]: () => openFindingsHref(),
    [FINDING_AREA.APPLICATION_SECURITY]: () =>
      appSecurityHref(APPSEC_SEGMENT.FINDINGS),
    [FINDING_AREA.GOVERNANCE]: () => governanceHref(AREA_PAGE_SEGMENT.FINDINGS),
  },
  [ISSUE_VIEW.TRIAGE]: {
    [FINDING_AREA.CLOUD]: () => PRODUCT_ROUTE.FINDING_TRIAGE,
    [FINDING_AREA.APPLICATION_SECURITY]: () =>
      appSecurityHref(AREA_PAGE_SEGMENT.TRIAGE),
    [FINDING_AREA.GOVERNANCE]: () => governanceHref(AREA_PAGE_SEGMENT.TRIAGE),
  },
};

/** Cloud, Code and Policy links for the issue lists or triage queues. */
export const issueSourceLinks = (view: IssueView): IssueSourceLink[] =>
  Object.values(FINDING_AREA).map((area) => ({
    area,
    label: LABEL[area],
    href: HREF[view][area](),
  }));
