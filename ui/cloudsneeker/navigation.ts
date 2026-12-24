// Product sidebar. Upstream `navigation-config.ts` builds its own sections and
// passes them here through one `cloudsneeker-hook` line; this pass regroups
// them into nine entries (Home, Issues, Assets, Attack paths, Compliance,
// Reports, Ask AI, Scans, Settings). Upstream item objects are reused by href
// so permissions, active state and highlight keep working. Add new pages here,
// not in the upstream file.

import {
  Boxes,
  FileBarChart,
  type LucideIcon,
  ScanSearch,
  Settings,
  ShieldAlert,
} from "lucide-react";

import {
  NAVIGATION_ITEM_KIND,
  type NavigationChild,
  type NavigationChildLink,
  type NavigationCollapsible,
  type NavigationItem,
  type NavigationLink,
  type NavigationSection,
} from "@/components/layout/app-sidebar/types";
import { CLOUD_UPGRADE_FEATURE } from "@/types/cloud-upgrade";

import { SINGLE_SCAN_COMPLIANCE_HREF } from "./compliance/single-scan-scope";
import { isCloudsneekerFeatureEnabled } from "./features";
import {
  APPSEC_RESERVED_SEGMENTS,
  APPSEC_SEGMENT,
  APPSEC_WORKSPACES,
} from "./lib/appsec";
import { isHrefInPlan } from "./lib/entitlements";
import {
  AREA_PAGE_SEGMENT,
  appSecurityHref,
  governanceHref,
  PRODUCT_ROUTE,
} from "./routes";
import { TERMS } from "./terms";

const UPSTREAM_SECTION_LABEL = {
  SECURITY: "SECURITY",
  SETTINGS: "SETTINGS",
  HELP: "HELP",
} as const;

/** The nine sidebar entries (T18). */
export const NAVIGATION_ENTRY = {
  HOME: "Home",
  ISSUES: TERMS.issues,
  ASSETS: "Assets",
  ATTACK_PATHS: "Attack paths",
  SCANS: "Scans",
  SETTINGS: "Settings",
} as const;

const relabelItem = (
  item: NavigationLink | undefined,
  label: string,
  pathname: string,
): NavigationLink | undefined =>
  item
    ? {
        ...item,
        label,
        active: item.active || pathname === hrefPath(item.href),
      }
    : undefined;

const UPSTREAM_COLLAPSIBLE_LABEL = {
  CONFIGURATION: "Configuration",
  ORGANIZATION: "Organization",
} as const;

const FEATURE_LINKS: Partial<
  Record<
    (typeof CLOUD_UPGRADE_FEATURE)[keyof typeof CLOUD_UPGRADE_FEATURE],
    { href: string; label: string } | null
  >
> = {
  [CLOUD_UPGRADE_FEATURE.ALERTS]: isCloudsneekerFeatureEnabled("alerts")
    ? { href: "/alerts", label: "Alerts" }
    : null,
  [CLOUD_UPGRADE_FEATURE.SCAN_CONFIGURATION]: isCloudsneekerFeatureEnabled(
    "scanConfiguration",
  )
    ? { href: "/scans/config", label: "Scan profiles" }
    : null,
  [CLOUD_UPGRADE_FEATURE.CLI_IMPORT]: isCloudsneekerFeatureEnabled("cliImport")
    ? { href: "/scans?import=1", label: "CLI Import" }
    : null,
};

const hrefPath = (href: string): string => href.split("?")[0] ?? href;

const isRouteActive = (pathname: string, href: string): boolean => {
  // Links that only differ by query (CLI Import) never steal the active state
  // from the page they open on.
  if (href.includes("?")) return false;
  const path = hrefPath(href);
  return pathname === path || pathname.startsWith(`${path}/`);
};

const toCloudsneekerChild = (
  child: NavigationChild,
  pathname: string,
): NavigationChild | null => {
  if (child.kind !== NAVIGATION_ITEM_KIND.CLOUD_UPGRADE) return child;

  const link = FEATURE_LINKS[child.cloudUpgradeFeature];
  if (!link) return null;

  return {
    kind: NAVIGATION_ITEM_KIND.LINK,
    href: link.href,
    label: link.label,
    active: isRouteActive(pathname, link.href),
    highlight: true,
  };
};

const PROFILE_CHILD: NavigationChildLink = {
  kind: NAVIGATION_ITEM_KIND.LINK,
  href: "/profile",
  label: "Profile",
};

/** MFA for the signed-in user; admins also set the tenant requirement. */
const SECURITY_CHILD: NavigationChildLink = {
  kind: NAVIGATION_ITEM_KIND.LINK,
  href: PRODUCT_ROUTE.SECURITY,
  label: "Security",
};

/** Tenant audit log; the page itself checks the manage account permission. */
const AUDIT_LOG_CHILD: NavigationChildLink = {
  kind: NAVIGATION_ITEM_KIND.LINK,
  href: PRODUCT_ROUTE.AUDIT_LOG,
  label: "Audit log",
};

/** Detection content and engine versions; any signed-in user. */
const CONTENT_VERSIONS_CHILD: NavigationChildLink = {
  kind: NAVIGATION_ITEM_KIND.LINK,
  href: PRODUCT_ROUTE.CONTENT_VERSIONS,
  label: "Content versions",
};

/** What each detection content release added, changed or removed. */
const RELEASE_NOTES_CHILD: NavigationChildLink = {
  kind: NAVIGATION_ITEM_KIND.LINK,
  href: PRODUCT_ROUTE.RELEASE_NOTES,
  label: "Release notes",
};

/** Operator console; only shown to platform operators (`/operator/me`). */
const OPERATOR_CONSOLE_CHILD: NavigationChildLink = {
  kind: NAVIGATION_ITEM_KIND.LINK,
  href: PRODUCT_ROUTE.OPERATOR_CONSOLE,
  label: "Operator console",
};

/** Plan features (`null` = unknown, show all) and operator access. */
export interface NavigationPlanState {
  attackPathsEnabled?: boolean;
  features: readonly string[] | null;
  isOperator: boolean;
}

/** Before the plan loads: nothing hidden, no operator link. */
export const UNKNOWN_PLAN: NavigationPlanState = {
  features: null,
  isOperator: false,
};

interface UpstreamIndex {
  /** Top-level items with the label of the section they came from. */
  items: { item: NavigationItem; sectionLabel?: string }[];
  configuration?: NavigationCollapsible;
  organization?: NavigationCollapsible;
  /** Configuration children after cloud-feature conversion. */
  configurationChildren: NavigationChild[];
}

const indexUpstream = (
  sections: NavigationSection[],
  pathname: string,
): UpstreamIndex => {
  const index: UpstreamIndex = { items: [], configurationChildren: [] };

  for (const section of sections) {
    if (section.label === UPSTREAM_SECTION_LABEL.HELP) continue;
    for (const item of section.items) {
      if (item.kind === NAVIGATION_ITEM_KIND.COLLAPSIBLE) {
        if (item.label === UPSTREAM_COLLAPSIBLE_LABEL.CONFIGURATION) {
          index.configuration = item;
          index.configurationChildren = item.children
            .map((child) => toCloudsneekerChild(child, pathname))
            .filter((child): child is NavigationChild => child !== null);
          continue;
        }
        if (item.label === UPSTREAM_COLLAPSIBLE_LABEL.ORGANIZATION) {
          index.organization = item;
          continue;
        }
      }
      index.items.push({ item, sectionLabel: section.label });
    }
  }

  return index;
};

const productLink = (
  href: string,
  label: string,
  icon: LucideIcon,
  pathname: string,
): NavigationLink => ({
  kind: NAVIGATION_ITEM_KIND.LINK,
  href,
  label,
  icon,
  active: isRouteActive(pathname, href),
});

const childLink = (
  href: string,
  label: string,
  pathname: string,
): NavigationChildLink => ({
  kind: NAVIGATION_ITEM_KIND.LINK,
  href,
  label,
  active: isRouteActive(pathname, href),
});

const sectionOrNull = (
  label: string | undefined,
  items: (NavigationItem | undefined)[],
): NavigationSection | null => {
  const present = items.filter(
    (item): item is NavigationItem => item !== undefined,
  );
  if (present.length === 0) return null;
  return label === undefined ? { items: present } : { label, items: present };
};

export const withCloudsneekerNavigation = (
  sections: NavigationSection[],
  pathname: string,
  plan: NavigationPlanState = UNKNOWN_PLAN,
): NavigationSection[] =>
  withCloudsneekerPlan(regroupNavigation(sections, pathname), plan);

/**
 * Applies the organization plan to the finished sidebar: the operator
 * console link for platform operators, then hides features outside the plan.
 * The sidebar calls it with the plan store value (one `cloudsneeker-hook`)
 * so a plan change is an input of the render, not hidden module state.
 */
export const withCloudsneekerPlan = (
  sections: NavigationSection[],
  plan: NavigationPlanState,
): NavigationSection[] =>
  filterNavigationByPlan(withOperatorConsoleLink(sections, plan), plan);

const withOperatorConsoleLink = (
  sections: NavigationSection[],
  plan: NavigationPlanState,
): NavigationSection[] => {
  if (!plan.isOperator) return sections;
  return sections.map((section) => ({
    ...section,
    items: section.items.map((item) =>
      item.kind === NAVIGATION_ITEM_KIND.COLLAPSIBLE &&
      item.label === NAVIGATION_ENTRY.SETTINGS &&
      !item.children.some(
        (entry) => entry.label === OPERATOR_CONSOLE_CHILD.label,
      )
        ? { ...item, children: [...item.children, OPERATOR_CONSOLE_CHILD] }
        : item,
    ),
  }));
};

/**
 * Hides links (and emptied collapsibles and sections) whose feature is not
 * in the plan. Nothing is hidden while the plan is unknown.
 */
export const filterNavigationByPlan = (
  sections: NavigationSection[],
  plan: NavigationPlanState,
): NavigationSection[] => {
  const { features } = plan;
  const disabled = plan.attackPathsEnabled === false;
  if (features === null && !disabled) return sections;
  const available = (href: string) =>
    !(disabled && /^\/attack-paths(?:[/?#]|$)/.test(href)) &&
    isHrefInPlan(href, features);
  const result: NavigationSection[] = [];
  for (const section of sections) {
    const items: NavigationItem[] = [];
    for (const item of section.items) {
      if (item.kind === NAVIGATION_ITEM_KIND.LINK) {
        if (available(item.href)) items.push(item);
        continue;
      }
      const children = item.children.filter(
        (child) =>
          child.kind !== NAVIGATION_ITEM_KIND.LINK ||
          available(child.href),
      );
      if (children.length > 0) items.push({ ...item, children });
    }
    if (items.length > 0) result.push({ ...section, items });
  }
  return result;
};

/** Compliance opens on Single Scan: provider, account, scan, frameworks. */
const singleScanCompliance = (
  item: NavigationLink | undefined,
): NavigationLink | undefined =>
  item ? { ...item, href: SINGLE_SCAN_COMPLIANCE_HREF } : undefined;

const regroupNavigation = (
  sections: NavigationSection[],
  pathname: string,
): NavigationSection[] => {
  const upstream = indexUpstream(sections, pathname);
  const placed = new Set<NavigationItem>();

  const takeLink = (path: string): NavigationLink | undefined => {
    const match = upstream.items.find(
      ({ item }) =>
        item.kind === NAVIGATION_ITEM_KIND.LINK &&
        !placed.has(item) &&
        hrefPath(item.href) === path,
    )?.item;
    if (!match || match.kind !== NAVIGATION_ITEM_KIND.LINK) return undefined;
    placed.add(match);
    return match;
  };

  const placedChildren = new Set<NavigationChild>();
  const takeChild = (href: string): NavigationChildLink | undefined => {
    const match = upstream.configurationChildren.find(
      (child) =>
        child.kind === NAVIGATION_ITEM_KIND.LINK &&
        !placedChildren.has(child) &&
        child.href === href,
    );
    if (!match || match.kind !== NAVIGATION_ITEM_KIND.LINK) return undefined;
    placedChildren.add(match);
    return match;
  };

  const leftovers = (sectionLabel: string | undefined): NavigationItem[] =>
    upstream.items
      .filter(
        ({ item, sectionLabel: from }) =>
          !placed.has(item) && from === sectionLabel,
      )
      .map(({ item }) => item);

  const link = (
    path: string,
    label: string,
  ): NavigationChildLink | undefined => {
    const item = takeLink(path);
    return item
      ? {
          kind: NAVIGATION_ITEM_KIND.LINK,
          href: item.href,
          label,
          active: item.active || pathname === hrefPath(item.href),
          highlight: item.highlight,
          requiredPermission: item.requiredPermission,
        }
      : undefined;
  };
  const child = (href: string, label: string, active?: boolean) => {
    const entry = childLink(href, label, pathname);
    if (active !== undefined) entry.active = active;
    return entry;
  };
  const relabel = (
    entry: NavigationChildLink | undefined,
    label: string,
  ): NavigationChildLink | undefined =>
    // No "New" badge: the features behind these links have shipped.
    entry ? { ...entry, label, highlight: undefined } : undefined;
  const present = (
    children: (NavigationChild | undefined | false)[],
  ): NavigationChild[] =>
    children.filter((entry): entry is NavigationChild => Boolean(entry));
  const group = (
    label: string,
    icon: LucideIcon,
    children: (NavigationChild | undefined | false)[],
    open = false,
  ): NavigationCollapsible | undefined => {
    const kept = present(children);
    if (kept.length === 0) return undefined;
    return {
      kind: NAVIGATION_ITEM_KIND.COLLAPSIBLE,
      label,
      icon,
      children: kept,
      defaultOpen:
        open ||
        kept.some(
          (entry) => entry.kind === NAVIGATION_ITEM_KIND.LINK && entry.active,
        ),
    };
  };

  const trivy = isCloudsneekerFeatureEnabled("trivy");
  const custodian = isCloudsneekerFeatureEnabled("custodian");
  const triage = isCloudsneekerFeatureEnabled("findingTriage");
  const appSecHub = PRODUCT_ROUTE.APPLICATION_SECURITY;
  const appSecSegment = pathname.startsWith(`${appSecHub}/`)
    ? (pathname.slice(appSecHub.length + 1).split("/")[0] ?? "")
    : "";
  const onAppSecWorkspace = APPSEC_WORKSPACES.some(
    (workspace) => workspace.segment === appSecSegment,
  );
  const onAppSecTarget =
    appSecSegment !== "" &&
    (appSecSegment === "new" ||
      !APPSEC_RESERVED_SEGMENTS.includes(appSecSegment));
  const onTriage = [
    PRODUCT_ROUTE.FINDING_TRIAGE,
    appSecurityHref(AREA_PAGE_SEGMENT.TRIAGE),
    governanceHref(AREA_PAGE_SEGMENT.TRIAGE),
  ].some((href) => isRouteActive(pathname, href));
  const onGovernanceIssues = [
    governanceHref(AREA_PAGE_SEGMENT.FINDINGS),
    governanceHref(AREA_PAGE_SEGMENT.TRIAGE),
  ].some((href) => isRouteActive(pathname, href));

  // Issues: one place for cloud, code and policy issues; pages switch with
  // source chips (Cloud / Code / Policy).
  const issues = group(
    NAVIGATION_ENTRY.ISSUES,
    ShieldAlert,
    [
      link("/findings", "Cloud"),
      trivy &&
        child(
          appSecurityHref(APPSEC_SEGMENT.FINDINGS),
          "Code",
          onAppSecWorkspace,
        ),
      custodian &&
        child(
          governanceHref(AREA_PAGE_SEGMENT.FINDINGS),
          "Policy",
          isRouteActive(pathname, governanceHref(AREA_PAGE_SEGMENT.FINDINGS)),
        ),
      triage && child(PRODUCT_ROUTE.FINDING_TRIAGE, "Triage", onTriage),
    ],
    true,
  );

  const assets = group(NAVIGATION_ENTRY.ASSETS, Boxes, [
    link("/resources", "Cloud resources"),
    trivy &&
      child(appSecurityHref(APPSEC_SEGMENT.APPLICATIONS), "Applications"),
    trivy && child(appSecurityHref(APPSEC_SEGMENT.COMPONENTS), "Components"),
    trivy && child(appSecurityHref(APPSEC_SEGMENT.SBOMS), "SBOMs"),
  ]);

  const attackPaths = takeLink("/attack-paths");
  const compliance = singleScanCompliance(takeLink("/compliance"));
  const reports = isCloudsneekerFeatureEnabled("reports")
    ? productLink(PRODUCT_ROUTE.REPORTS, "Reports", FileBarChart, pathname)
    : undefined;
  const assistant = takeLink("/lighthouse");

  const scans = group(NAVIGATION_ENTRY.SCANS, ScanSearch, [
    link("/scans", "Cloud scans"),
    trivy &&
      child(
        appSecurityHref(APPSEC_SEGMENT.SCANS),
        "Code scans",
        isRouteActive(pathname, appSecurityHref(APPSEC_SEGMENT.SCANS)) ||
          onAppSecTarget,
      ),
    trivy && child(appSecHub, "Code overview", pathname === appSecHub),
    custodian &&
      child(
        PRODUCT_ROUTE.GOVERNANCE,
        "Policy scans",
        isRouteActive(pathname, PRODUCT_ROUTE.GOVERNANCE) &&
          !onGovernanceIssues,
      ),
    relabel(takeChild("/scans/config"), "Cloud scan profiles"),
    trivy &&
      child(appSecurityHref(APPSEC_SEGMENT.PROFILES), "Code scan profiles"),
    trivy &&
      child(
        appSecurityHref(APPSEC_SEGMENT.SETTINGS),
        "Code engine and policies",
      ),
    relabel(takeChild("/scans?import=1"), "Import"),
  ]);

  // Settings: Connections, Notifications, Hidden issues, Integrations, Team,
  // then everything else that used to sit under Configuration/Organization.
  const organizationChildren = upstream.organization?.children ?? [];
  const team = organizationChildren.find(
    (entry) =>
      entry.kind === NAVIGATION_ITEM_KIND.LINK && entry.href === "/users",
  );
  const settings = group(NAVIGATION_ENTRY.SETTINGS, Settings, [
    relabel(takeChild("/providers"), "Connections"),
    relabel(takeChild("/alerts"), "Notifications"),
    relabel(takeChild("/mutelist"), TERMS.hiddenIssues),
    takeChild("/integrations"),
    team && { ...team, label: "Team" },
    ...organizationChildren.filter((entry) => entry !== team),
    relabel(takeChild("/lighthouse/settings"), `${TERMS.askAi} settings`),
    ...upstream.configurationChildren.filter(
      (entry) => !placedChildren.has(entry),
    ),
    ...[
      PROFILE_CHILD,
      SECURITY_CHILD,
      AUDIT_LOG_CHILD,
      CONTENT_VERSIONS_CHILD,
      RELEASE_NOTES_CHILD,
    ]
      .filter(
        (entry) =>
          !organizationChildren.some((other) => other.label === entry.label),
      )
      .map((entry) => ({
        ...entry,
        active: isRouteActive(pathname, entry.href),
      })),
  ]);

  // Nine entries; items upstream adds later follow them.
  const result: (NavigationSection | null)[] = [
    sectionOrNull(undefined, [
      relabelItem(takeLink("/"), NAVIGATION_ENTRY.HOME, pathname),
      issues,
      assets,
      relabelItem(attackPaths, NAVIGATION_ENTRY.ATTACK_PATHS, pathname),
      compliance,
      reports,
      relabelItem(assistant, TERMS.askAi, pathname),
      scans,
      settings,
      ...leftovers(undefined),
      ...leftovers(UPSTREAM_SECTION_LABEL.SECURITY),
      ...leftovers(UPSTREAM_SECTION_LABEL.SETTINGS),
    ]),
  ];

  // Sections Cloudsneeker does not regroup keep their items at the end.
  const known = new Set<string | undefined>([
    undefined,
    UPSTREAM_SECTION_LABEL.SECURITY,
    UPSTREAM_SECTION_LABEL.SETTINGS,
    UPSTREAM_SECTION_LABEL.HELP,
  ]);
  for (const section of sections) {
    if (known.has(section.label)) continue;
    const items = leftovers(section.label);
    if (items.length > 0) result.push({ ...section, items });
  }

  return result.filter(
    (section): section is NavigationSection => section !== null,
  );
};
