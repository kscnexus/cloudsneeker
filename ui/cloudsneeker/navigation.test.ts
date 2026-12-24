import { Info } from "lucide-react";
import { describe, expect, it } from "vitest";

import {
  NAVIGATION_ITEM_KIND,
  NAVIGATION_PERMISSION,
  type NavigationChild,
  type NavigationItem,
  type NavigationSection,
} from "@/components/layout/app-sidebar/types";
import { CLOUD_UPGRADE_FEATURE } from "@/types/cloud-upgrade";

import {
  filterNavigationByPlan,
  NAVIGATION_ENTRY,
  withCloudsneekerNavigation,
  withCloudsneekerPlan,
} from "./navigation";

const link = (href: string, label: string, active = false): NavigationItem => ({
  kind: NAVIGATION_ITEM_KIND.LINK,
  href,
  label,
  icon: Info,
  active,
});

const child = (href: string, label: string): NavigationChild => ({
  kind: NAVIGATION_ITEM_KIND.LINK,
  href,
  label,
});

// Mirrors the Local Server sections built by upstream `navigation-config.ts`.
const upstreamSections = (
  extras: { security?: NavigationItem[]; settings?: NavigationItem[] } = {},
): NavigationSection[] => [
  {
    items: [link("/", "Overview"), link("/lighthouse", "Lighthouse AI")],
  },
  {
    label: "SECURITY",
    items: [
      link("/compliance", "Compliance"),
      link("/findings?filter[muted]=false&filter[status__in]=FAIL", "Findings"),
      link("/attack-paths", "Attack Paths"),
      link("/scans", "Scans"),
      link("/resources", "Resources"),
      ...(extras.security ?? []),
    ],
  },
  {
    label: "SETTINGS",
    items: [
      {
        kind: NAVIGATION_ITEM_KIND.COLLAPSIBLE,
        label: "Configuration",
        icon: Info,
        defaultOpen: true,
        children: [
          child("/providers", "Providers"),
          {
            kind: NAVIGATION_ITEM_KIND.CLOUD_UPGRADE,
            label: "Alerts",
            cloudUpgradeFeature: CLOUD_UPGRADE_FEATURE.ALERTS,
          },
          child("/mutelist", "Mutelist"),
          {
            kind: NAVIGATION_ITEM_KIND.CLOUD_UPGRADE,
            label: "Scans",
            cloudUpgradeFeature: CLOUD_UPGRADE_FEATURE.SCAN_CONFIGURATION,
          },
          {
            kind: NAVIGATION_ITEM_KIND.CLOUD_UPGRADE,
            label: "CLI Import",
            cloudUpgradeFeature: CLOUD_UPGRADE_FEATURE.CLI_IMPORT,
          },
          {
            kind: NAVIGATION_ITEM_KIND.LINK,
            href: "/integrations",
            label: "Integrations",
            requiredPermission: NAVIGATION_PERMISSION.MANAGE_INTEGRATIONS,
          },
          child("/lighthouse/settings", "Lighthouse AI"),
        ],
      },
      {
        kind: NAVIGATION_ITEM_KIND.COLLAPSIBLE,
        label: "Organization",
        icon: Info,
        defaultOpen: false,
        children: [
          child("/users", "Users"),
          child("/invitations", "Invitations"),
          child("/roles", "Roles"),
        ],
      },
      ...(extras.settings ?? []),
    ],
  },
  {
    label: "HELP",
    items: [
      {
        kind: NAVIGATION_ITEM_KIND.LINK,
        href: "https://docs.example",
        label: "Documentation",
        icon: Info,
        target: "_blank",
      },
    ],
  },
];

const labelsOf = (sections: NavigationSection[]) =>
  sections.map((section) => ({
    label: section.label ?? null,
    items: section.items.map((item) => item.label),
  }));

const findItem = (sections: NavigationSection[], label: string) =>
  sections
    .flatMap((section) => section.items)
    .find((item) => item.label === label);

const childrenOf = (sections: NavigationSection[], label: string) => {
  const item = findItem(sections, label);
  if (item?.kind !== NAVIGATION_ITEM_KIND.COLLAPSIBLE) {
    throw new Error(`${label} must be a collapsible navigation item`);
  }
  return item.children;
};

const allLabels = (sections: NavigationSection[]): string[] =>
  sections.flatMap((section) => [
    section.label ?? "",
    ...section.items.flatMap((item) =>
      item.kind === NAVIGATION_ITEM_KIND.COLLAPSIBLE
        ? [item.label, ...item.children.map((entry) => entry.label)]
        : [item.label],
    ),
  ]);

const NINE = [
  "Home",
  "Issues",
  "Assets",
  "Attack paths",
  "Compliance",
  "Reports",
  "Ask AI",
  "Scans",
  "Settings",
];

const hrefsOf = (sections: NavigationSection[], label: string) =>
  childrenOf(sections, label).map((entry) =>
    entry.kind === NAVIGATION_ITEM_KIND.LINK ? entry.href : entry.label,
  );

const activeLabels = (sections: NavigationSection[]): string[] =>
  sections.flatMap((section) =>
    section.items.flatMap((item) =>
      item.kind === NAVIGATION_ITEM_KIND.COLLAPSIBLE
        ? item.children
            .filter(
              (entry) =>
                entry.kind === NAVIGATION_ITEM_KIND.LINK && entry.active,
            )
            .map((entry) => `${item.label} > ${entry.label}`)
        : item.active
          ? [item.label]
          : [],
    ),
  );

describe("withCloudsneekerNavigation", () => {
  it("shows nine entries", () => {
    const result = withCloudsneekerNavigation(upstreamSections(), "/");
    expect(labelsOf(result)).toEqual([{ label: null, items: NINE }]);
  });

  it("never shows engine or upstream names", () => {
    for (const label of allLabels(
      withCloudsneekerNavigation(upstreamSections(), "/"),
    )) {
      expect(label).not.toMatch(/trivy|custodian|c7n|prowler|lighthouse/i);
    }
  });

  it("merges the cloud, code and policy issue pages into Issues", () => {
    const result = withCloudsneekerNavigation(upstreamSections(), "/");
    expect(
      childrenOf(result, NAVIGATION_ENTRY.ISSUES).map((e) => e.label),
    ).toEqual(["Cloud", "Code", "Policy", "Triage"]);
    expect(hrefsOf(result, NAVIGATION_ENTRY.ISSUES)).toEqual([
      "/findings?filter[muted]=false&filter[status__in]=FAIL",
      "/application-security/findings",
      "/governance/findings",
      "/triage",
    ]);
  });

  it("keeps every scan page under Scans", () => {
    const result = withCloudsneekerNavigation(upstreamSections(), "/");
    expect(hrefsOf(result, NAVIGATION_ENTRY.SCANS)).toEqual([
      "/scans",
      "/application-security/scans",
      "/application-security",
      "/governance",
      "/scans/config",
      "/application-security/profiles",
      "/application-security/settings",
      "/scans?import=1",
    ]);
  });

  it("puts connections, notifications, hidden issues, integrations and team first in Settings", () => {
    const result = withCloudsneekerNavigation(upstreamSections(), "/");
    const labels = childrenOf(result, NAVIGATION_ENTRY.SETTINGS).map(
      (entry) => entry.label,
    );
    expect(labels.slice(0, 5)).toEqual([
      "Connections",
      "Notifications",
      "Hidden issues",
      "Integrations",
      "Team",
    ]);
    for (const label of [
      "Invitations",
      "Roles",
      "Ask AI settings",
      "Profile",
      "Security",
      "Audit log",
      "Content versions",
      "Release notes",
    ]) {
      expect(labels).toContain(label);
    }
    // Permissions on upstream children are kept.
    expect(
      childrenOf(result, NAVIGATION_ENTRY.SETTINGS).find(
        (entry) => entry.label === "Integrations",
      ),
    ).toMatchObject({
      requiredPermission: NAVIGATION_PERMISSION.MANAGE_INTEGRATIONS,
    });
  });

  it("puts resources and code inventory under Assets", () => {
    const result = withCloudsneekerNavigation(upstreamSections(), "/");
    expect(hrefsOf(result, NAVIGATION_ENTRY.ASSETS)).toEqual([
      "/resources",
      "/application-security/applications",
      "/application-security/components",
      "/application-security/sboms",
    ]);
  });

  it.each([
    ["/", ["Home"]],
    ["/findings", ["Issues > Cloud"]],
    ["/application-security/secrets", ["Issues > Code"]],
    ["/application-security/findings/abc", ["Issues > Code"]],
    ["/governance/findings", ["Issues > Policy"]],
    ["/governance/triage", ["Issues > Triage"]],
    ["/application-security/triage", ["Issues > Triage"]],
    ["/application-security/target-1", ["Scans > Code scans"]],
    ["/application-security", ["Scans > Code overview"]],
    ["/governance", ["Scans > Policy scans"]],
    ["/governance/policy-1", ["Scans > Policy scans"]],
    ["/scans", ["Scans > Cloud scans"]],
    ["/settings/audit-log", ["Settings > Audit log"]],
  ])("marks one entry active on %s", (pathname, expected) => {
    expect(
      activeLabels(withCloudsneekerNavigation(upstreamSections(), pathname)),
    ).toEqual(expected);
  });

  it("opens the group holding the current page", () => {
    const result = withCloudsneekerNavigation(upstreamSections(), "/scans");
    expect(findItem(result, NAVIGATION_ENTRY.SCANS)).toMatchObject({
      defaultOpen: true,
    });
    expect(findItem(result, NAVIGATION_ENTRY.ASSETS)).toMatchObject({
      defaultOpen: false,
    });
  });

  it("removes HELP and does not mutate the upstream sections", () => {
    const sections = upstreamSections();
    const before = JSON.stringify(sections);
    const result = withCloudsneekerNavigation(sections, "/findings");
    expect(allLabels(result)).not.toContain("Documentation");
    expect(JSON.stringify(sections)).toBe(before);
  });

  it("keeps items upstream adds after the nine entries", () => {
    const result = withCloudsneekerNavigation(
      upstreamSections({ security: [link("/new-page", "New page")] }),
      "/",
    );
    expect(labelsOf(result)[0].items).toEqual([...NINE, "New page"]);
  });

  it("omits the assistant when upstream does not offer it", () => {
    const sections = upstreamSections();
    sections[0].items = sections[0].items.filter(
      (item) => item.label !== "Lighthouse AI",
    );
    expect(allLabels(withCloudsneekerNavigation(sections, "/"))).not.toContain(
      "Ask AI",
    );
  });
});

describe("withCloudsneekerNavigation plan filtering", () => {
  const starter = ["cloud_posture", "compliance", "reports", "finding_triage"];

  it("shows everything while the plan is unknown", () => {
    const unknown = withCloudsneekerNavigation(upstreamSections(), "/", {
      features: null,
      isOperator: false,
    });
    expect(allLabels(unknown)).toEqual(
      allLabels(withCloudsneekerNavigation(upstreamSections(), "/")),
    );
  });

  it.each([{ features: null }, { features: ["attack_paths", "compliance"] }])(
    "hides the disabled graph without changing other links (%j)",
    ({ features }) => {
      const plan = { features, isOperator: false };
      const labels = (attackPathsEnabled: boolean) =>
        allLabels(
          withCloudsneekerNavigation(upstreamSections(), "/", {
            ...plan,
            attackPathsEnabled,
          }),
        );
      expect(labels(true)).toContain("Attack paths");
      expect(labels(false)).toEqual(
        labels(true).filter((label) => label !== "Attack paths"),
      );
    },
  );

  it("hides links for features outside the plan", () => {
    const labels = allLabels(
      withCloudsneekerNavigation(upstreamSections(), "/", {
        features: starter,
        isOperator: false,
      }),
    );
    expect(labels).toContain("Compliance");
    expect(labels).toContain("Reports");
    expect(labels).toContain("Triage");
    expect(labels).not.toContain("Attack paths");
    expect(labels).not.toContain("Code");
    expect(labels).not.toContain("Policy");
    expect(labels).not.toContain("Ask AI");
    expect(labels).not.toContain("Integrations");
    expect(labels).not.toContain("Audit log");
    // Core pages never depend on the plan.
    expect(labels).toContain("Cloud");
    expect(labels).toContain("Cloud scans");
  });

  it("drops a section or collapsible left empty", () => {
    const sections: NavigationSection[] = [
      { label: "ONLY", items: [link("/attack-paths", "Attack Paths")] },
      {
        label: "MORE",
        items: [
          {
            kind: NAVIGATION_ITEM_KIND.COLLAPSIBLE,
            label: "Group",
            icon: Info,
            defaultOpen: false,
            children: [child("/integrations", "Integrations")],
          },
        ],
      },
    ];
    expect(
      filterNavigationByPlan(sections, { features: [], isOperator: false }),
    ).toEqual([]);
  });

  it("adds the operator console under Settings for operators only", () => {
    const operator = withCloudsneekerNavigation(upstreamSections(), "/", {
      features: null,
      isOperator: true,
    });
    expect(childrenOf(operator, NAVIGATION_ENTRY.SETTINGS)).toContainEqual(
      expect.objectContaining({ label: "Operator console", href: "/operator" }),
    );
    const customer = withCloudsneekerNavigation(upstreamSections(), "/", {
      features: null,
      isOperator: false,
    });
    expect(allLabels(customer)).not.toContain("Operator console");
  });

  it("applies the plan to an already built sidebar", () => {
    const built = withCloudsneekerNavigation(upstreamSections(), "/");
    const labels = allLabels(
      withCloudsneekerPlan(built, {
        features: ["cloud_posture"],
        isOperator: true,
      }),
    );
    expect(labels).not.toContain("Compliance");
    expect(labels).toContain("Operator console");
    const twice = withCloudsneekerPlan(
      withCloudsneekerPlan(built, { features: null, isOperator: true }),
      { features: null, isOperator: true },
    );
    expect(
      childrenOf(twice, NAVIGATION_ENTRY.SETTINGS).filter(
        (entry) => entry.label === "Operator console",
      ),
    ).toHaveLength(1);
  });
});
