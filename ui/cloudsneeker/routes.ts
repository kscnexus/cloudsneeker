// Product routes for Cloudsneeker-only areas. Pages, links and revalidation
// read these builders so a route change happens in one place. Engine names
// stay out of the URLs users see.

export const PRODUCT_ROUTE = {
  /** Cloud posture dashboard (the upstream Overview widgets). */
  CLOUD_SECURITY: "/cloud-security",
  APPLICATION_SECURITY: "/application-security",
  GOVERNANCE: "/governance",
  REPORTS: "/reports",
  /** Public, unauthenticated report page opened from a share link. */
  SHARED_REPORTS: "/shared-reports",
  /** Finding triage list by status (EB-010). */
  FINDING_TRIAGE: "/triage",
  /** Account security: MFA for the signed-in user and the tenant (EB-008). */
  SECURITY: "/settings/security",
  /** Tenant audit log (Settings, admins only). */
  AUDIT_LOG: "/settings/audit-log",
  /** Detection content and engine versions (EB-048). */
  CONTENT_VERSIONS: "/settings/content-versions",
  RELEASE_NOTES: "/settings/release-notes",
  /** Operator console (platform operators only, own route group). */
  OPERATOR_CONSOLE: "/operator",
} as const;

export const OPERATOR_ROUTE = {
  OVERVIEW: "/operator",
  CUSTOMERS: "/operator/customers",
  NEW_CUSTOMER: "/operator/customers/new",
  PLANS: "/operator/plans",
  AUDIT: "/operator/audit",
  HEALTH: "/operator/health",
} as const;

export type OperatorRoute =
  (typeof OPERATOR_ROUTE)[keyof typeof OPERATOR_ROUTE];

export const operatorCustomerHref = (tenantId: string): string =>
  `${OPERATOR_ROUTE.CUSTOMERS}/${encodeURIComponent(tenantId)}`;

export type ProductRoute = (typeof PRODUCT_ROUTE)[keyof typeof PRODUCT_ROUTE];

/** Bitbucket workspace import, beside the other integrations. */
export const BITBUCKET_IMPORT_ROUTE = "/integrations/bitbucket";

/** Repository picker for a GitHub connection, beside the other integrations. */
export const GITHUB_REPOSITORIES_ROUTE = "/integrations/github";

// Earlier releases served these areas under engine-named paths. They redirect
// to the product route with the same sub-path and query.
export const LEGACY_PRODUCT_ROUTE = {
  "/trivy": PRODUCT_ROUTE.APPLICATION_SECURITY,
  "/custodian": PRODUCT_ROUTE.GOVERNANCE,
} as const;

export type LegacyProductRoute = keyof typeof LEGACY_PRODUCT_ROUTE;

const joinRoute = (base: ProductRoute, segments: readonly string[]): string => {
  const path = segments
    .filter((segment) => segment.length > 0)
    .map((segment) => encodeURIComponent(segment))
    .join("/");
  return path ? `${base}/${path}` : base;
};

export const appSecurityHref = (...segments: string[]): string =>
  joinRoute(PRODUCT_ROUTE.APPLICATION_SECURITY, segments);

export const governanceHref = (...segments: string[]): string =>
  joinRoute(PRODUCT_ROUTE.GOVERNANCE, segments);

export const reportsHref = (...segments: string[]): string =>
  joinRoute(PRODUCT_ROUTE.REPORTS, segments);

export const sharedReportHref = (token: string): string =>
  joinRoute(PRODUCT_ROUTE.SHARED_REPORTS, [token]);

// --- Finding triage (EB-010) ---
export const findingTriageHref = (...segments: string[]): string =>
  joinRoute(PRODUCT_ROUTE.FINDING_TRIAGE, segments);
// --- End finding triage (EB-010) ---

/** Area findings and triage pages under Application Security and Governance. */
export const AREA_PAGE_SEGMENT = {
  FINDINGS: "findings",
  TRIAGE: "triage",
} as const;

/** Application Security pages beside the hub, findings and triage. */
export const APP_SECURITY_SEGMENT = {
  APPLICATIONS: "applications",
  SCANS: "scans",
} as const;

/** Same-origin download proxy (`app/api/cloudsneeker/reports/...`). */
export const REPORT_DOWNLOAD_API_BASE = "/api/cloudsneeker/reports";

/** Same-origin CSV export proxy (`app/api/cloudsneeker/audit-log/export`). */
export const AUDIT_LOG_EXPORT_API = "/api/cloudsneeker/audit-log/export";

export const reportDownloadHref = (runId: string, format: string): string =>
  `${REPORT_DOWNLOAD_API_BASE}/${encodeURIComponent(runId)}/download?format=${encodeURIComponent(format)}`;

type SearchParamValue = string | string[] | undefined;

const toQueryString = (
  searchParams: Record<string, SearchParamValue> = {},
): string => {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(searchParams)) {
    if (value === undefined) continue;
    for (const item of Array.isArray(value) ? value : [value]) {
      query.append(key, item);
    }
  }
  const serialized = query.toString();
  return serialized ? `?${serialized}` : "";
};

/** Product URL for a request to a legacy engine-named path. */
export const legacyRedirectHref = (
  legacy: LegacyProductRoute,
  segments: readonly string[] = [],
  searchParams: Record<string, SearchParamValue> = {},
): string =>
  joinRoute(LEGACY_PRODUCT_ROUTE[legacy], segments) +
  toQueryString(searchParams);
