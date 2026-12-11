import { BRAND } from "./brand";
import { PRODUCT_ROUTE } from "./routes";
import { TERMS } from "./terms";

const UUID_SEGMENT =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const ID_SEGMENT_LABEL = "Details";

// Product areas read with their product names ("Cloud Governance", not
// "Governance").
const PRODUCT_SEGMENT_LABELS: Record<string, string> = {
  [PRODUCT_ROUTE.CLOUD_SECURITY.slice(1)]: BRAND.cloudSecurityName,
  [PRODUCT_ROUTE.APPLICATION_SECURITY.slice(1)]: BRAND.appSecurityName,
  [PRODUCT_ROUTE.GOVERNANCE.slice(1)]: BRAND.governanceName,
  // URLs keep "findings"; the product word is "Issues" (T1).
  findings: TERMS.issues,
};

/**
 * Label for an auto-generated breadcrumb segment. Record ids in nested
 * routes (for example `/application-security/<targetId>/runs/<runId>`) read
 * as "Details" instead of a split-up UUID.
 */
export const breadcrumbSegmentLabel = (
  segment: string,
  fallback: string,
): string => {
  if (UUID_SEGMENT.test(segment)) return ID_SEGMENT_LABEL;
  return PRODUCT_SEGMENT_LABELS[segment] ?? fallback;
};

// Path segments that group pages but have no page of their own. A crumb for
// one is shown as plain text, not a link to a 404.
const PAGELESS_PATHS: ReadonlySet<string> = new Set(["/settings"]);

/** Whether an auto-generated crumb for `path` can link anywhere. */
export const isBreadcrumbPathLinkable = (path: string): boolean =>
  !PAGELESS_PATHS.has(path);
