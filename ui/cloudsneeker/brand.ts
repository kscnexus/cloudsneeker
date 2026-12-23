// Product identity for the web app. Upstream files read these values through
// one-line `cloudsneeker-hook` registrations; no other file hard-codes a name
// or an external URL. Keep this file free of upstream names.

import { TERMS } from "./terms";

export const BRAND = {
  name: "Cloudsneeker",
  // In-app assistant. Chat routes and component names stay unchanged.
  assistantName: TERMS.askAi,
  // Product areas. Engine names behind them never reach the UI.
  cloudSecurityName: "Cloud Security",
  appSecurityName: "Application Security",
  governanceName: TERMS.policies,
  shortName: "Cloudsneeker",
  vendor: "Cloudsneeker",
  tagline: "Cloud security posture, continuously.",
  websiteUrl: "https://cloudsneeker.example",
  docsUrl: "https://docs.cloudsneeker.example",
  supportUrl: "https://support.cloudsneeker.example",
  statusUrl: "",
  termsUrl: "https://cloudsneeker.example/terms",
  privacyUrl: "https://cloudsneeker.example/privacy",
  pricingUrl: "",
  // Served from ui/public; replace the files with the final artwork.
  logoMarkPath: "/brand/cloudsneeker-mark.svg",
  logoWordmarkPath: "/brand/cloudsneeker-wordmark.svg",
  faviconPath: "/brand/cloudsneeker-mark.svg",
  // AWS scan-role template, served from ui/public by the Vercel build. An
  // Amazon S3 URL here turns the upload steps back into one-click quick-create.
  cloudformationTemplateUrl:
    "https://cloudsneeker.vercel.app/templates/cloudsneeker-scan-role.yml",
  cloudformationStackName: "Cloudsneeker",
  // Name pre-filled in third-party token creation forms.
  credentialDisplayName: "Cloudsneeker Security Scanner",
  // Service identifier reported by /api/health.
  serviceId: "cloudsneeker-ui",
  // MCP app-tool namespace; matches `slug` in the MCP server brand, which the
  // build rebrand uses to rename `prowler_<tool>` to `<slug>_<tool>`.
  mcpToolNamespace: "cloudsneeker",
  // SAML service-provider entity ID; must match the API's `saml_sp_entity_id`.
  samlSpEntityId: "urn:cloudsneeker:sp",
  // Analytics survey name.
  surveyName: "Cloudsneeker Feedback",
  // Copy for controls that the current edition does not enable.
  unavailableFeatureCopy: "Not available in this edition",
  // Hosted-tier upsell. The product has one edition, so prompts stay hidden.
  showUpsell: false,
  // In-product "Learn more" / docs catalog links stay off for this edition.
  showDocumentationLinks: false,
} as const;

export type Brand = typeof BRAND;

export const docsUrl = (path = ""): string => {
  const base = BRAND.docsUrl.replace(/\/$/, "");
  if (!path) return base;
  return `${base}/${path.replace(/^\//, "")}`;
};

export const checkDocsUrl = (checkId: string): string =>
  docsUrl(`checks/${encodeURIComponent(checkId)}`);
