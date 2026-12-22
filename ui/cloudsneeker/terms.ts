// Every user-facing product term lives here. Cloudsneeker code imports TERMS;
// inherited upstream screens keep their source text, and the build rewrites
// their display strings with TERM_RENAMES (cloudsneeker/tools/apply-terms.mjs).
// URLs, API types and identifiers keep the old names.

export const TERMS = {
  issue: "Issue",
  issues: "Issues",
  issueType: "Issue type",
  issueTypes: "Issue types",
  connection: "Connection",
  connections: "Connections",
  connectionType: "Connection type",
  group: "Group",
  status: "Status",
  hide: "Hide",
  hidden: "Hidden",
  hiddenIssues: "Hidden issues",
  newOrChanged: "New or changed",
  cloudSecurityScore: "Cloud security score",
  cloudSetup: "Cloud setup",
  policies: "Policies",
  askAi: "Ask AI",
  codeWeaknesses: "Code weaknesses",
  vulnerablePackages: "Vulnerable packages",
  softwareInventory: "Software inventory",
  insecureSettings: "Insecure settings",
} as const;

/** Issue status labels, keyed by the API's triage status values. */
export const ISSUE_STATUS_LABEL = {
  open: "Open",
  under_review: "In review",
  remediating: "In progress",
  resolved: "Fixed",
  risk_accepted: "Accepted risk",
  false_positive: "Not a problem",
  reopened: "Reopened",
} as const;

/**
 * Old display phrase -> new phrase, applied in order to display text only.
 * Longer phrases come first so "Finding groups" is not split by "Finding".
 */
export const TERM_RENAMES: readonly (readonly [string, string])[] = [
  ["Seeker AI", TERMS.askAi],
  ["Cloud Governance", TERMS.policies],
  ["Cloud posture", TERMS.cloudSetup],
  ["cloud posture", "cloud setup"],
  ["Cloudsneeker ThreatScore", TERMS.cloudSecurityScore],
  ["ThreatScore", TERMS.cloudSecurityScore],
  ["Threat Score", TERMS.cloudSecurityScore],
  ["Finding groups", TERMS.issueTypes],
  ["Finding group", TERMS.issueType],
  ["finding groups", "issue types"],
  ["finding group", "issue type"],
  ["A finding", "An issue"],
  ["a finding", "an issue"],
  ["Findings", TERMS.issues],
  ["Finding", TERMS.issue],
  ["findings", "issues"],
  ["finding", "issue"],
  ["Adding A Provider", "Add connection"],
  ["Link a Provider", "Select connection type"],
  ["Authenticate Credentials", "Configure access"],
  ["Validate Connection", "Test connection"],
  ["Configure Mutelist", "Manage hidden issues"],
  ["Provider Groups", "Connection groups"],
  ["Provider Group", "Connection group"],
  ["All Provider Types", "All connection types"],
  ["All Provider Groups", "All connection groups"],
  ["Provider Types", "Connection types"],
  ["Provider Type", "Connection type"],
  ["All Status", "All statuses"],
  ["Review Providers", "Manage connections"],
  ["Code Repository", "Git repository"],
  ["Provider type", TERMS.connectionType],
  ["provider type", "connection type"],
  ["Provider groups", "Groups"],
  ["Provider group", TERMS.group],
  ["provider groups", "groups"],
  ["provider group", "group"],
  ["Connect a provider", "Add a connection"],
  ["Add Provider", "Add connection"],
  ["Add provider", "Add a connection"],
  ["Providers", TERMS.connections],
  ["Provider", TERMS.connection],
  ["providers", "connections"],
  ["provider", "connection"],
  ["Finding triage", "Issue status"],
  ["Triage statuses", "Statuses"],
  ["Triage Statuses", "Statuses"],
  ["Triage status", TERMS.status],
  ["triage status", "status"],
  ["Triage", TERMS.status],
  ["triage", "status"],
  ["Under Review", ISSUE_STATUS_LABEL.under_review],
  ["Remediating", ISSUE_STATUS_LABEL.remediating],
  ["Risk Accepted", ISSUE_STATUS_LABEL.risk_accepted],
  ["False Positive", ISSUE_STATUS_LABEL.false_positive],
  ["Mutelist", TERMS.hiddenIssues],
  ["Mute list", TERMS.hiddenIssues],
  ["mutelist", "hidden issues"],
  ["Mute rules", "Hide rules"],
  ["Mute rule", "Hide rule"],
  ["mute rules", "hide rules"],
  ["mute rule", "hide rule"],
  ["Unmute", "Unhide"],
  ["unmute", "unhide"],
  ["Muted", TERMS.hidden],
  ["Muting", "Hiding"],
  ["Mute", TERMS.hide],
  ["muted", "hidden"],
  ["muting", "hiding"],
  ["mute", "hide"],
  ["Delta", TERMS.newOrChanged],
  ["Governance", TERMS.policies],
  ["Misconfigurations", TERMS.insecureSettings],
  ["misconfigurations", "insecure settings"],
  ["Misconfiguration", "Insecure setting"],
  ["an SBOM", "a software inventory"],
  ["SBOMs", "Software inventories"],
  ["SBOM", TERMS.softwareInventory],
  ["SAST", TERMS.codeWeaknesses],
  ["SCA", TERMS.vulnerablePackages],
];

/**
 * ⓘ hint copy for scores, column headers and unusual terms (T25), keyed by
 * the lower-case label. Old upstream labels map to the same text.
 */
const HINT = {
  grade:
    "A letter from A (best) to F for how exposed you are, from your latest scans. Fixing critical and high issues raises it.",
  score:
    "Share of security checks that passed in the latest scans, weighted by severity. Higher is better.",
  severity:
    "How much harm an issue could do if someone used it: critical, high, medium, low or informational.",
  status:
    "Where the issue stands: open, in review, in progress, fixed, accepted risk or not a problem.",
  priority:
    "Severity adjusted for real-world signals, such as a known exploit or exposure to the internet.",
  affected:
    "How many resources, packages or files have this issue in the latest scan.",
  issueTypes:
    "Issues grouped by the check that found them. Open one to see every affected item.",
  owner: "The person responsible for fixing the issue.",
  due: "The date this issue should be fixed by. Overdue dates are shown in red.",
  newOrChanged: "First found, or changed, in the latest scan.",
  hidden:
    "Hidden issues stay out of lists and counts until you show them again. Use it for issues you've decided to accept.",
  lastSeen: "When the latest scan last found this issue.",
} as const;

export const TERM_HINTS: Readonly<Record<string, string>> = {
  grade: HINT.grade,
  [TERMS.cloudSecurityScore.toLowerCase()]: HINT.score,
  threatscore: HINT.score,
  score: HINT.score,
  severity: HINT.severity,
  status: HINT.status,
  [TERMS.status.toLowerCase()]: HINT.status,
  priority: HINT.priority,
  "impacted resources": HINT.affected,
  "affected items": HINT.affected,
  affected: HINT.affected,
  "finding groups": HINT.issueTypes,
  [TERMS.issueTypes.toLowerCase()]: HINT.issueTypes,
  owner: HINT.owner,
  due: HINT.due,
  [TERMS.newOrChanged.toLowerCase()]: HINT.newOrChanged,
  delta: HINT.newOrChanged,
  [TERMS.hidden.toLowerCase()]: HINT.hidden,
  muted: HINT.hidden,
  "last seen": HINT.lastSeen,
};

/** Hint for a label, or undefined when the label needs none. */
export const termHint = (label: string): string | undefined =>
  TERM_HINTS[label.trim().toLowerCase()];
