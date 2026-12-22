// Counts for the summary tiles above the Alerts and Scan profiles pages.
// Inputs are structural so the upstream resource types satisfy them without
// this module importing upstream page code.

export interface AlertRuleSummaryInput {
  attributes: {
    enabled: boolean;
    recipient_emails?: string[];
    slack_channels?: { id: string }[];
  };
}

export interface AlertsSummary {
  /** Rules across every page (API count), or the loaded rows. */
  total: number;
  /** Rules loaded on this page; the other counts cover only these. */
  loaded: number;
  active: number;
  paused: number;
  /** Distinct email recipients and Slack channels on the loaded rules. */
  destinations: number;
}

export const summarizeAlerts = (
  alerts: AlertRuleSummaryInput[],
  totalCount?: number,
): AlertsSummary => {
  const emails = new Set<string>();
  const channels = new Set<string>();
  let active = 0;
  for (const alert of alerts) {
    if (alert.attributes.enabled) active += 1;
    for (const email of alert.attributes.recipient_emails ?? []) {
      const normalized = email.trim().toLowerCase();
      if (normalized) emails.add(normalized);
    }
    for (const channel of alert.attributes.slack_channels ?? []) {
      if (channel.id) channels.add(channel.id);
    }
  }
  const loaded = alerts.length;
  return {
    total: Math.max(totalCount ?? loaded, loaded),
    loaded,
    active,
    paused: loaded - active,
    destinations: emails.size + channels.size,
  };
};

export interface ScanProfileSummaryInput {
  attributes: {
    providers: string[];
    updated_at: string;
  };
}

/** Connected providers across every page, and how many have a profile. */
export interface ProviderCoverage {
  connected: number;
  covered: number;
}

export interface ScanProfilesSummary {
  profiles: number;
  /** Connected providers, or null when the count could not be loaded. */
  connectedProviders: number | null;
  /** Connected providers with at least one profile attached. */
  coveredProviders: number | null;
  /** Connected providers still scanned with the built-in defaults. */
  defaultProviders: number | null;
  /** ISO timestamp of the most recent edit, or null. */
  lastUpdated: string | null;
}

export const summarizeScanProfiles = (
  profiles: ScanProfileSummaryInput[],
  coverage: ProviderCoverage | null,
): ScanProfilesSummary => {
  let lastUpdated: string | null = null;
  let lastTime = Number.NEGATIVE_INFINITY;
  for (const profile of profiles) {
    const time = Date.parse(profile.attributes.updated_at);
    if (!Number.isNaN(time) && time > lastTime) {
      lastTime = time;
      lastUpdated = profile.attributes.updated_at;
    }
  }
  return {
    profiles: profiles.length,
    connectedProviders: coverage?.connected ?? null,
    coveredProviders: coverage?.covered ?? null,
    defaultProviders: coverage
      ? Math.max(coverage.connected - coverage.covered, 0)
      : null,
    lastUpdated,
  };
};
