// Integration cards say whether they work (T21): Connected, Connection
// failing or Not connected, and when the connection was last checked.

import { formatShortRelative } from "./format";

export const INTEGRATION_STATE = {
  CONNECTED: "connected",
  FAILING: "failing",
  NOT_CONNECTED: "not_connected",
} as const;

export type IntegrationState =
  (typeof INTEGRATION_STATE)[keyof typeof INTEGRATION_STATE];

export const INTEGRATION_STATE_LABEL: Record<IntegrationState, string> = {
  [INTEGRATION_STATE.CONNECTED]: "Connected",
  [INTEGRATION_STATE.FAILING]: "Connection failing",
  [INTEGRATION_STATE.NOT_CONNECTED]: "Not connected",
};

export interface IntegrationRow {
  integration_type: string;
  connected: boolean | null;
  connection_last_checked_at: string | null;
}

export interface IntegrationStatus {
  state: IntegrationState;
  /** "Last checked 2h ago", or null when never checked. */
  checked: string | null;
}

/** Status of one integration type across its configured entries. */
export const integrationStatus = (
  rows: readonly IntegrationRow[],
  type: string,
  now: Date = new Date(),
): IntegrationStatus => {
  const mine = rows.filter((row) => row.integration_type === type);
  const lastChecked = mine
    .map((row) => row.connection_last_checked_at)
    .filter((value): value is string => Boolean(value))
    .sort()
    .at(-1);
  return {
    state:
      mine.length === 0
        ? INTEGRATION_STATE.NOT_CONNECTED
        : mine.some((row) => row.connected)
          ? INTEGRATION_STATE.CONNECTED
          : INTEGRATION_STATE.FAILING,
    checked: lastChecked
      ? `Last checked ${formatShortRelative(lastChecked, now)}`
      : null,
  };
};
