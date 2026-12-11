"use client";

import { useEffect, useState } from "react";

import {
  INTEGRATION_STATE,
  INTEGRATION_STATE_LABEL,
  type IntegrationRow,
  integrationStatus,
} from "@/cloudsneeker/lib/integration-status";
import { cn } from "@/lib/utils";

let inFlight: Promise<IntegrationRow[] | null> | null = null;

/** One request shared by the cards on screen; a later visit asks again. */
const loadIntegrationRows = (): Promise<IntegrationRow[] | null> => {
  inFlight ??= import("@/actions/integrations")
    .then(({ getIntegrations }) =>
      getIntegrations(new URLSearchParams({ "page[size]": "100" })),
    )
    .then((response: unknown) => {
      const data = (response as { data?: unknown } | null)?.data;
      if (!Array.isArray(data)) return null;
      return data
        .map((entry: { attributes?: IntegrationRow }) => entry.attributes)
        .filter((row): row is IntegrationRow => row !== undefined);
    })
    .catch(() => null)
    .finally(() => {
      inFlight = null;
    });
  return inFlight;
};

const TONE = {
  [INTEGRATION_STATE.CONNECTED]:
    "bg-bg-pass-secondary text-text-success-primary",
  [INTEGRATION_STATE.FAILING]: "bg-bg-fail-secondary text-text-error-primary",
  [INTEGRATION_STATE.NOT_CONNECTED]:
    "bg-bg-neutral-tertiary text-text-neutral-secondary",
} as const;

/** "Connected · Last checked 2h ago" next to an integration's name. */
export const IntegrationStatusBadge = ({ type }: { type: string }) => {
  const [rows, setRows] = useState<IntegrationRow[] | null>(null);
  useEffect(() => {
    let cancelled = false;
    void loadIntegrationRows().then((loaded) => {
      if (!cancelled) setRows(loaded);
    });
    return () => {
      cancelled = true;
    };
  }, []);
  if (rows === null) return null;
  const status = integrationStatus(rows, type);
  return (
    <span className="flex flex-wrap items-center gap-2 text-xs">
      <span
        className={cn(
          "rounded-full px-2 py-0.5 font-medium",
          TONE[status.state],
        )}
      >
        {INTEGRATION_STATE_LABEL[status.state]}
      </span>
      {status.checked ? (
        <span className="text-text-neutral-tertiary">{status.checked}</span>
      ) : null}
    </span>
  );
};
