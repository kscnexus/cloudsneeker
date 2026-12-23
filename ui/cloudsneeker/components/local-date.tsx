"use client";

import { useSyncExternalStore } from "react";

import { formatReportDate } from "@/cloudsneeker/lib/report-view";

const subscribe = () => () => {};

/**
 * A date in the viewer's time zone. The server does not know that zone, so
 * the text is filled in after hydration; printing it during SSR made the
 * server (UTC) and browser text differ.
 */
export const LocalDate = ({ value }: { value: string | null | undefined }) => {
  const inBrowser = useSyncExternalStore(
    subscribe,
    () => true,
    () => false,
  );
  return (
    <time dateTime={value ?? undefined}>
      {inBrowser ? formatReportDate(value) : ""}
    </time>
  );
};
