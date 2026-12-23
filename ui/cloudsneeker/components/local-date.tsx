"use client";

import {
  formatReportDate,
  formatReportDay,
} from "@/cloudsneeker/lib/report-view";
import { useInBrowser } from "@/cloudsneeker/lib/use-in-browser";

/**
 * A date in the viewer's time zone. The server does not know that zone, so
 * the text is filled in after hydration; printing it during SSR made the
 * server (UTC) and browser text differ.
 */
export const LocalDate = ({
  value,
  day = false,
}: {
  value: string | null | undefined;
  /** Date only, without the time. */
  day?: boolean;
}) => {
  const inBrowser = useInBrowser();
  return (
    <time dateTime={value ?? undefined}>
      {inBrowser
        ? day
          ? formatReportDay(value)
          : formatReportDate(value)
        : ""}
    </time>
  );
};
