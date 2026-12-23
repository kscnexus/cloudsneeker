"use client";

import { useInBrowser } from "@/cloudsneeker/lib/use-in-browser"; // cloudsneeker-hook
import { StackedCell } from "@/components/shadcn";
import { formatLocalTimeWithZone } from "@/lib/date-utils";
import type { ScanScheduleSummary } from "@/types/scans";

interface LinkToScansProps {
  schedule?: ScanScheduleSummary;
}

// Matches the scans table Schedule column: cadence on top, next-run local time
// underneath. Falls back to None when no configured schedule is present.
export const LinkToScans = ({ schedule }: LinkToScansProps) => {
  const inBrowser = useInBrowser(); // cloudsneeker-hook: zone-dependent text only after hydration
  if (schedule) {
    return (
      <StackedCell
        primary={schedule.cadence ?? schedule.summary}
        secondary={
          inBrowser
            ? formatLocalTimeWithZone(schedule.nextScanAt ?? null)
            : undefined
        }
      />
    );
  }

  return <span className="text-text-neutral-secondary text-sm">None</span>;
};
