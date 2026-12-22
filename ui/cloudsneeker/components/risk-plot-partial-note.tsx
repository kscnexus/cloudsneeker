import { AlertTriangle } from "lucide-react";

import { countNoun } from "@/cloudsneeker/lib/count-noun";

/** Says the Risk Plot is missing providers whose data failed to load. */
export const RiskPlotPartialNote = ({
  data,
}: {
  data: { fetchFailed?: boolean }[];
}) => {
  const failed = data.filter((item) => item.fetchFailed).length;
  if (failed === 0) return null;

  return (
    <p
      role="status"
      className="text-text-warning-primary flex items-center gap-1.5 text-xs"
    >
      <AlertTriangle className="size-3.5 shrink-0" aria-hidden="true" />
      Partial data: {countNoun(failed, "provider")} of {data.length} could not
      be loaded. Refresh to try again.
    </p>
  );
};
