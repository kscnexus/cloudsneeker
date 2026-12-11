import { Suspense } from "react";

import {
  getReportRunData,
  listReportRuns,
} from "@/cloudsneeker/actions/reports";
import { isCloudsneekerFeatureEnabled } from "@/cloudsneeker/features";
import { responseList } from "@/cloudsneeker/lib/findings-links";
import {
  buildRiskOverview,
  hasNewerActiveRun,
  latestCompletedRun,
  reportPayloadFrom,
  type RiskOverviewModel,
} from "@/cloudsneeker/lib/risk-overview";
import {
  REPORT_TYPE_ID,
  type ReportRunResource,
} from "@/cloudsneeker/types/reports";
import { Skeleton } from "@/components/shadcn/skeleton/skeleton";

import { RiskOverviewPanel } from "./risk-overview-panel";

/** Executive runs read to find the newest completed one. */
const RECENT_EXECUTIVE_RUNS = "10";

const RiskOverviewSkeleton = () => (
  <Skeleton className="h-[420px] w-full rounded-xl" />
);

/** Latest executive report as the risk model, and whether a newer run is
 * still in progress. `model` is null when there is no finished report. */
export const loadRiskOverview = async (): Promise<{
  model: RiskOverviewModel | null;
  refreshing: boolean;
}> => {
  const runsResponse = await listReportRuns({
    "filter[report_type]": REPORT_TYPE_ID.EXECUTIVE,
    sort: "-inserted_at",
    "page[size]": RECENT_EXECUTIVE_RUNS,
  });
  const runs = responseList<ReportRunResource>(runsResponse);
  const latest = latestCompletedRun(runs);
  const refreshing = hasNewerActiveRun(runs, latest);
  if (!latest) return { model: null, refreshing };
  const report = reportPayloadFrom(await getReportRunData(latest.id));
  return {
    model: report ? buildRiskOverview(report, latest.id) : null,
    refreshing,
  };
};

const RiskOverviewSSR = async () => {
  const { model, refreshing } = await loadRiskOverview();
  return <RiskOverviewPanel model={model} refreshing={refreshing} />;
};

/**
 * Overview risk view across every product area. Rendered from the upstream
 * Overview page through one `cloudsneeker-hook` line.
 */
export const RiskOverview = () => {
  if (!isCloudsneekerFeatureEnabled("reports")) return null;
  return (
    <div className="mb-6">
      <Suspense fallback={<RiskOverviewSkeleton />}>
        <RiskOverviewSSR />
      </Suspense>
    </div>
  );
};
