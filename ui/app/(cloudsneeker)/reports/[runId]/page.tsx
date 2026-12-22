import { FileBarChart } from "lucide-react";
import Link from "next/link";
import { notFound } from "next/navigation";

import { auth } from "@/auth.config";
import { getReportRun, getReportRunData } from "@/cloudsneeker/actions/reports";
import { EmptyState } from "@/cloudsneeker/components/empty-state";
import { ReportDownloadLinks } from "@/cloudsneeker/components/report-download-links";
import { ReportPrintButton } from "@/cloudsneeker/components/report-print-button";
import { ReportShareDialog } from "@/cloudsneeker/components/report-share-dialog";
import { ReportView } from "@/cloudsneeker/components/report-view";
import { reportTitle } from "@/cloudsneeker/lib/report-catalog";
import {
  isReportRunActive,
  REPORT_RUN_STATE,
  reportRunState,
  reportStatusLabel,
} from "@/cloudsneeker/lib/report-view";
import { reportsHref } from "@/cloudsneeker/routes";
import {
  type ReportPayload,
  type ReportRunResource,
} from "@/cloudsneeker/types/reports";
import { AutoRefresh } from "@/components/scans/auto-refresh";
import { Button } from "@/components/shadcn";
import { ContentLayout } from "@/components/shadcn/content-layout";

interface ReportRunPageProps {
  params: Promise<{ runId: string }>;
}

export default async function ReportRunPage({ params }: ReportRunPageProps) {
  const { runId } = await params;
  const runResponse = await getReportRun(runId);
  const run = runResponse?.data as ReportRunResource | undefined;
  // Error results carry no `data`.
  if (!run || Array.isArray(run)) notFound();

  const attributes = run.attributes;
  const name = reportTitle(attributes.report_type, attributes.report_name);
  const state = reportRunState(attributes);

  const unavailable = (title: string, description: string) => (
    <ContentLayout title={name} icon={<FileBarChart />}>
      <AutoRefresh hasExecutingScan={isReportRunActive(state)} />
      <EmptyState
        icon={<FileBarChart />}
        title={title}
        description={description}
        action={
          <Button asChild variant="outline" size="sm">
            <Link href={reportsHref()}>Back to reports</Link>
          </Button>
        }
      />
    </ContentLayout>
  );
  const expired = unavailable(
    reportStatusLabel(REPORT_RUN_STATE.UNAVAILABLE),
    "The files of this report are no longer stored. Generate it again.",
  );

  if (state === REPORT_RUN_STATE.UNAVAILABLE) return expired;
  if (state !== REPORT_RUN_STATE.COMPLETED) {
    return unavailable(
      reportStatusLabel(state),
      isReportRunActive(state)
        ? "This report is being prepared. The page refreshes when it is ready."
        : state === REPORT_RUN_STATE.STALLED
          ? "This report is not running. Delete it and generate it again."
          : attributes.error || "This report could not be generated.",
    );
  }

  const [session, dataResponse] = await Promise.all([
    auth(),
    getReportRunData(runId),
  ]);
  const report = dataResponse?.data?.attributes as ReportPayload | undefined;
  // The run lists files but the stored data is gone.
  if (!report) return expired;
  const canShare = Boolean(session?.user?.permissions?.manage_scans);

  return (
    <ContentLayout title={name} icon={<FileBarChart />}>
      <ReportView
        report={report}
        actions={
          <>
            <ReportDownloadLinks
              runId={run.id}
              formats={attributes.available_formats ?? []}
              size="sm"
            />
            {canShare ? (
              <ReportShareDialog runId={run.id} reportName={name} />
            ) : null}
            <ReportPrintButton />
          </>
        }
      />
    </ContentLayout>
  );
}
