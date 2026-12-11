import { ShieldAlert } from "lucide-react";
import Link from "next/link";
import { notFound } from "next/navigation";

import { auth } from "@/auth.config";
import { getAppSecFinding } from "@/cloudsneeker/actions/appsec";
import { AppSecFindingDetail } from "@/cloudsneeker/components/appsec-finding-detail";
import { IssueActionBar } from "@/cloudsneeker/components/issue-action-bar";
import { PageHeader } from "@/cloudsneeker/components/page-header";
import {
  appSecFindingsHref,
  attributesOf,
  workspaceForCategory,
} from "@/cloudsneeker/lib/appsec";
import { loadAssignableUsers } from "@/cloudsneeker/lib/assignable-users";
import { askAiHref } from "@/cloudsneeker/lib/issue-actions";
import type { AppSecFindingDetailAttributes } from "@/cloudsneeker/types/appsec";
import { Button } from "@/components/shadcn";
import { ContentLayout } from "@/components/shadcn/content-layout";
import type { FindingTriageStatus } from "@/types/findings-triage";

interface PageProps {
  params: Promise<{ findingId: string }>;
}

export default async function AppSecurityFindingPage({ params }: PageProps) {
  const { findingId } = await params;
  const [response, session, users] = await Promise.all([
    getAppSecFinding(findingId),
    auth(),
    loadAssignableUsers(),
  ]);
  const finding = attributesOf<AppSecFindingDetailAttributes>(response);
  if (!finding) notFound();
  const workspace = workspaceForCategory(finding.category);
  const canTriage = Boolean(session?.user?.permissions?.manage_scans);

  return (
    <ContentLayout
      title={finding.title || finding.rule_id || "Finding"}
      icon={<ShieldAlert />}
    >
      <PageHeader
        actions={
          <Button asChild variant="ghost" size="sm">
            <Link href={appSecFindingsHref(workspace.segment)}>
              Back to {workspace.title.toLowerCase()}
            </Link>
          </Button>
        }
      />
      <IssueActionBar
        findingUid={finding.uid}
        status={finding.triage_status as FindingTriageStatus}
        users={users}
        currentUserId={session?.userId}
        canTriage={canTriage}
        muted={finding.suppressed}
        hideLabel="Application Security finding"
        askAiHref={askAiHref(finding.title, finding.target_name)}
      />
      <AppSecFindingDetail
        findingId={findingId}
        finding={finding}
        canTriage={canTriage}
      />
    </ContentLayout>
  );
}
