import { SlidersVertical } from "lucide-react";
import { redirect } from "next/navigation";

import { getProviders, getAllProviders } from "@/actions/providers";
import { listScanConfigurations } from "@/actions/scan-configurations";
import { ScanProfilesSummary } from "@/cloudsneeker/components/scan-profiles-summary"; // cloudsneeker-hook
import { isCloudsneekerFeatureEnabled } from "@/cloudsneeker/features"; // cloudsneeker-hook
import { ContentLayout } from "@/components/shadcn/content-layout";
import { isCloud } from "@/lib/shared/env";

import { ScanConfigurationsManager } from "./_components/scan-configurations-manager";

export default async function ScanConfigPage() {
  // Upstream Cloud-only feature; Cloudsneeker serves matching APIs.
  if (!isCloud() && !isCloudsneekerFeatureEnabled("scanConfiguration")) {
    redirect("/");
  }

  // A failure here propagates to the `(prowler)/error.tsx` boundary instead of
  // rendering a false "no scan configurations" empty table during SSR.
  const [configs, providersResponse] = await Promise.all([
    listScanConfigurations(),
    getProviders({ pageSize: 100 }), // cloudsneeker-hook
  ]);

  if (!providersResponse) {
    throw new Error("Failed to load Providers for Scan Configuration.");
  }

  const complete =
    (providersResponse.meta?.pagination?.pages ?? 1) > 1
      ? await getAllProviders()
      : providersResponse;
  if (
    !complete ||
    complete.data.length < (providersResponse.meta?.pagination?.count ?? 0)
  )
    throw new Error("Incomplete provider list");
  const richProviders = complete.data;

  return (
    <ContentLayout title="Scan profiles" icon={<SlidersVertical />}>
      {/* cloudsneeker-hook: key figures above the scan profiles list */}
      <ScanProfilesSummary
        profiles={configs}
        providerIds={richProviders
          .filter((p) => p.attributes.connection?.connected === true)
          .map((provider) => provider.id)}
      />
      <ScanConfigurationsManager
        initialConfigs={configs}
        richProviders={richProviders}
      />
    </ContentLayout>
  );
}
