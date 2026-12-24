import { GitBranch } from "lucide-react";

import { ContentLayout } from "@/components/shadcn/content-layout";
import { getRuntimePublicConfig } from "@/lib/runtime-config"; // cloudsneeker-hook

export default async function AttackPathsLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  // cloudsneeker-hook: direct links explain deployment availability.
  const config = await getRuntimePublicConfig();
  if (config.attackPathsEnabled === false) {
    return (
      <ContentLayout title="Attack Paths" icon={<GitBranch />}>
        <p role="status">Attack Paths is disabled on this deployment.</p>
      </ContentLayout>
    );
  }
  return (
    <ContentLayout
      title="Attack Paths"
      icon={<GitBranch />}
      onboardingAction={{ flowId: "attack-paths" }}
    >
      {children}
    </ContentLayout>
  );
}
