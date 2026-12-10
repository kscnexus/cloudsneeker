import { type ReactElement } from "react";

import { DocumentTitle } from "@/cloudsneeker/components/document-title"; // cloudsneeker-hook
import {
  Navbar,
  type OnboardingActionConfig,
} from "@/components/layout/nav-bar/navbar";

interface ContentLayoutProps {
  title: string;
  icon?: ReactElement;
  onboardingAction?: OnboardingActionConfig;
  children: React.ReactNode;
}

export function ContentLayout({
  title,
  icon,
  onboardingAction,
  children,
}: ContentLayoutProps) {
  return (
    <>
      <DocumentTitle title={title} />{" "}
      {/* cloudsneeker-hook: tab title per page */}
      <Navbar title={title} icon={icon} onboardingAction={onboardingAction} />
      <div className="py-4 pr-6">{children}</div>
    </>
  );
}
