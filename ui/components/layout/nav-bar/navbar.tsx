import { Suspense, type ReactElement } from "react";

import { AttentionBell } from "@/cloudsneeker/components/attention-bell"; // cloudsneeker-hook

import {
  FeedsLoadingFallback,
  NavbarClient,
  type OnboardingActionConfig,
} from "./navbar-client";

export type { OnboardingActionConfig };

interface NavbarProps {
  title: string;
  icon?: ReactElement;
  onboardingAction?: OnboardingActionConfig;
}

export function Navbar({ title, icon, onboardingAction }: NavbarProps) {
  return (
    <NavbarClient
      title={title}
      icon={icon}
      onboardingAction={onboardingAction}
      feedsSlot={
        <Suspense key="feeds" fallback={<FeedsLoadingFallback />}>
          {/* cloudsneeker-hook: attention only; news is on Profile */}
          <AttentionBell />
        </Suspense>
      }
    />
  );
}
