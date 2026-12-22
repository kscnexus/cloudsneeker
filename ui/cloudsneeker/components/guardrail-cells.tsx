"use client";

import { AlertTriangle, PauseCircle, RotateCcw } from "lucide-react";
import { type ReactNode, useState, useTransition } from "react";

import { Badge } from "@/components/shadcn/badge/badge";
import { Button } from "@/components/shadcn/button/button";
import { StatusBadge } from "@/components/shadcn/table/status-badge";
import { toast } from "@/components/shadcn/toast/use-toast";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/shadcn/tooltip";

import {
  GUARDRAIL_COPY,
  isInactiveSchedule,
  isStuckScan,
  notifiesNoOne,
} from "../lib/guardrails";

interface ScanStatusCellProps {
  state: string;
  insertedAt?: string | null;
  scheduledAt?: string | null;
  providerId?: string;
}

/** Scan state, or "Stuck" with Retry once a queued scan is 2 h overdue. */
export const ScanStatusCell = ({
  state,
  insertedAt,
  scheduledAt,
  providerId,
}: ScanStatusCellProps) => {
  const [pending, startTransition] = useTransition();
  const [retried, setRetried] = useState(false);
  const stuck = isStuckScan({
    state,
    inserted_at: insertedAt,
    scheduled_at: scheduledAt,
  });
  if (!stuck) {
    return <StatusBadge status={state as never} />;
  }

  const retry = () =>
    startTransition(async () => {
      const formData = new FormData();
      formData.set("providerId", providerId ?? "");
      // Loaded on click so tables that show this cell don't pull in auth.
      const { scanOnDemand } = await import("@/actions/scans");
      const result = await scanOnDemand(formData);
      if (result?.error || result?.errors) {
        toast({
          variant: "destructive",
          title: "Retry failed",
          description: String(result.error ?? "The scan could not start."),
        });
        return;
      }
      setRetried(true);
      toast({
        title: "Scan started",
        description: "Progress shows in this list.",
      });
    });

  return (
    <div className="flex items-center gap-2">
      <Tooltip>
        <TooltipTrigger asChild>
          <Badge variant="warning" className="cursor-help gap-1">
            <AlertTriangle className="size-3" aria-hidden="true" />
            {GUARDRAIL_COPY.stuckScan}
          </Badge>
        </TooltipTrigger>
        <TooltipContent>{GUARDRAIL_COPY.stuckScanHint}</TooltipContent>
      </Tooltip>
      {providerId && !retried ? (
        <Button
          size="xs"
          variant="outline"
          onClick={retry}
          disabled={pending}
          aria-busy={pending}
        >
          <RotateCcw
            className={pending ? "animate-spin" : undefined}
            aria-hidden="true"
          />
          {GUARDRAIL_COPY.retry}
        </Button>
      ) : null}
    </div>
  );
};

interface ScheduledNextRunCellProps {
  schedule?: { nextScanAt?: string | null } | null;
  /** The upstream next-run cell, shown while the schedule is active. */
  children: ReactNode;
}

/** Next run, or "Not scheduled" when the provider has no active schedule. */
export const ScheduledNextRunCell = ({
  schedule,
  children,
}: ScheduledNextRunCellProps) => {
  if (!isInactiveSchedule(schedule)) return <>{children}</>;
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Badge variant="outline" className="cursor-help gap-1" tabIndex={0}>
          <PauseCircle className="size-3" aria-hidden="true" />
          {GUARDRAIL_COPY.notScheduled}
        </Badge>
      </TooltipTrigger>
      <TooltipContent>{GUARDRAIL_COPY.notScheduledHint}</TooltipContent>
    </Tooltip>
  );
};

interface AlertDestinationsCellProps {
  summary: string;
  recipientEmails?: string[] | null;
  slackChannels?: unknown[] | null;
  onAddDestination: () => void;
}

/** Destinations, or a warning with a fix when the alert reaches no one. */
export const AlertDestinationsCell = ({
  summary,
  recipientEmails,
  slackChannels,
  onAddDestination,
}: AlertDestinationsCellProps) => {
  if (
    !notifiesNoOne({
      recipient_emails: recipientEmails,
      slack_channels: slackChannels,
    })
  ) {
    return <>{summary}</>;
  }
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Badge variant="warning" className="gap-1">
        <AlertTriangle className="size-3" aria-hidden="true" />
        {GUARDRAIL_COPY.noDestination}
      </Badge>
      <Button size="xs" variant="link" onClick={onAddDestination}>
        {GUARDRAIL_COPY.addDestination}
      </Button>
    </div>
  );
};
