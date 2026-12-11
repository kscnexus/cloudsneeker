"use client";

import { Sparkles } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";

import { updateFindingTriage } from "@/cloudsneeker/actions/finding-triage";
import { BusyLabel } from "@/cloudsneeker/components/busy-label";
import { MuteFindingsButton } from "@/cloudsneeker/components/mute-findings-button";
import { RiskAcceptanceFields } from "@/cloudsneeker/components/risk-acceptance-fields";
import { showUndoToast } from "@/cloudsneeker/components/undo-toast";
import { actionError } from "@/cloudsneeker/lib/appsec";
import {
  TRIAGE_STATUS_FILTERS,
  triageStatusLabel,
} from "@/cloudsneeker/lib/finding-triage";
import {
  type AssignableUser,
  ISSUE_ACTION_HINT,
  needsReason,
} from "@/cloudsneeker/lib/issue-actions";
import {
  defaultRiskAcceptance,
  RISK_ACCEPTED_STATUS,
  riskAcceptanceProblem,
} from "@/cloudsneeker/lib/risk-acceptance";
import { FORM_SELECT_CLASS } from "@/cloudsneeker/lib/ui-classes";
import { Button, Textarea } from "@/components/shadcn";
import { cn } from "@/lib/utils";
import type { FindingTriageStatus } from "@/types/findings-triage";

interface IssueActionBarProps {
  findingUid: string;
  status: FindingTriageStatus;
  /** Current owner, when the page knows it. */
  assigneeId?: string | null;
  users: AssignableUser[];
  currentUserId?: string;
  canTriage: boolean;
  muted: boolean;
  /** Names the hide rule, e.g. "Application Security finding". */
  hideLabel: string;
  askAiHref: string;
}

const UNASSIGNED = "";

/** Assign · Set status · Hide · Ask AI, kept in view while the page scrolls. */
export const IssueActionBar = ({
  findingUid,
  status,
  assigneeId,
  users,
  currentUserId,
  canTriage,
  muted,
  hideLabel,
  askAiHref,
}: IssueActionBarProps) => {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const [error, setError] = useState<string | null>(null);
  const [draft, setDraft] = useState<FindingTriageStatus | null>(null);
  const [reason, setReason] = useState("");
  const [acceptance, setAcceptance] = useState(defaultRiskAcceptance);

  const people =
    users.length > 0
      ? users
      : currentUserId
        ? [{ id: currentUserId, name: "Me" }]
        : [];

  const save = (
    attributes: Parameters<typeof updateFindingTriage>[1],
    message: string,
    undo?: Parameters<typeof updateFindingTriage>[1],
  ) =>
    startTransition(async () => {
      setError(null);
      const failure = actionError(
        await updateFindingTriage(findingUid, attributes),
      );
      if (failure) {
        setError(failure);
        return;
      }
      setDraft(null);
      setReason("");
      router.refresh();
      if (undo) {
        showUndoToast(message, () =>
          startTransition(async () => {
            setError(actionError(await updateFindingTriage(findingUid, undo)));
            router.refresh();
          }),
        );
      }
    });

  const chooseStatus = (next: FindingTriageStatus) => {
    if (next === status) return setDraft(null);
    // Closing an issue needs one reason; everything else saves at once.
    if (needsReason(next)) return setDraft(next);
    save(
      { status: next },
      `Status set to ${triageStatusLabel(next)}.`,
      needsReason(status) ? undefined : { status },
    );
  };

  const confirmReason = () => {
    if (!draft) return;
    if (draft === RISK_ACCEPTED_STATUS) {
      const problem = riskAcceptanceProblem(acceptance);
      if (problem) return setError(problem);
      return save(
        {
          status: draft,
          risk_reason: acceptance.risk_reason.trim(),
          risk_expires_on: acceptance.risk_expires_on,
        },
        `Status set to ${triageStatusLabel(draft)}.`,
      );
    }
    if (reason.trim().length < 5) {
      return setError("Say in a few words why this is not a problem.");
    }
    save(
      { status: draft, note: reason.trim() },
      `Status set to ${triageStatusLabel(draft)}.`,
    );
  };

  return (
    <div
      role="toolbar"
      aria-label="Issue actions"
      className="bg-bg-neutral-primary/95 border-border-neutral-secondary sticky top-0 z-20 flex flex-col gap-3 rounded-lg border p-3 backdrop-blur"
    >
      <div className="flex flex-wrap items-end gap-4">
        {canTriage ? (
          <>
            <label className="flex flex-col gap-1 text-xs">
              <span className="text-text-neutral-secondary font-semibold">
                Assign to…
              </span>
              <select
                className={cn(FORM_SELECT_CLASS, "h-8 w-auto")}
                value={assigneeId ?? UNASSIGNED}
                disabled={pending || people.length === 0}
                title={ISSUE_ACTION_HINT.assign}
                onChange={(event) =>
                  save(
                    { assignee_id: event.target.value || null },
                    event.target.value ? "Issue assigned." : "Owner removed.",
                    assigneeId === undefined
                      ? undefined
                      : { assignee_id: assigneeId },
                  )
                }
              >
                <option value={UNASSIGNED}>Nobody</option>
                {people.map((person) => (
                  <option key={person.id} value={person.id}>
                    {person.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs">
              <span className="text-text-neutral-secondary font-semibold">
                Set status
              </span>
              <select
                className={cn(FORM_SELECT_CLASS, "h-8 w-auto")}
                value={draft ?? status}
                disabled={pending}
                title={ISSUE_ACTION_HINT.status}
                onChange={(event) =>
                  chooseStatus(event.target.value as FindingTriageStatus)
                }
              >
                {TRIAGE_STATUS_FILTERS.map((item) => (
                  <option key={item} value={item}>
                    {triageStatusLabel(item)}
                  </option>
                ))}
              </select>
            </label>
            {muted ? null : (
              <div title={ISSUE_ACTION_HINT.hide}>
                <MuteFindingsButton
                  findingUids={[findingUid]}
                  label={hideLabel}
                />
              </div>
            )}
          </>
        ) : null}
        <Button asChild size="sm" variant="outline">
          <Link href={askAiHref} title={ISSUE_ACTION_HINT.askAi}>
            <Sparkles className="size-4" aria-hidden="true" />
            Ask AI about this
          </Link>
        </Button>
      </div>

      {draft ? (
        <div className="flex flex-col gap-2">
          {draft === RISK_ACCEPTED_STATUS ? (
            <RiskAcceptanceFields
              idPrefix="issue-bar-risk"
              value={acceptance}
              onChange={setAcceptance}
              disabled={pending}
            />
          ) : (
            <label className="flex flex-col gap-1 text-xs">
              <span className="text-text-neutral-secondary font-semibold">
                Why is this not a problem?
              </span>
              <Textarea
                value={reason}
                rows={2}
                maxLength={2000}
                disabled={pending}
                onChange={(event) => setReason(event.target.value)}
              />
            </label>
          )}
          <div className="flex gap-2">
            <Button size="sm" onClick={confirmReason} disabled={pending}>
              <BusyLabel busy={pending}>
                {pending ? "Saving…" : `Mark as ${triageStatusLabel(draft)}`}
              </BusyLabel>
            </Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setDraft(null)}
              disabled={pending}
            >
              Cancel
            </Button>
          </div>
        </div>
      ) : null}

      {error ? (
        <p role="alert" className="text-text-error-primary text-sm">
          {error}
        </p>
      ) : null}
    </div>
  );
};
