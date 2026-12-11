import Link from "next/link";

import {
  ISSUE_VIEW,
  type IssueView,
  issueSourceLinks,
} from "@/cloudsneeker/lib/issue-sources";
import type { FindingArea } from "@/cloudsneeker/types/area-findings";
import { cn } from "@/lib/utils";

interface IssueSourceChipsProps {
  current: FindingArea;
  view?: IssueView;
}

/** Switches the issue list (or triage queue) between Cloud, Code and Policy. */
export const IssueSourceChips = ({
  current,
  view = ISSUE_VIEW.ISSUES,
}: IssueSourceChipsProps) => (
  <nav aria-label="Issue source" className="mb-4 flex flex-wrap gap-2">
    {issueSourceLinks(view).map((source) => {
      const active = source.area === current;
      return (
        <Link
          key={source.area}
          href={source.href}
          aria-current={active ? "page" : undefined}
          className={cn(
            "rounded-full border px-3 py-1 text-sm",
            active
              ? "border-button-primary bg-button-primary/10 text-text-neutral-primary"
              : "border-border-neutral-secondary text-text-neutral-secondary hover:text-text-neutral-primary",
          )}
        >
          {source.label}
        </Link>
      );
    })}
  </nav>
);
