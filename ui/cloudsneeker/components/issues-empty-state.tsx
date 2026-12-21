import Link from "next/link";

import { openFindingsHref } from "@/cloudsneeker/lib/findings-links";
import { activeFilterCount } from "@/cloudsneeker/lib/issue-quick-filters";
import { TERMS } from "@/cloudsneeker/terms";
import { Button } from "@/components/shadcn";

import { EmptyState } from "./empty-state";

/** Empty Issues list: says why and offers the next step. */
export const IssuesEmptyState = ({
  filters,
}: {
  filters: Record<string, string>;
}) => {
  const filtered = activeFilterCount(new URLSearchParams(filters)) > 0;
  const remaining = new URLSearchParams(filters);
  remaining.delete("filter[search]");
  remaining.delete("page");
  return filtered ? (
    <EmptyState
      title={`No ${TERMS.issues.toLowerCase()} match these filters`}
      description="Clear the filters to see every open issue."
      action={
        <div className="flex flex-wrap justify-center gap-2">
          {filters["filter[search]"] && (
            <Button asChild size="sm" variant="outline">
              <Link
                href={remaining.size ? `/findings?${remaining}` : "/findings"}
              >
                Clear search
              </Link>
            </Button>
          )}
          <Button asChild size="sm">
            <Link href={openFindingsHref()}>Clear filters</Link>
          </Button>
        </div>
      }
    />
  ) : (
    <EmptyState
      title={`No open ${TERMS.issues.toLowerCase()}`}
      description="Either everything passed in your latest scans, or nothing has been scanned yet."
      action={
        <div className="flex flex-wrap justify-center gap-2">
          <Button asChild size="sm">
            <Link href="/scans?launchScan=true">Run a scan</Link>
          </Button>
          <Button asChild size="sm" variant="outline">
            <Link href="/providers">Connect an account</Link>
          </Button>
        </div>
      }
    />
  );
};
