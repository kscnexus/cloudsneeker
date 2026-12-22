import Link from "next/link";

import { listAppSecFindings } from "@/cloudsneeker/actions/appsec";
import { mapBounded, queueLinks } from "@/cloudsneeker/lib/enterprise-review";
import {
  responseCount,
  isListResponse,
} from "@/cloudsneeker/lib/findings-links";

import { SectionCard } from "./section-card";

export const AppSecurityRemediationQueue = async () => {
  const tiles = await mapBounded(
    queueLinks(),
    2,
    async ({ label, href, query }) => {
      const result = await listAppSecFindings({ ...query, "page[size]": "1" });
      return {
        label,
        href,
        value:
          (isListResponse(result) ? responseCount(result) : null) ??
          "Unavailable",
      };
    },
  );
  return (
    <SectionCard
      title="Remediation queue"
      description="Open a filtered list of application findings. Priority, overdue and remediation groups can overlap."
      contentClassName="p-4 sm:p-5"
    >
      <nav
        aria-label="Remediation queue"
        className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5"
      >
        {tiles.map((tile) => (
          <Link
            key={tile.label}
            href={tile.href}
            className="border-border-neutral-secondary hover:border-border-neutral-primary flex flex-col gap-0.5 rounded-lg border px-3 py-2 transition-colors"
          >
            <span className="text-text-neutral-secondary text-xs font-medium">
              {tile.label}
            </span>
            <span className="text-text-neutral-primary text-xl font-semibold tabular-nums">
              {tile.value}
            </span>
          </Link>
        ))}
      </nav>
    </SectionCard>
  );
};
