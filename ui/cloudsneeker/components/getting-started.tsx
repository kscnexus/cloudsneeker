import { getInvitations } from "@/actions/invitations/invitation";
import { getScans } from "@/actions/scans";
import { getUsers } from "@/actions/users/users";
import { listAlerts } from "@/app/(prowler)/alerts/_actions";
import { loadProviderCounts } from "@/cloudsneeker/lib/dashboard-data";
import { responseCount } from "@/cloudsneeker/lib/findings-links";
import type { GettingStartedFacts } from "@/cloudsneeker/lib/getting-started";

import { GettingStartedChecklist } from "./getting-started-checklist";

const countOf = async (load: () => Promise<unknown>): Promise<number | null> =>
  responseCount(await load().catch(() => null));

const sum = (...values: (number | null)[]): number | null =>
  values.every((value) => value === null)
    ? null
    : values.reduce<number>((total, value) => total + (value ?? 0), 0);

/** Getting-started checklist on Home; hides itself when done or dismissed. */
export const GettingStarted = async () => {
  const [providers, completedScans, alerts, users, invitations] =
    await Promise.all([
      loadProviderCounts().catch(() => null),
      countOf(() =>
        getScans({
          page: 1,
          pageSize: 1,
          filters: { "filter[state]": "completed" },
        }),
      ),
      countOf(() => listAlerts({ "page[size]": "1" })),
      countOf(() => getUsers({ pageSize: 1 })),
      countOf(() =>
        getInvitations({
          pageSize: 1,
          filters: { "filter[state]": "pending" },
        }),
      ),
    ]);
  const facts: GettingStartedFacts = {
    connections: providers
      ? providers.cloudAccounts + providers.repositories + providers.images
      : null,
    completedScans,
    alerts,
    people: sum(users, invitations),
  };
  return <GettingStartedChecklist facts={facts} />;
};
