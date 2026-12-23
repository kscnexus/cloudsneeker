import { getProviders } from "@/actions/providers";
import { getScans } from "@/actions/scans/scans";
import { auth } from "@/auth.config";
import { getEntitlements } from "@/cloudsneeker/actions/entitlements";
import { inventoryRows } from "@/cloudsneeker/lib/connections";
import { responseResource } from "@/cloudsneeker/lib/operator";
import type { EntitlementsResource } from "@/cloudsneeker/types/operator";
import type { ProviderProps } from "@/types/providers";

import { ConnectionsInventory } from "./connections-inventory";

async function loadInventory() {
  const providers: ProviderProps[] = [];
  const groups: Record<string, string> = {};
  for (let page = 1; page <= 50; page++) {
    const result = await getProviders({ page, pageSize: 100 });
    if (!Array.isArray(result?.data)) return null;
    providers.push(...result.data);
    for (const item of result.included ?? [])
      if (
        item.type === "provider-groups" &&
        typeof item.attributes.name === "string"
      )
        groups[item.id] = item.attributes.name;
    if (page >= (result.meta?.pagination?.pages ?? 1)) {
      if (
        new Set(providers.map((p) => p.id)).size !==
        (result.meta?.pagination?.count ?? providers.length)
      )
        return null;
      return { providers, groups };
    }
  }
  return null;
}
async function successfulScans() {
  const dates: Record<string, string> = {};
  for (let page = 1; page <= 20; page++) {
    const response = await getScans({
      page,
      pageSize: 100,
      sort: "-inserted_at",
      filters: { "filter[state]": "completed" },
      fields: { scans: "completed_at,provider" },
    }).catch(() => null);
    if (!Array.isArray(response?.data)) return { dates, partial: true };
    for (const scan of response.data) {
      const key = scan.relationships?.provider?.data?.id;
      const date = scan.attributes?.completed_at;
      if (key && date && (!dates[key] || date > dates[key])) dates[key] = date;
    }
    if (page >= (response.meta?.pagination?.pages ?? 1))
      return { dates, partial: false };
  }
  return { dates, partial: true };
}
export async function ConnectionsPage() {
  const [inventory, session, plan, history] = await Promise.all([
    loadInventory(),
    auth(),
    getEntitlements().catch(() => null),
    successfulScans(),
  ]);
  if (!inventory)
    return (
      <p role="alert">
        The full connection list could not be loaded. Refresh the page or open{" "}
        <a className="underline" href="/providers?view=manage">
          connection management
        </a>
        .
      </p>
    );
  const subscription = responseResource<EntitlementsResource>(plan)?.attributes;
  return (
    <ConnectionsInventory
      rows={inventoryRows(inventory.providers, inventory.groups, history.dates)}
      groups={inventory.groups}
      partial={history.partial}
      canManage={
        Boolean(session?.user?.permissions?.manage_providers) &&
        !subscription?.read_only
      }
      used={subscription?.usage.providers}
      limit={subscription?.limits.providers}
    />
  );
}
