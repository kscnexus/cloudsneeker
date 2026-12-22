import { getProviderDisplayName, type ProviderProps } from "@/types/providers";

export const categories = [
  "Cloud accounts",
  "Repositories",
  "Container registries",
  "SaaS applications",
] as const;
export function category(type: string) {
  if (type === "iac") return categories[1];
  if (type === "image") return categories[2];
  return [
    "aws",
    "azure",
    "gcp",
    "kubernetes",
    "oraclecloud",
    "alibabacloud",
    "openstack",
  ].includes(type)
    ? categories[0]
    : categories[3];
}
export const connectionType = (type: string) =>
  type === "iac" ? "Git repository" : getProviderDisplayName(type);
export function displayId(type: string, uid: string) {
  const value = uid.trim();
  if (type !== "iac" && type !== "image") return value;
  const path = value
    .split(/[?#]/)[0]
    .replace(/^[a-z]+:\/\//i, "")
    .replace(/^[^/]*@/, "")
    .replace(/^([^/:]+):(?!\d+\/)/, "$1/")
    .replace(/\/+$/, "");
  return type === "iac" ? path.replace(/\.git$/i, "") : path;
}
export function identity(type: string, uid: string) {
  const value = displayId(type, uid);
  return (
    type +
    ":" +
    (type === "iac"
      ? value.replace(/^[^/]+/, (host) => host.toLowerCase())
      : value)
  );
}
export function health(
  connected: boolean | null,
  checked: string | null,
  hasSecret: boolean | undefined,
  state?: string,
) {
  if (state === "disabled") return "Disabled";
  if (connected === true) return "Connected";
  if (hasSecret === false) return "Setup required";
  if (!checked) return "Never tested";
  return state === "authentication_failed"
    ? "Authentication failed"
    : "Connection unavailable";
}
export function inventoryRows(
  providers: ProviderProps[],
  groups: Record<string, string>,
  dates: Record<string, string>,
) {
  const seen = new Map<string, number>();
  for (const p of providers) {
    const key = identity(p.attributes.provider, p.attributes.uid);
    seen.set(key, (seen.get(key) ?? 0) + 1);
  }
  return providers.map(({ id, attributes: a, relationships: r }) => {
    const type = a.provider;
    const identifier = displayId(type, a.uid);
    const alias = displayId(type, a.alias || "");
    const name =
      type === "iac" && (!alias || alias.includes("/"))
        ? identifier.split("/").pop() || identifier
        : alias || identifier;
    const groupIds = (r?.provider_groups?.data ?? []).map((g) => g.id);
    const names = groupIds.map((key) => groups[key] || "Group unavailable");
    const status = health(
      a.connection.connected,
      a.connection.last_checked_at,
      r?.secret ? Boolean(r.secret.data) : undefined,
      a.status,
    );
    return {
      id,
      type,
      name,
      alias,
      identifier,
      groupIds,
      names,
      status,
      category: category(type),
      lastScan: dates[id],
      checked: a.connection.last_checked_at,
      duplicate: (seen.get(identity(type, a.uid)) ?? 0) > 1,
    };
  });
}
export type ConnectionRow = ReturnType<typeof inventoryRows>[number];
export function filterRows(
  rows: ConnectionRow[],
  query: string,
  kind: string,
  status: string,
  group: string,
) {
  const term = query.trim().toLowerCase();
  return rows.filter(
    (row) =>
      (!kind || row.category === kind) &&
      (!status || row.status === status) &&
      (!group || row.groupIds.includes(group)) &&
      [
        row.identifier,
        row.name,
        row.alias,
        row.type,
        connectionType(row.type),
        ...row.names,
      ].some((value) => value.toLowerCase().includes(term)),
  );
}
export const guidance: Record<string, string> = {
  aws: "Use the AWS account ID and the role ARN for read access.",
  azure: "Identify the tenant, subscription and application registration.",
  gcp: "Choose a project and prepare its service account.",
  iac: "Enter the repository clone URL. Use read access for private repositories.",
  image: "Identify the registry and use pull-only access for private images.",
  github:
    "Choose a GitHub account or organization. Use Git repository for a single clone URL.",
  kubernetes: "Choose the cluster context and a read-only service account.",
  m365: "Use the Microsoft tenant ID and an approved application registration.",
  googleworkspace:
    "Confirm the Workspace domain and delegated service account.",
  okta: "Use your Okta organization domain and a scoped API token.",
  cloudflare: "Use an account ID and a token scoped to the selected account.",
  oraclecloud: "Identify the tenancy, user and signing key.",
  mongodbatlas:
    "Choose the Atlas organization and its read-only API credentials.",
  openstack: "Confirm the project, identity endpoint and region.",
  alibabacloud: "Identify the account and prepare read-only RAM credentials.",
  vercel: "Choose the team and a token scoped to its projects.",
};
