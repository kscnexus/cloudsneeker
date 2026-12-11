import { getUsers } from "@/actions/users/users";

import type { AssignableUser } from "./issue-actions";

/** People an issue can be assigned to; empty when the role cannot list
 * users (the bar then offers "Me" only). */
export const loadAssignableUsers = async (): Promise<AssignableUser[]> => {
  const response = (await getUsers({ pageSize: 100 })) as
    | {
        data?: {
          id: string;
          attributes?: { name?: string; email?: string };
        }[];
      }
    | undefined;
  return (response?.data ?? []).map((user) => ({
    id: user.id,
    name: user.attributes?.name || user.attributes?.email || "Unnamed user",
  }));
};
