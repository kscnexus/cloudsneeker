"use server";

import { getAllProviders } from "@/actions/providers/providers";

/** Distinct connection types in this workspace, for Ask AI suggestions. */
export const getConnectedProviderTypes = async (): Promise<string[]> => {
  const response = await getAllProviders();
  return Array.from(
    new Set(
      (response?.data ?? [])
        .map((provider) => provider.attributes?.provider)
        .filter((type): type is string => typeof type === "string"),
    ),
  );
};
