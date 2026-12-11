// Registry connection types that duplicate a built-in one under another name
// ("M365" / microsoft365 next to Microsoft 365) stay out of the picker.

import { PROVIDER_DISPLAY_NAMES } from "@/types/providers";

const normalize = (value: string): string =>
  value.toLowerCase().replace(/[^a-z0-9]/g, "");

const BUILT_IN_NAMES = new Set(
  Object.entries(PROVIDER_DISPLAY_NAMES).flatMap(([type, label]) => [
    normalize(type),
    normalize(label),
  ]),
);

// Spellings the registry uses for built-in types.
const ALIASES = new Set(["microsoft365", "office365", "o365", "googlecloud"]);

export const duplicatesBuiltInConnection = (
  type: string,
  label?: string,
): boolean =>
  [type, label ?? ""].some((value) => {
    const key = normalize(value);
    return key !== "" && (BUILT_IN_NAMES.has(key) || ALIASES.has(key));
  });
