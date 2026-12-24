/** Match the server switch. Only an explicit opt-out disables the graph. */
export function graphEnabled(value?: string): boolean {
  return !["0", "false", "no", "off"].includes(value?.trim().toLowerCase() ?? "");
}
