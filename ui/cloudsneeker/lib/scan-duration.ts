// Expected scan length, taken from the connection's recent completed scans.

/** Median of the known durations, in seconds; null with no history. */
export const typicalDuration = (
  durations: (number | null | undefined)[],
): number | null => {
  const known = durations
    .filter((value): value is number => typeof value === "number" && value > 0)
    .sort((a, b) => a - b);
  if (known.length === 0) return null;
  const middle = Math.floor(known.length / 2);
  return known.length % 2
    ? known[middle]
    : (known[middle - 1] + known[middle]) / 2;
};

/** 5400 -> "about 1.5 h", 600 -> "about 10 min", 30 -> "under a minute". */
export const formatApproxDuration = (seconds: number): string => {
  if (seconds < 60) return "under a minute";
  if (seconds < 3600) {
    const minutes = Math.max(5, Math.round(seconds / 300) * 5);
    return `about ${Math.min(minutes, 55)} min`;
  }
  const hours = Math.round((seconds / 3600) * 2) / 2;
  return `about ${hours % 1 === 0 ? hours.toFixed(0) : hours.toFixed(1)} h`;
};
