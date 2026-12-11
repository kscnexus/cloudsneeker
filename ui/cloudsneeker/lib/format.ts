// One way to show numbers, dates, plurals and page titles across the app.

import { BRAND } from "@/cloudsneeker/brand";

const NUMBER_FORMAT = new Intl.NumberFormat("en-US");

/** 47825 -> "47,825". Non-numbers pass through unchanged. */
export const formatCount = (value: number | string | null | undefined) => {
  if (value === null || value === undefined || value === "") return "";
  const number = typeof value === "number" ? value : Number(value);
  return Number.isFinite(number) ? NUMBER_FORMAT.format(number) : String(value);
};

/** "1 issue", "2,400 issues"; pass the plural when it is irregular. */
export const plural = (
  count: number,
  singular: string,
  pluralForm = `${singular}s`,
): string => `${formatCount(count)} ${count === 1 ? singular : pluralForm}`;

const UNITS: [limit: number, size: number, unit: string][] = [
  [60, 1, "s"],
  [3600, 60, "min"],
  [86400, 3600, "h"],
  [86400 * 30, 86400, "d"],
  [86400 * 365, 86400 * 30, "mo"],
  [Infinity, 86400 * 365, "y"],
];

/** Compact relative time for tables: "just now", "2 h ago", "in 3 d". */
export const formatShortRelative = (
  value: string | Date | null | undefined,
  now: Date = new Date(),
): string => {
  if (!value) return "";
  const date = typeof value === "string" ? new Date(value) : value;
  if (Number.isNaN(date.getTime())) return "";
  const seconds = Math.round((now.getTime() - date.getTime()) / 1000);
  const distance = Math.abs(seconds);
  if (distance < 45) return "just now";
  const [, size, unit] = UNITS.find(([limit]) => distance < limit)!;
  const amount = Math.max(1, Math.floor(distance / size));
  return seconds >= 0 ? `${amount} ${unit} ago` : `in ${amount} ${unit}`;
};

/** Browser tab title: "Issues · Cloudsneeker". */
export const pageTitle = (page: string): string => `${page} · ${BRAND.name}`;
