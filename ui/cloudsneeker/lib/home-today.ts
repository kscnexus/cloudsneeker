// Home "What to do today" (T14): the grade in one sentence, what to fix
// first, and what changed since the last visit. Scores come from the
// executive report; nothing here recalculates them.

import { plural } from "./format";

/** Cookie holding the time of the previous Home visit (ISO string). */
export const LAST_VISIT_COOKIE = "cs_home_last_visit";

export const FIX_FIRST_LIMIT = 5;

/** "Your grade is F (38/100)." or null without a score. */
export const gradeSentence = (
  grade: string,
  score: number | null,
): string | null =>
  score === null || !grade
    ? null
    : `Your grade is ${grade} (${Math.round(score)}/100).`;

/** "Start with these 3 issues: they carry the most risk." */
export const fixFirstSentence = (count: number): string =>
  count === 0
    ? "No recommendations available. Check the full issue lists for open findings."
    : `Start with ${count === 1 ? "this issue" : `these ${count} issues`}: they carry the most risk.`;

/** Shown instead of an all-clear when open issues could not be ruled out. */
export const unrankedSentence = (hasReport: boolean): string =>
  hasReport
    ? "Your latest risk report ranks nothing to fix first, but open issues remain."
    : "Your risk report is unavailable, so open issues can't be ranked yet.";

/** Items whose date is after `since`; every item counts on a first visit. */
export const countSince = <T>(
  items: T[],
  dateOf: (item: T) => string | null | undefined,
  since: Date | null,
): number =>
  items.filter((item) => {
    const value = dateOf(item);
    if (!value) return false;
    return since === null || new Date(value).getTime() > since.getTime();
  }).length;

/** Parsed last-visit cookie, or null when missing or invalid. */
export const parseLastVisit = (value: string | undefined): Date | null => {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
};

/** "2 new critical issues", capped when the list we read was full. */
export const sinceLabel = (
  count: number,
  singular: string,
  pluralForm: string,
  capped: boolean,
): string =>
  capped && count > 0
    ? `${count}+ ${pluralForm}`
    : plural(count, singular, pluralForm);
