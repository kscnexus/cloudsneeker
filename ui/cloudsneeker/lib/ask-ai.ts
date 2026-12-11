// Ask AI reliability (T17): suggestions that fit what is connected, plain
// error text, and model names instead of raw model IDs.

export interface AskAiSuggestion {
  title: string;
  label: string;
  action: string;
}

const suggestion = (title: string, label: string): AskAiSuggestion => ({
  title,
  label,
  action: `${title} ${label}`.replace(/\?$/, "").trim() + "?",
});

/** Questions per connection type; only types that are connected are used. */
export const SUGGESTIONS_BY_TYPE: Record<string, AskAiSuggestion[]> = {
  aws: [
    suggestion("Are any S3 buckets", "in my AWS accounts public?"),
    suggestion("Which IAM users", "have full admin access?"),
  ],
  azure: [suggestion("Which Azure storage accounts", "allow public access?")],
  gcp: [suggestion("Which GCP projects", "have public Cloud Storage buckets?")],
  kubernetes: [suggestion("How does my Kubernetes cluster", "do against CIS?")],
  m365: [suggestion("Is MFA enforced", "for every Microsoft 365 admin?")],
  github: [suggestion("Which GitHub repositories", "lack branch protection?")],
};

/** Questions that fit any workspace. */
export const GENERAL_SUGGESTIONS: AskAiSuggestion[] = [
  suggestion("What should I fix first", "this week?"),
  suggestion("Explain my most critical issue", "and how to fix it"),
];

export const SUGGESTION_LIMIT = 4;

/** Suggestions for the connected types first, then general ones. */
export const suggestionsFor = (types: string[]): AskAiSuggestion[] =>
  [
    ...Array.from(new Set(types)).flatMap(
      (type) => SUGGESTIONS_BY_TYPE[type] ?? [],
    ),
    ...GENERAL_SUGGESTIONS,
  ].slice(0, SUGGESTION_LIMIT);

const DATE_SUFFIX = /[-_@](\d{8}|\d{4}-\d{2}-\d{2}|latest|preview)$/i;

/** "claude-sonnet-4-5-20250929" -> "Claude Sonnet 4.5",
 * "gpt-4o-2024-08-06" -> "GPT-4o". Names that already read well stay. */
export const friendlyModelName = (name: string): string => {
  if (!name || /\s/.test(name)) return name;
  let base = name;
  while (DATE_SUFFIX.test(base)) base = base.replace(DATE_SUFFIX, "");
  if (/^gpt-/i.test(base)) {
    const [, rest] = base.split(/-(.*)/);
    const [version, ...words] = rest.split("-");
    return [`GPT-${version}`, ...words].join(" ");
  }
  return base
    .replace(/(\d)-(\d)/g, "$1.$2")
    .split(/[-_]/)
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
};

/** Error text a person can act on; the raw text stays in the console. */
export const friendlyChatError = (message: string | null | undefined) => {
  const text = (message ?? "").toLowerCase();
  if (!text) return "Something went wrong. Retry to ask again.";
  if (/network|fetch failed|timeout|timed out|socket|504|502/.test(text)) {
    return "The answer took too long or the connection dropped. Retry to ask again.";
  }
  if (/rate limit|429|quota|insufficient/.test(text)) {
    return "The AI service is busy or out of credit. Try again in a minute, or check the model settings.";
  }
  if (/401|403|forbidden|unauthori[sz]ed|api key/.test(text)) {
    return "The AI service rejected the request. Check the model settings.";
  }
  return message ?? "Something went wrong. Retry to ask again.";
};
