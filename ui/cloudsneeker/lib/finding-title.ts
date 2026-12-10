// Check titles describe the passing state ("S3 bucket is not publicly
// accessible"). On a failing finding that reads as good news, so lists show the
// problem instead. Detail views keep the check's own wording.

/** Exact pass-state titles whose problem reads better reworded than negated. */
const FAILING_TITLES: Record<string, string> = {
  "Lambda function code contains no hardcoded secrets":
    "Hardcoded secrets in Lambda function code",
  "Lambda layer content contains no hardcoded secrets":
    "Hardcoded secrets in Lambda layer content",
  "Lambda function environment variables do not contain secrets":
    "Secrets in Lambda function environment variables",
  "EC2 instance user data contains no secrets":
    "Secrets in EC2 instance user data",
  "CloudFormation stack outputs do not contain secrets":
    "Secrets in CloudFormation stack outputs",
  "API Gateway REST API stage variables should not contain secrets":
    "Secrets in API Gateway REST API stage variables",
  "Security group restricts SSH access from the internet":
    "Security group allows SSH access from the internet",
  "Security group restricts RDP access from the internet":
    "Security group allows RDP access from the internet",
  "No root account access key exists": "Root account access key exists",
  "Root account has no active access keys":
    "Root account has active access keys",
};

const NEGATION =
  /\b(?:does not|do not|is not|are not|has not|have not|contains no|contain no|has no|have no)\b/gi;

const SECOND_CLAUSE =
  /,\s*(?:or|and)\b|\band (?:not|no|has|have|is|are|does|do|uses?|includes?|shared)\b/i;

/** "allow" → "allows", "have" → "has", "deny" → "denies". */
const thirdPerson = (verb: string): string => {
  if (verb === "have") return "has";
  if (/[^aeiou]y$/.test(verb)) return `${verb.slice(0, -1)}ies`;
  if (/(?:s|sh|ch|x|z|o)$/.test(verb)) return `${verb}es`;
  return `${verb}s`;
};

const negatedToFailing = (title: string): string | null => {
  const matches = title.match(NEGATION) ?? [];
  // Two negations or a second clause ("X does not Y, or Z", "is not public and
  // shared only with ...") would turn into a claim the check never makes.
  if (matches.length !== 1 || SECOND_CLAUSE.test(title)) return null;

  const doesNot = title.match(/^(.*?)\bdoes not (\w+ly )?(\w+)\b(.*)$/i);
  if (doesNot) {
    const [, subject, adverb = "", verb, rest] = doesNot;
    return `${subject}${adverb}${thirdPerson(verb.toLowerCase())}${rest}`;
  }
  return title
    .replace(NEGATION, (negation) =>
      negation.replace(/ (?:not|no)$/i, "").replace(/^do$/i, ""),
    )
    .replace(/\s{2,}/g, " ");
};

const positiveToFailing = (title: string): string | null => {
  if (/,/.test(title)) return null;
  const hasEnabled = title.match(/^(.+?) has (.+ enabled)$/);
  if (hasEnabled) return `${hasEnabled[1]} does not have ${hasEnabled[2]}`;
  const isState = title.match(/^(.+?) is (encrypted|enabled)$/);
  if (isState) return `${isState[1]} is not ${isState[2]}`;
  return null;
};

/** The problem a failing check describes; the original title when no rule fits. */
export const failingFindingTitle = (title: string): string => {
  const trimmed = title.trim();
  if (!trimmed) return title;
  return (
    FAILING_TITLES[trimmed] ??
    negatedToFailing(trimmed) ??
    positiveToFailing(trimmed) ??
    title
  );
};

/** List title for a finding or group: problem wording only while it fails. */
export const findingListTitle = (
  title: string,
  status: string | null | undefined,
): string =>
  String(status).toUpperCase() === "FAIL" ? failingFindingTitle(title) : title;
