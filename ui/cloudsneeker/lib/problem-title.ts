import { failingFindingTitle } from "./finding-title";

// Check titles describe the passing state ("S3 bucket is not public"). An
// open issue reads better as the problem ("S3 bucket is public"), so lists
// show problemTitle() and the detail view keeps the original check text.

/** Hand-written titles for checks whose rewrite reads awkwardly. */
const PROBLEM_TITLES: Readonly<Record<string, string>> = {
  awslambda_function_no_secrets_in_code: "Secrets are hardcoded in Lambda code",
  awslambda_function_no_secrets_in_variables:
    "Secrets are stored in Lambda environment variables",
  awslambda_layer_no_secrets_in_content:
    "Secrets are hardcoded in Lambda layers",
  ec2_instance_secrets_user_data: "Secrets are stored in EC2 user data",
  cloudformation_stack_outputs_find_secrets:
    "Secrets are exposed in CloudFormation outputs",
  ecs_task_definitions_no_environment_secrets:
    "Secrets are stored in ECS task environment variables",
  iam_root_mfa_enabled: "Root account has no MFA",
  iam_root_hardware_mfa_enabled: "Root account has no hardware MFA",
  iam_no_root_access_key: "Root account has access keys",
  iam_user_mfa_enabled_console_access: "Console users have no MFA",
  s3_bucket_public_access: "S3 bucket is public",
  s3_bucket_default_encryption: "S3 bucket is not encrypted by default",
  cloudtrail_multi_region_enabled: "CloudTrail is not enabled in every region",
};

const LEADING_PHRASE = /^(ensure|check|verify)( that| if| whether)?\s+/i;

const thirdPerson = (verb: string): string => {
  const lower = verb.toLowerCase();
  if (lower === "have") return "has";
  if (/[^aeiou]y$/.test(lower)) return `${verb.slice(0, -1)}ies`;
  if (/(s|sh|ch|x|z|o)$/.test(lower)) return `${verb}es`;
  return `${verb}s`;
};

type Rewrite = [RegExp, (...groups: string[]) => string];

// The earliest match in the title wins; at the same position, earlier rules win.
const REWRITES: Rewrite[] = [
  [/\bcannot\b/i, () => "can"],
  [
    /\b(has|have) ([^,.]+?) disabled\b/i,
    (verb, setting) => `${verb} ${setting} enabled`,
  ],
  [/\b(is|are) disabled\b/i, (verb) => `${verb} enabled`],
  [
    /\bdoes not (\w+ly )?(\w+)/i,
    (adverb, verb) => `${adverb ?? ""}${thirdPerson(verb)}`,
  ],
  [/\bdo not (\w+)/i, (verb) => verb],
  [/\b(is|are|was|were) not\b/i, (verb) => verb],
  [/\b(is|are) no\b/i, (verb) => verb],
  [/\b(has|have|contains?|uses?|allows?) no\b/i, (verb) => verb],
  [/\b(?:has|have) not been\b/i, () => "has been"],
  [/\bno longer\b/i, () => "still"],
  [/\b(is|are)\b/i, (verb) => `${verb} not`],
  [/\bhas\b/i, () => "does not have"],
  [/\bhave\b/i, () => "do not have"],
  [
    /\b(uses|requires|enables|restricts|rotates|encrypts|blocks|allows|logs|retains|denies|enforces|limits|protects)\b/i,
    (verb) =>
      `does not ${verb
        .replace(/ies$/, "y")
        .replace(/(ss|sh|ch|x)es$/, "$1")
        .replace(/s$/, "")}`,
  ],
];

const capitalize = (text: string): string =>
  text ? text.charAt(0).toUpperCase() + text.slice(1) : text;

/** The check title restated as the problem a failing result means. */
export const rewriteAsProblem = (title: string): string => {
  const text = title.trim().replace(LEADING_PHRASE, "");
  let best: { index: number; length: number; replacement: string } | null =
    null;
  for (const [pattern, replace] of REWRITES) {
    const match = pattern.exec(text);
    if (!match || (best && match.index >= best.index)) continue;
    best = {
      index: match.index,
      length: match[0].length,
      replacement: replace(...match.slice(1)),
    };
  }
  if (!best) return capitalize(failingFindingTitle(text));
  return capitalize(
    text.slice(0, best.index) +
      best.replacement +
      text.slice(best.index + best.length),
  );
};

/**
 * Title for an open (failing) issue. Pass `checkId` when known so a
 * hand-written title wins over the rewrite.
 */
export const problemTitle = (title: string, checkId?: string): string =>
  (checkId && PROBLEM_TITLES[checkId]) ||
  (title ? rewriteAsProblem(title) : title);

/** List title: the problem for an open (failing, not hidden) issue, else the check text. */
export const issueListTitle = (
  title: string,
  checkId: string | undefined,
  status: string | undefined,
  muted = false,
): string =>
  status?.toUpperCase() === "FAIL" && !muted
    ? problemTitle(title, checkId)
    : title;

/** Open issues need no "Fail" badge; other statuses keep theirs. */
export const showsStatusBadge = (status: string | undefined): boolean =>
  status?.toUpperCase() !== "FAIL";
