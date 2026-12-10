# UX simplification progress

Task list: [UX_TASKS.md](UX_TASKS.md). Branch: `ux-simplification`.

## T1. Shared terms file

- `ui/cloudsneeker/terms.ts` holds every product term (`TERMS`), the issue status labels (`ISSUE_STATUS_LABEL`) and the ordered old → new phrase list (`TERM_RENAMES`).
- Inherited upstream screens keep their source text so upstream merges stay clean. `ui/scripts/apply-terms.mjs` rewrites their display text at build time from `TERM_RENAMES`, the same way `rebrand.py` handles the product name. It parses each file with the TypeScript compiler and changes only JSX text and prose string or template literals. It never touches module paths, URLs, `filter[...]` keys, single lowercase tokens (API types and query keys), `className`/`href`/`id`/`key`/`data-*` props, or JSON keys quoted inside prose. LLM prompt files are excluded.
- `cloudsneeker/deploy/vercel/build.sh` runs `apply-terms.mjs --apply`, then `--check`, which fails the build if an old term is left in display text.
- Cloudsneeker code reads `TERMS` directly: `BRAND.assistantName` is "Ask AI" (the Seeker icon stays), `BRAND.governanceName` is "Policies", and the AppSec workspaces read "Insecure settings" and "All issues". Copy that would have read "Policies policies" was reworded.
- Status labels: Under review → "In review", Remediating → "In progress", Risk accepted → "Accepted risk", False positive → "Not a problem". The API has seven statuses, not five, so "In review" and "Reopened" stay rather than merging statuses, which would change behaviour. "Resolved" is not renamed globally, because alert history uses the same word.
- Verified on a scratch copy of `ui/`: 1,123 display strings in 343 files were rewritten, `--check` reports 0 left, and `tsc --noEmit` passes on the rewritten tree. `scripts/apply-terms.test.ts` covers the safety rules.
- Not covered: text that comes from the API (check titles, compliance names). The UI Docker image (`source.Dockerfile`) does not run the step; only the Vercel build does.

## T2. Problem-style titles for failing issues

- `ui/cloudsneeker/lib/problem-title.ts`: `problemTitle(title, checkId)` uses a hand-written title when there is one (14 common checks, including "Secrets are hardcoded in Lambda code"). Otherwise it rewrites the check title: "does not Y" → "Ys", "has no Y" → "has Y", "is not" → "is", "cannot" → "can", "has X disabled" → "has X enabled", and a positive "is"/"has"/"uses" → its negative. Run over all 1,616 SDK check titles, it restates 1,484; the rest stay as written.
- Shown for open (failing, not hidden) issues in the Issues list (grouped and flat), Home "Needs attention" (cloud area), Overview top risks, global search (cloud issues) and report top risks. The detail drawer keeps the original check text.
- The "Fail" status badge is gone from open issues in both Issues tables; Pass, Manual and other statuses keep theirs.
- Not covered: alert messages and AI answers, which are written by the backend and the model. The task asked for a `problem_title` per check; it lives in the UI rather than in the SDK metadata, because the rules forbid changing Prowler checks.

## T3. No raw IDs on screen

- `ui/cloudsneeker/lib/readable-id.ts`: `humanizeCheckId` (`sqs_queues_not_publicly_accessible` → "SQS queues not publicly accessible"), `humanizeResourceType` (`AwsIamUser` → "IAM user", `AWS::S3::Bucket` → "S3 bucket", `Microsoft.Storage/storageAccounts` → "Storage account") and `shortResourceName` (ARN, URL or Azure path → last segment).
- `ui/cloudsneeker/components/readable-id.tsx`: shows the readable name, with the full ID and a copy button in a tooltip.
- Applied to: every `EntityInfo` ID line (resources, issues, connections: the short name is shown and the full ID is copied); the Assets type column and unnamed resources; Status (triage) rows (check name plus "Issue ID" instead of the raw UID); the area issues tables; the policy dashboard; Home "Needs attention"; top risks; and attack-path node labels (short name, with the full ARN on hover).
- CVE and GHSA IDs in Application Security stay, because they are the names people search for.
- Known flaky, not caused by this change: `area-findings-table.test.tsx` "selects every matching finding" fails about half the time on the unchanged component too.
