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
