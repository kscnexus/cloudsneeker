# Cloudsneeker UX tasks

Source: hands-on UX review of https://cloudsneeker.vercel.app (Dec 9–10, 2026). Goal: a brand-new user can use the app without any training.

## Rules for whoever works on this list

- Work on the branch `ux-simplification`. Never push to `main`, never deploy, never run migrations against production.
- Do not change how scores are calculated unless a task says so. These tasks change presentation, copy, navigation and loading behaviour.
- Keep every existing feature reachable. Merging pages is fine; deleting capability is not.
- Put all user-facing wording in one shared copy/terms file and reuse it (see T1).
- After each task: run the build, lint and tests, then commit with the message `ux(Tn): <summary>` and tick the box below.
- If a task is blocked (missing data, backend change needed), write the reason under it, mark it `[!]`, and move on.
- Keep a short log of what changed per task in `UX_PROGRESS.md`.

## Phase 1: Words

- [x] T1. Shared terms file. Create one module holding all UI terms. Renames: Findings → Issues · Finding group → Issue type · Providers → Connections · Provider type/group → Connection type/Group · Triage → Status (Open, In progress, Fixed, Accepted risk, Not a problem) · Mute/Mutelist → Hide/Hidden issues · Delta → New or changed · ThreatScore → Cloud security score · Cloud posture → Cloud setup · Governance → Policies · Seeker AI → Ask AI (keep the Seeker icon) · SAST/SCA/SBOM/Misconfigurations → Code weaknesses/Vulnerable packages/Software inventory/Insecure settings. Done when: none of the old terms appear in rendered UI text (URLs and API names may keep them).
- [x] T2. Problem-style titles for failing issues. Add a `problem_title` for each check, with a fallback that rewrites "X does not Y" / "X has no Y" into "X Ys" / "X has Y". Show it wherever an issue is open (lists, Overview top risks, search, alerts, AI). Keep the original check text in the detail view. Remove the "Fail" badge on open issues. Done when: e.g. "Lambda function code contains no hardcoded secrets" shows as "Secrets are hardcoded in Lambda code" in the list.
- [x] T3. No raw IDs on screen. Replace check IDs (e.g. `sqs_queues_not_publicly_accessible`), resource types (`AwsIamUser` → "IAM user"), full ARNs and URLs with readable names. Put the full ID in a tooltip with a copy button. This covers Overview "Needs attention", Triage, Resources and the Attack path graph labels.
- [x] T4. Consistent formatting. Thousands separators everywhere (no "47825"), one date format plus relative time in tables ("2 h ago"), real plurals, sentence-case titles ("Add a connection", "Run a scan"). Browser tab titles per page: "Issues · Cloudsneeker".
- [x] T5. Remove duplicates. "M365" and "Microsoft 365" in the Add connection list. Same metric showing different numbers (critical counts 677/676, active app findings 39,930/39,939): use one source per metric.

## Phase 2: Feedback and guardrails

- [x] T6. Navigation feedback. Show a top progress bar on every route change and skeleton rows while tables load. Buttons that start work get a spinner and are disabled while it runs. The old page must never sit unchanged for more than ~300 ms after a click.
- [x] T7. Guardrail warnings. Flag an alert with no destination as "Won't notify anyone", with an "Add destination" button. Show a scan in Queued for more than 2 h as "Stuck", with Retry. Badge expired connection credentials.
- [!] T8. Undo toasts. After Hide or a status change: "Hidden. Undo".
  - Blocked in part: status changes have Undo. Hide has none, because the API has no way to unhide (deleting a hide rule leaves its issues hidden). Needs a backend unhide endpoint.
- [x] T9. Launch scan dialog. Disable Launch until a connection is chosen. Pre-select it when there's only one. Show the expected duration ("about 1.5 h") and "We'll notify you when it's done".

## Phase 3: Issue "Fix card"

- [x] T10. One issue page used everywhere. Full width (or a wide overlay that doesn't squeeze the table). Order: Headline (problem title, severity, affected count) → Why it matters → How to fix (open by default, with copyable snippet) → Affected items (short names, search, CSV) → Evidence (collapsed, as a list of file · line · type) → Context (labelled framework chips, first/last seen). Overview, search, alerts and AI all link here.
- [x] T11. Sticky action bar. Assign to… · Set status · Hide… · Send to Jira · Ask AI about this. "Not a problem" and "Accepted risk" take one click plus a reason.
- [!] T12. Explain actions. Each menu item gets a one-line description. The Hide dialog says: "Still scanned, but left out of scores and lists. Hide for 30 days / until it changes / forever."
  - Blocked in part: "Hide for 30 days / until it changes" needs an expiry on hide (mute) rules, which the API does not store. Hide is forever, and the dialog says so.
- [!] T13. Owner and due date fields on issues, shown as columns on the Issues and Status views.
  - Blocked in part: owners are done. A due date people can set needs a new database field and migration. The Due column shows the Application Security remediation deadline the API already computes.

## Phase 4: Home page, filters, search

- [x] T14. Home = "What to do today". Top to bottom:
  - One sentence with the grade ("F (38/100). Fixing these 3 issues could raise you to D."), plus last/next scan.
  - "Fix these first": 3–5 cards with a See how to fix button and an Assign button.
  - "Since your last visit": new criticals, fixed, failed scans.
  - Four area tiles with grade and trend.
  - Everything else behind a "More detail" toggle. Show each number once; every number links to its list.
- [!] T15. Quick filter chips above the Issues table: Critical · High · New this week · Internet-facing · Assigned to me. Move the 16 filters into an "All filters" side panel. Add saved views.
  - Blocked in part: "Assigned to me" and "New this week" on the cloud Issues table. The issue-type list API has no owner filter, and its only date is the scan date. "New" (first found in the latest scan) is offered instead of "New this week".
- [x] T16. Fix global search. Index cloud issue titles, check IDs and resource names. Match words in any order. Show live results (debounced) without needing Enter. Remove the stale "Type at least 2 characters" hint. Open search with Ctrl/Cmd+K from any page. Done when: "S3 bucket" and "s3 public" both return the Cloud Security S3 issues.
- [x] T17. Seeker AI reliability. Stream progress steps. Fix the timeout behind "network error" after ~80 s. Keep the user's message in the thread, and show a Retry button on errors. Suggested questions should match what's connected (no Kubernetes prompt for AWS-only workspaces). Hide the raw model ID.

## Phase 5: Navigation

- [!] T18. Sidebar down to 9 entries. Home · Issues · Assets · Attack paths · Compliance · Reports · Ask AI · Scans · Settings.
  - Merge the three Findings pages and three Triage pages into Issues, with Source chips (All · Cloud · Code · Policy) and category chips.
  - Merge Launch Scan / Scans / Cloud scans / Cloud scan profiles / Scan setup / CLI import into Scans, with tabs Running · History · Schedules · Import.
  - Settings holds Connections · Notifications · Hidden issues · Integrations · Team.
  - Keep old URLs working with redirects.
  - Blocked in part: an "All" chip needs one list that mixes cloud, code and policy issues, and no such API exists (search covers all three). Not done yet: Running · History · Schedules · Import tabs on one Scans page; the scan pages are grouped under Scans in the sidebar instead.
- [x] T19. Bell = attention only. New critical issues, failed scans, misconfigured alerts. Move product news to Profile › What's new. Move the build hash to Profile › About.
- [!] T20. Attack paths defaults. Auto-select the latest scan and run featured questions on load. Tag key/value become dropdowns of existing tags. Mark required fields up front. Hide the custom openCypher query under "Advanced".
  - Blocked in part: tag key/value dropdowns need an API that lists the tag keys and values in use; the API only returns tags per resource. Required fields were already marked with *.
- [x] T21. Integrations status. "Connected / Not connected" badge and last sync time on each card.

## Phase 6: Onboarding and help

- [x] T22. Getting-started checklist on Home for new workspaces and users (dismissible): connect an account · run the first scan · review the top 3 issues · assign one issue · set up an alert · invite your team.
- [x] T23. 4-step first-visit tour. Grade → Fix these first → Fix card → Ask AI. Skippable, and replayable from a "?" menu.
- [x] T24. Empty states with a next action, for: no issues, no alerts, search with no results (suggest a query or Ask AI), attack paths before the first scan.
- [x] T25. ⓘ tooltips everywhere. Every score, column header and unusual term, with copy from the T1 terms file.
- [ ] T26. Responsive and accessibility.
  - At 1366 px: no clipped columns; add a column chooser with sticky first/last columns.
  - At 375 px: card layout for Issues (title, severity, count).
  - Add a "Skip to content" link.
  - Raise the contrast of the Low-severity colour in light mode.
  - Partly done: the skip link (already present; it focuses the page content) and the Low-severity colour. Not done: the column chooser with sticky columns at 1366 px and the card layout at 375 px. Both restructure the upstream Issues table and need checking in a running app.

## Phase 7: Final check

- [!] T27. Self-review. Run the app locally and walk through these six tasks as a new user. Record the result of each in `UX_PROGRESS.md`:
  - Blocked in part: the app could not be run locally (no API or database on this machine), so the six tasks were traced through the code instead. They still need a signed-in run on a deployed preview. See UX_PROGRESS.md.
  1. What do I fix first?
  2. Open the top risk and see how to fix it (≤ 2 clicks).
  3. Search "S3 bucket".
  4. Mark an issue "Not a problem".
  5. Connect a new AWS account (stop before saving).
  6. Show only critical issues (1 click).
