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

## T4. Consistent formatting

- `ui/cloudsneeker/lib/format.ts`: `formatCount` (47825 → "47,825"), `plural` ("1 issue", "2,400 issues"), `formatShortRelative` ("just now", "2 h ago", "in 3 d") and `pageTitle` ("Issues · Cloudsneeker").
- Every page that uses the shared `ContentLayout` now sets its browser tab title from the page title (`components/document-title.tsx`, one hook line in `content-layout.tsx`).
- Table dates (`DateWithTime`) show relative time, with the full date and time on hover. Report dates use the same date format as the rest of the app.
- Counts and plurals in the area issues table, area status view, Application Security runs and issue detail use the shared helpers.
- Sentence-case button labels ("Add a connection", "Run a scan") come from the T1 term rewrite plus the existing copy; Title Case labels in upstream screens ("Launch Scan", "Edit Scan Schedule") are left, because changing them means editing many upstream files.
- `area-findings-table.test.tsx`: the flaky "selects every matching finding" test now waits for the Set status button to come back from "Saving…" instead of clicking it straight away; it passes consistently.
- Build check: TypeScript (`tsc --noEmit`) only; a full `next build` runs at the end.

## T5. Remove duplicates

- Add connection list: registry connection types that repeat a built-in one under another name ("M365", "Office 365", "Google Cloud") are left out (`cloudsneeker/lib/connection-types.ts`, one hook line in `lib/registry/provider-options.ts`).
- One source per metric. Home's cloud severity figures used the overview summary while its "Needs attention" list used the area issues API; the Application Security dashboard totals came from a third query. All three now count through the area issues API (latest completed scan or run per source, hidden issues excluded), so Home and the dashboards show the same number for the same metric. The links still open the matching lists.
- Not changed: the upstream Cloud Security dashboard charts, which keep the overview summary, and the executive report, which is a dated snapshot and says so. T14 removes the duplicate report figures from Home.
- Not verified against live data: the 677/676 and 39,930/39,939 pairs came from the deployed site, which this task must not touch.

## T6. Navigation feedback

- The top progress bar already existed but only finished on route change and was never started. `cloudsneeker/components/link-progress.tsx` starts it on any plain click on a same-site link (not new-tab, modifier, download or same-URL clicks), so the click shows feedback at once. One hook line in `app/(prowler)/layout.tsx`.
- `app/(prowler)/loading.tsx` and `app/(cloudsneeker)/loading.tsx` show a skeleton (header, filters, table rows) the moment any page starts loading; pages with their own `loading.tsx` (Issues) keep theirs.
- `cloudsneeker/components/busy-label.tsx`: a spinner next to the "Saving…/Starting…/Creating…" text of 15 Cloudsneeker buttons that start work. Those buttons were already disabled while running. Upstream buttons are unchanged; most already use their own loading state.
- Not measured: the "under ~300 ms" target needs the deployed site.

## T7. Guardrails

- `cloudsneeker/lib/guardrails.ts` holds the rules and copy; `cloudsneeker/components/guardrail-cells.tsx` the table cells.
- Alerts: an alert with no email and no Slack channel shows "Won't notify anyone" with an "Add destination" button that opens the alert's edit form (hook in the alerts table).
- Scans: a scan still queued 2 hours after it was due shows "Stuck" (tooltip explains) with a Retry button that starts a new scan of the same connection (hook in the scans table). The retry action is loaded on click so the table does not pull in auth code.
- Connections: a failed connection check now reads "Credentials invalid or expired" instead of "Connection failed"; the existing "Update credentials" action fixes it. The upstream test's expected label was updated with a hook comment.
- Not done: a separate expiry date for credentials; the API only reports whether the last check passed.

## T8. Undo toasts (partly blocked)

- `cloudsneeker/components/undo-toast.tsx`: a toast with an Undo button.
- Changing an issue's status in the issues tables or on the issue detail shows "Status set to Fixed." with Undo, which restores the previous status. No Undo when the previous status was Accepted risk or Not a problem, because restoring those needs the reason (and expiry) again. A failed undo shows its error.
- Blocked: Undo after Hide. The API cannot unhide: deleting a hide rule keeps its issues hidden. Marked `[!]`.
- Not covered: bulk status changes (rows had different previous statuses).

## T9. Launch scan dialog

- Launch stays disabled until a connection is chosen (it was only enforced for scheduling).
- When exactly one connection is connected, it is pre-selected.
- Under the picker: "Expected to take about 1.5 h, based on recent scans of this connection" (median of its last 5 completed scans; `cloudsneeker/lib/scan-duration.ts`, `cloudsneeker/actions/scan-estimate.ts`), or a first-scan note when there is no history.
- Changed on purpose: the task's "We'll notify you when it's done" is not true today (there is no in-app notice when a scan ends). The dialog says progress shows in Scans and that alerts set to run after each scan will notify you.
- Upstream modal test updated: "disables Save Schedule until a provider is selected" now uses two connections, because one is pre-selected. Added a pre-select test.

## T10. One issue page layout

- `cloudsneeker/lib/issue-sections.ts` names the sections every issue page uses, in order: Why it matters, How to fix, Affected items, Evidence, Context.
- Application Security issue page: headline card, then Why it matters (description), How to fix (open, with a copy button on code fixes), Evidence (scanner facts, matches and code lines, collapsed), Context (references, related issues). Priority, Status, History and recent scans stay in the side column.
- Policies issue page: the Overview/Remediation/Evidence tabs are replaced by the same stacked sections, so How to fix is visible without a click. Resource names, types and rule names are readable; the full IDs are in tooltips.
- Both page titles show the issue title instead of the raw rule ID.
- Partly done: cloud issues still open in the existing full-height drawer on the Issues page (upstream code). Moving them to this page needs a cloud issue route and repointing every upstream link. The CSV export of affected items is not added.

## T11. Sticky action bar

- `cloudsneeker/components/issue-action-bar.tsx`: a toolbar that stays at the top while the issue page scrolls, with Assign to… · Set status · Hide… · Ask AI about this. Used on the Application Security and Policies issue pages.
- Assign uses the existing `assignee_id` of the status API (added to the UI action). People come from the users list; a role that cannot list users gets "Me" only.
- "Not a problem" takes one pick plus a reason; "Accepted risk" one pick plus the reason and expiry the API requires. Other statuses save at once, with Undo.
- Ask AI opens the assistant with the issue title and resource as the question.
- The old Hide buttons in those pages moved into the bar, so each action appears once. The Application Security status card keeps its note box.
- Not added here: Send to Jira. The Jira integration only takes cloud issue IDs, and cloud issues keep the upstream drawer, which already has Send to Jira.

## T12. Explain actions (partly blocked)

- The Issues row menu items now carry a one-line description: Hide ("Still scanned, but left out of scores and lists."), Send to Jira, Re-check resource (hook lines using the existing `description` prop). The sticky action bar's controls carry the same lines as tooltips.
- The Hide dialog in Cloudsneeker screens says "Still scanned, but left out of scores and lists. Hidden for good; it does not come back on its own." and uses Hide wording throughout.
- Blocked: the 30 days / until it changes choices. Hide (mute) rules have no expiry field, and deleting a rule keeps its issues hidden. Needs an API change.
- Not changed: the upstream hide dialog on the cloud Issues page keeps its own text (the build rename turns "Mute" into "Hide" there).

## T13. Owner and due date (partly blocked)

- Owner: the existing `assignee_id` is now set from the issue action bar (T11) and shown as an Owner column on the area Issues tables and the Status view, with the person's name (or "Assigned" when this role cannot list users).
- Due: the area Issues tables have a Due column filled from the remediation deadline the API already computes for Application Security issues (red with "overdue" when past it). Other issues show "—".
- Blocked: a due date that people set themselves. The status record has no due date field; adding one needs a migration, which these tasks may not run. Marked `[!]`.
- Not covered: cloud issues on the upstream Issues table.

## T14. Home = "What to do today"

- `cloudsneeker/components/home-today.tsx` is Home's first screen, top to bottom:
  - "What to do today": the grade sentence from the latest report ("Your grade is F (38/100).") plus "Start with these N issues: they carry the most risk.", then last finished scan and next scheduled scan.
  - "Fix these first": up to 5 cards from the report's top risks, each with severity, affected items and See how to fix.
  - "Since your last visit": new critical issues, fixed issues and failed scans after the previous Home visit (kept in a cookie), each linking to its list. The API filters dates by day only, so the counts compare times on the latest 50 items of each list and show "50+" past that.
  - Area tiles with each area's grade and open issues, linking to the area.
- The previous Home content (risk overview, figures, area cards, needs attention, activity) sits behind a "More detail" toggle, so on the first screen each number appears once.
- Not done, by the rules: "Fixing these could raise you to D" needs the score formula to predict the new grade, and the task rules forbid touching scoring. The sentence says to start with these issues instead.
- Not done: an Assign button on the cards (the report's top risks are checks, not single issues; assigning happens on the issue page, T11), and per-area trend (the report gives one overall trend).

## T15. Quick filters, All filters panel, saved views (partly blocked)

- `cloudsneeker/components/issue-quick-filters.tsx` above the cloud Issues table: chips Critical · High · New · Internet-facing. They toggle the same URL filters the full filter set uses, so they combine with it and survive reloads and links.
- All filters: the full upstream filter set moved into a side panel behind an "All filters (n)" button, n being the filters you set. One hook in `app/(prowler)/findings/page.tsx` wraps the existing filters.
- Saved views: "Save view" stores the current filters under a name (in this browser, up to 10); they show as links under the chips, each with delete.
- Blocked: "Assigned to me" (no owner filter on the cloud issue-type API) and "New this week" (no first-seen date filter; "New" means first found in the latest scan). Saved views are per browser; sharing them across devices needs an API.

## T16. Global search

- API (`cloudsneeker_api/services/area_findings.py`): issue searches now split the query into words and require every word to match the check ID, the check title or the issue ID (which carries the resource name), in any order. "S3 bucket", "s3 public" and "public S3" all find `s3_bucket_public_access`. Policies issues match all words across title, policy, resource ID and name. Up to 8 words.
- Tests: `TestSearchWords` (runs locally) and `test_issue_words_match_in_any_order` for the three queries above (needs the test database, so it runs in CI only; not run here).
- UI (`cloudsneeker/components/global-search-box.tsx`): results show under the top-bar box while typing, 250 ms after the last key, top 3 per group with "See all results". Enter still opens the full page. Ctrl+K / Cmd+K focuses the box from any page, or opens the search page where the box is hidden (small screens).
- Search page: the "Type at least 2 characters" line is replaced by what search covers.
- Not changed: accounts, targets, policies and alerts still match the whole query text.

## T17. Ask AI reliability

This deployment runs the original assistant (`components/lighthouse-v1/chat.tsx` and `app/api/lighthouse/analyst/route.ts`, because `UI_CLOUD_ENABLED=false`), so the changes are there, as hook lines:
- Timeout: the analyst route now allows 300 s (`maxDuration`). The ~80 s "network error" matched the platform's default limit for the route. Not verified on Vercel, and the plan must allow 300 s.
- Errors: the question now stays in the thread (it used to be pulled back into the input box), the banner shows plain text ("The answer took too long or the connection dropped. Retry to ask again.") and a Retry button resends it.
- Suggestions come from what is connected (`cloudsneeker/lib/ask-ai.ts`): an AWS-only workspace gets AWS and general questions, no Kubernetes.
- Model picker shows names ("Claude Sonnet 4.5", "GPT-4o") instead of raw model IDs.
- Progress steps: the assistant already shows each finished tool step while it works (`chain-of-thought-display.tsx`); unchanged.
- Not changed: the Cloud edition chat (v2), which this deployment does not use.

## T18. Sidebar down to 9 entries

- `cloudsneeker/navigation.ts` now builds one list: Home · Issues · Assets · Attack paths · Compliance · Reports · Ask AI · Scans · Settings. Issues, Assets, Scans and Settings open to show their pages; the group holding the current page opens itself.
  - Issues: Cloud, Code, Policy, Triage.
  - Assets: Cloud resources, Applications, Components, SBOMs.
  - Scans: Cloud scans, Code scans, Code overview, Policy scans, Scan profiles, Code scan profiles, Code engine and policies, Import.
  - Settings: Connections, Notifications, Hidden issues, Integrations, Team, then invitations, roles, Ask AI settings, profile, security, audit log, content versions, release notes (and the operator console for operators).
- Source chips (Cloud · Code · Policy, `issue-source-chips.tsx`) sit on the three issue lists (cloud list via a hook in `app/(prowler)/findings/page.tsx`) and on the three triage pages, so you switch source without the sidebar.
- Search left the sidebar: the top-bar box and Ctrl/Cmd+K cover it, and small screens get a search button in the top bar.
- Old URLs: every page keeps its URL, so no redirects were needed; nothing was removed.
- Not done: an "All" chip (there is no list that mixes cloud, code and policy issues; search covers all three), and Running · History · Schedules · Import tabs on one Scans page. The scan pages are grouped under Scans in the sidebar instead.
- The E2E sidebar tests in `ui/tests/` were not run (no local stack).

## T19. Bell = attention only

- The top-bar bell (`cloudsneeker/components/attention-bell.tsx`, logic in `cloudsneeker/lib/attention.ts`) lists only:
  - new critical issues (latest scan, open, not hidden), linking to that filtered list;
  - scans that failed in the last 7 days;
  - enabled alerts with no email or Slack destination.
- The badge shows how many items there are. With none, the bell reads "Nothing needs attention right now."
- Product news moved to Profile › What's new (the same feed, plus a link to Release notes). The build version moved from the sidebar footer to Profile › About.
- Note: the news feed shows whatever `RSS_FEED_SOURCES` points at. The local `.env` points at upstream releases, so leave it unset on the deployed site.
- Not verified against live data. Failed scans are read from the newest 50 cloud scans; code and policy scans are not counted yet.

## T20. Attack paths defaults

- `cloudsneeker/components/use-attack-path-defaults.ts` (one hook call in `attack-paths-page.tsx`):
  - With no `?scanId`, the page selects the newest scan whose graph is ready.
  - It then selects one featured question and runs it, once per scan: the same pick the product tour uses (`pickDemoQuery`, a question without required parameters, preferring "IAM statements that allow all actions").
  - A scan or question you already chose is left alone. Off while the Cloud-edition tour drives the page.
- The question list shows the questions first and puts the custom openCypher query under an "Advanced" heading at the end (`advanced-query-items.tsx`).
- Required fields already had a * marker; unchanged.
- Blocked: tag key/value dropdowns (no API lists the tags in use).
- Tests: unit (235 in the attack paths folder) pass. Browser integration: 39/40 pass. The failing one, "a 200-node graph finishes laying out within 5s", also fails with the defaults switched off (7.3 s on this machine), so it is a timing test on a slow machine. With defaults on it takes longer because the featured question has already drawn a graph.

## T21. Integrations status

- Amazon S3, AWS Security Hub, Jira and Slack cards show a badge under their name (`integration-status-badge.tsx`, logic in `cloudsneeker/lib/integration-status.ts`):
  - "Connected" when any configured entry connects;
  - "Connection failing" when entries exist but none connect;
  - "Not connected" when none exist.
- Each badge also shows "Last checked 2 h ago", from the newest `connection_last_checked_at`.
- One integrations request is shared by all four cards.
- "Last sync" is shown as the last connection check. The API records no last-export time per integration.
- Email delivery and Bitbucket (Cloudsneeker cards) are unchanged.
- Browser tests in `app/(prowler)/integrations`: 58/61 pass. The 3 failures (two Slack channel-permission cases, and "omits Slack in a deployment that is not Prowler Cloud") fail the same way without this change. They come from the existing Slack hooks: Cloudsneeker shows Slack outside the Cloud edition.

## T22. Getting-started checklist

- Home shows a "Getting started" card above the summary until every step is done or it is dismissed (`getting-started.tsx` loads the facts, `getting-started-checklist.tsx` renders, steps in `cloudsneeker/lib/getting-started.ts`). It shows "N of 6 done".
- Steps that tick themselves from data:
  - Connect an account: any connection.
  - Run the first scan: any completed cloud scan.
  - Set up an alert: any alert.
  - Invite your team: more than one user, or a pending invitation.
- Steps that tick when opened from the card: "Review the top 3 issues" (opens Issues sorted by severity) and "Assign one issue" (opens Triage). The API cannot yet say whether you assigned anything.
- Dismissal and opened steps are kept in this browser (localStorage), so they apply per user and per browser.

## T23. First-visit tour

- `cloudsneeker/tours/home.tour.ts` runs on the upstream tour engine (`useDriverTour`). Four steps on Home:
  1. Your grade
  2. Fix these first
  3. The first fix card
  4. Ask AI
- It opens once on the first visit when Home has issues to fix. It can be skipped (closed) at any step, and finishing or closing it is remembered in the browser.
- A "?" button ("Take the tour") on the "What to do today" card replays it.
- An "Ask AI" button on that card opens the assistant with "What should I fix first, and why?". It is the tour's last anchor.
- `home.tour.test.ts` checks every step has its `data-tour-id` on Home; the upstream alignment script only scans `ui/lib/tours/`.
- Tour drift check (prowler-tour skill) for changes on this branch:
  - `explore-findings` covers `app/(prowler)/findings/**`. Chips were added above the filters; its `filters` anchor is unchanged.
  - `attack-paths` covers the query builder. The default scan and question are off while that (Cloud-only) tour runs, and the `query-selector` anchor is unchanged.
  - No version bump needed.

## T24. Empty states with a next action

- No issues: the cloud Issues list shows a card instead of a "No results." row (`issues-empty-state.tsx`, hook in `app/(prowler)/findings/page.tsx`).
  - With filters on: "No issues match these filters" and a Clear filters button.
  - Without filters: "No open issues", explains why, and offers Run a scan and Connect an account.
- Search with no results: suggests three searches that usually match ("s3 public", "root mfa", "encryption"), asks for fewer or shorter words, and offers "Ask AI about …" with the query (`search-empty-actions.tsx`).
- No alerts: unchanged. It already says "No alerts yet" and links to Issues, where alerts are created.
- Attack paths before the first scan: unchanged. It already says a scan is needed and links to scans.
- The code and policy issue lists already had their own empty states.

## T25. ⓘ tooltips

- Hint copy lives in the terms file (`TERM_HINTS`, `termHint()` in `cloudsneeker/terms.ts`). It covers grade, score, severity, status, priority, affected items, issue types, owner, due, new or changed, hidden, and last seen. Old upstream labels ("Impacted Resources", "Finding Groups", "Muted") map to the same text.
- `TermHint` shows an ⓘ button with the hint on hover or focus, and renders nothing for labels without a hint.
- Placed on:
  - every upstream table column header, through one hook in the shared `DataTableColumnHeader`;
  - the column headers of the code/policy issue tables and the status (triage) table;
  - the grade on Home and the score ring in the risk overview.
- Not covered yet: scores and terms inside upstream page bodies (for example the compliance cards). They have no shared component to hook, so each would need its own hook.
- Tests: 2 hint tests. Table, findings, providers, scans, resources and compliance suites pass. The launch-scan and provider-wizard suites time out when run in parallel with the rest, and all 35 pass on their own.

## T26. Responsive and accessibility (partly done)

- Low severity, light mode: `--bg-data-low` is now `#9a7d00` in `cloudsneeker/theme.css`, 3.96:1 against white (was `#f5f3ce`, 1.13:1). It is still distinct from Medium (`#fdd34f`). Dark mode keeps `#fdfbd4`, set explicitly because `theme.css` loads after `globals.css`.
- "Skip to content": already present (`skip-to-content.tsx`, first focusable element on every signed-in page). It moves focus to `<main>` on activation. Unchanged.
- Not done, left unticked:
  - At 1366 px: a column chooser with sticky first/last columns on Issues.
  - At 375 px: a card layout for Issues.
  - Both change the upstream `DataTable` / `FindingsGroupTable` and need a running app to check by eye. That was not possible here (no local API or database).

## T27. Self-review (traced through the code, not run)

The app could not be run here: no local API or database. Each task below is the path a new user would take after these changes, read from the code. All six need confirming on a deployed preview.

1. **What do I fix first?** Home opens on "What to do today": the grade (with ⓘ) and "N issues to fix first", then the "Fix these first" cards. A first visit also gets the 4-step tour, and new workspaces get the checklist. 0 clicks.
2. **Open the top risk and see how to fix it (≤ 2 clicks).** Click "See how to fix" on the first card: Issues opens filtered to that issue type, already expanded (`expandedCheckId` was added in this step). Click an affected item to open its detail with the fix steps. 2 clicks. Before this step it took 3. For code and policy issues the detail page leads with "Why it matters" and "How to fix" (T10).
3. **Search "S3 bucket".** Type in the top-bar box, or press Ctrl/Cmd+K first. Results appear under the box after 250 ms with no Enter, grouped, with "See all results". Matching any word order depends on the API change in T16. Its database test runs only in CI, so this is unconfirmed.
4. **Mark an issue "Not a problem".** Code and policy issues: the sticky action bar on the detail page → Set status → "Not a problem" → reason, or the Set status button in the list (with Undo). Cloud issues: the status cell on the item row inside an issue type. 2–3 clicks.
5. **Connect a new AWS account (stop before saving).** Sidebar Settings › Connections (or "Connect an account" on the Home checklist) → Add a connection → AWS. The wizard's save step was not reached.
6. **Show only critical issues (1 click).** Issues → the "Critical" quick chip. 1 click from Issues, 2 from Home.

Build check: `next build --webpack`, with the copy rewrites applied the same way the Vercel build does, compiled successfully (7.9 min). Its type-check step then failed on one upstream page: `app/(prowler)/lighthouse/settings/(connect-llm)/connect/page.tsx` exports `BEDROCK_AUTH_MODES`, which a page file may not export. This branch does not touch that file, which comes from `main`. The Turbopack build (the default) could not start in this worktree because `ui/node_modules` is a junction outside the worktree. `tsc --noEmit` on the whole UI passes.

## Live walkthrough (2026-12-11, cloudsneeker.vercel.app, signed in, narrow browser pane)

| Task | Result | Clicks |
| --- | --- | --- |
| 1. What to fix first | Grade, "Start with these 5 issues", and five cards at the top of Home | 0 |
| 2. Open the top risk, see the fix | "See how to fix" opens Issues with the group expanded; an affected item opens the detail with Remediation | 2 |
| 3. Search "S3 bucket" | 1,269 cloud issues, 57 policy matches, 2 policies, grouped. About 15 s on the Search page | Enter |
| 4. Mark "Not a problem" | Code issue: action bar › Set status › Not a problem. Stopped before saving, because choosing it saves | 2 |
| 5. Connect AWS (stop before save) | Settings › Connections › Add a connection › AWS › IAM role form | 4 |
| 6. Only critical issues | Issues › Critical chip: 17 groups, all critical | 1 |

Also checked: the 9-entry sidebar, the bell (19 new critical issues, 1 alert that notifies no one), Ask AI suggestions and the model name (no question sent, to save credits), and attack paths (newest scan, featured question and graph without any clicks).

Fixed after the walkthrough:
- The first-visit tour opened while sections above it were still loading. The layout shift left step 1's highlight on the wrong element. The tour now re-measures on layout changes.
- The cloud issue drawer showed the check's pass wording ("Lambda function code contains no hardcoded secrets") for a failing issue. It now shows the problem title used in the list.
- Search hits showed stored check IDs ("S3_bucket_policy_public_write_access"). They now read as words. CVE and GHSA IDs are unchanged.
- The breadcrumb on code issues said "Findings". It now says "Issues".

Found, not fixed here:
- "Create the IAM role in AWS" and the attack-path documentation link point at `docs.cloudsneeker.example`, a rebrand placeholder. The CloudFormation template (`permissions/templates/cloudformation/prowler-scan-role.yml`) is not hosted anywhere.
- The wizard title reads "Adding A Connection".
- On a code issue, "Back to vulnerabilities" leads to the category list, not the list the user came from. The summary shows "Open" twice.
- Connections and the Search page each take 10–15 s to load.
