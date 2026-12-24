# Feature Reconciliation

## Source Baseline

The repository inventory compared the original checkout with the merged development revision of `kscnexus/cloudsneeker`. Keep full paths, local revisions, worktree records and operational evidence in the protected inventory.

| Source | Observed revision | Use |
| --- | --- | --- |
| Original checkout | Retained privately | Preserve uncommitted files and local history |
| Cached development reference | Retained privately | Historical base of three worktrees |
| GitHub dev at capture | `9fa853050dbbdae8432ff623694eecbadafc6858` | Comparison target after PRs 87, 88 and 89 |
| GitHub main at capture | `aba1a8b5b0b1a51d71932a198c2e8557ffb054c2` | Compare release scope. Verify production runtime separately. |

The earlier estimate of 147 differing UI and API paths does not reproduce under the current comparison. Main to original HEAD produced 149 UI and API paths out of 195 total with renames disabled. Main to dev produced 52 UI and API paths out of 53 by relative path and blob identity. The latter comparison excludes mode-only changes. Neither count includes uncommitted work.

## Branch Coverage

The original checkpoint contained 143 local branch refs, 659 remote-tracking refs, 229 tags and zero stashes. Comparing local branches with cached GitHub refs found 85 identical names and tips, 53 names with no counterpart and five different tips. A local-only proposal removes 75 paths, including 55 workflow files, and modifies two documentation files. Hold that proposal until reviewers verify each workflow's triggers, required checks, deployment dependencies and replacement coverage.

The GitHub inventory contained 94 branch tips and no open pull requests in the captured list. Of those tips, 88 were reachable from both main and dev. Five additional tips were reachable from dev only. The main tip was outside dev history. Resolve release ancestry through normal review. Subsequent edits may have changed behavior even if the original commits remain reachable.

## Working Copy Decisions

All 43 original worktree HEADs matched the captured map. Nine trees contained tracked or untracked work. Eight carried 75 staged path records. Comparison against the dev tree found 34 identical blobs, 38 different blobs and three paths absent on dev. Multiple worktrees can edit one path. Counts below refer to worktree and path pairs.

| Local change set | Same / different / absent | Disposition and verification |
| --- | ---: | --- |
| Application security QA | 3 / 4 / 0 | Keep distinct API list, remediation queue and application adapter edits. Compare alongside the application filtering changes before merging. |
| Scans QA | 15 / 4 / 0 | Review risk plot logic and tests, scan columns and the upstream hook register. Check partial and unavailable data. |
| Reports QA | 6 / 3 / 0 | Review run table, report view helper and hook documentation alongside the later report-rate work. |
| Home QA | 2 / 6 / 0 | Compare dated drill-down and global search contracts with the merged fixes. Retest visit timing and result groups. |
| Markdown consolidation | 0 / 0 / 2 | Preserve both compiled documents privately. Reconcile unique sections with the canonical guides before publishing any excerpts. |
| Report rates and exports | 2 / 10 / 0 | Compare schema, rates, export tables, PDF, UI and tests against PR 89. Preserve both denominators and historical semantics. |
| Application filtering | 0 / 11 / 1 | Preserve scope filters, workspace and API changes with the missing query-list test. Exercise mixed providers and page boundaries. |
| Inventory entry and search | 6 / 0 / 0 | All six staged blobs match dev. Skip replay. Retain the original staged changes for recovery. |

The main worktree had six unstaged paths. The account selector, issue filters, report source picker, multiselect and root instructions matched dev after normalizing line endings. Preserve environment overrides privately and use sanitized provisioning for recovery. The 133 untracked paths included 29 documentation files. Classify local fixtures, reports and documents by provenance before publication. Keep operational evidence outside release changes.

## Release Boundary

A later integration review recorded 27 integrated change sets and seven conflicts requiring renewed independent review. A local test pass does not resolve an integration conflict. Reconcile overlapping patches on an isolated branch, rerun component and integration checks, then verify the merged dev revision against deployed services before promotion.

See the [cleanup report](REPOSITORY_CLEANUP_REPORT.md) for retained artifacts and [component dependencies](../architecture/COMPONENT_DEPENDENCIES.md) for verification scope.
