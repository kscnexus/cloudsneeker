# Repository Cleanup Report

## Decision

Retain the source tree while the recovery and release gates are assessed. No deletion, relocation, dependency change, workflow retirement or history rewrite was made by this review. The table compares the same pinned product tree before and after the non-destructive assessment. New documentation and separate engineering work are outside this comparison.

| Measure at dev `9fa853050` | Before | After this assessment |
| --- | ---: | ---: |
| Tracked paths | 13,977 | 13,977 |
| All tracked blob bytes, counted per path | 340,762,750 | 340,762,750 |
| Source and script paths | 10,239 | 10,239 |
| Source and script bytes | 51,166,512 | 51,166,512 |
| Documentation paths | 437 | 437 |
| Skill entry points | 43 | 43 |
| Direct runtime dependency entries | 223 | 223 |
| Development and dependency group entries | 87 | 87 |
| Workflow YAML files | 61 | 61 |
| Removed / archived paths | 0 / 0 | 0 / 0 |
| Build duration and Docker image size | Unmeasured | Unmeasured |

The Git tree census uses `git ls-tree -rlz` with sizes per tracked path. Source includes Python, TypeScript, TSX, JS, JSX, MJS, CJS, CSS, shell and PowerShell, including tests and inherited code. Documentation includes MD, MDX, Markdown and RST. The 43 skills comprise 42 project entries plus one plugin entry. Direct runtime counts are root Python 97, API 41, MCP 2 and UI 83. Their development or group counts are 20, 18, 8 and 41. These are manifest declarations, including overlaps across packages. They are unsuitable as an installed package count.

## Duplicate and Lifecycle Review

| Decision | Evidence | Treatment |
| --- | --- | --- |
| KEEP | 24 groups of identical nonempty source blobs span 108 paths. Eighteen groups start in `dashboard/compliance/`. | Preserve discovery names, provider-specific entry points, independent tests and UI route conventions. Equal bytes alone do not establish dead code. |
| KEEP | Two documentation groups cover seven files, comprising four changelog instructions and three matching security fragments. | Each component consumes its own changelog. Preserve the per-component paths. |
| KEEP | `dashboard/`, `website/`, `contrib/`, `kubernetes/` and `examples/` contain 147, 18, 134, 4 and 9 tracked files respectively. | Preserve the dashboard, site, contribution samples, deployment examples and notices pending owner review. |
| KEEP | 100 UI page entries include 49 under the product route group. | Validate authenticated navigation and role-dependent routes. Routes, task registrations, migrations and SDK discovery can have no direct imports. |
| REQUIRES INVESTIGATION | Alternative container and deployment definitions, upstream workflows, unused-looking assets and configuration. | Distinguish active targets, release automation and supported examples. Verify runtime and build references before changing them. |
| REQUIRES INVESTIGATION | Local-only workflow deletion proposal and overlapping staged changes. | Use [feature reconciliation](FEATURE_RECONCILIATION.md) to guide independent review. Preserve the existing checks in the meantime. |
| ARCHIVE candidate | Audit evidence, duplicate documentation bundles, historic patches and export files. | Keep protected originals and provenance. Extract unique decisions before considering any removal. No archive move was made here. |
| REQUIRES INVESTIGATION | Local build mirror, generated previews, test screenshots and dependency caches. | Compare ignored source, visual baselines and documentation with regenerated copies before treating an entire directory as disposable. |

## Ignore Rules and Verification

The review found two ignored local instruction or helper files, 1,719 generated product documentation paths and 2,104 documentation paths under a build mirror. Check local exclusions as well as tracked rules with `git check-ignore -v`. Preserve local variations separately from generated copies and validate linked directories against their targets.

Review the root ignore files and Dockerfile-specific ignore rules together. A build must still receive lockfiles, product tooling, skills and required documentation. This report changes no ignore rule and makes no assertion about the final packaged image.

Before approving MOVE, MERGE or REMOVE, establish the owner and purpose, search static and dynamic references, check build inputs, workflows, deployments, documentation and recovery paths, demonstrate restoration, record the rationale and run the affected regression suites. Keep any candidate with unresolved evidence. Follow the [repository strategy](../architecture/REPOSITORY_STRATEGY.md) for release and rollback.
