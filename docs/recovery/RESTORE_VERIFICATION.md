# Independent Restore Verification

**The second sealed checkpoint passed local repository recovery.** The restore used a new directory on the same workstation. Independent checks matched Git history, working changes and repository-owned skill entry points. Replacement workstation provisioning, service data and off-device recovery remain unverified.

## Scope and Method

The first rehearsal found an unexpected untracked file caused by missing repository-local Git exclusions. The corrected checkpoint preserved those rules. The reviewer compared its manifest with a separately supplied SHA-256 digest before restoring.

The reviewer used the archived Python tool, Git and Python in a new destination. No reference clone, source worktree, remote fetch or existing destination was used to reconstruct files. The main checkout was fully populated. Linked checkouts retained complete indexes, with unchanged files intentionally omitted.
Use an unused absolute path outside all working copies and the backup. Verify the full manifest digest against a trusted separate record before running an archived script. The historical digest, logs and machine-readable results remain with the private evidence. A manifest stored beside its files cannot establish their origin by itself.

## Results

| Check | Recorded outcome |
| --- | --- |
| Archive integrity | 2,387 listed files totaling 439,965,942 bytes. The independent pass recomputed every file size and SHA-256. |
| Git history | Both bundles verified. Full Git object integrity check passed. No external object alternates were present. |
| References | All 1,031 original refs matched, comprising 143 branch heads, 659 remote-tracking refs and 229 tags. The one extra recovery ref points to deployed dev `9fa853050`. |
| Configuration | All 203 recorded configuration entries were present. The private exclude file matched exactly. The saved pre-commit hook remained inactive. |
| Worktrees | All 43 HEADs, branch names, staged index digests and NUL-delimited status records matched the sealed records. Nine worktrees contained changes. |
| Dirty state | 66 staged modifications, nine staged additions, six unstaged modifications and 133 untracked paths. No active stashes were present. |
| Working files | All 1,958 copied overlay files matched the archive hashes. The restored audit directory contained 58 files. |
| Sparse materialization | The main worktree had zero skipped entries. All 42 linked worktrees held unchanged files back, totaling 580,682 skip-worktree entries. |
| Skills | All 42 project skill entry hashes and one plugin skill entry matched. Git reported no tracked changes in the skills and plugin trees. The 42 project alias entries resolve to the same source hashes. The directory junction itself was absent. |
| Supplemental archive | The ignored-extras ZIP passed integrity testing for all 2,266 members. These remain in protected storage. |
| Timing | The second archive restore exited successfully in 145.45 seconds. Independent rechecks ran afterward. |

The independent pass read each saved index and compared it with a fresh hash of `git ls-files --stage -z`. It compared the captured observation with `git status --porcelain=v1 --no-renames -z -uall` in every tree. These checks preserve the distinction between staged, unstaged and untracked work. Before building in a linked checkout, restore its unchanged files in a fresh full rehearsal using the archived tool's `--full` option.

## Failure Handling and Remaining Work

The verifier accepted an unchanged small disposable fixture and rejected four variations with a missing file, an unexpected file, a same-length byte change and a truncated file. These tests exercised the manifest verifier. They did not simulate repository corruption during checkout. Neither sealed backup was altered.

The inventory lists 316 skill and alias records. This includes aliases and externally managed installations. Reinstall managed tools under the appropriate account and verify their versions separately. Review private hooks before enabling them and recreate local skill links after validating their targets.

This result applies to the exact second archive and its bundled Python restore tool. The subsequently revised workstation wrapper and checkpoint code require separate acceptance. The rehearsal did not exercise full materialization of every linked checkout, nonempty stashes, Git LFS payloads, submodules, database restores, application startup, end-to-end tests, production recovery or off-device durability. Do not infer those outcomes from the successful repository restore.
