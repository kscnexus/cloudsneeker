# CloudSneeker Workstation Recovery

From a trusted clone on Windows, run the following command as the signed-in developer.

    .\tools\workstation\bootstrap.ps1

Setup uses the project locks and compatible local tools. Use `-DryRun -NonInteractive` first to preview actions. Rerun after a required restart or authentication. The script preserves existing settings and does not start production services. Exit 0 means the requested checks succeeded, 1 means an error and 2 means prerequisites need attention. Manual authentication and production readiness are separate. The local event log is under `%LOCALAPPDATA%\CloudSneeker\Workstation`.

## Commands

    .\tools\workstation\bootstrap.ps1 -Mode Doctor
    .\tools\workstation\bootstrap.ps1 -Mode Backup -Archive D:\Private\checkpoint-001
    .\tools\workstation\bootstrap.ps1 -Mode Verify -Archive D:\Private\checkpoint-001
    .\tools\workstation\bootstrap.ps1 -Mode Restore -Archive D:\Private\checkpoint-001 -Destination D:\Private\rehearsal-001

Use Git and Python 3.11 or later for backup and recovery. Choose existing private parent directories and unused absolute destination names outside the repository. Windows creates a restricted staging directory. Protect its disk with encryption. Keep separate protected copies of the archive and manifest digest off the laptop. Compare the trusted digest with `Get-FileHash -LiteralPath D:\Private\checkpoint-001\manifest.json` before restoring. Never run code from an untrusted archive.

## Scope

Backup preserves local Git refs, stash entries, working changes, index patches, untracked files, selected ignored sources, Git exclude rules, standard project hooks and local LFS storage. Fetch current remote refs before backup when feasible. The checkpoint covers this repository and registered linked checkouts. It does not discover other independent clones or remote-only work. Unmerged indexes, submodules, special file links or changes during capture require review. Verify the exclusion lists in each tree manifest. For LFS, confirm all required objects have been fetched separately.

The initial disaster-recovery archive also contains a separately collected private supplement with operational evidence, external skill metadata, adjacent work and deployment refs. Preserve it alongside future checkpoints. Routine backups do not refresh that supplement. Keep raw credentials, user profiles, database files, state directories, agent conversations and customer records out of Git. Provision credentials through the owning service. Use database-native backups and test restoration on disposable infrastructure.

## Restore Layout

The primary checkout is in `workspace\main`. Additional `wt-NN` folders preserve original indexes, tracked changes and untracked files. Clean tracked paths there are sparse by default. Use `-Full` when restoring into a new destination to materialize all linked trees. The script compares indexes, Git status, references and file hashes and runs a full Git integrity check. Review inactive hook copies before installing. A failed rehearsal retains evidence. Choose a new destination for the next attempt.

Run Doctor and Setup from the restored checkout. Review environment templates, client settings and local service configuration before enabling jobs. Confirm the intended remote, branch and commit before pushing. Never automatically replay operations from a historical checkpoint.

See [tool details](../../docs/recovery/WORKSTATION_TOOLS.md) and [skill recovery](../../docs/recovery/SKILLS_INVENTORY.md).
