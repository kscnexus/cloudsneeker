# Workstation Setup and Diagnostics

Use the repository's Windows bootstrap with Setup or Doctor mode. The underlying scripts run in Windows PowerShell 5.1 as the signed-in user. Run these commands from the repository root for isolated diagnostics.

```powershell
powershell.exe -NoProfile -File tools/workstation/doctor.ps1 -NonInteractive
powershell.exe -NoProfile -File tools/workstation/setup.ps1 -DryRun -NonInteractive
powershell.exe -NoProfile -File tools/workstation/test-setup.ps1
```

Each diagnostic emits one JSON object per line. Exit 0 means automated prerequisites were satisfied, 1 indicates a failed step, and 2 identifies outstanding prerequisites. Manual sign-in and application acceptance are separate. The repeatability test compares both plans twice, verifies skill discovery and checks Git status. It does not install packages.

## Installation and Resume

1. Use a trusted checkout. Review the manifest and any package lifecycle scripts before applying Setup. Install Git from a trusted source before cloning and authenticate via `gh auth login` or the approved credential manager.
2. Setup recognizes existing applications, tries exact WinGet user-scope packages for missing development tools, and leaves existing mismatches in place. Use the documented installer when a package requires an administrator, its recorded version is unavailable, or WinGet requires interactive agreements. Install Docker Desktop separately. After a reboot or PATH change, reopen PowerShell and rerun Setup.
3. The Python intersection for the root, API and MCP projects is 3.12. Setup uses uv and locked sync, retains extra packages and skips incompatible existing environments. It installs a missing prek hook where Git allows it. The UI requires Node 22.13 or later. The script supports majors 22 and 24 and resolves the package manager through the exact UI package declaration. Corepack or a matching pnpm executable must be available. Frozen UI installation includes Chromium through the locked Playwright package.
4. Setup installs absent extensions by recorded ID and version. Existing versions, settings and unrelated keybindings are retained. No custom snippets or keybinding files were found in four inspected VS Code profiles. Reload VS Code and sign into Codex and Claude Code separately. See [Skill Recovery](SKILLS_INVENTORY.md).
5. The machine inventory identified a Codex node_repl registration, a Cursor rea entry and a repository Claude plugin MCP declaration. Reauthorize only intended integrations through their owning clients. No Context7 registration was confirmed. Do not infer connectivity or permissions from the presence of a configuration file. Client authentication and browser profiles must be provisioned separately.

## Environment and Local Health

`tools/workstation/environment-manifest.json` inventories names from the root environment, service examples, MCP template, Compose substitutions and selected static runtime references. Conditional features, generated names and deployment-specific settings require validation against the enabled service. Required flags describe the local baseline. Setup writes a blank, non-overwriting template under `%LOCALAPPDATA%\Cloudsneeker\workstation\environment.example`. Keep private values outside Git.

Review authentication, database and encryption settings in the tracked environment template before use. Some look like development defaults. Their operational use is unknown. Confirm provenance privately. Replace reused defaults, coordinate database credential rotation and preserve authorized decryption capability during encryption-key migration. Avoid copying these settings into a deployment.

Service startup is explicit. Provide a reviewed local Compose file with local-only ports, dedicated volumes, no external service targets and private environment references. Review each service's env_file independently because Compose interpolation alone does not replace those paths. The repository Compose stack can load prebuilt images. Verify the selected images match your intended revision before running them.

```powershell
powershell.exe -NoProfile -File tools/workstation/setup.ps1 -StartLocal -ComposeFile C:\Private\compose.yml -EnvironmentFile C:\Private\local.env
```

This uses the cloudsneeker-workstation Compose project and waits for container readiness. Check the configured API live-health route and the signed-in UI independently. Browser sessions, remote deployments, third-party accounts, recovery of an encrypted database and a fresh-machine installation were outside the read-only setup test.
