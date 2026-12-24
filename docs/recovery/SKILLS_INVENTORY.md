# Skill Recovery

Run `python tools/workstation/check-skills.py` in a Git clone with Python 3.10 or newer. This offline check works without an agent login. The workstation Setup mode checks the tracked files before creating local junctions for Codex, Claude Code and Gemini CLI. It preserves existing folders and reports conflicting links.

## What Was Found

The Windows snapshot recorded 316 skill paths and 238 distinct folder digests. The only registered WSL distribution was Docker Desktop's managed environment. No user Linux distribution was available for inspection. A path in a cache indicates availability on disk. Agent activation requires a separate check.

| Source | Paths | Recovery |
| --- | ---: | --- |
| Repository `skills/` | 42 | Git clone with supporting files |
| Repository `claude_plugins/` | 1 | Clone the plugin and follow its README |
| Project Codex junction | 42 | Recreate against the clone's `skills/` |
| User Agent Skills and Cursor | 10 | Confirm versions with the original source |
| Codex system skills and cached plugins | 59 | Reinstall through Codex |
| Claude user skills and cached or synchronized plugins | 144 | Restore through Claude Code or its marketplace |
| VS Code extension skills | 18 | Restore the corresponding extensions |

The project manifest covers 43 source trees and 110 tracked files. Other tracked materials such as `skills/setup.sh`, the plugin manifest, integration instructions and licenses travel with Git. Consult the local component's AGENTS.md for prerequisites. On a Unix checkout, review `skills/setup.sh` before running its agent-specific setup. It can update links and ignore rules.

## Versions and Integrity

`tools/workstation/skills-manifest.json` contains the per-skill purposes, supported agents, dependencies, original and portable paths, restoration methods, validation and SHA-256. The private inventory retains external installation metadata. The public manifest intentionally leaves the external list empty. A null field means the metadata could not be confirmed. A path beginning with `~/` is relative to the signed-in user. Synchronized profile identifiers are redacted. Repeated catalog entries can identify different versions or hosts.

The verifier sorts tracked files by relative path, normalizes CRLF in recognized text formats, and hashes each UTF-8 path, a zero byte and the binary SHA-256 of its content. After reviewing a legitimate skill change, stage the intended source files, run `python tools/workstation/check-skills.py --refresh`, inspect the manifest diff, then rerun the check without flags. A clone lacking tracked support files must fail this check.

The external inventory uses raw on-disk bytes and sorted directory traversal, skipping nested links, dependency caches and live environment files. Those digests are discovery evidence. Verify available versions and licenses with the owning catalog before reinstalling. No external source was redistributed. No user-level skill specific to this project was identified. Unpublished modifications outside Git cannot be reconstructed from hashes.

## Client Validation

Open the new clone and check that each configured client discovers the project skill names. In Claude Code, follow `claude_plugins/prowler/README.md` for the local marketplace, named plugin and supported credential prompt. Verify MCP in the client before enabling tools. Product checks do not call an external model.
