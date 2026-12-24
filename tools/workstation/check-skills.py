"""Check tracked skill trees with only Python 3.10+ and Git."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MANIFEST = HERE / "skills-manifest.json"


def inventory():
    raw = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "skills", "claude_plugins"], cwd=ROOT
    )
    files = sorted((Path(x) for x in raw.decode().split("\0") if x), key=Path.as_posix)
    for skill in files:
        if skill.name != "SKILL.md":
            continue
        directory = skill.parent
        digest = hashlib.sha256()
        count = 0
        for path in files:
            if directory not in path.parents:
                continue
            source = ROOT / path
            if source.resolve() != source or not source.is_file():
                raise ValueError(f"Unsafe or missing source {path}")
            data = source.read_bytes()
            if path.suffix.lower() in {".md", ".txt", ".yaml", ".yml", ".sh", ".py", ".toml", ".json", ".ts", ".tsx", ".ps1"}:
                data = data.replace(b"\r\n", b"\n")
            digest.update(path.relative_to(directory).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(data).digest())
            count += 1
        text = (ROOT / skill).read_text(encoding="utf-8")
        front = text.split("---", 2)[1] if text.startswith("---") else ""

        def field(name):
            match = re.search(r"(?m)^[ \t]*" + name + r":[ \t]*(.+)$", front)
            return match[1].strip(" \"'") if match else None

        purpose = field("description")
        if purpose in (">", "|", ">-", "|-"):
            purpose = front.split("description:", 1)[1].splitlines()[1].strip()
        plugin = skill.parts[0] == "claude_plugins"
        yield dict(
            name=field("name") or directory.name,
            version=field("version"), purpose=purpose or directory.name,
            license=field("license") or "See repository license",
            source=directory.as_posix(), portable=directory.as_posix(),
            agents=["Claude Code"] if plugin else ["Codex", "Claude Code", "Gemini CLI"],
            dependencies=["Git", "See SKILL.md for task-specific runtimes"],
            install="Load the parent Claude plugin" if plugin else "setup.ps1",
            restore="Restore from the same Git revision and rerun setup",
            files=count, sha256=digest.hexdigest(), validation="tracked sources hashed",
        )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args()
    document = json.loads(MANIFEST.read_text(encoding="utf-8"))
    actual = list(inventory())
    if not actual:
        raise SystemExit("No tracked skill sources")
    if args.refresh:
        document["project"] = actual
        MANIFEST.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")
    if actual != document["project"]:
        raise SystemExit("Tracked skills differ from skills-manifest.json")
    print(f"Verified {len(actual)} tracked skill directories and {sum(s['files'] for s in actual)} files")


if __name__ == "__main__":
    main()
