"""Private Git checkpoints. Run only with trusted backups and a new private destination."""

import argparse
import concurrent.futures
import datetime
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

CACHE = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".next",
    ".mypy_cache",
    "dist",
    "build",
    ".turbo",
    "coverage",
    ".vitest-attachments",
    "playwright-report",
    "test-results",
    ".tox",
    ".cache",
    "_data",
    "worktrees",
    ".pnpm-store",
}


def safe(name):
    if not name or ":" in name or "\\" in name or "\x00" in name:
        raise ValueError("Nonportable path")
    for part in name.split("/"):
        if (
            part in ("", ".", "..")
            or part.rstrip(". ").lower() == ".git"
            or part.endswith((".", " "))
            or re.fullmatch(r"(?i)(con|nul|prn|aux|lpt\d|com\d)(\..*)?", part)
        ):
            raise ValueError("Unsafe path")
    return name


def git(repo, *args, data=None):
    env = dict(
        {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")},
        GIT_OPTIONAL_LOCKS="0",
        GIT_TERMINAL_PROMPT="0",
        GIT_LFS_SKIP_SMUDGE="1",
    )
    return subprocess.run(
        [
            "git",
            "-c",
            "core.longpaths=true",
            "-c",
            "core.hooksPath=NUL" if os.name == "nt" else "core.hooksPath=/dev/null",
            "-C",
            str(repo),
            *args,
        ],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        env=env,
    ).stdout


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf8")


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def names(out):
    return [safe(s.decode()) for s in out.split(b"\0") if s]


def trees(src):
    result = []
    for block in git(src, "worktree", "list", "--porcelain", "-z").decode().split("\0\0"):
        if not block:
            continue
        parts = dict(item.partition(" ")[::2] for item in block.split("\0") if item)
        if "prunable" in parts or "bare" in parts:
            raise ValueError("Resolve missing or bare worktree first")
        result.append(parts)
    return result


def linked(path):
    if path.is_symlink():
        return True
    try:
        return bool(
            getattr(path.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        )
    except FileNotFoundError:
        return False


def capture(src, out, index, info):
    path = Path(info["worktree"])
    folder = out / f"tree-{index:02}"
    folder.mkdir()
    if git(path, "ls-files", "-u"):
        raise ValueError("Unmerged index requires separate handling")
    state = git(path, "status", "--porcelain=v1", "--no-renames", "-z", "-uall")
    (folder / "status.bin").write_bytes(state)
    (folder / "index.patch").write_bytes(
        git(
            path,
            "diff",
            "--cached",
            "--binary",
            "--no-ext-diff",
            "--no-textconv",
            "--full-index",
            "--no-renames",
            "HEAD",
        )
    )
    index_hash = hashlib.sha256(git(path, "ls-files", "--stage", "-z")).hexdigest()
    files = {safe(item[3:].decode()) for item in state.split(b"\0") if item}
    # Find ignored project sources without walking nested worktrees or dependency trees.
    ignored = set()
    excluded = set()
    todo = [path]
    while todo:
        root = todo.pop()
        entries = sorted(os.scandir(root), key=lambda e: e.name)
        for entry in entries:
            p = Path(entry.path)
            rel = p.relative_to(path).as_posix()
            if entry.name in CACHE or linked(p):
                excluded.add(rel)
                continue
            if entry.is_dir(follow_symlinks=False):
                if root == path or rel.startswith(
                    (
                        ".codex/",
                        ".cursor/",
                        ".claude/",
                        ".vscode/",
                        "audit-",
                        "cloudsneeker/docs/",
                        "skills/",
                    )
                ):
                    todo.append(p)
            elif rel.startswith(
                (".cursor/", ".codex/", ".claude/", ".vscode/")
            ) and p.suffix.lower() in (".md", ".ps1", ".py", ".sh", ".mdc", ".ts", ".toml"):
                ignored.add(rel)
    for raw in git(
        path, "ls-files", "-oi", "--exclude-standard", "--directory", "--no-empty-directory", "-z"
    ).split(b"\0"):
        if not raw:
            continue
        rel = raw.decode().rstrip("/")
        if set(rel.split("/")) & CACHE:
            continue
        f = path / rel
        if linked(f):
            excluded.add(rel)
            continue
        if f.is_dir():
            for d, ds, fs in os.walk(f, followlinks=False):
                ds[:] = [n for n in ds if n not in CACHE and not linked(Path(d) / n)]
                for n in fs:
                    sub = Path(d) / n
                    if sub.suffix.lower() in (
                        ".md",
                        ".mdx",
                        ".txt",
                        ".mdc",
                        ".py",
                        ".ps1",
                        ".ts",
                        ".tsx",
                        ".jsx",
                        ".js",
                        ".sh",
                        ".toml",
                        ".example",
                        ".rst",
                        ".css",
                        ".html",
                        ".yml",
                        ".yaml",
                        ".svg",
                        ".csv",
                        ".png",
                        ".json",
                    ) or rel.startswith("audit-"):
                        ignored.add(sub.relative_to(path).as_posix())
        elif not rel.endswith((".pyc", ".tsbuildinfo", ".pid")):
            ignored.add(rel)
    for item in (
        "_data/winshim/fcntl.py",
        "_data/winshim/resource.py",
        "_data/uv.local.toml",
        "_data/win-override.txt",
    ):
        if (path / item).is_file():
            ignored.add(item)
    removed = []
    for name in sorted(files | ignored):
        safe(name)
        source = path / name
        if linked(source) or not source.resolve().is_relative_to(path.resolve()):
            raise ValueError("Review linked file " + name)
        if not source.exists():
            if name in files:
                removed.append(name)
            continue
        if not source.is_file():
            raise ValueError("Submodule or nonfile " + name)
        dest = folder / "files" / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)
        if digest(source) != digest(dest):
            raise ValueError("Source changed during capture")
    if (
        state != git(path, "status", "--porcelain=v1", "--no-renames", "-z", "-uall")
        or info["HEAD"] != git(path, "rev-parse", "HEAD").decode().strip()
    ):
        raise ValueError("Checkout changed")
    row = dict(
        head=info["HEAD"],
        branch=info.get("branch"),
        original=str(path),
        index=index_hash,
        removed=removed,
        ignored=sorted(ignored - files),
        excluded=sorted(excluded),
        changes=len(files),
    )
    save(folder / "tree.json", row)
    print("Captured", index, len(files), len(ignored - files), flush=True)
    return row


def seal(out):
    files = {
        p.relative_to(out).as_posix(): dict(size=p.stat().st_size, sha256=digest(p))
        for p in sorted(out.rglob("*"))
        if p.is_file() and p != out / "manifest.json"
    }
    save(
        out / "manifest.json",
        dict(
            format=1,
            utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            bytes=sum(r["size"] for r in files.values()),
            files=files,
        ),
    )
    print("Manifest SHA256", digest(out / "manifest.json"), flush=True)


def backup(src, out, prepared=False):
    src = src.resolve()
    out = out.resolve()
    ws = trees(src)
    if any(out.is_relative_to(Path(t["worktree"]).resolve()) for t in ws):
        raise ValueError("Keep backup outside all worktrees")
    if not prepared:
        out.mkdir(parents=True, exist_ok=False)
    refs = git(src, "show-ref").decode().splitlines()
    stashes = git(src, "stash", "list", "--format=%H").decode().splitlines()
    if not prepared:
        git(src, "bundle", "create", str(out / "history.bundle"), "--all")
    git(src, "bundle", "verify", str(out / "history.bundle"))
    heads = set(git(src, "bundle", "list-heads", str(out / "history.bundle")).decode().splitlines())
    if set(refs) - heads:
        raise ValueError("Bundle missing references")
    # Pack detached tips and older stash reflog entries separately, without adding refs in source.
    extras = list(dict.fromkeys([*stashes, *[w["HEAD"] for w in ws if not w.get("branch")]]))
    if extras:
        wants = (
            "\n".join(extras) + "\n" + "\n".join("^" + line.split()[0] for line in refs) + "\n"
        ).encode()
        (out / "extras.pack").write_bytes(
            git(src, "pack-objects", "--stdout", "--revs", data=wants)
        )
    if git(src, "ls-files", "--stage").startswith(b"160000 ") or b"\n160000 " in git(
        src, "ls-files", "--stage"
    ):
        raise ValueError("Submodules require separate checkpoints")
    common = Path(
        git(src, "rev-parse", "--path-format=absolute", "--git-common-dir").decode().strip()
    )
    exclude = common / "info/exclude"
    if exclude.is_file():
        (out / "private-git").mkdir(exist_ok=True)
        shutil.copyfile(exclude, out / "private-git/exclude")
    for name in ("hooks", "lfs/objects"):
        if (common / name).is_dir():
            for p in (common / name).rglob("*"):
                if p.is_file() and not linked(p) and not p.name.endswith(".sample"):
                    dest = out / "private-git" / p.relative_to(common)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(p, dest)
    config = git(src, "config", "--local", "--list").decode().splitlines()
    allowed = [
        s
        for s in config
        if re.match(
            r"^(core\.(autocrlf|longpaths|symlinks|ignorecase)|branch\..+\.(merge|remote)|remote\.(github|upstream|origin)\.fetch)=",
            s,
        )
    ]
    config_urls = [
        s
        for s in config
        if re.fullmatch(r"remote\.[\w-]+\.url=https://github\.com/[\w.-]+/[\w.-]+", s)
    ]
    save(
        out / "repository.json",
        dict(refs=refs, stashes=stashes, config=allowed + config_urls, trees=len(ws)),
    )
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(capture, src, out, i, t) for i, t in enumerate(ws)]
        for f in futures:
            f.result()
    if refs != git(src, "show-ref").decode().splitlines():
        raise ValueError("Refs changed during capture")
    tools = out / "restore-tools"
    tools.mkdir()
    for filename in ("checkpoint.py", "test_checkpoint.py", "bootstrap.ps1", "README.md"):
        f = Path(__file__).parent / filename
        if f.is_file():
            shutil.copyfile(f, tools / filename)
    seal(out)


def verify(out):
    out = out.resolve()
    m = read(out / "manifest.json")
    if m["format"] != 1 or "history.bundle" not in m["files"]:
        raise ValueError("Invalid manifest")
    actual = set()
    for path in out.rglob("*"):
        if linked(path):
            raise ValueError("Linked backup member")
        if path.is_file() and path != out / "manifest.json":
            actual.add(path.relative_to(out).as_posix())
    if actual != set(m["files"]):
        raise ValueError("Backup inventory mismatch")
    for name, v in m["files"].items():
        f = out / safe(name)
        if f.stat().st_size != v["size"] or digest(f) != v["sha256"]:
            raise ValueError("Damaged file " + name)
    print("Verified", len(actual), "files", m["bytes"], "bytes", flush=True)


def checkout(out, dest, i, full=False):
    folder = out / f"tree-{i:02}"
    meta = read(folder / "tree.json")
    target = dest / ("main" if not i else f"wt-{i:02}")
    head = meta["head"]
    if not re.fullmatch("[0-9a-f]{40,64}", head):
        raise ValueError("Bad HEAD")
    if i:
        git(dest / "main", "worktree", "add", "--no-checkout", "--detach", str(target), head)
    if meta["branch"]:
        if not meta["branch"].startswith("refs/heads/"):
            raise ValueError("Invalid branch")
        git(target, "symbolic-ref", "HEAD", meta["branch"])
    else:
        git(target, "update-ref", "--no-deref", "HEAD", head)
    if git(target, "rev-parse", "HEAD").decode().strip() != head:
        raise ValueError("Wrong head")
    git(target, "read-tree", head)
    patch = (folder / "index.patch").read_bytes()
    if patch:
        git(target, "apply", "--cached", "--whitespace=nowarn", "-", data=patch)
    if hashlib.sha256(git(target, "ls-files", "--stage", "-z")).hexdigest() != meta["index"]:
        raise ValueError("Index mismatch")
    expected = (folder / "status.bin").read_bytes()
    if full or not i:
        git(target, "checkout-index", "--all")
    else:
        dirty = {s[3:] for s in expected.split(b"\0") if s}
        skip = b"".join(
            n + b"\0" for n in git(target, "ls-files", "-z").split(b"\0") if n and n not in dirty
        )
        if skip:
            git(target, "update-index", "--skip-worktree", "-z", "--stdin", data=skip)
    for name in meta["removed"]:
        (target / safe(name)).unlink(missing_ok=True)
    for p in (folder / "files").rglob("*"):
        if not p.is_file():
            continue
        name = safe(p.relative_to(folder / "files").as_posix())
        f = target / name
        if linked(f) or not f.resolve().is_relative_to(target.resolve()):
            raise ValueError("Unsafe destination")
        f.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(p, f)
        if digest(f) != digest(p):
            raise ValueError("Restore mismatch")
    actual = git(target, "status", "--porcelain=v1", "--no-renames", "-z", "-uall")
    if actual != expected:
        save(
            dest / f"mismatch-{i:02}.json",
            sorted(set(actual.decode().split("\0")) ^ set(expected.decode().split("\0"))),
        )
        raise ValueError(f"Status mismatch {i}")
    print("Restored", i, meta["changes"], "paths", flush=True)


def restore(out, dest, full=False):
    out = out.resolve()
    dest = dest.resolve()
    if dest.is_relative_to(out) or dest.exists():
        raise ValueError("New destination outside backup required")
    verify(out)
    meta = read(out / "repository.json")
    root = dest / "main"
    root.mkdir(parents=True)
    git(root, "init", "-q", "-b", "unborn-recovery")
    git(root, "config", "core.longpaths", "true")
    git(root, "config", "core.symlinks", "false")
    bundle = str(out / "history.bundle")
    git(root, "bundle", "verify", bundle)
    git(root, "bundle", "unbundle", bundle)
    if (out / "extras.pack").is_file():
        git(root, "index-pack", "--stdin", data=(out / "extras.pack").read_bytes())
    script = []
    for line in meta["refs"]:
        sha, name = line.split()
        if name != "refs/stash":
            script.append(f"create {name} {sha}\n")
    git(root, "update-ref", "--stdin", data="".join(script).encode())
    for sha in reversed(meta["stashes"]):
        git(root, "stash", "store", sha)
    if git(root, "stash", "list", "--format=%H").decode().splitlines() != meta["stashes"]:
        raise ValueError("Stash mismatch")
    if set(git(root, "show-ref").decode().splitlines()) != set(meta["refs"]):
        raise ValueError("Ref mismatch")
    if (out / "deployed.bundle").exists():
        git(root, "bundle", "verify", str(out / "deployed.bundle"))
        lines = git(root, "bundle", "unbundle", str(out / "deployed.bundle")).decode().splitlines()
        for row in lines:
            sha, ref = row.split()
            git(root, "update-ref", "refs/recovery/deployed/" + ref.rsplit("/", 1)[-1], sha)
    config = []
    for row in meta["config"]:
        key, value = row.split("=", 1)
        if re.fullmatch(
            r"branch\..+\.(merge|remote)|remote\.[\w-]+\.(url|fetch)|core\.(autocrlf|ignorecase)",
            key,
        ):
            if key.endswith(".url") and not value.startswith("https://github.com/"):
                raise ValueError("Unexpected remote")
            if not re.fullmatch(r"branch\..+\.(merge|remote)", key):
                git(root, "config", "--local", "--add", key, value)
            else:
                section = key[7:].rsplit(".", 1)
                if re.fullmatch(r"[A-Za-z0-9._/-]+", section[0]) and re.fullmatch(
                    r"[A-Za-z0-9._/-]+", value
                ):
                    config.append(
                        '[branch "' + section[0] + '"]\n\t' + section[1] + " = " + value + "\n"
                    )
    with (root / ".git/config").open("a", encoding="utf-8") as cfg:
        cfg.writelines(config)
    lfs = out / "private-git/lfs/objects"
    if lfs.exists():
        shutil.copytree(lfs, root / ".git/lfs/objects", dirs_exist_ok=True)
    # Never enable a recovered hook automatically.
    exclude = out / "private-git/exclude"
    if exclude.is_file():
        (root / ".git/info").mkdir(exist_ok=True)
        shutil.copyfile(exclude, root / ".git/info/exclude")
    checkout(out, dest, 0, True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        jobs = [pool.submit(checkout, out, dest, i, full) for i in range(1, meta["trees"])]
        for job in jobs:
            job.result()
    git(root, "fsck", "--full", "--no-dangling")
    save(
        dest / "verified.json",
        dict(
            refs=len(meta["refs"]),
            trees=meta["trees"],
            all_files_materialized=full,
            manifest_sha256=digest(out / "manifest.json"),
        ),
    )
    print("Git fsck passed", flush=True)


def preflight(repo, archive, destination):
    target = (destination or archive).resolve()
    if target.exists() or (destination and target.is_relative_to(archive.resolve())):
        raise ValueError("Choose a new directory outside the backup")
    roots = trees(repo) if (repo / ".git").exists() else []
    if any(target.is_relative_to(Path(row["worktree"]).resolve()) for row in roots):
        raise ValueError("Choose a destination outside the project and its linked checkouts")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["backup", "verify", "restore", "preflight"])
    parser.add_argument("archive", type=Path)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--destination", type=Path)
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    try:
        if args.mode == "preflight":
            preflight(args.repo, args.archive, args.destination)
        elif args.mode == "backup":
            backup(args.repo, args.archive)
        elif args.mode == "verify":
            verify(args.archive)
        elif args.destination:
            restore(args.archive, args.destination, args.full)
        else:
            parser.error("--destination required")
    except subprocess.CalledProcessError as err:
        sys.exit("Git operation failed: " + str(err.cmd[8:9]) + " exit " + str(err.returncode))
