import tempfile
import unittest
from pathlib import Path

import checkpoint as cp


class Recovery(unittest.TestCase):
    def test_paths(self):
        for unsafe in [
            "../x",
            "/x",
            "C:/test",
            "a/.git/config",
            "a\\..\\x",
            "x:y",
            "CON",
            "a/../b",
        ]:
            with self.assertRaises(ValueError):
                cp.safe(unsafe)

    def test_git_environment(self):
        import os
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as t:
            path = Path(t)
            cp.git(path, "init", "-q")
            with patch.dict(
                os.environ, {"GIT_DIR": str(path / "unknown"), "GIT_WORK_TREE": str(path / "wrong")}
            ):
                self.assertEqual(
                    Path(cp.git(path, "rev-parse", "--show-toplevel").decode().strip()).resolve(),
                    path.resolve(),
                )

    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            repo = p / "src"
            repo.mkdir()

            def git(*a):
                return cp.git(repo, *a)

            git("init", "-q", "-b", "dev")
            (repo / "file").write_text("first\n")
            git("add", "file")
            git(
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "user.name=test",
                "commit",
                "-qm",
                "first",
            )
            git("tag", "v1")
            (repo / "file").write_text("index\n")
            git("add", "file")
            (repo / "file").write_text("work\n")
            (repo / "ignored.md").write_text("ignored")
            (repo / ".git/info/exclude").write_text("/ignored.md\n")
            git("worktree", "add", "-q", "-b", "linked", str(p / "second"))
            (p / "second/file").unlink()
            cp.backup(repo, p / "backup")
            cp.restore(p / "backup", p / "restore")
            self.assertEqual((p / "restore/main/file").read_text(), "work\n")
            self.assertEqual((p / "restore/main/ignored.md").read_text(), "ignored")
            self.assertEqual(cp.git(p / "restore/main", "show", ":file").strip(), b"index")
            self.assertFalse((p / "restore/wt-01/file").exists())
            f = p / "backup/history.bundle"
            f.rename(p / "away")
            with self.assertRaises(Exception):
                cp.verify(p / "backup")
            f.write_bytes(b"broken")
            with self.assertRaises(Exception):
                cp.verify(p / "backup")


if __name__ == "__main__":
    unittest.main()
