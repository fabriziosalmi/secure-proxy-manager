"""The release moves CITATION.cff, and the check fails when it did not."""

import contextlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FILES = (
    "backend-go/internal/config/version.go",
    "CHANGELOG.md",
    "CITATION.cff",
    "scripts/sync_citation.py",
)


@contextlib.contextmanager
def copy():
    """A copy of the files the script reads, removed afterwards."""
    with tempfile.TemporaryDirectory() as folder:
        for name in FILES:
            target = Path(folder, name)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(REPO / name, target)
        yield Path(folder)


def run(root, *arguments):
    command = [sys.executable, str(root / "scripts/sync_citation.py"), *arguments]
    return subprocess.run(command, capture_output=True, text=True, check=False)


def edit(root, name, pattern, replacement):
    """Replace the first match, which must exist."""
    text = (root / name).read_text(encoding="utf-8")
    text, found = re.subn(pattern, lambda _: replacement, text, count=1)
    if not found:
        raise AssertionError(f"{name}: nothing matches {pattern}")
    (root / name).write_text(text, encoding="utf-8")


def release(root):
    """Write version 9.8.7 and its CHANGELOG section."""
    edit(root, "backend-go/internal/config/version.go", r'(?m)^const AppVersion = ".*"$', 'const AppVersion = "9.8.7"')
    edit(root, "CHANGELOG.md", r"(?m)^## \[(?=\d)", "## [9.8.7] - 2031-02-03\n\n## [")


def cited(root):
    return (root / "CITATION.cff").read_text(encoding="utf-8").splitlines()


class Citation(unittest.TestCase):
    def test_it_names_the_current_release(self):
        result = run(REPO, "--check")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_release_moves_the_version_and_the_day_and_no_other_line(self):
        moved = {"version:": 'version: "9.8.7"', "date-released:": 'date-released: "2031-02-03"'}
        with copy() as root:
            release(root)
            self.assertNotEqual(run(root, "--check").returncode, 0)
            self.assertEqual(run(root).returncode, 0)
            self.assertEqual(cited(root), [moved.get(line.split(" ")[0], line) for line in cited(REPO)])
            self.assertEqual(run(root, "--check").returncode, 0)

    def test_the_check_fails_on_a_wrong_version_or_a_wrong_day(self):
        for field, value in (("version", "0.0.1"), ("date-released", "2001-01-01")):
            with self.subTest(field), copy() as root:
                edit(root, "CITATION.cff", rf"(?m)^{field}: .*$", f'{field}: "{value}"')
                result = run(root, "--check")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{field} is {value}", result.stderr)

    def test_a_missing_or_repeated_line_is_an_error_and_writes_nothing(self):
        for field in ("version", "date-released"):
            for lines in ("", f'{field}: "1"\n{field}: "1"\n'):
                with self.subTest(field=field, lines=lines), copy() as root:
                    edit(root, "CITATION.cff", rf"(?m)^{field}: .*\n", lines)
                    before = cited(root)
                    self.assertNotEqual(run(root, "--check").returncode, 0)
                    self.assertNotEqual(run(root).returncode, 0)
                    self.assertEqual(cited(root), before)

    def test_a_release_without_a_dated_section_is_an_error(self):
        with copy() as root:
            release(root)
            edit(root, "CHANGELOG.md", r" - 2031-02-03", "")
            self.assertNotEqual(run(root).returncode, 0)
            self.assertEqual(cited(root), cited(REPO))


if __name__ == "__main__":
    unittest.main()
