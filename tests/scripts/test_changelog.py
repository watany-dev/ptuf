import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/changelog.py"
spec = importlib.util.spec_from_file_location("changelog", SCRIPT)
changelog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(changelog)

URL = "https://example.com/r/compare"
LOG = f"""# Changelog

## [Unreleased]

## [0.1.0] - 2026-01-01

### Fixed
- old

[Unreleased]: {URL}/v0.1.0...HEAD
[0.1.0]: {URL}/v0.0.1...v0.1.0
"""
PENDING = LOG.replace("## [Unreleased]\n", "## [Unreleased]\n\n### Security\n- pending\n")
ONE = {"changelog.d/1.md": "### Security\n- one\n"}


class Parse(unittest.TestCase):
    def test_reads_several_headings_and_nested_lines(self):
        text = "### Security\n- a\n  - b\n\n### Changed (BREAKING)\n- c\n"
        self.assertEqual(changelog.parse(text), [("Security", "- a\n  - b"), ("Changed (BREAKING)", "- c")])

    def test_rejects_what_a_release_could_not_place(self):
        for text in ("", "- a\n", "### Securty\n- a\n", "### Fixed\n", "### Fixed\ntext\n", "### Fixed\n- a\n## [1.0.0]\n"):
            with self.subTest(text), self.assertRaises(changelog.Invalid):
                changelog.parse(text)

    def test_rejects_a_file_the_release_would_miss(self):
        for path in ("changelog.d/1.txt", "changelog.d/sub/1.md"):
            self.assertTrue(changelog.parse_fragments({path: "### Fixed\n- a\n"})[1])


class Check(unittest.TestCase):
    def problems(self, new_log=LOG, new_files=None, changed=None, old_log=LOG, old_files=None):
        return changelog.check((old_log, old_files or {}), (new_log, new_files or {}), changed or {})

    def test_src_needs_a_fragment(self):
        self.assertEqual(len(self.problems(changed={"src/a.rs": "M"})), 1)
        self.assertEqual(self.problems(new_files=ONE, changed={"src/a.rs": "M", "changelog.d/1.md": "A"}), [])
        none = {"changelog.d/1.md": "### None\n- tests only\n"}
        self.assertEqual(self.problems(new_files=none, changed={"src/a.rs": "M", "changelog.d/1.md": "A"}), [])

    def test_the_readme_is_not_a_fragment(self):
        self.assertEqual(len(self.problems(changed={"src/a.rs": "M", "changelog.d/README.md": "M"})), 1)

    def test_other_files_need_none(self):
        self.assertEqual(self.problems(changed={"docs/a.md": "M"}), [])

    def test_unreleased_is_closed_to_prs(self):
        self.assertEqual(len(self.problems(new_log=PENDING)), 1)
        self.assertEqual(self.problems(new_log=PENDING, old_log=PENDING), [])

    def test_an_entry_cannot_be_dropped(self):
        self.assertEqual(len(self.problems(old_files=ONE, changed={"changelog.d/1.md": "D"})), 1)

    def test_release_must_take_every_entry(self):
        released = changelog.release(PENDING, ONE, "0.1.1", "2026-02-02")
        self.assertEqual(self.problems(new_log=released, old_log=PENDING, old_files=ONE), [])
        self.assertEqual(len(self.problems(new_log=released, new_files=ONE, old_files=ONE)), 1)
        lost = released.replace("- one\n", "")
        self.assertEqual(len(self.problems(new_log=lost, old_files=ONE)), 1)


class Release(unittest.TestCase):
    def test_merges_pending_entries_and_fragments_in_order(self):
        files = {
            "changelog.d/10.md": "### Security\n- ten\n",
            "changelog.d/9.md": "### Removed (BREAKING)\n- gone\n\n### Security\n- nine\n",
            "changelog.d/x.md": "### None\n- hidden\n",
        }
        expected = f"""# Changelog

## [Unreleased]

## [0.1.1] - 2026-02-02

### Removed (BREAKING)
- gone

### Security
- pending
- nine
- ten

## [0.1.0] - 2026-01-01

### Fixed
- old

[Unreleased]: {URL}/v0.1.1...HEAD
[0.1.1]: {URL}/v0.1.0...v0.1.1
[0.1.0]: {URL}/v0.0.1...v0.1.0
"""
        self.assertEqual(changelog.release(PENDING, files, "0.1.1", "2026-02-02"), expected)

    def test_refuses_bad_input(self):
        for files, version in ((ONE, "0.1.0"), (ONE, "v0.1.1"), ({}, "0.1.1"), ({"changelog.d/1.md": "x"}, "0.1.1")):
            with self.subTest(version=version), self.assertRaises(changelog.Invalid):
                changelog.release(LOG, files, version, "2026-02-02")


class Tag(unittest.TestCase):
    def test_final_tag_needs_everything_collected(self):
        self.assertEqual(changelog.check_tag(LOG, {}, "v0.1.0"), [])
        self.assertEqual(len(changelog.check_tag(LOG, ONE, "v0.1.0")), 1)
        self.assertEqual(len(changelog.check_tag(LOG, {}, "v0.1.1")), 1)
        self.assertEqual(len(changelog.check_tag(PENDING, {}, "v0.1.0")), 1)

    def test_rc_tag_may_leave_entries(self):
        self.assertEqual(changelog.check_tag(LOG, ONE, "v0.1.1-rc.1"), [])


if __name__ == "__main__":
    unittest.main()
