import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/smoke-archive.py"
spec = importlib.util.spec_from_file_location("smoke_archive", SCRIPT)
smoke_archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke_archive)

BINSTALL = {
    "bin-dir": "{ name }-{ target }/{ bin }{ binary-ext }",
    "overrides": {"x86_64-pc-windows-msvc": {"bin-dir": "{ bin }{ binary-ext }"}},
}


def ptuf(version="1.2.3", deny=2):
    """A stand-in for the unpacked binary."""
    return lambda args: {"--version": (0, f"ptuf {version}\n"), "rm -rf /": (deny, "")}.get(args[-1], (0, ""))


class BinstallPath(unittest.TestCase):
    def test_follows_the_override_of_the_target(self):
        for target, path in {
            "aarch64-apple-darwin": "ptuf-aarch64-apple-darwin/ptuf",
            "x86_64-pc-windows-msvc": "ptuf.exe",
        }.items():
            self.assertEqual(smoke_archive.binstall_path(BINSTALL, target), path)


class Problems(unittest.TestCase):
    def test_a_working_binary_has_none(self):
        self.assertEqual(list(smoke_archive.problems(ptuf(), "1.2.3")), [])

    def test_a_wrong_version_or_decision_is_one(self):
        for run in (ptuf(version="1.2.30"), ptuf(deny=0), lambda args: (0, "ptuf 1.2.3") if args != ["check", "--tool", "Bash", "rm -rf /"] else (101, "")):
            self.assertEqual(len(list(smoke_archive.problems(run, "1.2.3"))), 1)


if __name__ == "__main__":
    unittest.main()
