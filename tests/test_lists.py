"""Format output, protected domains and last-seen tracking.

Run: python -m unittest discover -s tests
"""
import contextlib
import gzip
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import collect  # noqa: E402
import generate_formats  # noqa: E402
import normalize  # noqa: E402
import validate  # noqa: E402


class ListsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        out = contextlib.redirect_stdout(io.StringIO())
        out.__enter__()
        self.addCleanup(out.__exit__, None, None, None)

    def test_formats(self):
        main_list = self.dir / "list.txt"
        main_list.write_text("a.com\nb.org\nx.a.com\nnota.com\n", encoding="utf-8")
        with mock.patch.object(generate_formats, "MAIN_LIST", main_list), mock.patch.object(
            sys, "argv", ["x", "--out", str(self.dir)]
        ):
            generate_formats.main()

        def rules(name):
            return (self.dir / name).read_text(encoding="utf-8").splitlines()[1:]

        self.assertEqual(rules("dnsmasq.txt"), ["address=/a.com/", "address=/b.org/", "address=/nota.com/"])
        self.assertEqual(rules("adguard.txt"), ["||a.com^", "||b.org^", "||nota.com^"])
        self.assertEqual(rules("unbound.txt")[0], 'local-zone: "a.com" refuse')
        self.assertEqual(len(rules("hosts.txt")), 4)  # exact match only: keeps x.a.com

    def test_protected_domains_are_enforced_everywhere(self):
        for loader in (normalize.load_shared_hosts, validate.load_shared_hosts):
            self.assertLessEqual({"google.com", "github.com"}, loader())

    def test_dot_variants_cannot_bypass_the_guards(self):
        self.assertEqual(normalize.clean("google.com."), "google.com")
        self.assertIsNone(normalize.clean("google.com.."))
        self.assertEqual(normalize.HOSTNAME_RE.pattern, validate.HOSTNAME_RE.pattern)
        self.assertIsNone(validate.HOSTNAME_RE.match("google.com."))
        domains = {".google.com", "google.com", "sites.google.com", ".evil.com"}
        self.assertEqual(collect.matching(domains, {"google.com"}), {".google.com", "google.com"})

    def test_pr_mode_compares_additions_with_the_base_list(self):
        with mock.patch.object(validate, "pr_added_lines", return_value=["new.com", "old.com"]), mock.patch.object(
            validate, "base_list", return_value={"old.com"}, create=True
        ):
            self.assertEqual(validate.check_pr(), ["duplicate of an existing entry: 'old.com'"])

    def test_last_seen_keeps_old_dates(self):
        path = self.dir / "state" / "last_seen.tsv.gz"
        with mock.patch.object(collect, "LAST_SEEN", path):
            collect.update_last_seen({"a.com", "b.com"}, "2026-01-01")
            collect.update_last_seen({"b.com"}, "2026-01-08")
        self.assertEqual(gzip.open(path, "rt").read(), "a.com\t2026-01-01\nb.com\t2026-01-08\n")


if __name__ == "__main__":
    unittest.main()
