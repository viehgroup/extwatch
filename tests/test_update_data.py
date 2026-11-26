import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import update_data as U  # noqa: E402

from extwatch import checks  # noqa: E402
from extwatch.discover import Extension  # noqa: E402

LIST = """# History of Extensions Removed from VS Marketplace

| Extension Identifier | Removal Date | Type |
|---|---|---|
| Evil.Stealer | 11/24/2026 | Malware |
| fake.python | 9/5/2026 |Impersonation|
| both.bad | 10/1/2026 | Spam / Malware |
| old.tool | 3/2/2026 | Owner request |
| twice.removed | 1/2/2026 | Untrustworthy |
| twice.removed | 6/7/2026 | Malware    |

- Malware - Designed to infiltrate your system.
"""


class Parsing(unittest.TestCase):
    def test_rows(self):
        got = U.parse(LIST)
        self.assertEqual(sorted(got), ["both.bad", "evil.stealer", "fake.python", "twice.removed"])  # owner request skipped
        self.assertEqual(got["evil.stealer"], {"date": "2026-11-24", "reasons": ["malware"]})
        self.assertEqual(got["both.bad"]["reasons"], ["malware", "spam"])
        self.assertEqual(got["twice.removed"], {"date": "2026-06-07", "reasons": ["malware", "untrustworthy"]})

    def test_unreadable_rows_stop_the_run(self):
        with self.assertRaises(U.SourceError):
            U.parse("| a.b | yesterday | Malware |")
        with self.assertRaises(U.SourceError):
            U.parse("| a.b | 1/1/2026 |")

    def test_safety_checks(self):
        big = {f"p.e{i}": {} for i in range(U.MIN_ENTRIES)}
        U.check(big, dict(big))
        with self.assertRaises(U.SourceError):
            U.check({}, {"a.b": {}})                                     # too few
        with self.assertRaises(U.SourceError):
            U.check(big, dict(list(big.items())[: int(U.MIN_ENTRIES * 0.9)]))  # shrank 10%


class RemovedRule(unittest.TestCase):
    def ext(self, ext_id):
        pub = ext_id.split(".")[0]
        return Extension(id=ext_id, version="1.0.0", publisher=pub, editor="Cursor", location="/x")

    def test_severity_by_reason(self):
        data = U.parse(LIST)
        with mock.patch.object(checks, "removed", lambda: data):
            self.assertEqual([(f.rule, f.severity) for f in checks.check_removed(self.ext("evil.stealer"))],
                             [("EW028", "high")])
            self.assertEqual(checks.check_removed(self.ext("fake.python"))[0].severity, "medium")
            self.assertEqual(checks.check_removed(self.ext("ms-python.python")), [])

    def test_missing_data_is_harmless(self):
        with mock.patch.object(checks, "removed", lambda: {}):
            self.assertEqual(checks.check_removed(self.ext("evil.stealer")), [])


if __name__ == "__main__":
    unittest.main()
