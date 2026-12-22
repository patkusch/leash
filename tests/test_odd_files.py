"""Settings files saved in unusual ways must still be read, or must say why not, never crash."""

import tempfile
import unittest
from pathlib import Path

from leash.audit import audit_source
from leash.sources import scan

BOM = "\ufeff"
RULE = '{"permissions": {"allow": ["Bash(PGPASSWORD=Hunter2xyzQ psql:*)"]}}'


class OddFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.settings = self.tmp / "proj" / ".claude" / "settings.local.json"
        self.settings.parent.mkdir(parents=True)

    def kinds(self):
        src = scan([self.tmp], include_user=False).sources[0]
        return src, [f.kind for f in audit_source(src, use_git=False)]

    def test_a_file_with_a_byte_order_mark_is_read(self):
        # Notepad and some Windows editors start a UTF-8 file with a byte-order mark.
        self.settings.write_text(BOM + RULE, encoding="utf-8")
        src, kinds = self.kinds()
        self.assertIsNone(src.error)
        self.assertIn("secret", kinds)

    def test_a_file_that_is_not_utf8_is_reported_not_a_crash(self):
        self.settings.write_bytes(b'{"permissions": {"allow": ["Bash(echo \xff)"]}}')
        src, _ = self.kinds()
        self.assertIn("not UTF-8", src.error)

    def test_a_rule_list_written_as_one_string_is_still_graded(self):
        # Hand-edited files sometimes hold "allow": "Bash(rm -rf:*)" without the brackets of a list.
        self.settings.write_text('{"permissions": {"allow": "Bash(rm -rf:*)", "deny": "Bash(curl:*)"}}')
        src = scan([self.tmp], include_user=False).sources[0]
        found = audit_source(src, use_git=False)
        self.assertEqual([f.rule for f in found if f.kind == "rule" and f.level != "info"], ["Bash(rm -rf:*)"])
        self.assertTrue(any("1 deny rule" in f.title for f in found))


if __name__ == "__main__":
    unittest.main()
