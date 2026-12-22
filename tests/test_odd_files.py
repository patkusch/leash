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


if __name__ == "__main__":
    unittest.main()
