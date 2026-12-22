import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class ReadmeTests(unittest.TestCase):
    def test_the_test_count_in_the_readme_is_the_real_one(self):
        said = re.search(r"^(\d+) tests, no network", (ROOT / "README.md").read_text(encoding="utf-8"), re.M)
        self.assertIsNotNone(said, "README's Tests section no longer says how many tests there are")
        real = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT / "tests")).countTestCases()
        self.assertEqual(int(said.group(1)), real, "update the count in README.md's Tests section")


if __name__ == "__main__":
    unittest.main()
