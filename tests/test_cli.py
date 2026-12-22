import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from helpers import make_repo, write_json
from leash.cli import main


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_rule_mode(self):
        code, out, _ = run("--rule", "Bash(git push:*)", "--rule", "Bash(ls:*)")
        self.assertEqual(code, 1)
        self.assertIn("HIGH", out)
        self.assertIn("LOW", out)

    def test_rule_mode_with_secret_exits_2_and_masks(self):
        code, out, _ = run("--rule", "Bash(PGPASSWORD=hunter2secret psql:*)")
        self.assertEqual(code, 2)
        self.assertIn("SECRET", out)
        self.assertNotIn("hunter2secret", out)

    def test_clean_folder(self):
        code, out, _ = run(str(self.root), "--no-user", "--no-git")
        self.assertEqual(code, 0)
        self.assertIn("No standing permissions", out)

    def test_text_report_and_exit_code(self):
        write_json(self.root / "p" / ".claude" / "settings.local.json",
                   {"permissions": {"allow": ["Bash(git push:*)", "Bash(ls:*)"]}})
        code, out, _ = run(str(self.root), "--no-user", "--no-git")
        self.assertEqual(code, 1)
        self.assertIn("HIGH", out)
        self.assertNotIn("Bash(ls:*)", out)              # low hidden by default
        code, out, _ = run(str(self.root), "--no-user", "--no-git", "--all")
        self.assertIn("Bash(ls:*)", out)

    def test_json_report(self):
        write_json(self.root / "p" / ".claude" / "settings.local.json", {"permissions": {"allow": ["Bash"]}})
        code, out, _ = run(str(self.root), "--no-user", "--no-git", "--json")
        self.assertEqual(code, 2)
        data = json.loads(out)
        self.assertEqual((data["tool"], data["format"]), ("leash", 1))
        from leash import __version__
        self.assertEqual(data["version"], __version__)
        self.assertEqual(data["summary"]["critical"], 1)
        self.assertEqual(data["findings"][0]["rule"], "Bash")

    def test_gitignore_flag_adds_the_line_and_rechecks(self):
        repo = make_repo(self.root / "r")
        write_json(repo / ".claude" / "settings.local.json", {"permissions": {"allow": ["Bash(ls:*)"]}})
        code, out, err = run(str(self.root), "--no-user", "--no-gh", "--gitignore", "--all")
        self.assertIn("added .claude/settings.local.json", err)
        self.assertEqual((repo / ".gitignore").read_text(), ".claude/settings.local.json\n")
        self.assertIn("is ignored by git", out)
        self.assertEqual(code, 0)
        # second run changes nothing
        _, _, err = run(str(self.root), "--no-user", "--no-gh", "--gitignore")
        self.assertEqual(err, "")

    def test_gitignore_flag_also_hides_chat_transcripts(self):
        repo = make_repo(self.root / "r")
        chats = repo / ".specstory" / "history"
        chats.mkdir(parents=True)
        (chats / "2026-12-01_chat.md").write_text("# a chat\n\nnothing secret here\n")
        _, _, err = run(str(self.root), "--no-user", "--no-gh", "--gitignore")
        self.assertIn("added .specstory/", err)
        self.assertEqual((repo / ".gitignore").read_text(), ".specstory/\n")
        _, _, err = run(str(self.root), "--no-user", "--no-gh", "--gitignore")
        self.assertEqual(err, "")


if __name__ == "__main__":
    unittest.main()


class HelpTests(unittest.TestCase):
    def test_help_shows_examples_and_exit_codes(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as done:
            main(["--help"])
        self.assertEqual(done.exception.code, 0)
        text = out.getvalue()
        self.assertIn("leash --suggest", text)
        self.assertIn("leash --install-hook", text)
        self.assertIn("exit codes:", text)


class DemoProjectTests(unittest.TestCase):
    """The same check CI runs on docs/example, so a change that hides the planted passwords fails here too."""

    def test_demo_shows_both_planted_passwords(self):
        demo = Path(__file__).resolve().parent.parent / "docs" / "example"
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main([str(demo), "--no-user", "--no-gh", "--no-git", "--json"])
        data = json.loads(out.getvalue())
        secrets = [f for f in data["findings"] if f["kind"] == "secret"]
        self.assertEqual(len(secrets), 2, data["summary"])
        self.assertEqual(code, 2)
        self.assertNotIn("Pl4nted-demo-pw", out.getvalue())


class ClearErrors(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_folder_that_does_not_exist_stops_the_run_instead_of_looking_clean(self):
        missing = self.root / "typo"
        code, out, err = run(str(missing), "--no-user", "--no-git")
        self.assertEqual(code, 3)
        self.assertIn(f"leash: {missing} is not a folder", err)
        self.assertEqual(out, "")

    def test_a_wrong_option_exits_3_could_not_run_not_2_which_means_critical(self):
        with self.assertRaises(SystemExit) as stop, contextlib.redirect_stderr(io.StringIO()) as err:
            main(["--fail-on", "sometimes"])
        self.assertEqual(stop.exception.code, 3)
        self.assertIn("invalid choice", err.getvalue())

    def test_usage_needs_one_day_or_more(self):
        for days in ("0", "-5"):
            code, out, err = run(str(self.root), "--no-user", "--no-git", "--usage", days)
            self.assertEqual(code, 3, days)
            self.assertIn("leash: --usage takes a number of days, 1 or more", err)

    def test_usage_with_an_absurd_number_of_days_is_refused_not_a_crash(self):
        code, _, err = run(str(self.root), "--no-user", "--no-git", "--usage", "99999999999")
        self.assertEqual(code, 3)
        self.assertIn("36500", err)

    def test_an_empty_rule_is_refused_not_graded(self):
        for rule in ("", "   "):
            code, out, err = run("--rule", rule)
            self.assertEqual(code, 3, repr(rule))
            self.assertEqual(out, "")
            self.assertIn("empty", err)

    def test_two_output_formats_at_once_are_refused(self):
        for pair in (("--json", "--sarif"), ("--json", "--markdown"), ("--sarif", "--markdown")):
            with self.assertRaises(SystemExit) as stop, contextlib.redirect_stderr(io.StringIO()) as err:
                main([str(self.root), "--no-user", "--no-git", *pair])
            self.assertEqual(stop.exception.code, 3, pair)
            self.assertIn("not allowed with", err.getvalue())

    def test_usage_with_no_session_logs_stops_instead_of_calling_every_rule_unused(self):
        proj = self.root / "proj"
        write_json(proj / ".claude" / "settings.json", {"permissions": {"allow": ["Bash(git push:*)"]}})
        code, out, err = run(str(proj), "--no-user", "--no-git", "--usage", "--logs", str(self.root / "no-logs"))
        self.assertEqual(code, 3)
        self.assertIn("leash: found no Claude Code session logs in", err)
        self.assertNotIn("not used", out)

    def test_a_baseline_that_cannot_be_saved_is_a_plain_message(self):
        target = self.root / "no-such-folder" / "base.json"
        code, out, err = run(str(self.root), "--no-user", "--no-git", "--write-baseline", str(target))
        self.assertEqual(code, 3)
        self.assertIn(f"leash: could not save the baseline {target}", err)
