# Changelog

## 0.5.1 (2026-12-22)

- The README said 194 tests; there are 206. A new test now fails when the count in the README is wrong.
- A `.leashignore` file that started with a byte-order mark lost its first line, so that folder was checked after all. The mark is now skipped.
- `--fix` crashed on a settings file with comments or trailing commas. It now fixes it. The rewritten file has no comments, and the backup keeps the original.
- `--gitignore` added a second copy of its line when the `.gitignore` started with a byte-order mark, even though git already obeyed the first one. It now sees the line is there.
- `--gitignore` rewrote a `.gitignore` that uses Windows line endings with Unix ones, so every line in it showed as changed. It now adds its line in the file's own style and leaves the rest untouched.
- `--usage` with a huge number of days, such as `--usage 99999999999`, crashed with a Python error. It now says the most it takes is 36500 days (100 years).
- `--json`, `--sarif` and `--markdown` could be given together, and leash quietly printed only one of them. Asking for two now stops with exit code 3.
- `--rule ''` graded an empty rule as "medium, unknown tool". It is now refused with exit code 3.
- An allow or deny list written as one string, without the square brackets, was read one letter at a time, so a rule such as `Bash(rm -rf:*)` was missed. A single string is now read as one rule.
- `--baseline` given a JSON file that is not a leash baseline (a list, or a plain value) crashed with a Python error. It now says the file is not a baseline, with exit code 3.
- A settings file with a byte that is not valid UTF-8 crashed leash with a Python error. It is now listed as a file leash could not read, and the rest of the check goes on.
- A settings file that starts with a byte-order mark (Notepad and some Windows editors add one) was skipped as unreadable, so a password in it went unreported. It is now read like any other file.
- A folder name with a typo was skipped without a word, so the run looked clean and passed. It now stops with exit code 3.
- A mistyped option exited with 2, which in leash means "critical finding". A CI step could not tell the two apart. It now exits with 3, "could not run".
- `--usage 0` was skipped without a word, and a negative number counted nothing. Both are now refused.
- `--usage` with no session logs (a wrong `--logs` folder, or Claude Code not used on this computer) marked every rule "not used" and advised removing it. It now stops and says no logs were found.
- `--write-baseline` into a folder that does not exist crashed with a Python error. It now says the baseline could not be saved, with exit code 3.

## 0.5.0 (2026-12-10)

- **`--gitignore` covers chat transcripts.** It now also adds `.specstory/` to the project's `.gitignore`, so one command fixes both warnings.
- **Hidden only on your computer.** A permission file or chat transcript folder that git ignores only because of your own settings (a global ignore file, or `.git/info/exclude`) used to count as safe. It is not safe for a teammate or a second computer, so leash now says so: medium when the project has a remote, low when it does not.

## 0.4.2 (2026-11-11)

- **Fix: the demo project showed no secrets.** 0.4.1 taught leash to ignore placeholder values that start with "example", and the demo's two planted passwords did. They now use values that do not look like placeholders, and a new test runs the same demo check locally that CI runs, so this cannot pass `make test` and fail on GitHub again. Use 0.4.2 rather than 0.4.1.

## 0.4.1 (2026-11-11)

- **Tested on real commands.** `bench/real_commands.py` runs the secret finder over the shell commands in your own Claude Code sessions. On the author's 12,999 different commands it flagged 32 (0.25%), nearly all test files with fake passwords on purpose. It showed two placeholder values to ignore (`dummy-...`, `fake_...`) and one missed shape, Stripe webhook secrets (`whsec_...`), now caught. The benchmark is now 34 of 34 caught, 0 of 34 false alarms.
- **`--fail-on medium`**, for runs that should fail on anything worth a look.
- **`--min-level`** hides findings below a level in every output format; the exit code still counts all of them.
- **JSON output** now says which tool and version wrote it, and a format number.
- **`.leashignore` patterns** such as `**/fixtures` and `*.example`, matched as in `.gitignore`.
- **Oversized settings files** (over 20 MB) are skipped and reported as not checked, instead of read whole.
- **`--help`** ends with seven example commands and what each exit code means.
- **CONTRIBUTING.md** explains how to add a secret shape and prove it with the benchmark.

## 0.4.0 (2026-11-11)

Compared against gitleaks, TruffleHog, detect-secrets, mcp-scan and the OWASP MCP Security Cheat Sheet; these are the gaps that comparison showed.

- **More agents.** Claude Desktop, Windsurf, Cline and Roo Code MCP files, and VS Code's user `mcp.json`. Cline's `autoApprove` and Roo Code's `alwaysAllow` lists are graded per tool.
- **How MCP servers are started.** Unpinned `npx`/`uvx`/`pipx`/`dlx` packages, plain-http remotes, `--privileged` or root/home/socket mounts in Docker, host networking, unpinned images, pipe-to-shell starts and the old SSE transport.
- **SpecStory chat transcripts.** Secrets in `.specstory/` chats, whether git ignores the folder, committed transcripts, deleted ones in history, and staged ones in the pre-commit hook.
- **Baseline.** `--write-baseline` and `--baseline`, like detect-secrets: only new findings fail. No secret is written to the file. The Action takes a `baseline` input.
- **Missing deny rules.** A `.env` file with no deny rule covering it is medium; key folders missing from your own deny list are noted; `--suggest` prints the rules to paste.
- **Markdown report.** `--markdown`, now used for the Action's run summary.
- **Benchmark.** 33 planted leaks and 32 lookalikes; 33 caught, 0 false alarms. The first run caught 29 and showed four tool flags to add: `redis-cli -a`, `sqlcmd -P`, `docker`/`podman`/`helm login -p`, `openssl -passin pass:`.
- **JSON with comments** (and trailing commas) is read instead of reported as unreadable.
- leash's own CI pins its actions to exact commits and Dependabot proposes updates.

## 0.3.0 (2026-11-10)

- **Settings that act on their own.** Hooks, command helpers such as `apiKeyHelper` and `statusLine`, `enableAllProjectMcpServers`, and `additionalDirectories` are now checked. A hook that downloads and runs a script is high. A shared project file that approves its own MCP servers is high. Secrets in any of these commands are critical.
- **Which rules you actually use.** `--usage` reads your Claude Code session logs on this machine and adds "used 12 times" or "not used in the last 30 days" to every rule. An unused risky rule is marked as free to remove. A wide risky rule that was used for only a few exact commands gets those commands as the suggested replacement.
- **SARIF for GitHub code scanning.** `--sarif`, and a `sarif-file` input on the Action, so findings show in a repo's Security tab, each pointed at the line of the rule.
- **`--fix`** removes rules that have a password or key in them, from Claude Code and Gemini CLI settings. The old file is copied first to `~/.leash/backups`, readable only by you and never inside the project. Secrets in MCP server settings and hooks are left for you to move, because removing them would break the server or hook.
- Rules in the newer form `Bash(npm run test *)` are now read as "starts with", like `Bash(npm run test:*)`.
- `Bash(git:*)`, `Bash(npm:*)` and similar bare program names are now high, because they cover `git push`, `npm publish` and the like.
- `defaultMode: bypassPermissions` in a project or local file is now medium, not critical: current Claude Code ignores it there (older versions did not). `auto` mode is listed as low.

## 0.2.0 (2026-11-10)

- **Old versions in git.** leash now reads every saved version of every agent file in git history, including deleted ones, and reports secrets that are gone from the file but still in the history. With a remote, that is critical.
- **Pre-commit hook.** `leash --install-hook` refuses a commit that would add your "don't ask again" file, or a secret in an agent or MCP file. It checks the staged version, not the file on disk. Also works with the pre-commit tool.
- **GitHub Action.** `uses: patkusch/leash@v0.2.0`, with the report on the run's summary page.
- **More agents.** Gemini CLI settings (allowed tools, approval mode, MCP `trust`), and MCP files for Cursor and VS Code.
- **Advice that fits the rule.** The "what to do" line now names the right fix for each kind of rule, such as a deny rule for a sensitive read, or a single site for web fetches. Low findings say "Nothing to do."
- **`--fail-on`** to choose which findings fail the run, and **`.leashignore`** to skip test fixtures.
- Your home folder's own settings are no longer read twice when you scan from home.

## 0.1.0 (2026-11-10)

- First version: Claude Code and Codex permission files, rule grades, secrets in rules, git status of the "don't ask again" file.
