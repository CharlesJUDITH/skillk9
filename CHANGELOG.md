# Changelog

## Unreleased

- Plugins are audited too: hooks, MCP and language servers, background commands, modules, install
  scripts, `bin/`, agents, commands and output styles, plus the bundled scripts they lead to.
- Each plugin has its own row, risk level and review. The web UI shows what it adds and when each
  part runs, and lists its skills; sorting by source groups skills under their plugin.
- `check` audits a plugin or a whole marketplace before you install it. This can make a `check` in
  CI stricter for a repository that contains a plugin.
- The Claude Code hook also reports new and changed plugins when a session starts.
- New rules: `HOK001`, `HOK002`, `MCP001` to `MCP003`, `MON001`, `MOD001`, `LSP001`, `PKG001` to
  `PKG003`, `PTH001`, `PTH002`, `PLG001` to `PLG005` and `SIZ004`.
- Fixed: commands more than 5,000 characters into a line weren't checked.
- Skill folders named in a plugin's manifest are found, not only `skills/`.
- Scans run in parallel.

## 0.1.0 (2026-12-24)

- First release, as a single Go binary for macOS, Linux and Windows.
- Audit engine with format, permission, script, prompt-injection and file checks.
- Finds personal, synced (claude.ai), project, nested, enterprise and plugin skills.
- Audits folders, `.zip` / `.skill` files and git URLs before installing.
- k9s-style terminal UI (Bubble Tea) and a local web UI built into the binary.
- `scan` / `check` commands with JSON and SARIF output and a `--fail-on` exit code gate.
- Finds commands in indented, quoted, `~~~` and unclosed code blocks, in inline code, and split
  over several lines; prompt injection that wraps over lines or follows a stray quote mark, or
  sits in the description; `eval "$(curl …)"`; `rm -rf ~/`; and secrets posted to an unrelated host.
- Fewer false alarms: negated advice, quoted examples, comments and files that are only
  mentioned are rated low, and `EXF001` needs both halves in the same script or code block.
- A repeated finding shows its worst match and marks every matching line.
- Redesigned web UI: a map of every skill, a score breakdown by rule, a view of which files cause
  which findings, flagged lines explained in the file view, and search by rule or file.
- The web UI no longer loads fonts from Google; it makes no requests to other hosts.
- Reviews: mark a skill as reviewed in either UI or with `skillk9 review`; it comes back when any
  file changes. `--new-only` makes `--fail-on` ignore what was reviewed.
- The web UI shows the skillk9 logo in the header and the browser tab.
- Scores: each level has its own range, so a higher level always means a higher score.
- New rule `EXE006`: a file that is downloaded and later run, across lines and code blocks.
- Checked against 1,954 public skills from 13 collections. Package installs with `sudo`, printed
  hints, deny lists, downloads piped into a formatter, and naming mistakes are now rated lower.
- "Changed since review" shows the lines that differ, in the web UI and with `c` in the terminal UI.
- `skillk9 hook`: Claude Code hooks that check new and changed skills before they are used.
- Releases carry signed build provenance, and CI scans dependencies for known vulnerabilities.
- `skillk9 version` is right for copies installed with `go install`.
