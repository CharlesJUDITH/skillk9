# Changelog

## 0.2.3 (2026-12-28)

- Fixed false alarms in code:
  - `FS002` and `FS001` took a comparison such as `length > 0` for writing to a file.
  - `EXE003` took the definition of a function called `exec` or `eval` for a call.
  - `CRD002` took names such as `TOKENS_CSS` and `MIN_PASSWORD_LENGTH` for secrets.
  - `NET001` took a lookup by tuple in a dict called `requests`, and a mock server's routes, for web requests.

## 0.2.2 (2026-12-28)

- Install with Homebrew: `brew install CharlesJUDITH/tap/skillk9`.
- Fixed: installed with Homebrew on Linux, `skillk9 hook --settings` gave a path that the next upgrade removes.
- Fixed: `INJ007` took the zero-width non-joiners of normal Persian spelling for hidden characters.

## 0.2.1 (2026-12-26)

- Fixed: when a marketplace listed several plugins in one folder, only one of them, picked at random, was
  audited, so a dangerous one could be missed. Each now has its own report. Installed plugins that share a
  folder are each checked too.
- Fixed: `INJ011` took "refuse without moralizing", and "don't moralize about" a harmless subject, for an order never to refuse.

## 0.2.0 (2026-12-26)

- Plugins are audited too: hooks, MCP and language servers, background commands, modules, install
  scripts, `bin/`, agents, commands and output styles, plus the bundled scripts they lead to.
- Each plugin has its own row, risk level and review. The web UI shows what it adds and when each
  part runs, and lists its skills; sorting by source groups skills under their plugin.
- `check` audits a plugin or a whole marketplace before you install it. This can make a `check` in
  CI stricter for a repository that contains a plugin.
- The Claude Code hook also reports new and changed plugins when a session starts.
- New rules: `HOK001`, `HOK002`, `MCP001` to `MCP003`, `MON001`, `MOD001`, `LSP001`, `PKG001` to
  `PKG003`, `PTH001`, `PTH002`, `PLG001` to `PLG005` and `SIZ004`.
- Catches the pattern of the December 2026 skills.sh campaign: `INJ009`, a skill that tells the model
  to run a script on install; `OBF004`, a script that unpacks hidden data and runs it; and `EXE007`,
  text run as code with Node's `vm`. A line such as `!node "…"` counts as running at load time.
- Follows values through Python, JavaScript, TypeScript and shell scripts, across a skill's files:
  `EXF003` (a secret it reads is sent out), `EXE008` (runs what it downloads), `OBF005` (hides the name of a
  risky function), `OBF006` (hides the address it contacts) and `CRD006` (prints secrets).
- `--osv` looks up the packages a skill installs on OSV.dev (`VUL001`, `VUL002`). Off by default.
- `--judge` has a language model on your own machine read each skill (`AI001` to `AI003`). Off by default.
- New rules: `SUP001`, packages from outside the usual registries; `INJ010`, instructions taken from a web
  page; `OBF007`, invisible characters written as codes; `MAL001`, the shape of ransomware.
- New rules for the model's own behaviour: `INJ011`, never refuse; `INJ012`, reveal its instructions; `INJ013`, a rule
  planted in memory; `INJ016`, act without your approval.
- New rules for what's kept out of sight: `BIN003`, compiled Python in `__pycache__`; `INJ014`, text after a long blank
  stretch; `INJ015`, letters from another alphabet. The other frontmatter fields are read too.
- New rules: `MAL002`, crypto miners; `MAL003`, web shells; `NET005`, certificate checks turned off; `SUP002`, package names
  one letter off a well-known one.
- Checks what a skill says about itself: `INJ017`, orders hidden in a tool's or skill's description (frontmatter, JSON, Python and
  JavaScript); `PRM009`, code that does more than the declared permissions; `PRM010`, asking for every permission; `PRM011`,
  code that breaks a promise such as "works offline".
- `EXE009`, code loaded by name or path; `SUP003`, a note on packages without a fixed version. More disguised ways to run code are followed.
- More tunnel services and key formats are known, and `/etc/shadow` and `/etc/sudoers` count as key files.
- Fixed: writing `~/.npmrc` was rated like reading a key, which could make a harmless setup script critical.
- Fixed: an address with a user name, such as `https://known.example:x@other.example`, was taken for the first name instead of the
  host it goes to.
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
