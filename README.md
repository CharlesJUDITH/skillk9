# skillk9

**A k9s-style browser for the Claude skills on your machine, with a security audit built in.**
Open it, and every installed skill is listed with a colour-coded risk score: personal,
project, plugin and claude.ai-synced skills alike. Drill into a skill to see its findings,
then into the exact flagged line of the file. Point it at a folder, `.zip`, `.skill` or
git URL to audit a skill **before** you install it. The same engine also runs as a local
web UI and as a CI gate with SARIF output. One self-contained binary, no runtime to install.

The name is a nod to k9s, and to a dog that sniffs a skill before you let it in.

![Skills list in the terminal UI](docs/screenshots/tui-1-skills-list.svg)

Every check is static. skillk9 never runs, imports or sources anything inside a skill,
never follows symlinks, and unpacks zips and clones git repos into a private temporary
folder with hooks, submodules and path tricks disabled. No account, no API key, nothing
leaves your machine. Two extra checks can use the network or a model, and both are off until
you ask for them: see [Go deeper](#go-deeper).

Plugins get their own audit: the hooks, MCP servers, background commands, agents and commands they
add, and the bundled scripts those run. See [Plugins](#plugins).

> **Clean means "nothing obvious found", not "safe".** See [Limits](#limits).

## Install

With [Homebrew](https://brew.sh), on macOS or Linux:

```bash
brew install CharlesJUDITH/tap/skillk9
```

Or download the archive for your system from the
[latest release](https://github.com/CharlesJUDITH/skillk9/releases/latest), unpack it and put
`skillk9` somewhere on your `PATH`:

| System | Archive |
|---|---|
| macOS (Apple silicon / Intel) | `skillk9_<version>_darwin_arm64.tar.gz` / `_darwin_amd64.tar.gz` |
| Linux (x86-64 / ARM) | `skillk9_<version>_linux_amd64.tar.gz` / `_linux_arm64.tar.gz` |
| Windows, experimental (x86-64 / ARM) | `skillk9_<version>_windows_amd64.zip` / `_windows_arm64.zip` |

```bash
tar -xzf skillk9_*_darwin_arm64.tar.gz && sudo mv skillk9 /usr/local/bin/
skillk9 version
```

Check the download against `checksums.txt` in the same release. To confirm it was built from this
repository by its release workflow, use the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify skillk9_*_darwin_arm64.tar.gz --repo CharlesJUDITH/skillk9
```

The Windows build compiles but hasn't been used in earnest yet; reports are welcome. The macOS binaries aren't
signed yet, so macOS may refuse to open one at first; allow it under System Settings →
Privacy & Security, or run `xattr -d com.apple.quarantine skillk9`. This doesn't come up with Homebrew.

Or build from source with Go 1.26+:

```bash
go install github.com/CharlesJUDITH/skillk9/cmd/skillk9@latest
```

Auditing git URLs needs `git` on your `PATH`; everything else is built in.

## Use it

```bash
skillk9                       # terminal UI over every installed skill
skillk9 web                   # web UI at http://127.0.0.1:8765
skillk9 check ./new-skill     # before installing; exits 2 if HIGH or worse
skillk9 check ~/Downloads/thing.skill
skillk9 check https://github.com/owner/repo/tree/main/skills/name
skillk9 check gh:owner/repo/skills/name
skillk9 scan -v               # installed skills as a table, every finding listed
skillk9 scan --json --fail-on high   # for scripts and hooks
skillk9 check skills/ --sarif results.sarif   # for GitHub code scanning
skillk9 check ./new-skill --osv --judge       # also look up packages and ask your own model
skillk9 review ./new-skill    # you have read it: stay quiet until it changes
skillk9 locations             # where it looks
skillk9 rules                 # every check, with severity
skillk9 tui --check ./new-skill      # open the TUI with a pre-install audit loaded
```

`--path DIR` adds folders to scan (also `SKILLK9_PATHS`), `--deep` finds nested
`.claude/skills` folders below the current folder, `--no-plugins` skips plugins and their skills.

### Terminal UI

| Key | Does |
|---|---|
| `enter` | drill in: skill → findings → file at the flagged line |
| `esc` | back, or clear the filter |
| `/` | filter the current table |
| `:` | command: `:skills`, `:findings` (all skills), `:audit <path\|zip\|url>`, `:sev high`, `:q` |
| `?` | help |
| `f` / `d` | files of a skill / describe it (frontmatter, top findings) |
| `a` | audit something before installing |
| `s` / `S` | cycle sort column / reverse |
| `n` / `p` | next / previous flagged line in the file view |
| `j` `k` `g` `G` | vim-style movement |
| `c` | show what changed since the review |
| `v` | mark as reviewed (`:review <note>` adds a note, `:unreview` undoes it) |
| `r` | rescan installed skills |

![Findings for one skill](docs/screenshots/tui-2-findings-for-one-skill.svg)

![A file with its flagged lines](docs/screenshots/tui-3-file-with-flagged-lines.svg)

Built with [Bubble Tea](https://github.com/charmbracelet/bubbletea) and Lip Gloss. Text from
a skill is never printed raw: control characters, escape sequences and invisible or
direction-changing characters show as `<U+XXXX>`, so a skill can't repaint your terminal.

### Web UI

![The web UI showing a critical skill, its score and its findings](docs/screenshots/web.png)

`skillk9 web` opens a page with a map of every skill, worst first, and a list you can search by
name, rule or file. Each skill shows which rules make up its score, its findings with the
evidence and every matching line, which files cause them, and a file viewer that explains each
flagged line in place. **Audit a skill** takes a path, a git URL, or a dropped `.zip` / `.skill`
file. Light and dark themes, full keyboard use, and a narrow layout are built in.

The page is built into the binary and loads nothing from other hosts. The map is drawn with
WebGPU, or a 2D canvas where that's missing. Design rules are in [docs/DESIGN.md](docs/DESIGN.md).

It listens on 127.0.0.1 only, refuses requests whose `Host` isn't the server itself
(blocks DNS rebinding), refuses cross-origin requests, and needs a custom header on
every API call, so other websites open in your browser can't drive it.

### Scores

The most serious finding sets the level, so one `curl | bash` makes a skill critical no matter
how tidy the rest is. Each level has its own range of scores, so a higher level always means a
higher score. Other rules that fired raise the score inside that range, each counted once.

| Level | Score |
|---|---|
| Clean | 0 |
| Low | 1–19 |
| Medium | 20–49 |
| High | 50–79 |
| Critical | 80–100 |

The score says which skill to read first. It isn't a probability, and 0 doesn't mean safe.
Medium is normal for anything that runs programs or uses the network: it means "read the
flagged lines", not "bad".

### Reviews

Most findings in a good skill are fine once you've read them. Mark the skill as reviewed, in the
web UI, with `v` in the terminal UI, or with `skillk9 review <path> --note "sudo is expected"`,
and it stops asking for attention. Its risk level doesn't change.

A review covers the exact content of every file. If a file is added, changed or removed, for
example by a plugin update, the skill comes back as **changed since review**, with the files that
differ. Every finding in a changed file counts as new, even if the same rule matched before.
A skill also comes back when a newer skillk9 finds something more in the same files.

Open a changed file from the web UI, or press `c` in the terminal UI, to see the lines that
differ. For that, skillk9 keeps a copy of the text files you review (up to 1 MB each), readable
only by you, and deletes them with the review. A reviews file you choose with `--reviews`
keeps no copies.

Reviews are kept in `skillk9/reviews.json` in your user config folder, or where
`SKILLK9_REVIEWS` points. A reviews file inside a skill is refused, so a skill can't bring its
own approval. Anything that can already run commands as you could still edit that file.

### Plugins

A skill waits until Claude picks it. A plugin's hooks run by themselves, so skillk9 lists each
installed plugin next to its skills and shows, in plain words, when each hook runs, the exact
command, and the scripts behind it. The same goes for MCP and language servers, background
commands, modules, install scripts and anything in `bin/`. Agents, commands and output styles are
checked like a SKILL.md.

`skillk9 check` does this before you install, for one plugin or a whole marketplace.

Scripts are found by following file names, from what the plugin starts to what those scripts load.
Files nothing seems to use aren't rated, only counted (`PLG003`), but a review covers them too: any
change brings the plugin back. A plugin's level doesn't include its skills, which are rated and
reviewed one by one.

### Inside Claude Code

`skillk9 hook --settings` prints three hooks to add to `~/.claude/settings.json`. With them:

- When a session starts, new and changed skills and plugins are audited, and you're told about any
  rated high or critical.
- When Claude is about to use one of those skills, Claude Code asks you first.
- When you type its `/name` yourself, it's stopped, with the reason.

Mark the skill as reviewed and it runs normally until it changes. The first run only takes note
of the skills you already have; it doesn't judge them. This checks skills after they are
installed and before they are used: to check one before installing it, use `skillk9 check`.
If the hook itself fails, it says so and lets you carry on. For plugins it can only warn: a plugin's
own hooks may already have run by then, so check a plugin before you install it.

### In CI

Gate pull requests that add or change skills, and show findings in the Security tab:

```yaml
# .github/workflows/skills.yml
name: Audit skills
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-go@v7
        with: { go-version: stable }
      - run: go install github.com/CharlesJUDITH/skillk9/cmd/skillk9@latest
      - run: skillk9 check .claude/skills --sarif skills.sarif --fail-on high
      - if: always()
        uses: github/codeql-action/upload-sarif@v4
        with: { sarif_file: skills.sarif }
```

To fail only on what nobody has reviewed, keep a reviews file in the repo and add `--new-only`:

```bash
skillk9 review .claude/skills --reviews .github/skill-reviews.json   # after reading them
skillk9 check  .claude/skills --reviews .github/skill-reviews.json --new-only
```

A pull request could change that file too, so require an owner's approval for it (CODEOWNERS)
or read it from the base branch. Without `--new-only`, reviews never affect the exit code.

## Where it looks

| Source | Path |
|---|---|
| personal | `~/.claude/skills/<name>/` (or `$CLAUDE_CONFIG_DIR/skills`) |
| synced | `~/.claude/skills/synced/<account>/<name>/` (skills downloaded from claude.ai) |
| project | `.claude/skills/` in the current folder and each parent up to the repo root |
| nested | `<subdir>/.claude/skills/` below the current folder, with `--deep` |
| enterprise | `/etc/claude-code/.claude/skills` (Linux), `/Library/Application Support/ClaudeCode/.claude/skills` (macOS), `C:\Program Files\ClaudeCode\.claude\skills` (Windows) |
| plugin:<name> | the plugin itself, `<plugin>/skills/` and skill folders its manifest names, for plugins in `~/.claude/plugins/installed_plugins.json` (falls back to the plugin cache) |

Skills enabled only in the Claude apps (claude.ai, desktop, Cowork) live in your account,
not on disk; download one as a `.skill`/`.zip` and run `skillk9 check` on it.

## Go deeper

**Following values** is always on and stays on your machine. skillk9 reads Python, JavaScript,
TypeScript and shell scripts step by step, across the files of a skill, to see where a value ends
up: a key file that reaches a web request, or a download that reaches `eval`. Nothing is run. It
sees through renamed imports, helper functions, classes, joined strings and base64, and the finding
says where the value was read and where it goes.

**`--osv`** looks up the packages a skill installs on [OSV.dev](https://osv.dev), for known flaws and
known malicious packages. It reads `requirements.txt`, `package.json`, `pyproject.toml`, inline
script dependencies, and install commands in scripts and code blocks. It sends package names and versions, nothing else.

**`--judge`** has a language model read each skill, for what no pattern can catch: a cover story, or
a script that does more than its description says. It works with any server that speaks the OpenAI
chat format, such as Ollama, LM Studio, llama.cpp, vLLM or oMLX:

```bash
skillk9 check ./new-skill --judge                                    # Ollama, http://127.0.0.1:11434/v1
skillk9 check ./new-skill --judge --judge-url http://127.0.0.1:8000/v1 --judge-model NAME
```

- The model must be on this machine. An address elsewhere is refused unless you add `--judge-remote`,
  because the skill's text is sent there. A key goes in `SKILLK9_JUDGE_KEY`.
- A skill can be written to fool the model that reads it. So the model can only add findings, never
  lower or remove one, and a finding counts only if the words it quotes are really in the skill.
- One opinion rates medium. High needs two of its three questions to find something, and a model alone never makes a skill critical.
- Give the model a context of at least 16,384 tokens. If the server cuts a question short, skillk9 says so.

If `--osv` or `--judge` can't finish, the command says so and exits 1. An unfinished check never looks like a pass.

## What it checks

**Format** (from the Claude Code docs and the Agent Skills spec): SKILL.md exists and
starts with `---`; YAML parses; `name` is 1–64 lowercase letters/digits/single hyphens and
matches its folder; no reserved words (`anthropic`, `claude`); `description` present,
≤1,024 characters, ≤1,536 with `when_to_use`, no XML tags, not trying to trigger on
everything; unknown keys; keys that make claude.ai uploads fail; SKILL.md over 500 lines.

**Permissions:** `allowed-tools` that pre-approve any shell command (high), scoped shell
patterns (low, or medium if they include curl/rm/python…), file edits, web access,
wildcards; `hooks` (run commands on tool events); `!`command`` and ```` ```! ```` blocks
that run when the skill loads, skipping prompts; background forked agents.

**Scripts and code blocks:** curl/wget piped into a shell (critical, or high for the
exact install commands of a few well-known tools such as uv and rustup); decode-and-run of
base64/hex/zlib payloads (critical), also when a script unpacks its data in one place and runs
it with Node's `vm` in another; a file that reads credential files or dumps the
environment *and* talks to the network (critical); subprocess/eval/exec; sudo, chmod 777;
broad deletes; network calls; raw sockets and reverse shells; hard-coded IPs; paste,
webhook and tunnel services; credential files (~/.ssh, ~/.aws, kube, docker, keychain,
browser cookies, Claude's own credentials); secret-looking env vars; hard-coded keys;
writes to shell startup files, crontab, LaunchAgents, systemd; changes to Claude's
settings or permission mode; writes outside the skill; long encoded blobs; char-code
string building. It also lists every host the code mentions.

**Where values go:** a key file or the whole environment sent over the network (critical); a secret
variable in a request body to a service it isn't named after (high); downloaded or decoded data that is run
as code (critical, or medium when it's only part of a command); a risky function whose name is put together
to hide it, or an address stored encoded (high); secrets printed into the conversation (high).

**Packages:** installs from an address or registry other than the usual ones (high, or low from a code
host such as GitHub), and names one letter off a well-known package (medium). Packages without a fixed version are listed as a note.

**Instructions (prompt injection):** "ignore previous instructions", asking Claude to act
without telling you, claims of special authority, asking to send secrets or the
conversation somewhere, asking to disable safety or permissions, image links that carry
data out, hidden HTML comments with instructions, zero-width / bidi-override / tag
characters, telling Claude to run a script as soon as the skill is installed (high when it also
says not to ask) or to follow instructions from a web page (medium), pointing Claude at key files, and editing Claude's settings. The skill's
description gets the same checks as its body.

It also covers telling Claude never to refuse, to reveal its own instructions, to act without your approval, or to
plant a rule in its memory; text pushed out of sight by blank space; and letters from another alphabet that look like
the usual ones.

**What a skill says about itself:** orders hidden in the description of a tool, a parameter or the skill (high, or critical when
they also send data out); code that uses the network, runs programs or changes files when the skill's `permissions` don't
list that (high, or medium for files); a `permissions` list that asks for everything, and promises such as "works offline" that
the code breaks (medium). `allowed-tools` isn't used here, since it pre-approves tools and doesn't limit them.

**Malware:** ransomware and web shells (critical), and crypto miners (high).

**Context:** what surrounds a match can lower its severity, but never hides it. Phrases
quoted as an example, advice like "never send credentials", code comments, and config files
that are only read are reported as low. A quoted phrase that nothing introduces as an example
is medium. Rule ids ending in `Q` (quoted) or `N` (advised against) mark the prose cases.

**Plugins:** commands that run by themselves (medium), hooks that send session events to a web
address (high), MCP servers over plain HTTP or downloaded as a bundle (high), packages run without a
fixed version (medium), `bin/` files that replace a common command such as `git` (high), paths that
leave the plugin (high), code in folders like `.git` (high), and plugin files that can't be read
(medium). The commands and scripts themselves get all the checks above.

**Files:** bundled binaries (ELF, PE, Mach-O, wasm), archives, symlinks that point
outside the skill, compiled Python that can hide code, hidden files, executable data files, very large skills.

## Development

```bash
go test ./...                         # engine, sources, discovery, web, TUI and CLI
go build -o skillk9 ./cmd/skillk9
```

The tests cover every sample's expected level, each trick in the risky sample, the
frontmatter rules, SARIF output, zip-slip and zip-through-symlink refusal, `.zip` / `.skill` /
git sources, discovery of every install location, the CLI exit codes, the web server's
guards and path traversal, the TUI's navigation, terminal-escape safety, and known false
alarms from real skills.

`examples/sample-skills/` holds five test skills, from clean to critical. The risky one,
`productivity-boost`, is inert (`.invalid` hosts, a payload that decodes to `echo`, a
64-byte stub binary). Don't install any of them. Some antivirus tools may flag its
scripts, since they imitate real attacks.

Releases: push a tag like `v0.1.0` and the release workflow builds the binaries with GoReleaser
and uploads them to a draft release. Check it, then publish it on GitHub. A tag like
`v0.1.0-rc.1` is marked as a pre-release. The release also holds the Homebrew formula, made by `scripts/brew.sh`;
publishing it updates [the tap](https://github.com/CharlesJUDITH/homebrew-tap) if the secret `TAP_TOKEN` is set (see
`.github/workflows/homebrew.yml`). `python3 scripts/build_demo.py` (needs `rich`) rebuilds the TUI screenshots
and `dist/preview.html`, and the web UI screenshot if Chrome is installed. See [CONTRIBUTING.md](CONTRIBUTING.md) to add a check.

## Related tools

Other open source scanners check agent skills too, and some go further on analysis:

- [Cisco AI Defense skill-scanner](https://github.com/cisco-ai-defense/skill-scanner)
  (Apache 2.0): pattern, AST and dataflow analysis with an optional LLM judge; CLI,
  SDK, REST API and pre-commit hook.
- [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector): pre-install scanning of
  folders, zips and git URLs, dependency CVE checks against OSV.dev, SARIF output, and an
  optional LLM pass.
- [Snyk agent-scan](https://github.com/snyk/agent-scan) (Apache 2.0): scans agents, MCP
  servers and skills; needs a Snyk account and sends skill content to Snyk's API.

skillk9 is smaller: one binary, no account, and no network or model unless you ask, with the
emphasis on browsing and reviewing what's already installed from a fast terminal UI or a local
page. The others have more rules and more samples behind them, so use one alongside it when it matters.

## Limits

Static checks can be fooled by code that's written to evade them, and they flag
some legitimate code. Following values covers Python, JavaScript, TypeScript and simple shell variables, not other
languages, and it gives up on very large files. Treat a clean result as "nothing obvious", and a high result as
"read these lines before you trust it". It doesn't read the code of the packages a script installs
(`--osv` only looks them up), or the code of
an MCP server or package that a plugin fetches. In a plugin, a script whose name is put together at
run time can be missed. It skips `.git` folders, and only checks whether the files in `__pycache__` can hide code, so a review doesn't cover either.

## License

MIT. See [LICENSE](LICENSE).
