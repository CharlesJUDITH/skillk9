# Contributing

Thanks for helping. Bug reports, false alarms and missed tricks are all useful.

## Set up

```bash
go test ./...
go build -o skillk9 ./cmd/skillk9 && ./skillk9 check examples/sample-skills -v
```

Go 1.26 or newer.

## Report a false alarm or a miss

Open an issue with the smallest SKILL.md or script that shows it, the rule id
(`skillk9 check <path> -v` prints it), and what you expected. Please don't paste real
secrets or a live malicious payload: rewrite hosts to `example.invalid`.

## Add or change a check

- Line rules for scripts and code blocks live in `internal/audit/rules.go` (`CodeRules`),
  prose rules for markdown in `ProseRules`. Give each a new id, a plain title, a severity,
  a category, and a `Detail` that says why it matters.
- Go's regexp has no lookaheads or lookbehinds. Where a rule needs one, match broadly and
  decide in the rule's `Accept` function.
- To rate an everyday use lower, use the rule's `Soften` function (`internal/audit/soften.go`).
  Match the harmless form exactly, and add a test to `TestExceptionsCantHideAnAttack` showing
  that a bent version keeps its full severity.
- Give a code rule `Hints`, the lowercase literals a matching line must contain, or it runs
  on every line and slows big skills down.
- Checks that need more than one line (frontmatter, files, combinations) are in
  `internal/audit/engine.go`; add them to `engineRules` so `skillk9 rules` lists them.
- Every new rule needs a test that it fires, and if it's broad, a line in
  `TestKnownFalseAlarmsStayQuiet` or `TestOrdinaryDocsStayQuiet` that it doesn't fire on normal code.
- The auditor must never execute, import or source anything from a skill, and any text
  from a skill that reaches the terminal goes through `audit.Visible`.

## Layout

| Path | What |
|---|---|
| `cmd/skillk9` | the CLI |
| `internal/audit` | the engine: rules, scoring, SARIF |
| `internal/flow` | follows values through Python, JavaScript and shell; `internal/audit/flows.go` turns them into findings |
| `internal/osv` | `--osv`: looks up packages on OSV.dev |
| `internal/judge` | `--judge`: asks a language model |
| `internal/hook` | answers Claude Code hook events |
| `internal/review` | which skills were reviewed, and what changed since |
| `internal/discover` | where installed skills live |
| `internal/source` | folders, zips and git URLs to audit before installing |
| `internal/tui` | the Bubble Tea terminal UI |
| `internal/web` | the local web server and its page (`index.html`, built into the binary) |
