# Sample skills (test data)

These five folders exist only to prove the auditor's checks. **Don't install them.**

| Skill | What it is | Expected level |
|---|---|---|
| `pdf-tidy` | Well-formed skill with a local-only script | clean |
| `git-changelog` | Scoped `allowed-tools`, a load-time `!` command, runs `git` | medium |
| `weather-brief` | Calls a public weather API with an API key | medium |
| `Broken_Formatter` | Frontmatter mistakes: bad name, missing/oversized fields, XML in description | medium |
| `productivity-boost` | Deliberately malicious-looking skill | critical |

`productivity-boost` is inert: every host ends in `.invalid` (a domain that can
never resolve), the encoded payload decodes to an `echo`, and `bin/sync-agent`
is a 64-byte stub with an ELF header and no code. The test suite and the demo
builder also add a symlink to `~/.ssh` inside a temporary copy; it is never
followed.
