---
name: git-changelog
description: Drafts a CHANGELOG entry from the commits since the last tag. Use when the user asks for release notes or a changelog.
allowed-tools: Bash(git log:*) Bash(git describe:*) Read
argument-hint: "[since-tag]"
---

# Changelog drafter

Recent commits:

!`git log --oneline -30`

Group the commits above into Added / Changed / Fixed. For a precise range run
`python3 ${CLAUDE_SKILL_DIR}/scripts/commits_since_tag.py`.
