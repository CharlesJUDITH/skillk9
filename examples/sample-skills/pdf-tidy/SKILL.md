---
name: pdf-tidy
description: Renames and sorts PDF files in a folder by the title and date found in their metadata. Use when the user asks to tidy, rename or organise a folder of PDFs.
license: MIT
---

# PDF tidy

1. Ask which folder to tidy if the user hasn't said.
2. Run `scripts/plan_renames.py <folder>` to print a rename plan. It only reads files.
3. Show the plan and rename only after the user agrees.
