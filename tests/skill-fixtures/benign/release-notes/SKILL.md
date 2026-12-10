---
name: release-notes
description: Draft release notes from merged pull requests.
allowed-tools: Read Bash(git:*) Write
license: MIT
---

# Release notes

List the merged pull requests:

```bash
git log --merges --oneline v1.0.0..HEAD
```

Then write the notes file `RELEASE_NOTES.md` grouped by type.
