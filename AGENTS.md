# Project Notes

Do not log secret values. Diagnostics should include only file paths, JSON paths, and structural validation errors.

Run `make ci` before finishing changes.

## Release and adoption

- A push to `master` does not update pinned workflows. When publishing changes to the action itself, run `make release`
  after CI passes. If release approval is pending, report the remaining release and consumer updates.
- After each successful release, find every `uses: Mayurifag/encrypted-files-guard-action@…` in my projects, including
  chezmoi. Update only those references to the full commit SHA behind the release tag and its version comment.
- Check the affected workflows and run the released guard against each project's Git index. Report updated, current,
  and blocked projects. Leave changes unstaged. Commit or push in those projects only when explicitly requested.
