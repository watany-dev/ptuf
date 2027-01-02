# Changelog entries

A PR does not edit `CHANGELOG.md`. It adds one file here, so two PRs never
conflict over an entry. Name it after the issue or the topic, e.g. `585.md` or
`find-delete.md`, and write it the way it should read in `CHANGELOG.md`:

```markdown
### Security
- `find / -name '*' -delete` の bypass を修正。(#504)
```

Headings: `Security`, `Fixed`, `Added`, `Changed`, `Deprecated`, `Removed`,
each also as `Changed (BREAKING)`. One file may hold several.

A PR that changes `src/` needs a file here. If users will not notice the
change, say why; the release drops this entry:

```markdown
### None
- テストだけの変更。
```

`make changelog` runs the same check as CI on the committed changes. A release
collects and deletes the files with `scripts/changelog.py release X.Y.Z`
(`docs/RELEASING.md`).
