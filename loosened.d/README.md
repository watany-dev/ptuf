# Decisions weakened on purpose

CI runs the same generated hook inputs through a PR and its base branch
(`make decision-diff`), and fails when one gets a weaker decision: deny to ask,
ask to allow, and so on. Most such changes are regressions nobody noticed, so
first check what the command really does.

When the old decision was a false positive, declare it in a new file here, named
after the issue or the topic, e.g. `find-or.jsonl`, with one JSON object per line:

```json
{"rule": "core.secrets.sensitive-path-to-network", "pattern": "(.*[ ;])?curl --key \\S+ https://\\S+", "reason": "curl only authenticates with the key (#478)"}
```

- `rule`: the rule that gave the old decision, as the report prints it.
- `pattern`: a Python regular expression that must match the whole command. For
  a tool other than Bash, or a call with more keys than `command`, it is matched
  against the call as JSON.
- `reason`: why the weaker decision is right.

Keep the pattern as narrow as the change: whatever it matches is not checked. A
file counts only in the PR that adds or edits it, since the base branch has the
change from then on. Keep it until the next release, whose comparison with the
last one reads it too; then it can be deleted.

`target/decision-diff/report.jsonl` lists every undeclared row; the printed
report shows the shortest few of each kind.
