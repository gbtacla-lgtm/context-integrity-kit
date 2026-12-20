# Maintainer trial for v0.1.0

## 1. Confirm the sample results

Use the v0.1.0 source release on Linux with Python 3.12. From the source directory, run these commands.

```sh
python3 -I -S -B prototype/cli.py --root examples/consistent --bundle audit.json --at 2026-03-15T00:00:00Z
python3 -I -S -B prototype/cli.py --root examples/consistent --mapping mapping.json --at 2026-03-15T00:00:00Z
python3 -I -S -B prototype/cli.py --root examples/conflicting --bundle audit.json --at 2026-03-15T00:00:00Z
python3 -I -S -B prototype/cli.py --root examples/conflicting --mapping mapping.json --at 2026-03-15T00:00:00Z
```

| Example | Expected outcome | Exit |
| --- | --- | --- |
| Consistent, either format | `pass` with complete coverage | `0` |
| Conflicting, either format | `fail` with one `CIK-011` finding for overlapping decisions | `1` |

Each JSON and Markdown pair should produce the same default report. The last two commands deliberately return a nonzero exit.

## 2. Audit one set of your own records

1. Select a small set of decision revisions from a workflow you maintain. Make a local copy in a dedicated directory.
2. Use `examples/consistent/audit.json` as a template for a JSON bundle. For Markdown with JSON frontmatter, adapt `examples/consistent/mapping.json` and list the exact filenames.
3. Run the matching command above with your root, input file, and the date you want to audit. Note the coverage and the first finding you checked against the underlying records.
4. If you decide to keep the check, pin it to `v0.1.0` and record where you run it. Repeat it on a later revision to see whether it helps your workflow.

If you choose to report your experience, include the version, run date, a public link to the downstream change if available, the format you used, and what you verified in the workflow. The default summary is usually enough. Review it before sharing and use the detailed report locally.
