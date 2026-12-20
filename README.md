# Context Integrity Kit

Context Integrity Kit checks explicitly selected decision, action, and evidence records. It reports duplicate IDs, conflicting decisions with overlapping effective intervals, broken supersession links, evidence gaps, digest mismatches, and open actions without an owner. The report distinguishes confirmed findings from incomplete checks.

The v0.1.0 source release was tested on Linux with Python 3.12.16. It uses the Python standard library and runs offline. Input is either a JSON bundle or an explicit list of Markdown files with JSON frontmatter.

## Run a check

From the extracted source directory, run the consistent example.

```sh
python3 -I -S -B prototype/cli.py --root examples/consistent --bundle audit.json --at 2026-03-15T00:00:00Z
```

The command returns `pass`. Use `--mapping mapping.json` in place of `--bundle audit.json` to audit the equivalent Markdown records. See [TRIAL.md](TRIAL.md) for both example outcomes and a short maintainer trial.

| Exit | Meaning |
| --- | --- |
| `0` | Pass |
| `1` | Confirmed finding |
| `2` | Unknown outcome from incomplete checks |
| `3` | Invocation or runtime error |

## Input and privacy

Use a dedicated root directory and list only the records and evidence to audit. Bundle and mapping paths are relative to that root. Set `declared_complete` to `false` for a partial selection. Supply an evaluation time with a UTC offset or `Z`.

The checker reads local files and rejects symlinks and out-of-root paths. A read-only input snapshot lets it distinguish confirmed local absence from a file that could have changed during the audit. External evidence remains unverified. General YAML frontmatter is outside the supported input format.

The default report contains rule codes and counts. `--format json` adds detailed findings, record IDs, evidence states, and input mappings for local debugging. Check the report before sharing it.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
