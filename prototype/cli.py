# SPDX-FileCopyrightText: 2026 Context Integrity Kit contributors
# SPDX-License-Identifier: Apache-2.0

"""Audit explicitly selected local context records."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from markdown_input import load_markdown
from model import EXIT, Report, instant, normalize
from policy import audit
from snapshot import InputProblem, Snapshot, canonical


class Parser(argparse.ArgumentParser):
    def error(self, _):
        self.exit(3, "Invalid invocation. Use --help for usage.\n")


def parse_args():
    parser = Parser(description=__doc__)
    parser.add_argument("--root", required=True)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--bundle")
    inputs.add_argument("--mapping")
    parser.add_argument("--at", required=True)
    parser.add_argument("--profile", choices=("base", "evidence-required"), default="base")
    parser.add_argument("--format", choices=("share-summary", "json"), default="share-summary")
    args = parser.parse_args()
    try:
        args.at = instant(args.at)
    except (ValueError, OverflowError):
        parser.error("Invalid evaluation timestamp")
    return args


def evaluate(args, report):
    with Snapshot(args.root) as root:
        try:
            raw = root.json(args.bundle) if args.mapping is None else load_markdown(args.mapping, root, report)
            model = normalize(raw, report)
            if args.mapping is None:
                sources = (("revision_id", model.decisions), ("action_id", model.actions), ("evidence_id", model.evidence))
                report.mapping.extend(sorted(
                    ({"source_format": "cik-json", "source_version": "0.1", "source_id": row[field],
                      "locator": args.bundle, "status": "explicit_fields"}
                     for field, rows in sources for row in rows), key=lambda entry: entry["source_id"]))
            audit(model, root.read, report)
        except InputProblem as problem:
            if problem.state == "boundary":
                report.add("CIK-040", "fail", "DISALLOWED_INPUT_PATH")
            if problem.state in ("invalid", "projection_loss"):
                report.add("CIK-001", "fail", "INVALID_OR_INCOMPATIBLE_INPUT")
            report.add("CIK-041", "unknown", "INPUT_CHECKS_OMITTED")
        report.input_files.update({f"snapshot/{path}": digest for path, digest in root.files.items()})


def main():
    args = parse_args()
    report = Report(args.profile, args.at)
    try:
        evaluate(args, report)
    except (OSError, TypeError, ValueError, KeyError, ImportError):
        sys.stderr.write("The local audit could not run.\n")
        return EXIT["error"]
    summary, status = report.summarize(detailed=args.format == "json")
    sys.stdout.write(canonical(summary))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
