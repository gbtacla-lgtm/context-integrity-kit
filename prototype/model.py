# SPDX-FileCopyrightText: 2026 Context Integrity Kit contributors
# SPDX-License-Identifier: Apache-2.0

"""Validate the fixture interchange shape and build deterministic reports."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from hashlib import sha256
import re

from snapshot import InputProblem, canonical


IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
SHA256 = re.compile(r"[a-fA-F0-9]{64}\Z")
OFFSET_TIME = re.compile(
    r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)\Z"
)
DECISION_FIELDS = frozenset("type revision_id scope key value disposition effective_from effective_until supersedes evidence_refs recorded_at".split())
ACTION_FIELDS = frozenset("type action_id status owner decision_revision due_at".split())
EVIDENCE_FIELDS = frozenset("evidence_id kind required path reference sha256".split())
EXIT = {"pass": 0, "fail": 1, "unknown": 2, "error": 3}


def ident(value):
    return isinstance(value, str) and bool(IDENTIFIER.fullmatch(value))


def text(value):
    return isinstance(value, str) and 0 < len(value) <= 4096


def instant(value):
    if not isinstance(value, str) or not OFFSET_TIME.fullmatch(value):
        raise ValueError("Timestamp requires an explicit offset")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def time_string(value):
    return value.isoformat().replace("+00:00", "Z")


def timestamp_field(row, field):
    if field not in row:
        return True
    try:
        instant(row[field])
    except (ValueError, OverflowError):
        return False
    return True


def typed_scalar(value):
    if value is None:
        return ("null", None)
    if isinstance(value, bool):
        return ("boolean", value)
    if isinstance(value, Decimal) and value.is_finite():
        return ("number", value)
    if isinstance(value, str) and len(value) <= 4096:
        return ("string", value)
    raise InputProblem("invalid")


def valid_decision(row):
    if not (row.keys() <= DECISION_FIELDS and
            all(ident(row.get(key)) for key in ("revision_id", "scope", "key")) and
            row.get("disposition") in ("accepted", "proposed", "rejected") and "value" in row):
        return False
    try:
        typed_scalar(row["value"])
    except InputProblem:
        return False
    refs = row.get("evidence_refs", [])
    return (isinstance(refs, list) and len(refs) <= 32 and all(ident(ref) for ref in refs) and
            ("supersedes" not in row or ident(row["supersedes"])) and timestamp_field(row, "recorded_at") and
            (row["disposition"] == "accepted" or
             (timestamp_field(row, "effective_from") and timestamp_field(row, "effective_until"))))


def valid_action(row):
    return (row.keys() <= ACTION_FIELDS and all(ident(row.get(key)) for key in ("action_id", "status")) and
            ("owner" not in row or isinstance(row["owner"], str) and len(row["owner"]) <= 128) and
            ("decision_revision" not in row or ident(row["decision_revision"])) and timestamp_field(row, "due_at"))


def valid_evidence(row):
    if not (isinstance(row, dict) and row.keys() <= EVIDENCE_FIELDS and ident(row.get("evidence_id")) and
            type(row.get("required")) is bool):
        return False
    digest = row.get("sha256")
    hash_valid = isinstance(digest, str) and bool(SHA256.fullmatch(digest))
    if row.get("kind") == "local":
        return text(row.get("path")) and hash_valid and "reference" not in row
    if row.get("kind") == "external":
        return text(row.get("reference")) and ("sha256" not in row or hash_valid) and "path" not in row
    return False


@dataclass
class Bundle:
    complete: bool
    decisions: list
    actions: list
    evidence: list
    invalid_decisions: bool = False
    invalid_evidence: bool = False
    identity_counts: dict = field(default_factory=lambda: defaultdict(Counter))


def count_identity(bundle, row, field_name):
    if isinstance(row, dict) and ident(row.get(field_name)):
        bundle.identity_counts[field_name][row[field_name]] += 1


def normalize(raw, report):
    fields = {"schema_version", "selection", "records", "evidence"}
    if not (isinstance(raw, dict) and raw.keys() == fields and raw["schema_version"] == "0.1"):
        raise InputProblem("invalid")
    selection = raw["selection"]
    if not (isinstance(selection, dict) and selection.keys() == {"label", "declared_complete"} and
            text(selection["label"]) and type(selection["declared_complete"]) is bool):
        raise InputProblem("invalid")
    if not (isinstance(raw["records"], list) and isinstance(raw["evidence"], list)):
        raise InputProblem("invalid")
    if len(raw["records"]) > 64 or len(raw["evidence"]) > 40:
        raise InputProblem("limit")
    model = Bundle(selection["declared_complete"], [], [], [])
    if not model.complete:
        report.add("CIK-041", "unknown", "DECLARED_PARTIAL_SELECTION")
    for row in raw["records"]:
        kind = row.get("type") if isinstance(row, dict) else None
        if kind in ("decision", "action"):
            count_identity(model, row, "revision_id" if kind == "decision" else "action_id")
        if kind == "decision" and valid_decision(row):
            model.decisions.append(row)
        elif kind == "action" and valid_action(row):
            model.actions.append(row)
        else:
            model.invalid_decisions |= kind != "action"
            report.add("CIK-001", "fail", "INVALID_RECORD")
            report.add("CIK-041", "unknown", "RECORD_CHECKS_OMITTED")
    for item in raw["evidence"]:
        count_identity(model, item, "evidence_id")
        if valid_evidence(item):
            model.evidence.append(item)
        else:
            model.invalid_evidence = True
            report.add("CIK-001", "fail", "INVALID_EVIDENCE_DESCRIPTOR")
            report.add("CIK-041", "unknown", "EVIDENCE_CHECKS_OMITTED")
    return model


def by_identity(rows, field, identity_counts, report):
    ambiguous = {name for name, occurrences in identity_counts[field].items() if occurrences > 1}
    for name in ambiguous:
        report.add("CIK-002", "fail", f"DUPLICATE_{field.upper()}", name)
        report.add("CIK-041", "unknown", f"AMBIGUOUS_{field.upper()}_OMITTED", name)
    return {row[field]: row for row in rows if row[field] not in ambiguous}, ambiguous


class Report:
    def __init__(self, profile, evaluated_at):
        self.profile = profile
        self.evaluated_at = evaluated_at
        self.findings = set()
        self.active = set()
        self.active_conflicts = set()
        self.evidence_states = {}
        self.mapping = []
        self.input_files = {}

    def add(self, rule, outcome, code, *witnesses):
        self.findings.add((rule, outcome, code, tuple(sorted(set(witnesses)))))

    def summarize(self, detailed=False):
        counts = defaultdict(Counter)
        for rule, outcome, _, _ in self.findings:
            counts[rule][outcome] += 1
        incomplete = any("unknown" in values for values in counts.values())
        failed = any("fail" in values for values in counts.values())
        value = {"report_version": "0.1", "checker_version": "0.1.0", "profile": self.profile,
                 "outcome": "fail" if failed else "unknown" if incomplete else "pass",
                 "coverage": "incomplete" if incomplete else "complete",
                 "counts_by_rule": {rule: dict(outcomes) for rule, outcomes in counts.items()}}
        if detailed:
            value.update(
                evaluation_time=time_string(self.evaluated_at),
                diagnostics=[{"rule_id": r, "outcome": s, "message_code": c, "witnesses": list(ids)}
                             for r, s, c, ids in sorted(self.findings)],
                active_revision_ids=sorted(self.active),
                active_conflicts=[list(pair) for pair in sorted(self.active_conflicts)],
                evidence_states=dict(self.evidence_states),
                mapping=self.mapping,
                input_manifest_sha256=sha256(canonical({"read": self.input_files,
                                                        "evidence_states": self.evidence_states}).encode()).hexdigest(),
            )
        return value, EXIT[value["outcome"]]
