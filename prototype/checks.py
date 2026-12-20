# SPDX-FileCopyrightText: 2026 Context Integrity Kit contributors
# SPDX-License-Identifier: Apache-2.0

"""Check declared intervals, evidence files, and references."""

from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256

from model import by_identity, instant, typed_scalar
from snapshot import InputProblem


@dataclass(frozen=True)
class Interval:
    revision: str
    start: object
    end: object
    value: tuple

    def contains(self, point):
        return self.start <= point and self.extends_past(point)

    def extends_past(self, point):
        return self.end is None or point < self.end

    def end_key(self):
        return (self.end is None, self.end or self.start, self.revision)


def interval_groups(decisions, report):
    periods, groups = {}, defaultdict(list)
    for revision, record in sorted(decisions.items()):
        if record["disposition"] != "accepted":
            continue
        try:
            start = instant(record.get("effective_from"))
            end = instant(record["effective_until"]) if "effective_until" in record else None
            if end is not None and end <= start:
                raise ValueError("Nonpositive interval")
        except (ValueError, OverflowError):
            report.add("CIK-010", "fail", "INVALID_ACCEPTED_INTERVAL", revision)
            report.add("CIK-041", "unknown", "INTERVAL_CHECKS_OMITTED", revision)
            continue
        period = Interval(revision, start, end, typed_scalar(record["value"]))
        periods[revision] = period
        groups[(record["scope"], record["key"])].append(period)
        if period.contains(report.evaluated_at):
            report.active.add(revision)
    for periods_for_key in groups.values():
        periods_for_key.sort(key=lambda period: (period.start, period.revision))
    return periods, groups


def inspect_evidence(descriptors, read, report):
    for name, row in sorted(descriptors.items()):
        if row["kind"] == "external":
            report.evidence_states[name] = "unverified_external"
            if row["required"]:
                report.add("CIK-021", "unknown", "REQUIRED_EXTERNAL_EVIDENCE", name)
            continue
        try:
            data = read(row["path"])
        except InputProblem as problem:
            if problem.state == "boundary":
                report.evidence_states[name] = "unverified_boundary"
                report.add("CIK-040", "fail", "DISALLOWED_EVIDENCE_PATH", name)
                report.add("CIK-021", "unknown", "EVIDENCE_BYTES_NOT_INSPECTED", name)
            elif problem.state == "missing":
                report.evidence_states[name] = "missing"
                if row["required"]:
                    report.add("CIK-021", "fail", "REQUIRED_LOCAL_EVIDENCE_MISSING", name)
            else:
                report.evidence_states[name] = "unverified_" + problem.state
                report.add("CIK-041", "unknown", "EVIDENCE_READ_INCOMPLETE", name)
                if row["required"]:
                    report.add("CIK-021", "unknown", "EVIDENCE_BYTES_NOT_INSPECTED", name)
        else:
            if sha256(data).hexdigest() == row["sha256"].lower():
                report.evidence_states[name] = "match"
            else:
                report.evidence_states[name] = "mismatch"
                report.add("CIK-022", "fail", "LOCAL_DIGEST_MISMATCH", name)


def references(decisions, actions, evidence, periods, model, report):
    for name, row in sorted(decisions.items()):
        refs = set(row.get("evidence_refs", []))
        unresolved = refs.difference(evidence)
        for target in unresolved:
            outcome = "fail" if model.complete and not model.invalid_evidence else "unknown"
            report.add("CIK-020", outcome, "UNRESOLVED_EVIDENCE_ID", name, target)
        if report.profile != "evidence-required" or row["disposition"] != "accepted":
            continue
        required = {ref for ref in refs.intersection(evidence) if evidence[ref]["required"]}
        if unresolved or any(report.evidence_states[ref].startswith("unverified_") for ref in required):
            report.add("CIK-023", "unknown", "REQUIRED_EVIDENCE_UNVERIFIED", name)
        elif not required:
            report.add("CIK-023", "fail", "REQUIRED_EVIDENCE_UNDECLARED", name)

    for name, row in sorted(actions.items()):
        if row["status"] == "open" and not row.get("owner", "").strip():
            report.add("CIK-030", "fail", "OPEN_ACTION_OWNER_MISSING", name)
        target = row.get("decision_revision")
        if target is None:
            continue
        if target not in decisions:
            outcome = "fail" if model.complete and not model.invalid_decisions else "unknown"
            report.add("CIK-020", outcome, "UNRESOLVED_ACTION_DECISION", name, target)
        elif target not in report.active:
            if decisions[target]["disposition"] == "accepted" and target not in periods:
                report.add("CIK-030", "unknown", "ACTION_DECISION_TIME_UNCHECKED", name, target)
            else:
                report.add("CIK-030", "warning", "ACTION_DECISION_NOT_EFFECTIVE", name, target)


def prepare_checks(model, read, report):
    counts = model.identity_counts
    decisions, ambiguous_decisions = by_identity(model.decisions, "revision_id", counts, report)
    actions, _ = by_identity(model.actions, "action_id", counts, report)
    evidence, _ = by_identity(model.evidence, "evidence_id", counts, report)
    periods, groups = interval_groups(decisions, report)
    inspect_evidence(evidence, read, report)
    references(decisions, actions, evidence, periods, model, report)
    return decisions, ambiguous_decisions, periods, groups
