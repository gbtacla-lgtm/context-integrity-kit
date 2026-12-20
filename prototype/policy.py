# SPDX-FileCopyrightText: 2026 Context Integrity Kit contributors
# SPDX-License-Identifier: Apache-2.0

"""Independent temporal and supersession policy over the selected records."""

from collections import defaultdict

from checks import prepare_checks


def overlap(groups, report):
    # Track the latest end per typed value, and the top two distinct values.
    # One witness per overlap kind per incoming interval is sufficient for policy
    # evaluation and bounds the output without enumerating all conflicting pairs.
    for intervals in groups.values():
        by_value = {}
        leaders = []
        for current in intervals:
            same = by_value.get(current.value)
            other = next((leader for leader in leaders if leader.value != current.value), None)
            if same is not None and same.extends_past(current.start):
                report.add("CIK-012", "warning", "EQUIVALENT_VALUE_OVERLAP", same.revision, current.revision)
            if other is not None and other.extends_past(current.start):
                report.add("CIK-011", "fail", "INCOMPATIBLE_VALUE_OVERLAP", other.revision, current.revision)
                if other.contains(report.evaluated_at) and current.contains(report.evaluated_at):
                    report.active_conflicts.add(tuple(sorted((other.revision, current.revision))))

            if same is None or current.end_key() > same.end_key():
                by_value[current.value] = current
                candidates = [entry for entry in leaders if entry.value != current.value]
                candidates.append(current)
                leaders = sorted(candidates, key=lambda entry: entry.end_key(), reverse=True)[:2]


def cycle_witnesses(edges):
    visited = set()
    for start in sorted(edges):
        if start in visited:
            continue
        positions = {}
        current = start
        while current in edges and current not in visited and current not in positions:
            positions[current] = len(positions)
            current = edges[current]
        if current in positions:
            nodes = tuple(positions)
            yield nodes[positions[current]:]
        visited.update(positions)


def check_edges(model, decisions, ambiguous, periods, report):
    edges, successors = {}, defaultdict(list)
    for source, record in sorted(decisions.items()):
        predecessor = record.get("supersedes")
        if predecessor is None:
            continue
        if predecessor == source:
            report.add("CIK-013", "fail", "SUPERSESSION_SELF_EDGE", source)
            continue
        before = decisions.get(predecessor)
        if before is None:
            complete = model.complete and not model.invalid_decisions
            code = "PREDECESSOR_AMBIGUOUS" if predecessor in ambiguous else "PREDECESSOR_MISSING"
            if not complete:
                code = "PREDECESSOR_UNRESOLVED"
            report.add("CIK-013", "fail" if complete else "unknown", code, source, predecessor)
            continue

        edges[source] = predecessor
        successors[predecessor].append(source)
        if (record["scope"], record["key"]) != (before["scope"], before["key"]):
            report.add("CIK-013", "fail", "SUPERSESSION_SCOPE_OR_KEY_MISMATCH", source, predecessor)
        if record["disposition"] != "accepted" or before["disposition"] != "accepted":
            report.add("CIK-013", "fail", "SUPERSESSION_ENDPOINT_NOT_ACCEPTED", source, predecessor)
            continue
        current_period, prior_period = periods.get(source), periods.get(predecessor)
        if current_period is None or prior_period is None:
            report.add("CIK-013", "unknown", "SUPERSESSION_INTERVAL_UNCHECKED", source, predecessor)
        elif prior_period.end != current_period.start or current_period.start <= prior_period.start:
            report.add("CIK-013", "fail", "SUPERSESSION_BOUNDARY_INCONSISTENT", source, predecessor)

    for predecessor, children in sorted(successors.items()):
        if len(children) > 1:
            report.add("CIK-013", "fail", "SUPERSESSION_FORK", predecessor, *children)
    for participants in cycle_witnesses(edges):
        report.add("CIK-013", "fail", "SUPERSESSION_CYCLE", *participants)


def audit(model, read, report):
    decisions, ambiguous, periods, groups = prepare_checks(model, read, report)
    overlap(groups, report)
    check_edges(model, decisions, ambiguous, periods, report)
