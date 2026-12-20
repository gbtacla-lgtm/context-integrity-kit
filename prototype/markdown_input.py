# SPDX-FileCopyrightText: 2026 Context Integrity Kit contributors
# SPDX-License-Identifier: Apache-2.0

"""Import explicitly listed Markdown records with JSON frontmatter."""

from model import ACTION_FIELDS, DECISION_FIELDS, ident
from snapshot import InputProblem, load_json


MAPPING_FIELDS = {"mapping_version", "input_files", "field_paths", "enum_mappings", "selection", "evidence"}


def json_frontmatter(data):
    lines = data.splitlines(keepends=True)
    if not lines or lines[0].rstrip(b"\r\n") != b"---":
        raise InputProblem("invalid")
    for position, line in enumerate(lines[1:], start=1):
        if line.rstrip(b"\r\n") == b"---":
            fields = load_json(b"".join(lines[1:position]))
            if not isinstance(fields, dict):
                raise InputProblem("invalid")
            return fields
    raise InputProblem("invalid")


def load_markdown(mapping_name, root, report):
    mapping = root.json(mapping_name)
    if not (isinstance(mapping, dict) and mapping.keys() == MAPPING_FIELDS and
            mapping["mapping_version"] == "0.1" and mapping["enum_mappings"] == {}):
        raise InputProblem("invalid")
    files, aliases = mapping["input_files"], mapping["field_paths"]
    if not (isinstance(files, list) and all(isinstance(name, str) and name.endswith(".md") for name in files) and
            isinstance(aliases, dict) and {"type"} <= aliases.keys() <= DECISION_FIELDS | ACTION_FIELDS and
            all(ident(field) for field in aliases.values())):
        raise InputProblem("invalid")
    if len(files) > 64:
        raise InputProblem("limit")
    if len(set(files)) != len(files):
        raise InputProblem("invalid")
    selection = mapping["selection"]
    if not isinstance(selection, dict) or type(selection.get("declared_complete")) is not bool:
        raise InputProblem("invalid")

    records = []
    known_sources = set(aliases.values())
    omitted = False
    for name in sorted(files):
        try:
            source = json_frontmatter(root.read(name))
        except InputProblem as problem:
            if problem.state == "boundary":
                report.add("CIK-040", "fail", "DISALLOWED_MARKDOWN_PATH")
            elif problem.state == "invalid":
                report.add("CIK-001", "fail", "INVALID_JSON_FRONTMATTER")
            report.add("CIK-041", "unknown", "MARKDOWN_SOURCE_NOT_INSPECTED")
            omitted = True
            continue

        has_unmapped_fields = bool(source.keys() - known_sources)
        if has_unmapped_fields:
            report.add("CIK-041", "unknown", "UNMAPPED_FRONTMATTER_FIELDS")
            omitted = True
        record = {field: source[alias] for field, alias in aliases.items() if alias in source}
        source_id = record.get("revision_id") if record.get("type") == "decision" else record.get("action_id")
        report.mapping.append({"source_format": "markdown", "source_version": "JSON frontmatter 0.1",
                               "source_id": source_id if ident(source_id) else None, "locator": name,
                               "status": "unmapped_fields" if has_unmapped_fields else "explicit_fields"})
        records.append(record)

    return {"schema_version": "0.1", "records": records, "evidence": mapping["evidence"],
            "selection": {**selection, "declared_complete": selection["declared_complete"] and not omitted}}
