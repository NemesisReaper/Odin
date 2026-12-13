"""Deterministic parser for normalized Jira issue text into structured requirements.

Rules:
- Parses sections: Goal, Non-goals, Constraints, and Acceptance criteria.
- Recognizes headings with or without markdown `#` prefixes and optional trailing `:`.
- Extracts numbered (`1. ...`, `1) ...`) or bulleted (`- ...`, `* ...`, `• ...`) items under
  the Acceptance criteria heading, preserving nested continuation lines.
- Every extracted requirement carries exact `[span_start, span_end)` character offsets into the
  input `normalized_text` such that `normalized_text[span_start:span_end] == req.text`.
- Never invents criteria: if no Acceptance criteria heading exists, returns an empty list.
"""

import hashlib
import re

from odin_intent.models import CriteriaDiffModel, ParsedIntentModel, RequirementItemModel

_HEADING_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("acceptance_criteria", re.compile(r"^#{0,6}\s*acceptance\s+criteri(?:a|on)\s*:?\s*$", re.I)),
    ("non_goals", re.compile(r"^#{0,6}\s*(?:non[\s-]?goals?|out\s+of\s+scope)\s*:?\s*$", re.I)),
    ("constraints", re.compile(r"^#{0,6}\s*(?:constraints?|assumptions?)\s*:?\s*$", re.I)),
    ("goal", re.compile(r"^#{0,6}\s*(?:goal|objective|background)\s*:?\s*$", re.I)),
]

# Any markdown heading `# ...` terminates the current section even if unrecognized.
_GENERIC_HEADING_RE = re.compile(r"^#{1,6}\s+\S+")

# Top-level list item: numbered (`1. `, `1) `) or bulleted (`- `, `* `, `• `).
_TOP_LIST_ITEM_RE = re.compile(r"^(?:(\d+)[.)]\s+|[-*•]\s+)(.+)$")
# Indented nested list item or continuation line.
_NESTED_LINE_RE = re.compile(r"^(?:[ \t]{2,})(?:[-*•]\s+|\d+[.)]\s+)?(.+)$")


def _detect_heading(line: str) -> str | None:
    stripped = line.strip()
    if not stripped:
        return None
    for section_name, pattern in _HEADING_PATTERNS:
        if pattern.match(stripped):
            return section_name
    if _GENERIC_HEADING_RE.match(stripped):
        return "other"
    return None


def _line_spans(text: str) -> list[tuple[str, int, int]]:
    """Return `(line_without_newline, start_offset, end_offset)` for every line in `text`."""
    spans: list[tuple[str, int, int]] = []
    pos = 0
    for raw_line in text.splitlines(keepends=True):
        line_no_nl = raw_line.rstrip("\r\n")
        spans.append((line_no_nl, pos, pos + len(line_no_nl)))
        pos += len(raw_line)
    return spans


def parse_issue_intent(
    *,
    issue_key: str,
    normalized_text: str,
    evidence_id: str | None = None,
    source_version: str | None = None,
) -> ParsedIntentModel:
    """Deterministically parse normalized Jira issue text into sections and criteria."""
    norm_hash = hashlib.sha256(normalized_text.encode("utf-8")).hexdigest()
    lines = _line_spans(normalized_text)

    current_section: str | None = None
    goal_lines: list[str] = []
    non_goals: list[str] = []
    constraints: list[str] = []

    # Track acceptance criteria as (span_start, span_end) slices into `normalized_text`.
    raw_ac_spans: list[tuple[int, int]] = []

    for line, line_start, _line_end in lines:
        heading = _detect_heading(line)
        if heading is not None:
            current_section = heading
            continue

        stripped = line.strip()
        if not stripped:
            continue

        if current_section == "goal":
            goal_lines.append(stripped)
        elif current_section == "non_goals":
            m = _TOP_LIST_ITEM_RE.match(stripped)
            non_goals.append(m.group(2).strip() if m else stripped)
        elif current_section == "constraints":
            m = _TOP_LIST_ITEM_RE.match(stripped)
            constraints.append(m.group(2).strip() if m else stripped)
        elif current_section == "acceptance_criteria":
            # Check indented nested line first (belongs to the current criterion).
            if raw_ac_spans and _NESTED_LINE_RE.match(line):
                prev_start, _ = raw_ac_spans[-1]
                # Extend span_end to include the nested line (trimmed of trailing whitespace).
                trimmed_end = line_start + len(line.rstrip())
                raw_ac_spans[-1] = (prev_start, trimmed_end)
                continue

            m = _TOP_LIST_ITEM_RE.match(line)
            if m:
                # Exact start offset of the criterion text (after the bullet/number prefix).
                item_text_start = line_start + m.start(2)
                item_text_end = line_start + len(line.rstrip())
                # Strip leading whitespace on item_text_start if any.
                while (
                    item_text_start < item_text_end and normalized_text[item_text_start].isspace()
                ):
                    item_text_start += 1
                if item_text_end > item_text_start:
                    raw_ac_spans.append((item_text_start, item_text_end))
            elif raw_ac_spans:
                # Plain continuation line immediately following an item without indentation.
                prev_start, _ = raw_ac_spans[-1]
                trimmed_end = line_start + len(line.rstrip())
                raw_ac_spans[-1] = (prev_start, trimmed_end)

    issue_upper = issue_key.strip().upper()
    criteria: list[RequirementItemModel] = []
    for idx, (s_start, s_end) in enumerate(raw_ac_spans, start=1):
        exact_text = normalized_text[s_start:s_end]
        criteria.append(
            RequirementItemModel(
                req_id=f"{issue_upper}#AC{idx}",
                index=idx,
                text=exact_text,
                span_start=s_start,
                span_end=s_end,
                evidence_id=evidence_id,
                source_version=source_version,
            )
        )

    goal_text = " ".join(goal_lines).strip() or None
    return ParsedIntentModel(
        issue_key=issue_upper,
        goal=goal_text,
        non_goals=non_goals,
        constraints=constraints,
        acceptance_criteria=criteria,
        normalized_text_hash=norm_hash,
        evidence_id=evidence_id,
        source_version=source_version,
    )


def compute_criteria_diff(
    old_criteria: list[RequirementItemModel],
    new_criteria: list[RequirementItemModel],
) -> CriteriaDiffModel:
    """Compute added, removed, and modified requirement IDs between two snapshots."""
    old_map = {c.req_id: c.text for c in old_criteria}
    new_map = {c.req_id: c.text for c in new_criteria}

    added = [rid for rid in new_map if rid not in old_map]
    removed = [rid for rid in old_map if rid not in new_map]
    modified = [
        {"req_id": rid, "old_text": old_map[rid], "new_text": new_map[rid]}
        for rid in new_map
        if rid in old_map and old_map[rid] != new_map[rid]
    ]
    return CriteriaDiffModel(added=added, removed=removed, modified=modified)
