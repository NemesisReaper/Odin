"""Deterministic English-only ambiguity & testability detector (zero LLM).

Limits (documented honestly):
- English only; rule- and lexicon-based.
- Never invents criteria or guesses numeric thresholds; suggested wording uses `<placeholder>`
  markers only.
- Original requirement text is never mutated.
"""

import re
from dataclasses import dataclass

from odin_intent.models import AmbiguityFindingModel, RequirementItemModel, SeverityLevel


@dataclass(frozen=True)
class AmbiguityLexicon:
    """Configurable lexicon for deterministic ambiguity detection."""

    performance_words: tuple[str, ...] = (
        "fast",
        "quick",
        "quickly",
        "responsive",
        "low latency",
        "high throughput",
    )
    vague_terms: tuple[str, ...] = (
        "slow",
        "easy",
        "simple",
        "user-friendly",
        "robust",
        "scalable",
        "secure",
        "reliable",
        "appropriate",
        "reasonable",
        "as needed",
        "etc.",
        "and/or",
        "tbd",
    )
    security_triggers: tuple[str, ...] = (
        "revoked",
        "unauthorized",
        "unauthenticated",
        "invalid token",
        "expired token",
        "tampered",
        "forbidden",
    )
    failure_behaviors: tuple[str, ...] = (
        "reject",
        "rejected",
        "deny",
        "denied",
        "block",
        "blocked",
        "refuse",
        "refused",
        "401",
        "403",
        "error",
        "fail",
        "failed",
        "invalidate",
        "invalidated",
        "terminate",
        "terminated",
    )
    observable_verbs: tuple[str, ...] = (
        "return",
        "returns",
        "reject",
        "rejects",
        "rejected",
        "expire",
        "expires",
        "expired",
        "allow",
        "allows",
        "allowed",
        "deny",
        "denies",
        "denied",
        "block",
        "blocks",
        "blocked",
        "create",
        "creates",
        "created",
        "update",
        "updates",
        "updated",
        "delete",
        "deletes",
        "deleted",
        "emit",
        "emits",
        "log",
        "logs",
        "logged",
        "work",
        "works",
        "continue",
        "continues",
        "remain",
        "remains",
        "display",
        "displays",
        "render",
        "renders",
        "store",
        "stores",
        "persist",
        "persists",
        "notify",
        "notifies",
        "send",
        "sends",
        "enforce",
        "enforces",
        "validate",
        "validates",
        "fail",
        "fails",
        "succeed",
        "succeeds",
    )
    # Qualifiers that make "secure" concrete (e.g., "TLS 1.3", "HTTPS", "SHA-256", "AES-256").
    security_qualifiers: tuple[str, ...] = (
        "tls",
        "https",
        "sha-256",
        "sha256",
        "aes",
        "oauth",
        "jwt",
        "jwks",
        "rls",
        "hmac",
        "bcrypt",
        "argon2",
        "rs256",
    )


DEFAULT_LEXICON = AmbiguityLexicon()

# Number + measurable unit (e.g., "60 seconds", "7 days", "200 ms", "99.9%", "50 req/s", "10 MB").
_NUMBER_WITH_UNIT_RE = re.compile(
    r"\b\d+(?:\.\d+)?\s*(?:"
    r"ms|msec|millisecond(?:s)?|s|sec|second(?:s)?|min|minute(?:s)?|h|hr|hour(?:s)?|"
    r"day(?:s)?|week(?:s)?|month(?:s)?|year(?:s)?|"
    r"%|percent|kb|mb|gb|bytes?|req/s|rps|qps|p50|p90|p95|p99"
    r")\b",
    re.I,
)

# For cross-criterion conflict detection: capture (verb/subject cue, number, unit).
_THRESHOLD_EXTRACT_RE = re.compile(
    r"\b(expire(?:s|d)?|timeout|ttl|reject(?:ed)?|retry|retries|limit|max|within|after)\s+"
    r"(?:after\s+|within\s+|in\s+|of\s+)?"
    r"(\d+(?:\.\d+)?)\s*"
    r"(ms|millisecond(?:s)?|s|sec|second(?:s)?|min|minute(?:s)?|h|hr|hour(?:s)?|day(?:s)?)\b",
    re.I,
)

_UNIT_TO_SECONDS: dict[str, float] = {
    "ms": 0.001,
    "millisecond": 0.001,
    "milliseconds": 0.001,
    "s": 1.0,
    "sec": 1.0,
    "second": 1.0,
    "seconds": 1.0,
    "min": 60.0,
    "minute": 60.0,
    "minutes": 60.0,
    "h": 3600.0,
    "hr": 3600.0,
    "hour": 3600.0,
    "hours": 3600.0,
    "day": 86400.0,
    "days": 86400.0,
}


def _compile_term_pattern(term: str) -> re.Pattern[str]:
    escaped = re.escape(term)
    # Terms ending in punctuation (e.g., "etc.") or containing `/` ("and/or") shouldn't require \b
    # on punctuation boundaries.
    prefix = r"\b" if term[0].isalnum() else ""
    suffix = r"\b" if term[-1].isalnum() else ""
    return re.compile(f"{prefix}{escaped}{suffix}", re.I)


def _has_measurable_threshold(text: str) -> bool:
    return bool(_NUMBER_WITH_UNIT_RE.search(text))


def _has_observable_verb(text: str, lexicon: AmbiguityLexicon) -> bool:
    lower = text.lower()
    return any(re.search(rf"\b{re.escape(v)}\b", lower) for v in lexicon.observable_verbs)


def _canonical_cue(cue: str) -> str:
    c = cue.lower()
    if c.startswith("expire"):
        return "expiry"
    if c.startswith("reject"):
        return "rejection"
    if c in ("timeout", "ttl"):
        return "timeout"
    return c


def detect_ambiguities(
    criteria: list[RequirementItemModel],
    *,
    lexicon: AmbiguityLexicon = DEFAULT_LEXICON,
) -> list[AmbiguityFindingModel]:
    """Run deterministic ambiguity and testability rules over extracted acceptance criteria."""
    findings: list[AmbiguityFindingModel] = []

    # Track numeric thresholds by canonical cue across criteria to detect conflicts.
    seen_thresholds: dict[str, list[tuple[RequirementItemModel, float, str, int, int]]] = {}

    for item in criteria:
        text = item.text
        lower = text.lower()
        has_threshold = _has_measurable_threshold(text)
        has_obs_verb = _has_observable_verb(text, lexicon)
        flagged_perf = False

        # 1. Performance words without a numeric threshold + unit -> untestable_no_threshold.
        if not has_threshold:
            for pword in lexicon.performance_words:
                m = _compile_term_pattern(pword).search(text)
                if m:
                    flagged_perf = True
                    passage = text[m.start() : m.end()]
                    findings.append(
                        AmbiguityFindingModel(
                            req_id=item.req_id,
                            rule_id="untestable_no_threshold",
                            severity="high",
                            passage=passage,
                            span_start=item.span_start + m.start(),
                            span_end=item.span_start + m.end(),
                            question=(
                                f"Requirement {item.req_id} uses '{passage}' without a measurable "
                                f"threshold. What concrete latency or time bound is required?"
                            ),
                            suggested_wording=(
                                "Complete within <N> ms at <percentile> (or within <N> <unit>)."
                            ),
                            details={"term": pword, "requires": "number_and_unit"},
                        )
                    )
                    break

        # 2. Vague terms from configurable lexicon.
        for vterm in lexicon.vague_terms:
            m = _compile_term_pattern(vterm).search(text)
            if not m:
                continue
            if vterm == "secure" and any(q in lower for q in lexicon.security_qualifiers):
                continue
            passage = text[m.start() : m.end()]
            sev: SeverityLevel = "high" if vterm in ("tbd", "secure") else "medium"
            findings.append(
                AmbiguityFindingModel(
                    req_id=item.req_id,
                    rule_id="vague_term",
                    severity=sev,
                    passage=passage,
                    span_start=item.span_start + m.start(),
                    span_end=item.span_start + m.end(),
                    question=(
                        f"Requirement {item.req_id} contains vague term '{passage}'. "
                        f"What specific, verifiable condition defines '{passage}' here?"
                    ),
                    suggested_wording=(
                        f"Replace '{passage}' with a verifiable condition (e.g. '<observable "
                        f"outcome> within <N> <unit>')."
                    ),
                    details={"term": vterm},
                )
            )

        # 3. "should" without a measurable condition (skip if already flagged for perf threshold).
        should_match = re.search(r"\bshould\b", text, re.I)
        if should_match and not has_threshold and not has_obs_verb and not flagged_perf:
            passage = text[should_match.start() : should_match.end()]
            findings.append(
                AmbiguityFindingModel(
                    req_id=item.req_id,
                    rule_id="unmeasurable_should",
                    severity="medium",
                    passage=passage,
                    span_start=item.span_start + should_match.start(),
                    span_end=item.span_start + should_match.end(),
                    question=(
                        f"Requirement {item.req_id} uses '{passage}' without a measurable "
                        f"condition or observable outcome. Should this be a mandatory 'must' "
                        f"with a testable threshold?"
                    ),
                    suggested_wording="Must <observable behavior> within <N> <unit>.",
                    details={"term": "should"},
                )
            )

        # 4. Missing observable outcome (no observable verb AND no numeric threshold).
        if not has_obs_verb and not has_threshold and not flagged_perf:
            findings.append(
                AmbiguityFindingModel(
                    req_id=item.req_id,
                    rule_id="missing_observable_outcome",
                    severity="medium",
                    passage=text,
                    span_start=item.span_start,
                    span_end=item.span_end,
                    question=(
                        f"Requirement {item.req_id} ('{text}') does not state an observable "
                        f"system outcome. What externally verifiable result proves it passes?"
                    ),
                    suggested_wording="When <trigger>, the system must <observable outcome>.",
                    details={"reason": "no_observable_verb_or_threshold"},
                )
            )

        # 5. Security criterion missing explicit failure behavior.
        sec_hit = None
        for trig in lexicon.security_triggers:
            m = _compile_term_pattern(trig).search(text)
            if m:
                sec_hit = m
                break
        if sec_hit is not None:
            has_failure = any(
                _compile_term_pattern(fb).search(text) for fb in lexicon.failure_behaviors
            )
            if not has_failure:
                passage = text[sec_hit.start() : sec_hit.end()]
                findings.append(
                    AmbiguityFindingModel(
                        req_id=item.req_id,
                        rule_id="security_missing_failure_behavior",
                        severity="high",
                        passage=passage,
                        span_start=item.span_start + sec_hit.start(),
                        span_end=item.span_start + sec_hit.end(),
                        question=(
                            f"Requirement {item.req_id} mentions '{passage}' without specifying "
                            f"the failure behavior (e.g. HTTP status / rejection). How must the "
                            f"system respond?"
                        ),
                        suggested_wording=(
                            "Reject with <HTTP status / error code> within <N> <unit>."
                        ),
                        details={"security_trigger": passage},
                    )
                )

        # 6. Collect numeric thresholds for cross-criterion conflict checks.
        for tm in _THRESHOLD_EXTRACT_RE.finditer(text):
            cue = _canonical_cue(tm.group(1))
            val = float(tm.group(2))
            unit = tm.group(3).lower()
            seconds = val * _UNIT_TO_SECONDS.get(unit, 1.0)
            seen_thresholds.setdefault(cue, []).append(
                (item, seconds, tm.group(0), tm.start(), tm.end())
            )

    # Emit conflict findings if the same cue has different numeric values across criteria.
    for cue, entries in seen_thresholds.items():
        distinct_vals = {round(e[1], 6) for e in entries}
        distinct_reqs = {e[0].req_id for e in entries}
        if len(distinct_vals) > 1 and len(distinct_reqs) > 1:
            first_item, _, first_phrase, _, _ = entries[0]
            for other_item, _, other_phrase, rel_s, rel_e in entries[1:]:
                if other_item.req_id == first_item.req_id:
                    continue
                if other_phrase.lower() == first_phrase.lower():
                    continue
                findings.append(
                    AmbiguityFindingModel(
                        req_id=other_item.req_id,
                        rule_id="conflicting_numeric_thresholds",
                        severity="high",
                        passage=other_phrase,
                        span_start=other_item.span_start + rel_s,
                        span_end=other_item.span_start + rel_e,
                        question=(
                            f"Requirement {other_item.req_id} specifies '{other_phrase}', which "
                            f"conflicts with {first_item.req_id} ('{first_phrase}'). Which "
                            f"threshold is authoritative?"
                        ),
                        suggested_wording=(
                            f"Align {first_item.req_id} and {other_item.req_id} on a single "
                            f"{cue} threshold of <N> <unit>."
                        ),
                        details={
                            "cue": cue,
                            "conflicts_with": first_item.req_id,
                            "other_phrase": first_phrase,
                        },
                    )
                )

    return findings
