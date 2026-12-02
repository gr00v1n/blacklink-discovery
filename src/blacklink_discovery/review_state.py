"""One offline evidence representation for analysis, planning and remote review.

Evidence records describe source relationships, never authorize suppression.
All remote payloads are separately bounded and require explicit authorization.
"""

import hashlib
import json
from functools import lru_cache


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


@lru_cache(maxsize=1)
def source_digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def occurrence_evidence(row, text, kind=None):
    """Bind review to immutable source, not a speculative runtime proof graph."""
    start, end = row["start"], row["end"]
    if not 0 <= start < end <= len(text):
        raise ValueError("invalid occurrence coordinates")
    return {
        "schema_version": "source-anchor.v2",
        "hash": source_digest(text),
        "occurrence": {
            "host": row["host"],
            "source": row["source"],
            "start": start,
            "end": end,
            "raw": text[start:end],
        },
    }


def evidence_digest(package):
    return hashlib.sha256(canonical(package).encode()).hexdigest()


def grouping_evidence(package):
    # Occurrence identity stays on disk. Only semantic input belongs in the key.
    return {"schema_version": package["schema_version"]}


def requires_evidence(mention):
    return mention.category == "ambiguous"


def review_state(row, text, parts, package):
    """Pure request assembler, shared with the planner's size check."""
    import idna

    from .review_plan import structural_context

    try:
        unicode_host = idna.decode(row["host"])
    except idna.IDNAError:
        unicode_host = row["host"]
    before, raw, after = parts
    # Keep full units on disk; bound transport explicitly instead of rejecting
    # a useful table/comment because its enclosing statement is large.
    left_omitted, right_omitted = max(0, len(before) - 2500), max(0, len(after) - 2500)
    return {
        "candidate": row["host"],
        "unicode_candidate": unicode_host,
        "source_type": row["source"],
        "raw_candidate_span": raw,
        "context_before": before[-2500:],
        "context_after": after[:2500],
        "context_omitted": {"before": left_omitted, "after": right_omitted},
        "semantic_context_sha256": hashlib.sha256(canonical(parts).encode()).hexdigest(),
        "source_evidence": grouping_evidence(package),
        "structural_context": structural_context(row, text),
    }


MAX_REVIEW_CHARS = 16000


def request_available(state):
    return len(canonical(state)) <= MAX_REVIEW_CHARS
