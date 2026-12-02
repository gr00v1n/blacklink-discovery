"""Offline, pinned IANA root-zone membership, independent of PSL grouping."""

import hashlib
import re
from bisect import bisect_right
from functools import lru_cache
from html import unescape
from pathlib import Path

SNAPSHOT = Path(__file__).with_name("data") / "tlds-alpha-by-domain.txt"
IANA_SHA256 = "d692781e5b03b4bba965fa99b647eb12f2b8af5108a19d5e3b977165393c3b1c"
_data = SNAPSHOT.read_bytes()
if hashlib.sha256(_data).hexdigest() != IANA_SHA256:
    raise RuntimeError("IANA snapshot missing or corrupt")
IANA_VERSION = _data.decode("ascii").splitlines()[0]
TLDS = frozenset(
    line.lower() for line in _data.decode("ascii").splitlines() if not line.startswith("#")
)


def public_suffix_allowed(host: str) -> bool:
    return host.rsplit(".", 1)[-1] in TLDS


ADDRESS_LABEL = (
    r"(?:\b(?i:hostname|host|domain|url|endpoint|server|proxy|origin)|"
    r"\b\w+_(?i:host(?:name)?|domain|url|endpoint|server)|"
    r"\b[a-z][A-Za-z0-9]*?(?:Host(?:name)?|Domain|Url|URL|Endpoint|Server)|"
    r"域名|主机名?|网址|服务器|地址)"
)


@lru_cache(maxsize=2)
def decoded_context(text):
    """Decode entities once per source while retaining original-offset lookup."""
    pieces, ends, deltas = [], [0], [0]
    cursor = 0
    for match in re.finditer(r"&(?:#[xX][0-9a-fA-F]+;?|#\d+;?|[a-zA-Z][a-zA-Z0-9]+;)", text):
        replacement = unescape(match[0])
        pieces.extend((text[cursor : match.start()], replacement))
        ends.append(match.end())
        deltas.append(deltas[-1] + len(replacement) - len(match[0]))
        cursor = match.end()
    pieces.append(text[cursor:])
    decoded = "".join(pieces)
    return decoded, decoded[::-1], ends, deltas


def review_candidate(
    host: str, evidence: str, start: int, end: int, *, full_text: bool = False
) -> bool:
    """Queue eligibility, not a judgment that other indexed names are invalid.

    Explicit addresses have already been classified upstream. Unknown namespaces
    need a label directly introducing this occurrence, not a nearby URL or a
    keyword inside the candidate. Full source is preferred; legacy callers may
    still supply the stored 80-character display window.
    """
    if public_suffix_allowed(host):
        return True
    offset = start if full_text else min(start, 80)
    text, reversed_text, ends, deltas = decoded_context(evidence or "")
    right = offset + end - start
    left = offset + deltas[bisect_right(ends, offset) - 1]
    right += deltas[bisect_right(ends, right) - 1]
    # The grammar admits a label and at most one linking word ("is"/"was").
    # Walk backward over those tokens, not a fixed character window or the
    # entire preceding minified bundle. Keep one boundary character as well.
    tail = re.compile(r"[\s\"'`:=：]*\w+(?:[\s\"'`:=：]+\w+)?").match(
        reversed_text, len(text) - left
    )
    label_context = text[max(0, left - len(tail[0]) - 1) : left] if tail else ""
    return bool(
        re.search(
            ADDRESS_LABEL + r"[\s\"']*(?:(?i:is|was)|为|是)?\s*[:：=]?[\s\"'`]*$",
            label_context,
        )
        or (
            text[max(0, left - 1) : left] == "@"
            and re.match(r"@[\w.+-]+", reversed_text[len(text) - left :])
        )
        or re.compile(
            r"(?:\s+(?:is|was)\s+(?:(?:our|the|an?|internal|private)\s+)*(?:hostname|host|domain)\b|是(?:内部|内网|私有)?(?:主机|域名|服务器))",
            re.IGNORECASE,
        ).match(text, right)
    )
