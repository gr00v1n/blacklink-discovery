"""Conservative occurrence-purpose labels. These never participate in review decisions."""

import hashlib
import re
from functools import cache, lru_cache

from .bindings import SourceUnit, resolve_lexical_binding


def _probe_strings(unit):
    """Only literal operands of URL component checks with fixed constructor inputs."""
    data = unit.get_bytes()
    spans = set()
    if not re.search(rb"\bnew\s+URL\s*\(", data):
        return spans
    if not re.search(rb"(?:[!=]==\s*(?:new\s+URL\s*\(|\w+\.href)|\.\w+\s*[!=]==\s*['\"])", data):
        return spans
    root = unit.get_tree().root_node
    for token in re.finditer(rb"\.\s*(?:href|host|hostname|hash|username|pathname|port)\b", data):
        node = root.named_descendant_for_byte_range(token.start(), token.end())
        comparison = node.parent
        if (
            node.type != "member_expression"
            or not comparison
            or comparison.type != "binary_expression"
        ):
            continue
        if comparison.child_by_field_name("operator").text not in {b"===", b"!=="}:
            continue
        lhs = comparison.child_by_field_name("left")
        expected = comparison.child_by_field_name("right") if lhs == node else lhs
        if expected.type != "string":
            continue
        obj = node.child_by_field_name("object")
        if obj.type == "identifier":
            # Do not confuse an ordinary comparison of the live location with a test.
            # Only follow a local URL created in the block containing the check.
            block = comparison.parent
            while block and block.type not in {"statement_block", "program"}:
                block = block.parent
            if not block or block.end_byte - block.start_byte > 8192:
                continue
            decl, _ = resolve_lexical_binding(obj, unit)
            if not decl or decl.type != "variable_declarator" or decl.parent.parent != block:
                continue
            if decl.end_byte > node.start_byte or re.search(
                rb"(?<![\w$.])" + re.escape(obj.text) + rb"\s*=(?!=)",
                data[decl.end_byte : node.start_byte],
            ):
                continue
            obj = decl.child_by_field_name("value")
        if (
            not obj
            or obj.type != "new_expression"
            or obj.child_by_field_name("constructor").text != b"URL"
        ):
            continue
        args = obj.child_by_field_name("arguments")
        if (
            not args
            or not args.named_children
            or any(
                arg.type != "string" and arg.text not in {b"undefined", b"void 0"}
                for arg in args.named_children
            )
        ):
            continue
        for literal in [expected, *args.named_children]:
            if literal.type == "string":
                spans.add(
                    (
                        unit.byte_to_char(literal.start_byte + 1),
                        unit.byte_to_char(literal.end_byte - 1),
                    )
                )
    return spans


_KEY = r"[A-Za-z_$][\w$]*"
_NS_REF = re.compile(rf"""["']xmlns:({_KEY})["']\s*:\s*({_KEY})\.\1\b""")
_MAP = re.compile(
    rf"""(?<![\w$.])({_KEY})\s*=\s*\{{\s*((?:{_KEY}\s*:\s*["'](?:urn:|uuid:|https?://)[^\s"'{{}}]+["']\s*(?:,\s*)?)+)\}}"""
)
_ENTRY = re.compile(rf"""({_KEY})\s*:\s*["']([^"']+)["']""")


def _namespace_strings(text):
    # A URI-valued prefix map must also have an observed xmlns:prefix -> map.prefix use.
    refs = {(m[2], m[1]) for m in _NS_REF.finditer(text)} if "xmlns:" in text else set()
    matches = {}
    if refs:
        for obj in _MAP.finditer(text):
            entries = [m for m in _ENTRY.finditer(text, *obj.span(2)) if (obj[1], m[1]) in refs]
            # A single coincidentally matching property of a minified object isn't
            # enough. Never choose between two URI maps with the same local name.
            if obj[1] in matches or len({m[1] for m in entries}) < 2:
                matches[obj[1]] = []
            else:
                matches[obj[1]] = [m.span(2) for m in entries]
    return {span for entries in matches.values() for span in entries}


_AUTH = re.compile(r"""(?:https?:)?//(?:[^/?#\s'"<>@]+@)?$""", re.IGNORECASE)
_XMLNS = re.compile(r"""\sxmlns(?::[\w.-]+)?\s*=\s*\\?["']$""")
_TAG = re.compile(
    r"""(?:<|%3[cC])[\w:.-]+(?:\s+[\w:.-]+(?:\s*=\s*(?:"[^"<>]*"|'[^'<>]*'|[^\s<>"'=]+))?)*$"""
)
_NS_API = re.compile(
    r"""\.\s*(?:createElementNS|setAttributeNS|getAttributeNS|removeAttributeNS|hasAttributeNS)\s*\(\s*["']$"""
)
_COMMENT_FIELD = re.compile(r"""//\s*(?:[\w$-]+\s*:\s*)?["']?$""")


def _url_filter_strings(unit):
    """Index exclusions on the same JS value as an HTTP prefix check, in one conjunction."""
    data = unit.get_bytes()
    roles = {}
    guards = re.finditer(
        rb"""([\w$]+)\s*\.\s*(indexOf|startsWith)\s*\(\s*(["'])https?(?:://)?\3\s*\)""", data
    )
    for guard in guards:
        node = unit.get_tree().root_node.named_descendant_for_byte_range(*guard.span())
        if node.type != "call_expression" or (node.start_byte, node.end_byte) != guard.span():
            continue
        if guard[2] == b"indexOf":
            check = node.parent
            if (
                not check
                or check.type != "binary_expression"
                or check.child_by_field_name("operator").text not in {b"==", b"==="}
            ):
                continue
            sides = [check.child_by_field_name(k) for k in ("left", "right")]
            if not any(side.text == b"0" for side in sides):
                continue
            node = check

        # Never cross an OR, a nested callback or another expression to find context.
        def conjunction(n):
            return (
                n is not None
                and n.type == "binary_expression"
                and n.child_by_field_name("operator").text == b"&&"
            )

        if not conjunction(node.parent):
            continue
        while conjunction(node.parent):
            node = node.parent
        receiver = re.escape(guard[1]) + rb"\s*\.\s*"
        arg = rb"""\(\s*(?P<q>["'])(?P<word>[^'"\\\s]+)(?P=q)\s*\)"""
        index = receiver + rb"indexOf\s*" + arg
        checks = [
            rb"-1\s*={2,3}\s*" + index,
            index + rb"\s*={2,3}\s*-1",
            rb"!\s*" + receiver + rb"includes\s*" + arg,
        ]
        pending, exclusions = [node], []
        while pending:
            term = pending.pop()
            if conjunction(term):
                pending.extend(term.child_by_field_name(k) for k in ("left", "right"))
            else:
                for pattern in checks:
                    match = re.fullmatch(pattern, term.text)
                    if match:
                        exclusions.append((term.start_byte + match.start("word"), match["word"]))
                        break
        # A missing/default cover marker must itself be an excluded value, not a
        # nearby comment, variable or substring of the domain being labelled.
        cover = any(
            re.fullmatch(
                rb"(?:no|default)[_-]?cover|cover[_-]?(?:blank|default)", word, re.IGNORECASE
            )
            for _, word in exclusions
        )
        for start, word in exclusions:
            roles[unit.byte_to_char(start), unit.byte_to_char(start + len(word))] = (
                "封面 URL 过滤词" if cover else "URL 过滤词"
            )
    return roles


def export_usage(root):
    root = root.resolve()

    @lru_cache(maxsize=2)
    def read(path):
        file = (root / path).resolve()
        if not file.is_relative_to(root):
            raise ValueError("unsafe usage evidence path")
        data = file.read_bytes()
        if hashlib.sha256(data).hexdigest() != file.stem:
            raise ValueError("usage evidence hash mismatch")
        return data.decode("utf-8")

    @cache  # Only sparse span sets survive, not trees or source strings.
    def js_roles(path):
        text = read(path)
        return (
            _probe_strings(SourceUnit(path, text)) if "URL" in text else set(),
            _namespace_strings(text),
        )

    @cache
    def filter_roles(path):
        return _url_filter_strings(SourceUnit(path, read(path)))

    @lru_cache(maxsize=65536)
    def usage(path, start, end, source, host):
        if not path:
            return None
        text = read(path)
        # Require an authority at the recorded span; a hostname repeated in a URL's
        # path or query is not another occurrence of the outer URL's purpose.
        left = text[max(0, start - 512) : start]
        if source == "JS_STRING" and re.search(r"""\.\s*(?:indexOf|includes)\s*\(\s*["']$""", left):
            return filter_roles(path).get((start, end))
        auth = _AUTH.search(left)
        if not auth or (end < len(text) and text[end] not in "/:?#\"'\\<> \t\r\n"):
            return None
        before = left[: auth.start()]
        xmlns = _XMLNS.search(before)
        if (xmlns and _TAG.search(before[: xmlns.start()])) or (
            source == "JS_STRING" and _NS_API.search(before)
        ):
            return "命名空间"
        if source == "JS_STRING":
            tests, namespaces = js_roles(path)
            uri = start - len(auth[0])
            for spans, label in ((tests, "测试地址"), (namespaces, "命名空间")):
                if any(a == uri and end <= b for a, b in spans):
                    return label
        if (
            source.endswith("COMMENT")
            and re.fullmatch(r"x{2,}(?:\.x{2,})+", host)
            and _COMMENT_FIELD.search(before)
        ):
            return "占位地址"
        if host.endswith(".test"):
            return "测试地址"
        if host.endswith(".example") or any(
            host == h or host.endswith("." + h)
            for h in ("example.net", "example.org", "example.com")
        ):
            return "占位地址"
        return None

    return usage
