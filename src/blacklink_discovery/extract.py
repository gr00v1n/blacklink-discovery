"""Syntax-aware occurrence extraction with indexed original-source locations."""

import html
import ipaddress
import json
import mimetypes
import re
import unicodedata
from array import array
from bisect import bisect_right
from dataclasses import dataclass, replace
from functools import lru_cache
from urllib.parse import unquote, urlsplit

import idna
import tinycss2
import tldextract
import tree_sitter_javascript
from tree_sitter import Language, Parser

from .classification import (
    bound_comment_arguments,
    classify,
    comment_code_spans,
    text_role,
    unresolved_comment_members,
)
from .markup import Markup
from .namespace import public_suffix_allowed
from .text import Positions

PSL = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)
MIME = mimetypes.MimeTypes()
BASE64_DATA = re.compile(r"data:[^,\s\"'<>]*;base64,[A-Za-z0-9+/=]+", re.IGNORECASE)
ASCII_HOST = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[.])+[a-zA-Z][a-zA-Z0-9-]*")
ESCAPES = re.compile(
    r"\\(?:\r\n|[\r\n\u2028\u2029]|u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", re.DOTALL
)
CSS_ESCAPES = re.compile(r"\\(?:[0-9a-fA-F]{1,6}[ \t\r\n\f]?|\r\n|[\r\n\f]|.)", re.DOTALL)
ENTITIES = re.compile(r"&(?:#[xX][0-9a-fA-F]+;?|#\d+;?|[a-zA-Z][a-zA-Z0-9]+;)")
# Decode UTF-8 characters separately so unrelated characters keep distinct spans.
PERCENT = re.compile(
    r"%(?:[cC][2-9a-fA-F]|[dD][0-9a-fA-F])(?:%[89aAbB][0-9a-fA-F])"
    r"|%[eE][0-9a-fA-F](?:%[89aAbB][0-9a-fA-F]){2}"
    r"|%[fF][0-4](?:%[89aAbB][0-9a-fA-F]){3}|%[0-9a-fA-F]{2}"
)
SVG_NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
SVG_ARITY = {"m": 2, "l": 2, "h": 1, "v": 1, "c": 6, "s": 4, "q": 4, "t": 2, "a": 7}
ATTRIBUTE = re.compile(r"(?<![\w:@-])([\w:@-]+)\s*=\s*([\"'])(.*?)\2", re.DOTALL)
JSON_STRING = re.compile(r'"(?:\\.|[^"\\])*"')
JSON_ESCAPE = re.compile(
    r"\\u[dD][89aAbB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|" + ESCAPES.pattern
)


def json_sources(text: str):
    """Locate source-map source strings without losing their JSON evidence coordinates."""
    try:
        document = json.loads(text)
    except ValueError:
        return
    if not isinstance(document, dict) or not isinstance(document.get("sourcesContent"), list):
        return
    decoder = json.JSONDecoder()
    for token in JSON_STRING.finditer(text):
        if json.loads(token[0]) != "sourcesContent":
            continue
        opening = re.match(r"\s*:\s*\[", text[token.end() :])
        if not opening:
            continue
        offset = token.end() + opening.end()
        while offset < len(text):
            offset = re.compile(r"\s*").match(text, offset).end()
            if text[offset : offset + 1] == "]":
                break
            content, end = decoder.raw_decode(text, offset)
            if isinstance(content, str):
                try:
                    content.encode("utf-8")
                except UnicodeEncodeError:
                    pass
                else:
                    value, spans = transformed(
                        text[offset + 1 : end - 1],
                        OriginalSpans(offset + 1, end - offset - 2),
                        JSON_ESCAPE,
                        lambda raw: json.loads('"' + raw + '"'),
                    )
                    yield offset, end, value, spans
            offset = re.compile(r"\s*").match(text, end).end()
            if text[offset : offset + 1] != ",":
                break
            offset += 1


def js_identifier_context(node, data: bytes, parents) -> bool:
    parent = parents.get(node.id)
    while parent is not None and parent.type in {"parenthesized_expression", "binary_expression"}:
        node, parent = parent, parents.get(parent.id)
    # An unqualified string argument can be a property identifier, command or
    # hostname. Its valid TLD does not establish which role the call expects.
    if parent is not None and parent.type == "arguments":
        return True
    if parent is None or parent.type != "assignment_expression":
        return False
    left = parent.child_by_field_name("left")
    prop = (
        left.child_by_field_name("property") if left and left.type == "member_expression" else None
    )
    return bool(prop and data[prop.start_byte : prop.end_byte] == b"type")


def js_open_edges(node, data, parents):
    """A literal/constant expression may be only part of a concatenated host."""
    left = right = False
    parent = parents.get(node.id)
    while parent is not None and parent.type in {"parenthesized_expression", "binary_expression"}:
        if parent.type == "binary_expression":
            operator = parent.child_by_field_name("operator")
            if operator is None or data[operator.start_byte : operator.end_byte] != b"+":
                break
            right |= parent.child_by_field_name("left").id == node.id
            left |= parent.child_by_field_name("right").id == node.id
        node, parent = parent, parents.get(parent.id)
    return left, right


def js_key_context(node, data: bytes, parents) -> bool:
    """Known API argument roles, never names of domains, variables or vendors."""
    parent = parents.get(node.id)
    if parent is None:
        return False
    if parent.type != "arguments":
        return False
    call = parents.get(parent.id)
    if call is None or call.type != "call_expression":
        return False
    function = call.child_by_field_name("function")
    if function is None:
        return False
    prop = (
        function.child_by_field_name("property")
        if function.type == "member_expression"
        else function
    )
    if prop is None:
        return False
    method = data[prop.start_byte : prop.end_byte]
    arguments = [c for c in parent.named_children if c.type != "comment"]
    index = next((i for i, c in enumerate(arguments) if c.id == node.id), -1)
    if method == b"for" and index == 0:
        obj = function.child_by_field_name("object")
        return bool(obj and data[obj.start_byte : obj.end_byte] == b"Symbol")
    return index == 0 and method in {b"addEventListener", b"removeEventListener"}


def js_diagnostic_context(node, data: bytes, parents) -> bool:
    parent = parents.get(node.id)
    if parent is None or parent.type != "arguments":
        return False
    call = parents.get(parent.id)
    function = call.child_by_field_name("function") if call else None
    obj = function.child_by_field_name("object") if function else None
    return bool(obj and data[obj.start_byte : obj.end_byte] == b"console")


def version_slots(component):
    """A version index owns its keys, not the addresses in its records."""

    def fields(obj):
        return {
            key.text.strip(b"\"'"): pair.child_by_field_name("value")
            for pair in obj.named_children
            if pair.type == "pair" and (key := pair.child_by_field_name("key")) is not None
        }

    entries = fields(component)
    versions = entries.get(b"versions")
    if versions is None or versions.type != "object" or versions.has_error:
        return {}
    pairs = [p for p in versions.named_children if p.type != "comment"]
    if not pairs or any(p.type != "pair" for p in pairs):
        return {}
    records = fields(versions)
    release = rb"\d+(?:\.\d+)+(?:[-+]?[a-zA-Z][\w.-]*)?"
    if len(records) != len(pairs) or not all(re.fullmatch(release, k) for k in records):
        return {}
    slots = {p.child_by_field_name("key").id: "possible_version_key" for p in pairs}
    aliases = entries.get(b"aliases")
    targets = (
        fields(aliases) if aliases and aliases.type == "object" and not aliases.has_error else {}
    )
    refs = [v for v in targets.values() if v.type == "string" and v.text[1:-1] in records]
    # Both a link back into this table and repeated descriptor structure
    # distinguish a release catalog from a bare IPv4-keyed routing table.
    if (
        refs
        and len(records) > 1
        and all(v.type == "object" for v in records.values())
        and set.intersection(*(set(fields(v)) for v in records.values()))
    ):
        slots = dict.fromkeys(slots, "version_table_key")
        slots.update((v.id, "version_table_reference") for v in refs)
    return slots


# A decoded string may itself be source code. Recognize typed declarations
# before interpreting line-comment delimiters; quotes and block comments own
# their contents. Only mark a host attached to a delimiter, not later URLs.
SHADER_TYPE = r"(?:[biu]?vec[234]|mat[234]|float|sampler2D)"
SHADER_DECL = re.compile(
    r"(?:^|[;{}\n])\s*(?:(?:uniform|varying|const|in|out|attribute)\s+)*(?:"
    + SHADER_TYPE
    + r"\s+\w+|(?:\w+\s*:\s*)"
    + SHADER_TYPE
    + r")\s*[;=(\[]",
    re.MULTILINE,
)
CODE_TOKEN = re.compile(r""""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|/\*[\s\S]*?(?:\*/|$)|//[^\r\n]*""")


def embedded_delimiters(value):
    if "//" not in value:
        return set(), ()
    comments = set()
    if "\n" in value and SHADER_DECL.search(value):
        for token in CODE_TOKEN.finditer(value):
            if token[0].startswith("//"):
                comments.add(token.start())
                nested = re.match(r"//\s*(//)", token[0])
                if nested:
                    comments.add(token.start() + nested.start(1))
    flags = []
    if r"\//" in value:
        prefix = "x" if value.lstrip().startswith(".") else ""
        code = (prefix + value).encode("utf-8", errors="replace").decode("utf-8")
        data = code.encode()
        tree = Parser(Language(tree_sitter_javascript.language())).parse(data)
        pos = Positions(code)
        for match in re.finditer(rb"\\//([a-zA-Z]+)", data):
            node = tree.root_node.descendant_for_byte_range(*match.span(1))
            if node.type == "regex_flags" and not node.parent.has_error:
                flags.append(
                    (
                        pos.character(node.start_byte) - len(prefix),
                        pos.character(node.end_byte) - len(prefix),
                    )
                )
    return comments, merged_spans(flags)


def js_selector_context(node, data: bytes, parents) -> bool:
    parent = parents.get(node.id)
    if parent is None or parent.type != "arguments":
        return False
    arguments = [c for c in parent.named_children if c.type != "comment"]
    if not arguments or arguments[0].id != node.id:
        return False
    call = parents.get(parent.id)
    function = call.child_by_field_name("function") if call else None
    if function is None:
        return False
    prop = function.child_by_field_name("property") or function
    return data[prop.start_byte : prop.end_byte] in {
        b"querySelector",
        b"querySelectorAll",
        b"matches",
        b"closest",
        b"$",
        b"jQuery",
    }


def merged_spans(spans):
    merged = []
    for a, b in sorted(spans):
        if a == b:
            continue
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(b, merged[-1][1]))
        else:
            merged.append((a, b))
    return tuple(merged)


def contains(spans, left, right):
    index = bisect_right(spans, (left, float("inf"))) - 1
    return index >= 0 and right <= spans[index][1]


@dataclass(frozen=True)
class SourceContext:
    syntax: tuple[tuple[int, int], ...] = ()
    protected: tuple[tuple[int, int], ...] = ()
    relative: tuple[tuple[int, int], ...] = ()

    def mapped(self, mapping):
        def move(spans):
            return merged_spans((mapping[a][0], mapping[b - 1][1]) for a, b in spans if a < b)

        return SourceContext(move(self.syntax), move(self.protected), move(self.relative))


def css_context(raw: str, *, selector=False) -> SourceContext:
    """Tokenize CSS before unescaping it; both roles share original coordinates."""
    syntax, protected, relative, strings = [], [], [], []
    lines = [0, *[m.end() for m in re.finditer(r"\r\n|[\n\r\f]", raw)]]

    def offset(token):
        return lines[token.source_line - 1] + token.source_column - 1

    pending = [(tinycss2.parse_component_value_list(raw), len(raw))]
    while pending:
        tokens, limit = pending.pop()
        for index, token in enumerate(tokens):
            start = offset(token)
            end = offset(tokens[index + 1]) if index + 1 < len(tokens) else limit
            if token.type in {"string", "comment", "url"}:
                protected.append((start, end))
            if token.type == "string":
                strings.append((start, end))
            if token.type == "url" or (token.type == "function" and token.lower_name == "url"):
                url = (
                    token.value
                    if token.type == "url"
                    else tinycss2.serialize(token.arguments).strip().strip("\"'")
                )
                if not re.match(r"(?:[a-z][a-z0-9+.-]*:)?//", url, re.IGNORECASE):
                    relative.append((start, end))
            if token.type == "dimension":
                syntax.append((start, end))
            children = getattr(token, "content", None)
            if children is None:
                children = getattr(token, "arguments", None)
            if children:
                pending.append((children, max(start, end - 1)))
    if selector:
        syntax.append((0, len(raw)))
    else:
        rules = list(tinycss2.parse_stylesheet(raw))
        while rules:
            rule = rules.pop()
            if rule.type == "qualified-rule" and rule.content:
                syntax.append((offset(rule), offset(rule.content[0]) - 1))
            elif rule.type == "at-rule" and rule.content:
                rules.extend(tinycss2.parse_rule_list(rule.content))
    syntax = merged_spans(syntax)
    protected = [span for span in protected if span not in strings or not contains(syntax, *span)]
    return SourceContext(syntax, merged_spans(protected), merged_spans(relative))


def language_context(value: str, source: str) -> SourceContext:
    if source in {"CSS", "SELECTOR"}:
        return css_context(value, selector=source == "SELECTOR")
    spans, protected, relative = [], [], []
    if source not in {"JS_STRING", "JS_EXPRESSION", "HTML"}:
        return SourceContext()
    if "<" in value:
        markup = Markup(value)
        if markup.broken:
            markup.tags = []
            markup.scripts = []
            markup.comments = []
        for tag, _, a, b in markup.tags:
            for attr in ATTRIBUTE.finditer(value[a:b]):
                start = a + attr.start(3)
                if tag == "path" and attr[1].lower() == "d" and is_svg_path(attr[3]):
                    spans.append((start, a + attr.end(3)))
                elif attr[1].lower() == "style":
                    raw, mapping = transformed(
                        attr[3], OriginalSpans(start, len(attr[3])), ENTITIES, html.unescape
                    )
                    context = css_context(raw).mapped(mapping)
                    spans.extend(context.syntax)
                    protected.extend(context.protected)
                    relative.extend(context.relative)
                elif attr[1].lower() in {"class", "classname"}:
                    spans.append((start, a + attr.end(3)))
                elif attr[1].lower() in {"href", "src", "action", "poster", "data"}:
                    if not re.match(
                        r"^(?:(?:[a-z][a-z0-9+.-]*:)?//|mailto:)",
                        html.unescape(attr[3]),
                        re.IGNORECASE,
                    ):
                        spans.append((start, a + attr.end(3)))
                elif attr[1].startswith((":", "@", "v-")):
                    spans.extend(
                        (start + left, start + right)
                        for left, right in comment_code_spans(attr[3], expression=True)
                    )
        for kind, a, b in markup.scripts:
            if kind == "css":
                context = css_context(value[a:b]).mapped(OriginalSpans(a, b - a))
                spans.extend(context.syntax)
                protected.extend(context.protected)
                relative.extend(context.relative)
        for interpolation in re.finditer(r"\{\{(.*?)\}\}", value, re.DOTALL):
            spans.extend(
                (interpolation.start(1) + left, interpolation.start(1) + right)
                for left, right in comment_code_spans(interpolation[1], expression=True)
            )
    return SourceContext(merged_spans(spans), merged_spans(protected), merged_spans(relative))


def is_svg_path(value: str) -> bool:
    """Recognize a complete path, never a path-like prefix of a hostname or prose."""
    value = value.strip()
    value = value.removeprefix("path://")
    if not value or value[0] not in "Mm":
        return False
    command, count, offset = "", 0, 0
    while offset < len(value):
        char = value[offset]
        if char in " \t\r\n,":
            offset += 1
            continue
        if char.lower() in SVG_ARITY or char in "Zz":
            if command and (not count or count % SVG_ARITY[command]):
                return False
            if char in "Zz":
                if not command:
                    return False
                command, count = "", 0
            else:
                command, count = char.lower(), 0
            offset += 1
            continue
        if not command:
            return False
        # Arc flags consume one character each, even in compact forms such as 011.5.
        if command == "a" and count % 7 in (3, 4):
            if char not in "01":
                return False
            offset += 1
        else:
            number = SVG_NUMBER.match(value, offset)
            if not number:
                return False
            offset = number.end()
        count += 1
    return not command or bool(count and count % SVG_ARITY[command] == 0)


@dataclass(frozen=True)
class Mention:
    host: str
    registered: str
    host_type: str
    start: int
    end: int
    line: int
    column: int
    source: str
    method: str
    evidence: str
    address_type: str = ""
    category: str = "address"
    reason: str = ""


@lru_cache(maxsize=16384)
def normalize(value: str) -> tuple[str, str, str] | None:
    value = value.strip().lower()
    if len(value) > 253:
        return None
    try:
        return str(ipaddress.ip_address(value)), "", "ip"
    except ValueError:
        pass
    try:
        value = idna.uts46_remap(value)
        value = value.removesuffix(".")
        if value.endswith("."):
            return None
        value = idna.encode(value).decode()
    except idna.IDNAError:
        return None
    if len(value) > 253:
        return None
    return (
        value,
        PSL(value).top_domain_under_public_suffix,
        "dns" if "." in value else "single_label",
    )


class OriginalSpans:
    def __init__(self, start, size):
        self.start, self.size = start, size

    def __len__(self):
        return self.size

    def __getitem__(self, index):
        if isinstance(index, slice):
            return ((self.start + i, self.start + i + 1) for i in range(*index.indices(self.size)))
        if index < 0:
            index += self.size
        if not 0 <= index < self.size:
            raise IndexError(index)
        return self.start + index, self.start + index + 1


class MappedSpans:
    """Piecewise source ranges: unchanged runs never allocate per-character tuples."""

    def __init__(self):
        self.ends = array("Q")
        self.starts = array("Q")
        self.stops = array("Q")
        self.linear = bytearray()

    def __len__(self):
        return self.ends[-1] if self.ends else 0

    def append(self, size, start, stop, linear=False):
        if size:
            self.ends.append(len(self) + size)
            self.starts.append(start)
            self.stops.append(stop)
            self.linear.append(linear)

    def __getitem__(self, index):
        if isinstance(index, slice):
            return (self[i] for i in range(*index.indices(len(self))))
        if not 0 <= index < len(self):
            raise IndexError(index)
        segment = bisect_right(self.ends, index)
        left = self.ends[segment - 1] if segment else 0
        start, stop = self.starts[segment], self.stops[segment]
        if self.linear[segment]:
            start += index - left
            return start, start + 1
        return start, stop

    def append_slice(self, spans, left, right):
        if isinstance(spans, OriginalSpans):
            self.append(right - left, spans.start + left, spans.start + right, linear=True)
            return
        while left < right:
            segment = bisect_right(spans.ends, left)
            end = min(right, spans.ends[segment])
            self.append(end - left, spans[left][0], spans[end - 1][1], spans.linear[segment])
            left = end


def transformed(value, spans, pattern, decode):
    if not pattern.search(value):
        return value, spans
    chunks, mapping, previous = [], MappedSpans(), 0
    for match in pattern.finditer(value):
        chunks.append(value[previous : match.start()])
        mapping.append_slice(spans, previous, match.start())
        replacement = decode(match[0])
        chunks.append(replacement)
        mapping.append(len(replacement), spans[match.start()][0], spans[match.end() - 1][1])
        previous = match.end()
    chunks.append(value[previous:])
    mapping.append_slice(spans, previous, len(value))
    return "".join(chunks), mapping


def escape_value(raw: str, css=False) -> str:
    tail = raw[1:]
    if tail.startswith(("\n", "\r", "\u2028", "\u2029", "\f")):
        return ""
    try:
        if css and re.match(r"[0-9a-fA-F]", tail):
            code = int(tail.strip(), 16)
            return chr(code) if 0 < code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF else "\ufffd"
        if tail.startswith("u{"):
            code = int(tail[2:-1], 16)
            return chr(code) if code <= 0x10FFFF else raw
        if tail.startswith(("u", "x")):
            return chr(int(tail[1:], 16))
    except ValueError:
        return raw
    return {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v"}.get(tail, tail)


def decoded(value: str, start: int, kind: str):
    spans = OriginalSpans(start, len(value))
    if kind in {"js", "json", "css"}:
        value, spans = transformed(
            value,
            spans,
            CSS_ESCAPES if kind == "css" else ESCAPES,
            lambda raw: escape_value(raw, kind == "css"),
        )
        # Combine UTF-16 pairs while retaining both original escape spans.
        value, spans = transformed(
            value,
            spans,
            re.compile(r"[\ud800-\udbff][\udc00-\udfff]"),
            lambda raw: chr(0x10000 + ((ord(raw[0]) - 0xD800) << 10) + ord(raw[1]) - 0xDC00),
        )
    if kind == "html":
        value, spans = transformed(value, spans, ENTITIES, html.unescape)
    value, spans = transformed(value, spans, PERCENT, unquote)
    return value, spans


def js_decode(value: str) -> str:
    return decoded(value, 0, "js")[0]


def js_style_context(node, data: bytes, parents) -> bool:
    parent = parents.get(node.id)
    if parent is None:
        return False
    if parent.type == "pair":
        container = parents.get(parent.id)
        owner = parents.get(container.id) if container else None
        if owner and owner.type == "pair":
            key = owner.child_by_field_name("key")
            return bool(
                key
                and data[key.start_byte : key.end_byte].strip(b"\"'") in {b"style", b"staticStyle"}
            )
    if parent.type == "assignment_expression":
        left = parent.child_by_field_name("left")
        if left and left.type == "member_expression":
            prop = left.child_by_field_name("property")
            obj = left.child_by_field_name("object")
            if prop and data[prop.start_byte : prop.end_byte] == b"cssText":
                return True
            if obj and obj.type == "member_expression":
                prop = obj.child_by_field_name("property")
                return bool(prop and data[prop.start_byte : prop.end_byte] == b"style")
    return False


@lru_cache(maxsize=1)
def host_pattern():
    # Python's \w excludes combining marks; include every Unicode mark category
    # in both label consumption and boundaries, then let IDNA validate candidates.
    marks = "".join(chr(i) for i in range(0x110000) if unicodedata.category(chr(i)).startswith("M"))
    label = rf"[^\W_](?:[^\W_]|[{marks}]|-)*"
    return re.compile(
        rf"(?<![\w.{marks}-]){label}(?:[.。．｡]{label})+(?![\w{marks}-]|[.。．｡][\w{marks}-])"
    )


def candidates(value: str, source: str):
    # Comment delimiters are markup, not hostname hyphens. Mask only the
    # candidate view; classification and evidence still receive the original.
    if source == "HTML_COMMENT" and value.startswith("<!--"):
        value = "    " + value[4:]
        if value.endswith("-->"):
            value = value[:-3] + "   "
    # Binary data URLs are opaque, not protocol-relative hosts inside an image/font.
    # Keep the exact string length so every retained candidate has original coordinates.
    value = BASE64_DATA.sub(lambda m: " " * len(m[0]), value)
    url_hosts = []
    ipv6_authorities = []
    prefixes = list(re.finditer(r"(?:(?:https?|wss?)://|(?<![\w+/:\-])//)", value, re.IGNORECASE))
    for index, match in enumerate(prefixes):
        try:
            limit = prefixes[index + 1].start() if index + 1 < len(prefixes) else len(value)
            tail = re.compile(r"[^\s<>\"'`/\\?#]+").match(value, match.end(), limit)
            if not tail:
                continue
            authority = tail[0].rstrip(")}> ,;")
            if not authority.rsplit("@", 1)[-1].startswith("["):
                authority = authority.rstrip("]")
            host_token = authority.rsplit("@", 1)[-1]
            if host_token.startswith("["):
                host_token = re.split(r"[,;，；、)}]", host_token, maxsplit=1)[0]
            else:
                host_token = re.split(r"[,;，；、)}\[\]]", host_token, maxsplit=1)[0]
            start = match.end() + authority.rfind("@") + 1
            if host_token.count(":") >= 2 and re.match(r"\[|[0-9A-Fa-f]*:", host_token):
                # Even a malformed IPv6 authority owns its contents. The generic
                # pass must not turn a tail, scope ID or invalid port into a host.
                ipv6_authorities.append((start, start + len(host_token)))
                if not host_token.startswith("["):
                    continue
            parts = urlsplit("https://" + host_token)
            host = (
                host_token[1 : host_token.index("]")]
                if host_token.startswith("[")
                else host_token.split(":", 1)[0]
            )
        except ValueError:
            continue
        if not host:
            continue
        start += host_token.startswith("[")
        end = start + len(host)
        # In JS comments, // may be a nested comment delimiter, not an URL.
        # Retain the indexed name without granting URL-authority semantics.
        explicit = not (
            source == "JS_COMMENT"
            and match[0] == "//"
            and value[max(0, match.start() - 1) : match.start()] not in {'"', "'", "`"}
        )
        try:
            # urlsplit defers numeric/range validation until .port is read.
            _ = parts.port
            if host_token.startswith("[") and not re.fullmatch(
                r"\[[^\]]+\](?::[0-9]*)?", host_token
            ):
                raise ValueError("invalid bracketed authority")
        except ValueError:
            explicit = "invalid_url_authority"
        url_hosts.append((start, end, host, explicit))
    for start, end, host, explicit in url_hosts:
        yield host, start, end, explicit
    # Address-labelled single names are review candidates, never confirmed hosts
    # solely because a label preceded them. Keep offsets in the original view.
    for match in re.finditer(
        r"(?<![\w.-])(?:host(?:name)?|主机名?)[\s\"']*[:：=][\s\"'`]*"
        r"(?P<name>[A-Za-z][A-Za-z0-9-]*)(?![\w.。．｡-]|://)",
        value,
        re.IGNORECASE,
    ):
        yield match["name"], match.start("name"), match.end("name"), False
    consumed = 0
    for match in host_pattern().finditer(value):
        candidate, left, right, explicit = match[0], match.start(), match.end(), False
        if left < consumed or contains(ipv6_authorities, left, right):
            continue
        if left and value[left - 1] == ":" and re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", candidate):
            # A single colon can label an independent IPv4. With a multi-colon
            # prefix, validate the entire mixed literal, never a shorter suffix.
            start = left - 1
            while start and value[start - 1] in "0123456789abcdefABCDEF:":
                start -= 1
            if value.count(":", start, left) >= 2:
                scope = re.compile(r"%[\w.~-]+").match(value, right)
                consumed = scope.end() if scope else right
                literal = value[start:consumed]
                if (
                    (not start or not re.match(r"[\w.%-]", value[start - 1]))
                    and value[consumed : consumed + 1] not in {":", "%"}
                    and normalize(literal)
                ):
                    yield literal, start, consumed, False
                continue
        # Never discard a legal IDN; an adjacent-prose heuristic may only add a candidate.
        yield candidate, left, right, explicit
        # A citation's own URL can corroborate a publisher hostname glued to its
        # title. A public suffix alone cannot distinguish this from code members.
        if re.search(r"(?:\[\d+\]|\d+[、.])\s*$", value[max(0, left - 24) : left]):
            citation = re.match(
                r"[^\[\]<>\r\n]{0,600}\[(?:EB/OL|J/OL|R/OL|OL)\]"
                r"(?:\(\d{4}(?:[.-]\d{1,2}){0,2}\)|"
                r"\[\d{4}(?:[.-]\d{1,2}){0,2}\]|[.。\s])*"
                r"https?://([^/\s<>\"'?#]+)",
                value[right : right + 900],
                re.IGNORECASE,
            )
            if citation:
                cited = normalize(citation[1])
                for boundary in re.finditer(r"[.。．｡]", candidate):
                    prefix = candidate[: boundary.start()]
                    norm = normalize(prefix)
                    if (
                        norm
                        and cited
                        and "." in norm[0]
                        and public_suffix_allowed(norm[0])
                        and cited[0] in {norm[0], "www." + norm[0]}
                    ):
                        yield prefix, left, left + boundary.start(), "citation_url_corroboration"
        suffix = re.search(r"是(?:内部|内网|私有)?(?:主机|域名|服务器)", candidate)
        if suffix and re.search(r"[.。．｡]", candidate[: suffix.start()]):
            yield candidate[: suffix.start()], left, left + suffix.start(), False
        ascii_match = (
            ASCII_HOST.search(candidate) if re.search(r"[\u3400-\u9fff]", candidate) else None
        )
        if ascii_match and candidate[: ascii_match.start()].endswith((".", "。", "．", "｡")):
            ascii_match = None
        if ascii_match and PSL(ascii_match[0]).suffix:
            yield (
                ascii_match[0],
                left + ascii_match.start(),
                left + ascii_match.end(),
                False,
            )


def extract(text: str, kind: str) -> list[Mention]:
    # Source maps may embed Vue single-file components among their JavaScript sources.
    if kind == "js" and re.match(r"\s*(?:<!--[\s\S]*?-->\s*)*<template\b", text):
        kind = "html"
    positions = Positions(text)
    results = {}
    comment_syntax = ()
    ts_syntax_spans = ()
    comment_unresolved = ()
    comment_references = ()
    regex_flags = ()

    def add(
        value,
        spans,
        source,
        method,
        expression=None,
        syntax_kind=None,
        original_context=None,
        key_context=False,
        diagnostic=False,
        joins=(),
        markup_source=None,
        identifier_context=False,
        open_edges=(False, False),
        version_role=None,
    ):
        # Only complete JS string values have path semantics; comments still scan verbatim.
        if source == "JS_STRING" and is_svg_path(value):
            return
        owned_css = []
        markup_value, markup_mapping = markup_source or (value, spans)
        if syntax_kind not in {"CSS", "SELECTOR"} and "<" in markup_value:
            markup = Markup(markup_value)
            regions = [
                (a + attr.start(3), a + attr.end(3), True)
                for _, _, a, b in markup.tags
                for attr in ATTRIBUTE.finditer(markup_value[a:b])
                if attr[1].lower() == "style"
            ]
            regions.extend((a, b, False) for role, a, b in markup.scripts if role == "css")
            for left, right, entities in regions:
                if right <= left:
                    continue
                raw = markup_value[left:right]
                mapping = MappedSpans()
                mapping.append_slice(markup_mapping, left, right)
                owned_css.append((mapping[0][0], mapping[len(mapping) - 1][1]))
                if entities:
                    raw, mapping = transformed(raw, mapping, ENTITIES, html.unescape)
                css_roles = css_context(raw).mapped(mapping)
                raw, mapping = transformed(
                    raw, mapping, CSS_ESCAPES, lambda s: escape_value(s, True)
                )
                raw, mapping = transformed(raw, mapping, PERCENT, unquote)
                add(raw, mapping, source, "decoded", syntax_kind="CSS", original_context=css_roles)
        owned_css = merged_spans(owned_css)
        context = (
            original_context
            if original_context is not None
            else language_context(value, syntax_kind or source).mapped(spans)
        )
        comment_spans = merged_spans(comment_code_spans(value)) if source == "HTML_COMMENT" else ()
        inline_code = (
            merged_spans((m.start(1), m.end(1)) for m in re.finditer(r"`([^`\r\n]+)`", value))
            if source in {"JS_COMMENT", "HTML_COMMENT"}
            else ()
        )
        comment_slashes, embedded_flags = (
            embedded_delimiters(value) if source in {"JS_STRING", "JS_EXPRESSION"} else (set(), ())
        )
        for candidate, left, right, explicit in candidates(value, source):
            norm = normalize(candidate)
            if not norm or not spans or left == right:
                continue
            email_domain = (
                not explicit
                and value[max(0, left - 1) : left] == "@"
                and not norm[0].rsplit(".", 1)[-1].isdigit()
                and bool(re.search(r"(?<![\w.+-])[\w+-]+(?:\.[\w+-]+)*@$", value[:left]))
            )
            explicit = explicit or email_domain
            host, registered, address_type = norm
            a, b = expression or (spans[left][0], spans[right - 1][1])
            owned_index = bisect_right(owned_css, (a, float("inf"))) - 1
            if (
                owned_index >= 0
                and a < owned_css[owned_index][1]
                or owned_index + 1 < len(owned_css)
                and owned_css[owned_index + 1][0] < b
            ):
                continue
            # A numeric sentence ending and the next capitalized word can meet
            # only because two literals were joined. No particular word is banned.
            join_index = bisect_right(joins, left)
            join = joins[join_index] if join_index < len(joins) else right
            sentence_join = (
                join < right
                and value[join - 1] == "."
                and value[left : join - 1].isdecimal()
                and value[join : join + 1].isupper()
                and right < len(value)
                and value[right].isspace()
                and left > 0
                and value[left - 1].isspace()
            )
            decision = classify(
                explicit=explicit,
                source=source,
                public_name=public_suffix_allowed(host),
                typed_syntax=contains(context.syntax, a, b) or key_context,
                protected_text=contains(context.protected, a, b),
                comment_code=contains(comment_spans, left, right) or contains(comment_syntax, a, b),
                diagnostic_unknown=diagnostic and not public_suffix_allowed(host),
                sentence_join=sentence_join,
                file_reference=contains(context.relative, a, b)
                or (
                    value[max(0, left - 1) : left] in {"/", "\\"}
                    and not (source == "JS_COMMENT" and value[max(0, left - 2) : left] == "//")
                )
                or bool(re.search(r"sourceMappingURL\s*=\s*$", value[:left])),
                ip_literal=address_type == "ip",
            )
            if explicit == "invalid_url_authority":
                decision = type(decision)("ambiguous", "invalid_url_authority")
            elif contains(regex_flags, a, b) or contains(embedded_flags, left, right):
                decision = type(decision)("syntax", "regex_flags")
            elif (
                explicit
                and left - 2 in comment_slashes
                and value[left - 3 : left - 2] != ":"
                and value[right : right + 1] not in {"/", ":", "?", "#"}
            ):
                decision = type(decision)("ambiguous", "embedded_line_comment")
            elif version_role and left == 0 and right == len(value) and address_type == "ip":
                decision = type(decision)(
                    "ambiguous" if version_role == "possible_version_key" else "syntax",
                    version_role,
                )
            elif email_domain:
                decision = type(decision)("address", "email_domain")
            elif explicit == "citation_url_corroboration":
                decision = type(decision)("address", "citation_url_corroboration")
            if not explicit:
                if address_type == "single_label" and decision.category == "address":
                    decision = type(decision)("ambiguous", "labelled_single_host_candidate")
                if decision.category == "syntax" and contains(ts_syntax_spans, a, b):
                    decision = type(decision)("syntax", "typed_comment_expression")
                decision = text_role(value, left, right) or decision
                if decision.category in {"address", "ambiguous"} and contains(
                    comment_unresolved, a, b
                ):
                    decision = type(decision)("ambiguous", "incomplete_comment_code")
                if (
                    decision.category in {"address", "ambiguous"}
                    and public_suffix_allowed(host)
                    and (
                        (identifier_context and ASCII_HOST.fullmatch(value))
                        or contains(comment_references, a, b)
                        or contains(inline_code, left, right)
                    )
                ):
                    decision = type(decision)("ambiguous", "code_reference_or_hostname")
                if (
                    decision.category in {"address", "ambiguous"}
                    and public_suffix_allowed(host)
                    and not contains(context.protected, a, b)
                    and MIME.guess_type(candidate, strict=False)[0]
                ):
                    decision = type(decision)("ambiguous", "filename_or_hostname")
            if decision.category in {"address", "ambiguous"} and (
                (open_edges[0] and not re.search(r"[/?:#]", value[:left]))
                or (open_edges[1] and right == len(value))
            ):
                decision = type(decision)("ambiguous", "incomplete_hostname_expression")
            host_type = (
                address_type if decision.category == "address" else decision.category + "_candidate"
            )
            if (
                address_type != "ip"
                and not public_suffix_allowed(host)
                and decision.category in {"address", "ambiguous"}
            ):
                host_type = "nonpublic_candidate"
            line, column = positions.locate(a)
            item = Mention(
                host,
                registered,
                host_type,
                a,
                b,
                line,
                column,
                source,
                method,
                text[max(0, a - 80) : min(len(text), b + 80)],
                address_type,
                decision.category,
                decision.reason,
            )
            key = (host, a, b, source)
            if key not in results or (explicit and results[key].reason != "url_authority"):
                results[key] = item

    def scan(
        raw,
        start,
        source,
        token_kind="text",
        method="raw",
        syntax_kind=None,
        key_context=False,
        diagnostic=False,
        open_edges=(False, False),
    ):
        # A JS comment delimiter is not a protocol-relative URL prefix.
        if source == "JS_COMMENT" and raw.startswith("//"):
            raw, start = raw[2:], start + 2
        value, spans = decoded(raw, start, token_kind)
        # Parse attribute boundaries before entity decoding can introduce literal quotes.
        original_context = (
            language_context(raw, syntax_kind or source).mapped(OriginalSpans(start, len(raw)))
            if source == "HTML" or token_kind == "css"
            else None
        )
        add(
            value,
            spans,
            source,
            method if value == raw else "decoded",
            syntax_kind=syntax_kind,
            original_context=original_context,
            key_context=key_context,
            diagnostic=diagnostic,
            open_edges=open_edges,
            markup_source=(raw, OriginalSpans(start, len(raw))) if source == "HTML" else None,
        )

    excluded, regions = [], []
    if kind == "json":
        for a, b, value, mapping in json_sources(text):
            excluded.append((a, b))
            for mention in extract(value, "js"):
                start, end = mapping[mention.start][0], mapping[mention.end - 1][1]
                line, column = positions.locate(start)
                moved = replace(
                    mention,
                    start=start,
                    end=end,
                    line=line,
                    column=column,
                    evidence=text[max(0, start - 80) : min(len(text), end + 80)],
                )
                results[(moved.host, start, end, moved.source)] = moved
    elif kind == "html":
        markup = Markup(text)
        for a, b in markup.comments:
            regions.append((a, b, "HTML_COMMENT", "html"))
        for script_kind, a, b in markup.scripts:
            excluded.append((a, b))
            for mention in extract(text[a:b], script_kind):
                start, end = a + mention.start, a + mention.end
                line, column = positions.locate(start)
                moved = replace(
                    mention,
                    start=start,
                    end=end,
                    line=line,
                    column=column,
                    evidence=text[max(0, start - 80) : min(len(text), end + 80)],
                )
                results[(moved.host, start, end, moved.source)] = moved
        for _, _, a, b in markup.tags:
            tag = text[a:b]
            for match in re.finditer(
                r"\bon\w+\s*=\s*([\"'])(.*?)\1", tag, re.IGNORECASE | re.DOTALL
            ):
                attribute, mapping = transformed(
                    match[2],
                    OriginalSpans(a + match.start(2), len(match[2])),
                    ENTITIES,
                    html.unescape,
                )
                # Keep the outer occurrence as syntax/ambiguous evidence, never
                # let HTML text classification override the event's JS role.
                event_mentions = extract(attribute, "js")
                event_roles = {(m.host, m.start, m.end): m for m in event_mentions}
                event_tree = Parser(Language(tree_sitter_javascript.language())).parse(
                    attribute.encode()
                )
                for mention in extract(attribute, "text"):
                    parsed = event_roles.get((mention.host, mention.start, mention.end))
                    start, end = mapping[mention.start][0], mapping[mention.end - 1][1]
                    line, column = positions.locate(start)
                    category = "ambiguous" if event_tree.root_node.has_error else "syntax"
                    owned = parsed or replace(
                        mention,
                        category=category,
                        host_type=category + "_candidate",
                        reason="event_attribute_role",
                    )
                    moved = replace(
                        owned,
                        start=start,
                        end=end,
                        line=line,
                        column=column,
                        source="HTML_EVENT" if parsed else "HTML",
                        evidence=text[max(0, start - 80) : min(len(text), end + 80)],
                    )
                    results[(moved.host, start, end, moved.source)] = moved
                excluded.append((a + match.start(2), a + match.end(2)))
                for mention in event_mentions:
                    start, end = mapping[mention.start][0], mapping[mention.end - 1][1]
                    line, column = positions.locate(start)
                    moved = replace(
                        mention,
                        start=start,
                        end=end,
                        line=line,
                        column=column,
                        source="HTML_EVENT",
                        evidence=text[max(0, start - 80) : min(len(text), end + 80)],
                    )
                    results[(moved.host, start, end, moved.source)] = moved
    elif kind == "js":
        data = text.encode("utf-8")
        tree = Parser(Language(tree_sitter_javascript.language())).parse(data)
        constants = {}
        parents = {}
        scopes = {}
        members = {}
        comments = []
        style_contexts = {}
        key_contexts = {}
        diagnostic_contexts = {}
        selector_contexts = {}
        version_roles = {}
        flag_spans = []
        analysis = [(tree.root_node, False)]
        while analysis:
            node, visited = analysis.pop()
            if not visited:
                parent = parents.get(node.id)
                scopes[node.id] = (
                    node.id
                    if node.type in {"program", "statement_block"}
                    else scopes[parent.id]
                    if parent
                    else node.id
                )
                if node.type == "member_expression" and not node.has_error:
                    raw_member = data[node.start_byte : node.end_byte].decode("utf-8")
                    if re.fullmatch(r"[\w$]+(?:\.[\w$]+)+", raw_member):
                        members.setdefault(scopes[node.id], set()).add(raw_member)
                if node.type == "comment":
                    comments.append(node)
                if node.type == "regex_flags" and not parent.has_error:
                    flag_spans.append(
                        (positions.character(node.start_byte), positions.character(node.end_byte))
                    )
                if (
                    node.type == "pair"
                    and (key := node.child_by_field_name("key"))
                    and key.text.strip(b"\"'") == b"versions"
                    and parent.type == "object"
                ):
                    version_roles.update(version_slots(parent))
                style_contexts[node.id] = (
                    style_contexts[parent.id]
                    if parent and parent.type in {"binary_expression", "parenthesized_expression"}
                    else js_style_context(node, data, parents)
                )
                key_contexts[node.id] = (
                    key_contexts[parent.id]
                    if parent and parent.type in {"binary_expression", "parenthesized_expression"}
                    else js_key_context(node, data, parents)
                )
                diagnostic_contexts[node.id] = (
                    diagnostic_contexts[parent.id]
                    if parent and parent.type in {"binary_expression", "parenthesized_expression"}
                    else js_diagnostic_context(node, data, parents)
                )
                selector_contexts[node.id] = (
                    selector_contexts[parent.id]
                    if parent and parent.type in {"binary_expression", "parenthesized_expression"}
                    else js_selector_context(node, data, parents)
                )
                if node.type == "comment":
                    regions.append(
                        (
                            positions.character(node.start_byte),
                            positions.character(node.end_byte),
                            "JS_COMMENT",
                            "text",
                        )
                    )
                analysis.append((node, True))
                parents.update((c.id, node) for c in node.named_children)
                analysis.extend((c, False) for c in node.named_children)
                continue
            constant = node.type == "string" or (
                node.type == "template_string"
                and not any(c.type == "template_substitution" for c in node.named_children)
            )
            if node.type == "parenthesized_expression":
                children = [c for c in node.named_children if c.type != "comment"]
                constant = len(children) == 1 and constants[children[0].id]
            elif node.type == "binary_expression":
                operator = node.child_by_field_name("operator")
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                constant = bool(
                    operator
                    and left
                    and right
                    and data[operator.start_byte : operator.end_byte] == b"+"
                    and constants[left.id]
                    and constants[right.id]
                )
            constants[node.id] = constant
        regex_flags = merged_spans(flag_spans)
        references = []
        for node in comments:
            start, end = positions.character(node.start_byte), positions.character(node.end_byte)
            raw = text[start:end]
            for match in ASCII_HOST.finditer(raw):
                # Local exact-case evidence only downgrades an occurrence; it
                # never excludes it or propagates across lexical blocks/files.
                if match[0] in members.get(scopes[node.id], ()):
                    before = raw[: match.start()]
                    if re.search(r"(?:https?|wss?)://$", before, re.IGNORECASE):
                        continue
                    if re.search(
                        r"(?:\b(?:domain|hostname|host|website|example)\b|域名|主机|网址|示例)[^.;\n]*$",
                        before,
                        re.IGNORECASE,
                    ):
                        continue
                    references.append((start + match.start(), start + match.end()))
        comment_references = merged_spans(references)
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            a, b = positions.character(node.start_byte), positions.character(node.end_byte)
            if node.type == "comment":
                continue
            if node.type == "number":
                excluded.append((a, b))
                continue
            if node.type == "member_expression":
                # Dot-property syntax is not a hostname, but nested strings still get scanned.
                excluded.append((a, b))
            if node.type in {"string", "template_string"}:
                excluded.append((a, b))
                if node.type == "string" or not any(
                    c.type == "template_substitution" for c in node.named_children
                ):
                    value, spans = decoded(text[a + 1 : b - 1], a + 1, "js")
                    role = (
                        "CSS"
                        if style_contexts[node.id]
                        else ("SELECTOR" if selector_contexts[node.id] else "JS_STRING")
                    )
                    original_context = language_context(value, role).mapped(spans)
                    markup_source = (value, spans)
                    if role == "CSS":
                        value, spans = transformed(
                            value, spans, CSS_ESCAPES, lambda raw: escape_value(raw, True)
                        )
                    if "<" in value:
                        value, spans = transformed(value, spans, ENTITIES, html.unescape)
                    add(
                        value,
                        spans,
                        "JS_STRING",
                        "js_decode" if value == text[a + 1 : b - 1] else "decoded",
                        syntax_kind="CSS"
                        if style_contexts[node.id]
                        else ("SELECTOR" if selector_contexts[node.id] else None),
                        original_context=original_context,
                        key_context=key_contexts[node.id],
                        diagnostic=diagnostic_contexts[node.id],
                        markup_source=markup_source,
                        identifier_context=js_identifier_context(node, data, parents),
                        open_edges=js_open_edges(node, data, parents),
                        version_role=version_roles.get(node.id),
                    )
                else:
                    left = a + 1
                    for child in node.named_children:
                        if child.type == "template_substitution":
                            right = positions.character(child.start_byte)
                            scan(
                                text[left:right],
                                left,
                                "JS_STRING",
                                "js",
                                "js_decode",
                                syntax_kind="CSS" if style_contexts[node.id] else None,
                                key_context=key_contexts[node.id],
                                diagnostic=diagnostic_contexts[node.id],
                                open_edges=(left != a + 1, True),
                            )
                            left = positions.character(child.end_byte)
                    scan(
                        text[left : b - 1],
                        left,
                        "JS_STRING",
                        "js",
                        "js_decode",
                        syntax_kind="CSS" if style_contexts[node.id] else None,
                        key_context=key_contexts[node.id],
                        diagnostic=diagnostic_contexts[node.id],
                        open_edges=(left != a + 1, js_open_edges(node, data, parents)[1]),
                    )
                    stack.extend(reversed(node.named_children))
                continue
            if node.type == "binary_expression" and constants[node.id]:
                pending, pieces, valid = [node], [], True
                mapping = MappedSpans()
                literals = []
                joins = []
                while pending and valid:
                    current = pending.pop()
                    if current.type == "parenthesized_expression":
                        pending.extend(
                            reversed([c for c in current.named_children if c.type != "comment"])
                        )
                    elif current.type == "binary_expression":
                        operator = current.child_by_field_name("operator")
                        if (
                            operator is None
                            or data[operator.start_byte : operator.end_byte] != b"+"
                        ):
                            valid = False
                        else:
                            pending.extend(
                                [
                                    current.child_by_field_name("right"),
                                    current.child_by_field_name("left"),
                                ]
                            )
                    elif current.type == "string" or (
                        current.type == "template_string"
                        and not any(
                            c.type == "template_substitution" for c in current.named_children
                        )
                    ):
                        literals.append(current)
                        left = positions.character(current.start_byte) + 1
                        right = positions.character(current.end_byte) - 1
                        piece, spans = decoded(text[left:right], left, "js")
                        joins.append(len(mapping))
                        pieces.append(piece)
                        mapping.append_slice(spans, 0, len(piece))
                    else:
                        valid = False
                if valid:
                    value = "".join(pieces)
                    if is_svg_path(value):
                        # The path owns its fragments, but comments are scanned separately.
                        excluded.append((a, b))
                        continue
                    role = (
                        "CSS"
                        if style_contexts[node.id]
                        else ("SELECTOR" if selector_contexts[node.id] else "JS_EXPRESSION")
                    )
                    context = language_context(value, role).mapped(mapping)
                    if role == "CSS":
                        value, mapping = transformed(
                            value, mapping, CSS_ESCAPES, lambda raw: escape_value(raw, True)
                        )
                    add(
                        value,
                        mapping,
                        "JS_EXPRESSION",
                        "concat",
                        None,
                        syntax_kind="CSS"
                        if style_contexts[node.id]
                        else ("SELECTOR" if selector_contexts[node.id] else None),
                        key_context=key_contexts[node.id],
                        diagnostic=diagnostic_contexts[node.id],
                        joins=joins if role != "CSS" else (),
                        original_context=context,
                        identifier_context=js_identifier_context(node, data, parents),
                        open_edges=js_open_edges(node, data, parents),
                    )
                    # The complete expression owns its nested concatenations; scan literals only.
                    stack.extend(reversed(literals))
                    continue
            stack.extend(reversed(node.named_children))

    if kind == "js":
        blocks = []
        for node in sorted(comments, key=lambda n: n.start_byte):
            a, b = positions.character(node.start_byte), positions.character(node.end_byte)
            parent = parents.get(node.id)
            container = (
                "array" if parent and parent.type == "array" and not parent.has_error else None
            )
            if (
                blocks
                and text[a:b].startswith("//")
                and text[blocks[-1][0] : blocks[-1][1]].startswith("//")
                and blocks[-1][2] == container
                and not text[blocks[-1][1] : a].strip()
            ):
                blocks[-1] = (blocks[-1][0], b, container)
            else:
                blocks.append((a, b, container))
        complete_blocks = {(a, b) for a, b, _ in blocks}
        comment_syntax = merged_spans(
            [
                (a + left, a + right)
                for a, b, container in blocks
                for left, right in comment_code_spans(text[a:b], container=container)
            ]
            + [
                (positions.character(left), positions.character(right))
                for node in comments
                if (positions.character(node.start_byte), positions.character(node.end_byte))
                in complete_blocks
                for left, right in bound_comment_arguments(node, data)
            ]
        )
        comment_unresolved = merged_spans(
            (a + left, a + right)
            for a, b, _ in blocks
            for left, right in unresolved_comment_members(text[a:b])
        )

        from .syntax import locate_ts_comment_segments

        ts_syntax_spans = merged_spans(
            span
            for segment in locate_ts_comment_segments(text, tree.root_node)
            if segment.is_valid
            for span in segment.all_member_spans
        )
        if ts_syntax_spans:
            comment_syntax = merged_spans(comment_syntax + ts_syntax_spans)
            comment_unresolved = merged_spans(
                (s, e)
                for s, e in comment_unresolved
                if not any(ts_s <= s and e <= ts_e for ts_s, ts_e in ts_syntax_spans)
            )

    # Interval sweep: no per-candidate full-result relabeling or prefix decoding.
    for a, b, source, token_kind in regions:
        scan(text[a:b], a, source, token_kind)
        excluded.append((a, b))
    intervals = sorted(excluded)
    cursor = 0
    for a, b in intervals:
        if a > cursor:
            scan(
                text[cursor:a],
                cursor,
                kind.upper(),
                kind if kind in {"html", "json", "css"} else "text",
            )
        cursor = max(cursor, b)
    if cursor < len(text):
        scan(
            text[cursor:], cursor, kind.upper(), kind if kind in {"html", "json", "css"} else "text"
        )

    # Only identical positions may be merged. A concatenation enclosing a
    # comment is different evidence, even when both mention the same host.
    unique = {}
    for item in results.values():
        key = (item.host, item.start, item.end)
        previous = unique.get(key)
        if previous is None or (
            item.reason == "url_authority" and previous.reason != "url_authority"
        ):
            unique[key] = item
    return sorted(unique.values(), key=lambda m: (m.start, m.host, m.method))
