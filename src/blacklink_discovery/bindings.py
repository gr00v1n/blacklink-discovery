"""Multi-fragment binding and cross-module scope analysis.

This module provides immutable, read-only AST-level declaration and binding
tracking for JavaScript and source-map catalog units. It does not perform
speculative heuristics, name broadcasting, or candidate deletion.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any

import tree_sitter_javascript
from tree_sitter import Language, Node, Parser

from .extract import JSON_ESCAPE, OriginalSpans, transformed
from .text import Positions

_JS_LANGUAGE = Language(tree_sitter_javascript.language())


def _make_parser() -> Parser:
    return Parser(_JS_LANGUAGE)


@dataclass(frozen=True)
class ScopeIdentity:
    module: str
    source_index: int | None
    logical_path: str
    scope_id: str
    name: str
    text_hash: str = ""
    source_root: str = ""


@dataclass
class SourceUnit:
    logical_path: str
    text: str
    source_index: int | None = None
    carrier_range: tuple[int, int] | None = None
    spans: Any = None  # OriginalSpans or MappedSpans
    source_root: str = ""
    content_unavailable: bool = False
    text_hash: str = field(init=False)
    _tree: Any = field(default=None, repr=False)
    _positions: Positions | None = field(default=None, repr=False)
    _bytes: bytes | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        self.text_hash = hashlib.sha256(self.text.encode("utf-8")).hexdigest()

    @property
    def module_identity(self) -> dict[str, Any]:
        return {
            "source_root": self.source_root,
            "logical_path": self.logical_path,
            "source_index": self.source_index,
            "text_hash": self.text_hash,
        }

    @property
    def identity_key(self) -> str:
        return f"{self.source_root}:{self.source_index}:{self.logical_path}:{self.text_hash}"

    def get_bytes(self) -> bytes:
        if self._bytes is None:
            self._bytes = self.text.encode("utf-8")
        return self._bytes

    def get_positions(self) -> Positions:
        if self._positions is None:
            self._positions = Positions(self.text)
        return self._positions

    def get_tree(self) -> Any:
        if self._tree is None:
            parser = _make_parser()
            self._tree = parser.parse(self.get_bytes())
        return self._tree

    def char_to_byte(self, char_offset: int) -> int:
        if char_offset <= 0:
            return 0
        if char_offset >= len(self.text):
            return len(self.get_bytes())
        return len(self.text[:char_offset].encode("utf-8"))

    def byte_to_char(self, byte_offset: int) -> int:
        return self.get_positions().character(byte_offset)

    def source_to_carrier(self, start: int, end: int) -> tuple[int, int]:
        """Map source character slice [start, end) to carrier coordinates.

        Strictly rejects out-of-range boundaries without clamping.
        """
        if start < 0 or end < start:
            raise ValueError(f"Illegal source range: [{start}, {end})")
        if self.spans is None:
            if self.carrier_range:
                base, limit = self.carrier_range
                c_start = base + start
                c_end = base + end
                if c_end > limit:
                    raise ValueError(
                        f"Range [{start}, {end}) exceeds carrier limit {limit} (carrier base {base})"
                    )
                return c_start, c_end
            if end > len(self.text):
                raise ValueError(
                    f"Range [{start}, {end}) exceeds source text length {len(self.text)}"
                )
            return start, end

        span_len = len(self.spans)
        if start > span_len or end > span_len:
            raise ValueError(f"Range [{start}, {end}) exceeds span count {span_len}")
        if span_len == 0:
            if start == 0 and end == 0:
                return 0, 0
            raise ValueError(f"Cannot map range [{start}, {end}) on empty spans")
        if start == end:
            pos = self.spans[start][0] if start < span_len else self.spans[-1][1]
            return pos, pos

        c_start = self.spans[start][0]
        c_end = self.spans[end - 1][1]
        return c_start, c_end

    def carrier_to_source(self, c_start: int, c_end: int) -> tuple[int, int] | None:
        """Map carrier coordinates [c_start, c_end) to source coordinates.

        Strictly rejects coordinates outside known carrier boundaries without containment fallback.
        """
        if c_start < 0 or c_end < c_start:
            return None
        if self.carrier_range:
            b_start, b_end = self.carrier_range
            if c_start < b_start or c_end > b_end:
                return None
        if self.spans is None:
            if self.carrier_range:
                b_start, b_end = self.carrier_range
                return c_start - b_start, c_end - b_start
            return None
        span_len = len(self.spans)
        s_start = next((i for i in range(span_len) if self.spans[i][0] == c_start), None)
        s_end = next((i + 1 for i in range(span_len) if self.spans[i][1] == c_end), None)
        if s_start is not None and s_end is not None:
            return s_start, s_end
        return None


def _escape_diagnostic_key(key: str) -> str:
    """Safely escape an untrusted JSON object key to ASCII for diagnostics."""
    return key.encode("unicode_escape").decode("ascii")


def _decode_source_map_contents(
    json_text: str,
) -> tuple[dict[int, tuple[int, int, str, Any]], list[str]]:
    """Decode top-level sourcesContent string entries preserving exact carrier spans.

    Maps index in sourcesContent -> (offset, end, decoded_value, spans).
    Advances index monotonically for null/non-string entries to maintain 1:1
    index correspondence with the sources array.
    Rejects nested sourcesContent or duplicate top-level keys to prevent ambiguity.
    """
    decoder = json.JSONDecoder()
    diagnostics: list[str] = []
    idx = 0
    while idx < len(json_text) and json_text[idx].isspace():
        idx += 1
    if idx >= len(json_text) or json_text[idx] != "{":
        return {}, ["invalid_sourcemap_non_object"]
    idx += 1

    top_level_keys: set[str] = set()
    result: dict[int, tuple[int, int, str, Any]] = {}
    duplicate_sources_content = False

    while idx < len(json_text):
        while idx < len(json_text) and json_text[idx].isspace():
            idx += 1
        if idx < len(json_text) and json_text[idx] == "}":
            break
        try:
            key, idx = decoder.raw_decode(json_text, idx)
        except (ValueError, json.JSONDecodeError):
            diagnostics.append("sourcemap_json_syntax_error")
            break
        if not isinstance(key, str):
            diagnostics.append("sourcemap_key_not_string")
            break

        if key in top_level_keys:
            safe_key = _escape_diagnostic_key(key)
            diagnostics.append(f"sourcemap_duplicate_top_level_key_{safe_key}")
            if key == "sourcesContent":
                duplicate_sources_content = True
        top_level_keys.add(key)

        while idx < len(json_text) and json_text[idx].isspace():
            idx += 1
        if idx >= len(json_text) or json_text[idx] != ":":
            diagnostics.append("sourcemap_colon_missing")
            break
        idx += 1

        while idx < len(json_text) and json_text[idx].isspace():
            idx += 1

        if key == "sourcesContent":
            if duplicate_sources_content:
                try:
                    _, idx = decoder.raw_decode(json_text, idx)
                except (ValueError, json.JSONDecodeError):
                    break
                continue

            if idx < len(json_text) and json_text[idx] == "[":
                idx += 1  # consume '['
                c_idx = 0
                while idx < len(json_text):
                    while idx < len(json_text) and json_text[idx].isspace():
                        idx += 1
                    if idx < len(json_text) and json_text[idx] == "]":
                        idx += 1
                        break
                    elem_start = idx
                    try:
                        content, next_idx = decoder.raw_decode(json_text, idx)
                    except (ValueError, json.JSONDecodeError):
                        diagnostics.append(f"sourcesContent_decode_error_at_index_{c_idx}")
                        break

                    if content is None:
                        diagnostics.append(f"sourcesContent_null_at_index_{c_idx}")
                    elif isinstance(content, str):
                        try:
                            content.encode("utf-8")
                        except UnicodeEncodeError:
                            diagnostics.append(f"sourcesContent_unicode_error_at_index_{c_idx}")
                        else:
                            value, spans = transformed(
                                json_text[elem_start + 1 : next_idx - 1],
                                OriginalSpans(elem_start + 1, next_idx - elem_start - 2),
                                JSON_ESCAPE,
                                lambda raw: json.loads('"' + raw + '"'),
                            )
                            result[c_idx] = (elem_start, next_idx, value, spans)
                    else:
                        diagnostics.append(f"sourcesContent_non_string_at_index_{c_idx}")

                    c_idx += 1
                    idx = next_idx
                    while idx < len(json_text) and json_text[idx].isspace():
                        idx += 1
                    if idx < len(json_text) and json_text[idx] == ",":
                        idx += 1
                    elif idx < len(json_text) and json_text[idx] == "]":
                        idx += 1
                        break
            else:
                diagnostics.append("sourcesContent_not_array")
                try:
                    _, idx = decoder.raw_decode(json_text, idx)
                except (ValueError, json.JSONDecodeError):
                    break
        else:
            try:
                _, idx = decoder.raw_decode(json_text, idx)
            except (ValueError, json.JSONDecodeError):
                safe_key = _escape_diagnostic_key(key)
                diagnostics.append(f"sourcemap_value_decode_error_for_{safe_key}")
                break

        while idx < len(json_text) and json_text[idx].isspace():
            idx += 1
        if idx < len(json_text) and json_text[idx] == ",":
            idx += 1

    if duplicate_sources_content:
        result = {}

    return result, diagnostics


class Catalog:
    def __init__(self, source_root: str = "", carrier_hash: str | None = None) -> None:
        self.source_root: str = source_root
        self.carrier_hash: str | None = carrier_hash
        self.units: list[SourceUnit] = []
        self.by_path: dict[str, list[SourceUnit]] = {}
        self.by_index: dict[int, SourceUnit] = {}
        self.by_hash: dict[str, SourceUnit] = {}
        self.dependency_hashes: dict[str, str] = {}
        self.diagnostics: list[str] = []
        self._export_cache: dict[str, list[dict[str, Any]]] = {}
        self._import_cache: dict[str, list[dict[str, Any]]] = {}

    def add_unit(self, unit: SourceUnit) -> None:
        self.units.append(unit)
        norm = posixpath.normpath(unit.logical_path)

        def _register(p: str) -> None:
            bucket = self.by_path.setdefault(p, [])
            if unit not in bucket:
                bucket.append(unit)

        _register(norm)
        if unit.logical_path != norm:
            _register(unit.logical_path)
        if unit.source_root:
            combined = posixpath.normpath(posixpath.join(unit.source_root, unit.logical_path))
            _register(combined)

        if unit.source_index is not None:
            self.by_index[unit.source_index] = unit
        self.by_hash[unit.text_hash] = unit
        dep_key = f"{unit.source_root}:{unit.source_index}:{unit.logical_path}:{unit.text_hash}"
        self.dependency_hashes[dep_key] = unit.text_hash

    def resolve_import(
        self, from_path: str, specifier: str
    ) -> tuple[SourceUnit | None, str | None]:
        """Statically resolve an import specifier relative to from_path.

        Does not guess speculative parent directories ('../').
        Returns (unit, None) on unique match, or (None, diagnostic_reason)
        on missing, ambiguous, or duplicate matches.
        """
        if specifier.startswith("."):
            base_dir = posixpath.dirname(from_path)
            cand = posixpath.normpath(posixpath.join(base_dir, specifier))
        else:
            cand = posixpath.normpath(specifier)

        candidates = [
            cand,
            cand + ".js",
            cand + ".ts",
            posixpath.join(cand, "index.js"),
            posixpath.join(cand, "index.ts"),
        ]

        found_units: list[SourceUnit] = []
        for c in candidates:
            units = self.by_path.get(c, [])
            if len(units) > 1:
                return (
                    None,
                    f"duplicate_module: multiple units registered for path '{c}'",
                )
            for u in units:
                if u not in found_units:
                    found_units.append(u)

        if not found_units:
            return None, "missing_module"
        if len(found_units) > 1:
            paths = ", ".join(f"'{u.logical_path}'" for u in found_units)
            return (
                None,
                f"ambiguous_resolution: multiple modules match specifier '{specifier}' ({paths})",
            )

        return found_units[0], None

    def get_exports(self, unit: SourceUnit) -> list[dict[str, Any]]:
        """Extract and cache structured exports from a SourceUnit by module identity."""
        cache_key = unit.identity_key
        if cache_key in self._export_cache:
            return self._export_cache[cache_key]
        exports = find_exported_symbols(unit)
        self._export_cache[cache_key] = exports
        return exports

    def get_imports(self, unit: SourceUnit) -> list[dict[str, Any]]:
        """Extract and cache structured imports from a SourceUnit by module identity."""
        cache_key = unit.identity_key
        if cache_key in self._import_cache:
            return self._import_cache[cache_key]
        imports = find_imported_symbols(unit)
        self._import_cache[cache_key] = imports
        return imports

    @classmethod
    def from_source_map(cls, json_text: str) -> Catalog:
        carrier_hash = hashlib.sha256(json_text.encode("utf-8")).hexdigest()
        try:
            doc = json.loads(json_text)
        except (ValueError, json.JSONDecodeError):
            cat = cls(carrier_hash=carrier_hash)
            cat.diagnostics.append("invalid_sourcemap_syntax")
            return cat

        if not isinstance(doc, dict):
            cat = cls(carrier_hash=carrier_hash)
            cat.diagnostics.append("invalid_sourcemap_non_object")
            return cat

        source_root = doc.get("sourceRoot") or ""
        cat = cls(source_root=source_root, carrier_hash=carrier_hash)
        sources = doc.get("sources", [])
        contents = doc.get("sourcesContent", [])
        if (
            not isinstance(source_root, str)
            or not isinstance(sources, list)
            or not isinstance(contents, list)
        ):
            cat.diagnostics.append("invalid_sourcemap_shape")
            return cat
        if any(not isinstance(path, str) for path in sources):
            cat.diagnostics.append("invalid_source_path")
            return cat
        try:
            source_root.encode("utf-8")
            for path in sources:
                path.encode("utf-8")
        except UnicodeEncodeError:
            cat.source_root = ""
            cat.diagnostics.append("invalid_source_path_unicode")
            return cat
        if not sources:
            sources = [f"source-{index}.js" for index in range(len(contents))]

        decoded_by_idx, decode_diags = _decode_source_map_contents(json_text)
        cat.diagnostics.extend(decode_diags)

        for i, path in enumerate(sources):
            if i in decoded_by_idx:
                c_start, c_end, val, spans = decoded_by_idx[i]
                unit = SourceUnit(
                    logical_path=path,
                    text=val,
                    source_index=i,
                    carrier_range=(c_start, c_end),
                    spans=spans,
                    source_root=source_root,
                    content_unavailable=False,
                )
            else:
                unit = SourceUnit(
                    logical_path=path,
                    text="",
                    source_index=i,
                    source_root=source_root,
                    content_unavailable=True,
                )
                if (
                    i < len(contents)
                    and contents[i] is not None
                    and not isinstance(contents[i], str)
                ):
                    cat.diagnostics.append(f"sourcesContent[{i}] is not a string")
                elif i < len(contents) and contents[i] is None:
                    cat.diagnostics.append(f"sourcesContent[{i}] is null")
                elif i < len(contents):
                    cat.diagnostics.append(f"sourcesContent[{i}] decode rejected")
                else:
                    cat.diagnostics.append(f"sourcesContent missing entry for index {i}")

            cat.add_unit(unit)
        return cat

    @classmethod
    def from_text(cls, text: str, logical_path: str = "carrier.js", kind: str = "js") -> Catalog:
        carrier_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
        cat = cls(carrier_hash=carrier_hash)
        unit = SourceUnit(
            logical_path=logical_path,
            text=text,
            source_index=0,
            carrier_range=(0, len(text)),
            content_unavailable=False,
        )
        cat.add_unit(unit)
        return cat


# Lexical Scope Analyzer & AST Resolvers


def find_enclosing_node(node: Node, types: set[str]) -> Node | None:
    curr = node.parent
    while curr:
        if curr.type in types:
            return curr
        curr = curr.parent
    return None


def get_node_text(node: Node, unit: SourceUnit) -> str:
    start_char = unit.byte_to_char(node.start_byte)
    end_char = unit.byte_to_char(node.end_byte)
    return unit.text[start_char:end_char]


def is_write_assignment_target(node: Node) -> bool:
    """Check if node is the target of a pure write (e.g. `obj.prop = ...`, `delete obj.prop`, destructuring).

    Parentheses are transparent.
    Delete and pure assignment/destructuring targets are excluded as pure writes.
    Compound assignments (e.g. `p.name += 1`) and object reads (e.g. `p.name.x = 1`)
    remain reads (return False).
    """
    # 1. Check delete operator
    curr: Node | None = node
    while curr and curr.parent and curr.parent.type == "parenthesized_expression":
        curr = curr.parent
    if curr and curr.parent and curr.parent.type == "unary_expression":
        arg = curr.parent.child_by_field_name("argument")
        if arg == curr:
            op = curr.parent.child_by_field_name("operator")
            if (op and op.text == b"delete") or any(
                c.text == b"delete" for c in curr.parent.children
            ):
                return True

    # 2. Check assignment target / destructuring pattern
    curr = node
    while curr and curr.parent:
        p = curr.parent
        if p.type == "parenthesized_expression":
            curr = p
            continue
        if p.type in {"array_pattern", "object_pattern", "rest_pattern", "object", "array"}:
            curr = p
            continue
        if p.type in {"pair_pattern", "pair"}:
            if p.child_by_field_name("value") == curr:
                curr = p
                continue
            return False
        if p.type in {"assignment_pattern", "object_assignment_pattern"}:
            if p.child_by_field_name("left") == curr:
                curr = p
                continue
            return False
        break

    if (
        curr
        and curr.parent
        and curr.parent.type == "assignment_expression"
        and curr.parent.child_by_field_name("left") == curr
    ):
        op = curr.parent.child_by_field_name("operator")
        op_text = op.text if op else None
        if not op_text:
            for c in curr.parent.children:
                if not c.is_named and c.text in {b"=", b"+=", b"-=", b"*=", b"/=", b"%="}:
                    op_text = c.text
                    break
        if op_text == b"=":
            return True

    return False


_UNICODE_ESCAPE_RE = re.compile(r"\\u(?:([0-9a-fA-F]{4})|\{([0-9a-fA-F]+)\})")


def decode_js_identifier(raw: bytes | str) -> tuple[str | None, bool]:
    """Decode a JavaScript identifier that may contain Unicode escapes.

    Returns (decoded_string, has_escape).
    If decoding fails or has invalid escape sequence, returns (None, True).
    """
    if isinstance(raw, bytes):
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None, True
    else:
        s = raw

    if "\\" not in s:
        return s, False

    def _replace(m: re.Match[str]) -> str:
        hex_str = m.group(1) or m.group(2)
        code_point = int(hex_str, 16)
        if code_point > 0x10FFFF:
            raise ValueError(f"Code point out of range: {code_point}")
        return chr(code_point)

    try:
        decoded = _UNICODE_ESCAPE_RE.sub(_replace, s)
        if "\\" in decoded:
            return None, True
        return decoded, True
    except ValueError:
        return None, True


def _match_identifier(node: Node, target_name: str) -> tuple[bool, bool]:
    """Check if identifier node matches target_name, taking Unicode escapes into account.

    Returns (matches, is_escaped).
    """
    if node.type not in {"identifier", "shorthand_property_identifier_pattern"}:
        return False, False
    raw = node.text
    if b"\\" not in raw:
        try:
            return raw.decode("utf-8") == target_name, False
        except UnicodeDecodeError:
            return False, False
    decoded, _ = decode_js_identifier(raw)
    if decoded is None:
        return True, True
    if decoded == target_name:
        return True, True
    return False, True


def _unwrap_single_expression(node: Node | None) -> Node | None:
    """Unwrap transparent parenthesized expressions, ignoring comments and requiring exactly one expression."""
    curr = node
    while curr and curr.type == "parenthesized_expression":
        children = [c for c in curr.named_children if c.type != "comment"]
        curr = children[0] if len(children) == 1 else None
    return curr


def _scope_has_direct_eval(scope_node: Node) -> bool:
    """Check if scope_node directly calls eval, skipping nested functions and classes."""
    body = (
        scope_node.child_by_field_name("body")
        if scope_node.type in {"function_declaration", "function_expression"}
        else scope_node
    )
    if not body:
        return False
    stack = list(body.named_children)
    while stack:
        n = stack.pop()
        if n.type == "method_definition":
            name_node = n.child_by_field_name("name")
            if name_node:
                stack.append(name_node)
            continue
        if n.type in {
            "function_declaration",
            "function_expression",
            "arrow_function",
            "generator_function_declaration",
            "generator_function",
            "class_declaration",
            "class",
            "class_static_block",
            "static_block",
        }:
            continue
        if n.type == "call_expression":
            fn = n.child_by_field_name("function")
            fn = _unwrap_single_expression(fn)
            if fn and fn.type == "identifier":
                raw = fn.text
                if raw == b"eval":
                    return True
                if b"\\" in raw:
                    decoded, _ = decode_js_identifier(raw)
                    if decoded == "eval":
                        return True
        stack.extend(n.named_children)
    return False


def get_object_read_target_identifiers(expr: Node) -> list[Node]:
    """Extract candidate owner identifier nodes from the object expression of a subscript.

    Allows ONLY identifier, parenthesized expressions, and consequence/alternative
    branches of ternary expressions. Rejects call expressions, member expressions,
    sequence expressions, etc.
    """
    if expr.type == "identifier":
        return [expr]
    if expr.type == "parenthesized_expression":
        children = [c for c in expr.named_children if c.type != "comment"]
        if len(children) == 1:
            return get_object_read_target_identifiers(children[0])
        return []
    if expr.type == "ternary_expression":
        cons = expr.child_by_field_name("consequence")
        alt = expr.child_by_field_name("alternative")
        res: list[Node] = []
        if cons:
            res.extend(get_object_read_target_identifiers(cons))
        if alt:
            res.extend(get_object_read_target_identifiers(alt))
        return res
    return []


def _collect_function_vars(fn_node: Node, name: str) -> tuple[list[tuple[Node, bool]], str | None]:
    """Find all var declarations of `name` within fn_node, skipping nested functions and classes.

    Returns: (list of (declarator_node, is_nested), error_string_or_none)
    """
    body = fn_node.child_by_field_name("body")
    if not body:
        return [], None
    res: list[tuple[Node, bool]] = []
    stack = list(body.named_children)
    while stack:
        n = stack.pop()
        if n.type in {
            "function_declaration",
            "function_expression",
            "arrow_function",
            "method_definition",
            "generator_function_declaration",
            "generator_function",
            "class_declaration",
            "class",
            "class_static_block",
            "static_block",
        }:
            continue
        if n.type == "variable_declaration":
            is_nested = n.parent != body
            for decl in n.named_children:
                if decl.type == "variable_declarator":
                    target = decl.child_by_field_name("name")
                    if target:
                        if target.type in {
                            "object_pattern",
                            "array_pattern",
                            "assignment_pattern",
                        }:
                            return [], "unsupported_destructuring"
                        if target.type == "identifier":
                            matched, is_escaped = _match_identifier(target, name)
                            if matched:
                                if is_escaped:
                                    return [], "unsupported_escaped_identifier"
                                res.append((decl, is_nested))
        if n.type in {"for_in_statement", "for_of_statement"}:
            kind = n.child_by_field_name("kind")
            if kind and kind.text == b"var":
                target = n.child_by_field_name("left")
                if target:
                    if target.type in {
                        "object_pattern",
                        "array_pattern",
                        "assignment_pattern",
                    }:
                        return [], "unsupported_destructuring"
                    if target.type == "identifier":
                        matched, is_escaped = _match_identifier(target, name)
                        if matched:
                            if is_escaped:
                                return [], "unsupported_escaped_identifier"
                            res.append((target, True))
        stack.extend(n.named_children)
    return res, None


def resolve_lexical_binding(
    ident: Node, unit: SourceUnit, *, name: str | None = None
) -> tuple[Node | None, str | None]:
    """Minimal lexical scope resolver for an identifier reference in an AST.

    Resolves upward through enclosing scopes (blocks, functions, program)
    to find the single binding declaration. Conservatively blocks upon
    encountering unsupported language constructs (default parameters, destructuring,
    arrow functions, catch clauses, loops, or dynamic eval/with) rather than continuing outward.
    """
    if ident.type == "identifier" and b"\\" in ident.text:
        return None, "unsupported_escaped_identifier"

    if name is not None:
        if "\\" in name:
            return None, "unsupported_escaped_identifier"
    else:
        try:
            name = ident.text.decode("utf-8")
        except UnicodeDecodeError:
            return None, "unsupported_escaped_identifier"

    curr: Node | None = ident.parent

    while curr:
        # Immediate ancestor blocking
        if curr.type == "with_statement":
            return None, "dynamic_with_scope"
        if curr.type == "arrow_function":
            return None, "unsupported_arrow_function"
        if curr.type == "catch_clause":
            return None, "unsupported_catch_scope"
        if curr.type in {
            "switch_statement",
            "switch_body",
            "generator_function",
            "generator_function_declaration",
            "class",
            "class_declaration",
        }:
            return None, "unsupported_binding_scope"
        if curr.type in {
            "for_statement",
            "for_in_statement",
            "for_of_statement",
            "while_statement",
            "do_statement",
        }:
            return None, "unsupported_loop_scope"

        # Check for dynamic eval in current scope (skipping nested functions and classes)
        if curr.type in {
            "function_declaration",
            "function_expression",
            "statement_block",
            "program",
        } and _scope_has_direct_eval(curr):
            return None, "dynamic_eval_scope"

        decls: list[Node] = []

        # 1. Formal parameters and function scope declarations
        if curr.type in {"function_declaration", "function_expression", "method_definition"}:
            params = curr.child_by_field_name("parameters")
            if params:
                for p in params.named_children:
                    if p.type == "comment":
                        continue
                    if p.type == "assignment_pattern":
                        return None, "unsupported_default_parameter"
                    if p.type in {
                        "object_pattern",
                        "array_pattern",
                        "rest_pattern",
                        "rest_element",
                    }:
                        return None, "unsupported_destructuring"
                    if p.type == "identifier":
                        matched, is_escaped = _match_identifier(p, name)
                        if matched:
                            if is_escaped:
                                return None, "unsupported_escaped_identifier"
                            decls.append(p)
                    else:
                        return None, "unsupported_destructuring"

            # Function expression self-name is bound within the function body
            if curr.type == "function_expression":
                fn_name = curr.child_by_field_name("name")
                if fn_name and fn_name.type == "identifier":
                    matched, is_escaped = _match_identifier(fn_name, name)
                    if matched:
                        if is_escaped:
                            return None, "unsupported_escaped_identifier"
                        decls.append(fn_name)

            # Scan function for var declarations, skipping nested functions and classes
            fn_vars, var_err = _collect_function_vars(curr, name)
            if var_err:
                return None, var_err
            nested_vars = [v for v, is_nested in fn_vars if is_nested]
            if nested_vars:
                # Var hoisted from nested block: cannot safely handle, block outward resolution
                return None, "unresolved_block_hoisted_var"
            if len(fn_vars) > 1:
                return None, f"ambiguous_duplicate_declarations_for_{name}"
            if len(fn_vars) == 1:
                decls.append(fn_vars[0][0])

            # Ordinary functions define implicit arguments binding which shadows outer names
            if name == "arguments" and not decls:
                return None, "implicit_arguments_binding"

        # 2. Block-scoped declarations in statement_block
        elif curr.type == "statement_block":
            for raw_stmt in curr.named_children:
                stmt_list = []
                if raw_stmt.type == "export_statement":
                    if raw_stmt.child_by_field_name("source") is not None:
                        continue
                    inner_decl = raw_stmt.child_by_field_name("declaration")
                    if inner_decl is not None:
                        stmt_list.append(inner_decl)
                else:
                    stmt_list.append(raw_stmt)

                for stmt in stmt_list:
                    if stmt.type == "lexical_declaration":
                        for decl in stmt.named_children:
                            if decl.type == "variable_declarator":
                                target = decl.child_by_field_name("name")
                                if target:
                                    if target.type in {
                                        "object_pattern",
                                        "array_pattern",
                                        "assignment_pattern",
                                    }:
                                        return None, "unsupported_destructuring"
                                    if target.type == "identifier":
                                        matched, is_escaped = _match_identifier(target, name)
                                        if matched:
                                            if is_escaped:
                                                return None, "unsupported_escaped_identifier"
                                            decls.append(decl)
                    elif stmt.type == "using_declaration":
                        for decl in stmt.named_children:
                            if decl.type == "variable_declarator":
                                target = decl.child_by_field_name("name")
                                if target:
                                    if target.type in {
                                        "object_pattern",
                                        "array_pattern",
                                        "assignment_pattern",
                                    }:
                                        return None, "unsupported_destructuring"
                                    if target.type == "identifier":
                                        matched, is_escaped = _match_identifier(target, name)
                                        if matched:
                                            if is_escaped:
                                                return None, "unsupported_escaped_identifier"
                                            return None, "unsupported_binding_scope"
                    elif stmt.type in {"generator_function_declaration", "generator_function"}:
                        fn_name = stmt.child_by_field_name("name")
                        if fn_name and fn_name.type == "identifier":
                            matched, is_escaped = _match_identifier(fn_name, name)
                            if matched:
                                if is_escaped:
                                    return None, "unsupported_escaped_identifier"
                                return None, "unsupported_binding_scope"
                    elif stmt.type in {"function_declaration", "class_declaration"}:
                        fn_name = stmt.child_by_field_name("name")
                        if fn_name and fn_name.type == "identifier":
                            matched, is_escaped = _match_identifier(fn_name, name)
                            if matched:
                                if is_escaped:
                                    return None, "unsupported_escaped_identifier"
                                decls.append(stmt)

        # 3. Program-scoped declarations
        elif curr.type == "program":
            for raw_stmt in curr.named_children:
                stmt_list = []
                if raw_stmt.type == "export_statement":
                    if raw_stmt.child_by_field_name("source") is not None:
                        continue  # Re-export must not be treated as a local declaration
                    inner_decl = raw_stmt.child_by_field_name("declaration")
                    if inner_decl is not None:
                        stmt_list.append(inner_decl)
                else:
                    stmt_list.append(raw_stmt)

                for stmt in stmt_list:
                    if stmt.type in {"variable_declaration", "lexical_declaration"}:
                        for decl in stmt.named_children:
                            if decl.type == "variable_declarator":
                                target = decl.child_by_field_name("name")
                                if target:
                                    if target.type in {
                                        "object_pattern",
                                        "array_pattern",
                                        "assignment_pattern",
                                    }:
                                        return None, "unsupported_destructuring"
                                    if target.type == "identifier":
                                        matched, is_escaped = _match_identifier(target, name)
                                        if matched:
                                            if is_escaped:
                                                return None, "unsupported_escaped_identifier"
                                            decls.append(decl)
                    elif stmt.type == "using_declaration":
                        for decl in stmt.named_children:
                            if decl.type == "variable_declarator":
                                target = decl.child_by_field_name("name")
                                if target:
                                    if target.type in {
                                        "object_pattern",
                                        "array_pattern",
                                        "assignment_pattern",
                                    }:
                                        return None, "unsupported_destructuring"
                                    if target.type == "identifier":
                                        matched, is_escaped = _match_identifier(target, name)
                                        if matched:
                                            if is_escaped:
                                                return None, "unsupported_escaped_identifier"
                                            return None, "unsupported_binding_scope"
                    elif stmt.type in {"generator_function_declaration", "generator_function"}:
                        fn_name = stmt.child_by_field_name("name")
                        if fn_name and fn_name.type == "identifier":
                            matched, is_escaped = _match_identifier(fn_name, name)
                            if matched:
                                if is_escaped:
                                    return None, "unsupported_escaped_identifier"
                                return None, "unsupported_binding_scope"
                    elif stmt.type in {"function_declaration", "class_declaration"}:
                        fn_name = stmt.child_by_field_name("name")
                        if fn_name and fn_name.type == "identifier":
                            matched, is_escaped = _match_identifier(fn_name, name)
                            if matched:
                                if is_escaped:
                                    return None, "unsupported_escaped_identifier"
                                decls.append(stmt)
                    elif stmt.type == "import_statement":
                        for child in stmt.named_children:
                            if child.type == "import_clause":
                                for item in child.named_children:
                                    if item.type == "identifier":
                                        matched, is_escaped = _match_identifier(item, name)
                                        if matched:
                                            if is_escaped:
                                                return None, "unsupported_escaped_identifier"
                                            decls.append(item)
                                    elif item.type == "named_imports":
                                        for spec_node in item.named_children:
                                            if spec_node.type == "import_specifier":
                                                alias = spec_node.child_by_field_name("alias")
                                                nm = spec_node.child_by_field_name("name")
                                                local_id = alias if alias else nm
                                                if local_id and local_id.type == "identifier":
                                                    matched, is_escaped = _match_identifier(
                                                        local_id, name
                                                    )
                                                    if matched:
                                                        if is_escaped:
                                                            return (
                                                                None,
                                                                "unsupported_escaped_identifier",
                                                            )
                                                        decls.append(spec_node)
                                    elif item.type == "namespace_import":
                                        ns_id = item.child_by_field_name("name") or (
                                            item.named_children[0] if item.named_children else None
                                        )
                                        if ns_id and ns_id.type == "identifier":
                                            matched, is_escaped = _match_identifier(ns_id, name)
                                            if matched:
                                                if is_escaped:
                                                    return None, "unsupported_escaped_identifier"
                                                decls.append(ns_id)
                    elif stmt.type == "expression_statement":
                        expr = stmt.named_children[0] if stmt.named_children else None
                        if expr:
                            if expr.type in {
                                "assignment_expression",
                                "augmented_assignment_expression",
                            }:
                                left = expr.child_by_field_name("left")
                                if left and left.type == "identifier":
                                    matched, is_escaped = _match_identifier(left, name)
                                    if matched:
                                        if is_escaped:
                                            return None, "unsupported_escaped_identifier"
                                        decls.append(expr)
                                elif left and left.type in {
                                    "object_pattern",
                                    "array_pattern",
                                    "assignment_pattern",
                                }:
                                    p_stack = [left]
                                    while p_stack:
                                        pn = p_stack.pop()
                                        if pn.type in {
                                            "identifier",
                                            "shorthand_property_identifier_pattern",
                                        }:
                                            matched, is_escaped = _match_identifier(pn, name)
                                            if matched:
                                                if is_escaped:
                                                    return (
                                                        None,
                                                        "unsupported_escaped_identifier",
                                                    )
                                                decls.append(expr)
                                        p_stack.extend(pn.named_children)
                            elif expr.type == "update_expression":
                                arg = expr.child_by_field_name("argument")
                                if arg and arg.type == "identifier":
                                    matched, is_escaped = _match_identifier(arg, name)
                                    if matched:
                                        if is_escaped:
                                            return None, "unsupported_escaped_identifier"
                                        decls.append(expr)

        if len(decls) > 1:
            return None, f"ambiguous_duplicate_declarations_for_{name}"
        if len(decls) == 1:
            return decls[0], None

        curr = curr.parent

    return None, f"unresolved_free_identifier_{name}"


def find_variable_owner(node: Node) -> tuple[str, Node] | None:
    """Find the direct owning identifier and its declarator/assignment node for an object literal.

    Only accepts direct object literals assigned to a variable declarator or assignment expression.
    Rejects nested object pairs, factory calls, arrays, and other indirect wrappers.
    """
    obj = node.parent
    if not obj or obj.type != "object":
        return None
    parent = obj.parent
    if not parent:
        return None

    if parent.type == "variable_declarator" and parent.child_by_field_name("value") == obj:
        name_node = parent.child_by_field_name("name")
        if name_node and name_node.type == "identifier":
            return name_node.text.decode("utf-8"), parent

    if parent.type == "assignment_expression" and parent.child_by_field_name("right") == obj:
        left_node = parent.child_by_field_name("left")
        if left_node and left_node.type == "identifier":
            return left_node.text.decode("utf-8"), parent

    return None


def get_type_assignment_at_node(
    node: Node, unit: SourceUnit
) -> tuple[str, Node, Node, Node] | None:
    """Check if node is at the exact AST assignment position `Ctor.type = <candidate>`.

    Does not perform full-unit scans to avoid same-name cross-talk.
    Returns: (ctor_name, assign_expression_node, string_node, ctor_receiver_node)
    """
    curr: Node | None = node
    while curr and curr.type != "program":
        if curr.type == "assignment_expression":
            left = curr.child_by_field_name("left")
            right = curr.child_by_field_name("right")
            right = _unwrap_single_expression(right)
            if (
                left
                and right
                and right.type == "string"
                and left.type == "member_expression"
                and right.start_byte <= node.start_byte
                and node.end_byte <= right.end_byte
            ):
                prop = left.child_by_field_name("property")
                obj = left.child_by_field_name("object")
                if prop and prop.text == b"type" and obj and obj.type == "identifier":
                    try:
                        ctor_name = obj.text.decode("utf-8")
                    except UnicodeDecodeError:
                        return None
                    return ctor_name, curr, right, obj
            break
        if curr.type in {
            "statement_block",
            "expression_statement",
            "function_declaration",
        }:
            if curr.parent and curr.parent.type == "assignment_expression":
                curr = curr.parent
                continue
            break
        curr = curr.parent
    return None


def _is_binding_write_target(node: Node) -> bool:
    """Check if node is in a syntactic write position to the variable binding itself.

    Recognizes:
    - Left side of pure assignments: `x = ...`
    - Destructuring targets in assignment or loops: `[x] = ...`, `({x} = ...)`, `({a: x} = ...)`
    - Left side of augmented assignments: `x += ...`
    - Argument of update expressions: `x++`, `++x`, `x--`, `--x`
    - Loop binding target: `for (x of ...)`
    - Operand of delete: `delete x`

    Property writes (e.g. `x.prop = ...`, `x.count++`, `x[0] = ...`) return False.
    """
    curr = node
    while curr and curr.parent:
        p = curr.parent
        if p.type == "parenthesized_expression":
            curr = p
            continue
        if p.type in {"array_pattern", "object_pattern", "rest_pattern"}:
            curr = p
            continue
        if p.type in {"pair_pattern", "pair"}:
            if p.child_by_field_name("value") == curr:
                curr = p
                continue
            return False
        if p.type in {"assignment_pattern", "object_assignment_pattern"}:
            if p.child_by_field_name("left") == curr:
                curr = p
                continue
            return False
        break

    if not curr or not curr.parent:
        return False
    parent = curr.parent

    if parent.type == "update_expression" and parent.child_by_field_name("argument") == curr:
        return True
    if (
        parent.type == "augmented_assignment_expression"
        and parent.child_by_field_name("left") == curr
    ):
        return True
    if parent.type == "assignment_expression" and parent.child_by_field_name("left") == curr:
        return True
    if (
        parent.type in {"for_in_statement", "for_of_statement"}
        and parent.child_by_field_name("left") == curr
    ):
        return True
    if parent.type == "unary_expression":
        op = parent.child_by_field_name("operator")
        if (
            (op and op.text == b"delete") or any(c.text == b"delete" for c in parent.children)
        ) and parent.child_by_field_name("argument") == curr:
            return True
    return bool(parent.type == "variable_declarator" and parent.child_by_field_name("name") == curr)


def _scope_has_unsafe_write(
    scope_node: Node,
    target_decl: Node,
    target_name: str,
    unit: SourceUnit,
) -> bool:
    """Check if target_decl or target_name is modified by an unsafe write in scope_node."""
    decl_name_node = target_decl.child_by_field_name("name") or target_decl.child_by_field_name(
        "left"
    )
    stack = [scope_node]
    while stack:
        n = stack.pop()
        if n.type in {"identifier", "shorthand_property_identifier_pattern"}:
            matched, _ = _match_identifier(n, target_name)
            if matched and n != decl_name_node:
                # Uninitialized variable declarator is not an unsafe value write
                if (
                    n.parent
                    and n.parent.type == "variable_declarator"
                    and n.parent.child_by_field_name("value") is None
                ):
                    pass
                elif _is_binding_write_target(n):
                    resolved_decl, err = resolve_lexical_binding(n, unit)
                    if err is not None:
                        return True
                    if resolved_decl == target_decl:
                        return True
        stack.extend(n.named_children)
    return False


def find_iife_constructor(
    node: Node, unit: SourceUnit
) -> tuple[str, str, Node, Node, Node, str] | None:
    """Given an assignment/declarator or node within an IIFE, find the enclosing

    outer declaration and inner constructor, verifying the inner constructor is returned.
    Supports different outer and inner names.
    Returns: (outer_name, inner_name, inner_ctor_node, return_stmt_node, outer_decl_node, status)
    status: 'ok' if exactly one unconditional return statement returning the inner constructor,
            otherwise 'multiple_returns', 'conditional_return', 'unresolved_return_binding', etc.
    """
    curr: Node | None = node
    outer_decl: Node | None = None
    call_node: Node | None = None

    while curr:
        if curr.type in {"variable_declarator", "assignment_expression"}:
            val = curr.child_by_field_name("value") or curr.child_by_field_name("right")
            val = _unwrap_single_expression(val)
            if val and val.type == "call_expression":
                fn = val.child_by_field_name("function")
                fn = _unwrap_single_expression(fn)
                if fn and fn.type in {"function_expression", "arrow_function"}:
                    outer_decl = curr
                    call_node = val
                    break
        curr = curr.parent

    if not outer_decl or not call_node:
        return None

    fn = call_node.child_by_field_name("function")
    fn = _unwrap_single_expression(fn)
    if not fn:
        return None
    body = fn.child_by_field_name("body")
    if not body:
        return None

    name_node = outer_decl.child_by_field_name("name") or outer_decl.child_by_field_name("left")
    if not name_node:
        return None
    try:
        outer_name = name_node.text.decode("utf-8")
    except UnicodeDecodeError:
        return None

    # Find all return statements within the IIFE function body
    returns: list[tuple[Node, bool]] = []
    stack: list[tuple[Node, bool]] = [(c, False) for c in body.named_children]
    while stack:
        child, in_cond = stack.pop()
        if child.type in {
            "function_declaration",
            "function_expression",
            "arrow_function",
            "method_definition",
            "generator_function_declaration",
            "generator_function",
            "class_declaration",
            "class",
            "class_static_block",
            "static_block",
        }:
            continue
        is_cond = in_cond or child.type in {
            "if_statement",
            "switch_statement",
            "for_statement",
            "for_in_statement",
            "for_of_statement",
            "while_statement",
            "do_statement",
            "ternary_expression",
        }
        if child.type == "return_statement":
            returns.append((child, is_cond))
        for grandchild in child.named_children:
            stack.append((grandchild, is_cond))

    if not returns:
        return None
    if len(returns) > 1:
        return outer_name, "", node, returns[0][0], outer_decl, "multiple_returns"
    if returns[0][1]:
        return outer_name, "", node, returns[0][0], outer_decl, "conditional_return"

    ret_stmt = returns[0][0]
    ret_children = [c for c in ret_stmt.named_children if c.type != "comment"]
    ret_val = ret_stmt.child_by_field_name("argument") or (
        ret_children[0] if ret_children else None
    )
    ret_val = _unwrap_single_expression(ret_val)
    if not ret_val or ret_val.type != "identifier":
        return outer_name, "", node, ret_stmt, outer_decl, "non_identifier_return"

    try:
        returned_ident_name = ret_val.text.decode("utf-8")
    except UnicodeDecodeError:
        return outer_name, "", node, ret_stmt, outer_decl, "non_identifier_return"
    inner_ctor, _err = resolve_lexical_binding(ret_val, unit)
    if not inner_ctor:
        return (
            outer_name,
            returned_ident_name,
            node,
            ret_stmt,
            outer_decl,
            "unresolved_return_binding",
        )

    if any(child.type == "async" for child in fn.children):
        return (
            outer_name,
            returned_ident_name,
            inner_ctor,
            ret_stmt,
            outer_decl,
            "unsupported_async_iife",
        )

    if _scope_has_unsafe_write(body, inner_ctor, returned_ident_name, unit):
        return (
            outer_name,
            returned_ident_name,
            inner_ctor,
            ret_stmt,
            outer_decl,
            "unsafe_inner_binding_write",
        )

    outer_scope = (
        find_enclosing_node(
            outer_decl,
            {
                "program",
                "function_declaration",
                "function_expression",
                "statement_block",
            },
        )
        or outer_decl.parent
    )
    if outer_scope and _scope_has_unsafe_write(outer_scope, outer_decl, outer_name, unit):
        return (
            outer_name,
            returned_ident_name,
            inner_ctor,
            ret_stmt,
            outer_decl,
            "unsafe_outer_binding_write",
        )

    return outer_name, returned_ident_name, inner_ctor, ret_stmt, outer_decl, "ok"


def find_exported_symbols(unit: SourceUnit) -> list[dict[str, Any]]:
    """Parse exact export statements in unit without substring heuristics.

    Distinguishes source re-exports (which cannot be treated as local exports)
    and properly categorizes default function/class declarations.
    """
    tree = unit.get_tree()
    exports: list[dict[str, Any]] = []

    for stmt in tree.root_node.named_children:
        if stmt.type != "export_statement":
            continue

        src_node = stmt.child_by_field_name("source")
        if src_node is not None:
            spec_text = src_node.text.decode("utf-8").strip("'\"`")
            exports.append(
                {
                    "kind": "reexport",
                    "export_name": "",
                    "local_name": "",
                    "reexport_source": spec_text,
                    "is_reexport": True,
                    "node": stmt,
                }
            )
            continue

        is_default = any(c.type == "default" for c in stmt.children)

        # Default export: export default Foo;
        val = stmt.child_by_field_name("value")
        if val and val.type == "identifier":
            exports.append(
                {
                    "kind": "default",
                    "export_name": "default",
                    "local_name": val.text.decode("utf-8"),
                    "is_reexport": False,
                    "node": stmt,
                    "local_node": val,
                }
            )
            continue

        decl = stmt.child_by_field_name("declaration")
        if decl:
            if is_default:
                nm = decl.child_by_field_name("name")
                sym = nm.text.decode("utf-8") if nm else "default"
                exports.append(
                    {
                        "kind": "default",
                        "export_name": "default",
                        "local_name": sym,
                        "is_reexport": False,
                        "node": stmt,
                        "decl_node": decl,
                        "local_node": nm,
                    }
                )
            elif decl.type in {"variable_declaration", "lexical_declaration"}:
                for vd in decl.named_children:
                    if vd.type == "variable_declarator":
                        nm = vd.child_by_field_name("name")
                        if nm and nm.type == "identifier":
                            sym = nm.text.decode("utf-8")
                            exports.append(
                                {
                                    "kind": "named",
                                    "export_name": sym,
                                    "local_name": sym,
                                    "is_reexport": False,
                                    "node": stmt,
                                    "decl_node": vd,
                                    "local_node": nm,
                                }
                            )
            elif decl.type in {"function_declaration", "class_declaration"}:
                nm = decl.child_by_field_name("name")
                if nm:
                    sym = nm.text.decode("utf-8")
                    exports.append(
                        {
                            "kind": "named",
                            "export_name": sym,
                            "local_name": sym,
                            "is_reexport": False,
                            "node": stmt,
                            "decl_node": decl,
                            "local_node": nm,
                        }
                    )
            continue

        # Export clause: export { A, B as C };
        for child in stmt.named_children:
            if child.type == "export_clause":
                for spec in child.named_children:
                    if spec.type == "export_specifier":
                        nm = spec.child_by_field_name("name")
                        alias = spec.child_by_field_name("alias")
                        if nm:
                            loc = nm.text.decode("utf-8")
                            exp = alias.text.decode("utf-8") if alias else loc
                            exports.append(
                                {
                                    "kind": "named",
                                    "export_name": exp,
                                    "local_name": loc,
                                    "is_reexport": False,
                                    "node": stmt,
                                    "local_node": nm,
                                }
                            )

    return exports


def find_imported_symbols(unit: SourceUnit) -> list[dict[str, Any]]:
    """Parse exact import statements in unit without substring heuristics."""
    tree = unit.get_tree()
    imports: list[dict[str, Any]] = []

    for stmt in tree.root_node.named_children:
        if stmt.type != "import_statement":
            continue
        src = stmt.child_by_field_name("source")
        if not src:
            continue
        spec = src.text.decode("utf-8").strip("'\"`")
        for child in stmt.named_children:
            if child.type == "import_clause":
                for item in child.named_children:
                    if item.type == "identifier":
                        # Default import: import Foo from '...'
                        imports.append(
                            {
                                "specifier": spec,
                                "kind": "default",
                                "imported_name": "default",
                                "local_name": item.text.decode("utf-8"),
                                "node": stmt,
                            }
                        )
                    elif item.type == "named_imports":
                        for spec_node in item.named_children:
                            if spec_node.type == "import_specifier":
                                nm = spec_node.child_by_field_name("name")
                                alias = spec_node.child_by_field_name("alias")
                                if nm:
                                    imp_name = nm.text.decode("utf-8")
                                    loc_name = alias.text.decode("utf-8") if alias else imp_name
                                    imports.append(
                                        {
                                            "specifier": spec,
                                            "kind": "named",
                                            "imported_name": imp_name,
                                            "local_name": loc_name,
                                            "node": stmt,
                                        }
                                    )

    return imports


def find_call_argument_usages(
    unit: SourceUnit, symbol_name: str
) -> list[tuple[Node, Node, Node | None]]:
    """Find call expressions where symbol_name is passed as an actual argument.

    Returns: list of (call_node, arg_node, enclosing_function_node)
    """
    tree = unit.get_tree()
    target_bytes = symbol_name.encode("utf-8")
    results: list[tuple[Node, Node, Node | None]] = []

    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type == "call_expression":
            args = n.child_by_field_name("arguments")
            if args:
                for arg in args.named_children:
                    if arg.type == "identifier" and arg.text == target_bytes:
                        enc_fn = find_enclosing_node(
                            n,
                            {
                                "function_declaration",
                                "function_expression",
                                "method_definition",
                            },
                        )
                        results.append((n, arg, enc_fn))
        stack.extend(n.named_children)
    return results


def find_consumer_registration(
    unit: SourceUnit, ctor_name: str
) -> tuple[str, Node, Node, Node | None] | None:
    """Find a call where ctor_name is passed as an argument.

    Returns: (callee_name, call_node, arg_node, enclosing_function_node)
    """
    usages = find_call_argument_usages(unit, ctor_name)
    if not usages:
        return None
    call_node, arg_node, enc_fn = usages[0]
    fn_node = call_node.child_by_field_name("function")
    try:
        callee_name = fn_node.text.decode("utf-8") if fn_node else "call"
    except UnicodeDecodeError:
        callee_name = "call"
    return callee_name, call_node, arg_node, enc_fn


def find_use_call(
    unit: SourceUnit,
    install_fn_name: str,
    expected_install_decl: Node | None = None,
) -> Node | None:
    """Find call site where install_fn_name is passed as an argument or in an array argument.

    When expected_install_decl is provided, verifies that the passed identifier
    lexically resolves to expected_install_decl.
    """
    tree = unit.get_tree()
    target_bytes = install_fn_name.encode("utf-8")
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type == "call_expression":
            args = n.child_by_field_name("arguments")
            if args:
                for arg in args.named_children:
                    if arg.type == "identifier" and arg.text == target_bytes:
                        if expected_install_decl is not None:
                            res_decl, _ = resolve_lexical_binding(arg, unit)
                            if res_decl is None or (
                                res_decl != expected_install_decl
                                and res_decl.id != expected_install_decl.id
                                and (
                                    res_decl.start_byte != expected_install_decl.start_byte
                                    or res_decl.end_byte != expected_install_decl.end_byte
                                )
                            ):
                                continue
                        return n
                    elif arg.type == "array":
                        for elem in arg.named_children:
                            if elem.type == "identifier" and elem.text == target_bytes:
                                if expected_install_decl is not None:
                                    res_decl, _ = resolve_lexical_binding(elem, unit)
                                    if res_decl is None or (
                                        res_decl != expected_install_decl
                                        and res_decl.id != expected_install_decl.id
                                        and (
                                            res_decl.start_byte != expected_install_decl.start_byte
                                            or res_decl.end_byte != expected_install_decl.end_byte
                                        )
                                    ):
                                        continue
                                return n
        stack.extend(n.named_children)
    return None


def find_export_of_symbol(
    unit: SourceUnit,
    symbol_name: str,
    expected_decl: Node | None = None,
) -> tuple[str, str, Node] | None:
    """Find exact local export declaration of symbol_name.

    When expected_decl is provided, verifies that the exported symbol
    lexically resolves to expected_decl (e.g. constructor declaration or IIFE outer decl).
    Returns: (export_kind, export_name, export_node)
    """
    for exp in find_exported_symbols(unit):
        if exp.get("is_reexport"):
            continue
        if exp["local_name"] == symbol_name:
            if expected_decl is not None:
                decl_node = exp.get("decl_node")
                local_node = exp.get("local_node")
                if decl_node is not None:
                    matched = decl_node == expected_decl or decl_node.id == expected_decl.id
                    if not matched:
                        continue
                elif local_node is not None:
                    resolved_node, _ = resolve_lexical_binding(local_node, unit)
                    if resolved_node is None:
                        continue
                    matched = resolved_node == expected_decl or resolved_node.id == expected_decl.id
                    if not matched:
                        continue
                else:
                    continue
            return exp["kind"], exp["export_name"], exp["node"]
    return None


def find_import_of_symbol(unit: SourceUnit, local_name: str) -> tuple[str, str, str, Node] | None:
    """Find exact import declaration binding local_name.

    Returns: (specifier, kind, imported_name, import_node)
    """
    for imp in find_imported_symbols(unit):
        if imp["local_name"] == local_name:
            return imp["specifier"], imp["kind"], imp["imported_name"], imp["node"]
    return None
