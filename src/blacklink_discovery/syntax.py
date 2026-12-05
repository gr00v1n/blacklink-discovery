"""TypeScript comment parsing and AST diagnostic analysis.

Parses complete typed function declarations embedded in single-layer stripped
comments without synthetic wrapper shells or line deletions.
"""

import re
from dataclasses import dataclass
from typing import Any

import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

from .classification import comment_body
from .text import Positions

TS_LANGUAGE = Language(tree_sitter_typescript.language_typescript())


def get_ts_parser() -> Parser:
    return Parser(TS_LANGUAGE)


@dataclass(frozen=True)
class CommentDiagnostic:
    status: str
    reason: str
    is_valid: bool
    function_count: int
    unresolved_members: list[tuple[int, int, str]]


def has_explicit_ts_signature(decl) -> bool:
    """Check if a function declaration has explicit TypeScript type annotations or parameters."""
    if decl.child_by_field_name("return_type"):
        return True
    if decl.child_by_field_name("type_parameters"):
        return True
    parameters = decl.child_by_field_name("parameters")
    if parameters:
        for param in parameters.named_children:
            if param.child_by_field_name("type"):
                return True
            for child in param.children:
                if child.type == "type_annotation":
                    return True
    return False


def find_explicit_ts_signature_node(decl: Any) -> Any | None:
    """Find the explicit TypeScript signature AST node on a function declaration."""
    ret = decl.child_by_field_name("return_type")
    if ret:
        return ret
    type_params = decl.child_by_field_name("type_parameters")
    if type_params:
        return type_params
    parameters = decl.child_by_field_name("parameters")
    if parameters:
        for param in parameters.named_children:
            t = param.child_by_field_name("type")
            if t:
                return t
            for child in param.children:
                if child.type == "type_annotation":
                    return child
    return None


@dataclass(frozen=True)
class TSFunctionDetails:
    name: str
    span: tuple[int, int]
    sig_span: tuple[int, int]
    member_spans: list[tuple[int, int]]


@dataclass(frozen=True)
class TSCommentSegmentAnalysis:
    start: int
    end: int
    text: str
    is_valid: bool
    functions: list[TSFunctionDetails]
    all_member_spans: list[tuple[int, int]]
    diagnostic: CommentDiagnostic | None = None


def validate_ts_function_segment(root) -> list:
    """Validate that the parsed segment is a clean top-level TypeScript function block.

    The root must have NO ERROR or MISSING anywhere in the tree.
    Top-level statements (ignoring comment nodes) must all be complete function
    declarations with an explicit TypeScript signature and body.
    """
    if root.has_error:
        return []

    stack = [root]
    while stack:
        cur = stack.pop()
        if cur.is_missing or cur.type == "ERROR" or cur.has_error:
            return []
        stack.extend(cur.children)

    fn_decls = []
    for child in root.named_children:
        if child.type == "comment":
            continue
        decl = (
            child.child_by_field_name("declaration") if child.type == "export_statement" else child
        )
        if not decl or decl.type != "function_declaration":
            return []
        if not decl.child_by_field_name("body"):
            return []
        if not has_explicit_ts_signature(decl):
            return []
        fn_decls.append(decl)

    return fn_decls


def extract_ts_function_members(
    decl, raw_bytes: bytes, positions: Positions
) -> list[tuple[int, int]]:
    """Extract pure member expressions in real expression roles from a TS function declaration.

    Protects strings, entire template literals, regexes, inner comments, and type side.
    """
    spans = []

    def member_span(node):
        raw = raw_bytes[node.start_byte : node.end_byte].decode("utf-8")
        if re.fullmatch(r"[\w$]+(?:\s*\.\s*[\w$]+)+", raw):
            start_char = positions.character(node.start_byte)
            end_char = positions.character(node.end_byte)
            spans.append((start_char, end_char))

    pending = [(decl, False)]
    object_arguments = set()

    while pending:
        node, assigned = pending.pop()
        if node.type in {
            "string",
            "template_string",
            "regex",
            "comment",
            "type_annotation",
            "type_arguments",
            "type_parameters",
            "type_alias_declaration",
            "interface_declaration",
            "nested_type_identifier",
        }:
            continue
        if node.type == "expression_statement":
            children = node.named_children
            call = children[0] if children else None
            function = (
                call.child_by_field_name("function")
                if call and call.type == "call_expression"
                else None
            )
            assigned = assigned or bool(
                call
                and call.type == "call_expression"
                and (
                    raw_bytes[node.start_byte : node.end_byte].rstrip().endswith(b";")
                    or (
                        function
                        and function.type == "member_expression"
                        and function.child_by_field_name("object").type == "call_expression"
                    )
                )
            )
            if call and call.type == "call_expression":
                arguments = call.child_by_field_name("arguments")
                if arguments:
                    object_arguments.update(
                        child.id for child in arguments.named_children if child.type == "object"
                    )
        assigned = (
            assigned
            or node.id in object_arguments
            or (
                node.type
                in {
                    "assignment_expression",
                    "augmented_assignment_expression",
                    "variable_declarator",
                    "subscript_expression",
                    "return_statement",
                }
            )
        )
        if node.type == "member_expression" and assigned:
            member_span(node)
        if node.type == "call_expression":
            callee = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            if (
                callee
                and arguments
                and callee.type == "member_expression"
                and callee.end_byte == arguments.start_byte
            ):
                member_span(callee)
        condition = (
            node.child_by_field_name("condition")
            if node.type in {"if_statement", "while_statement", "do_statement", "for_statement"}
            else None
        )
        for child in node.named_children:
            if (
                node.type in {"as_expression", "satisfies_expression"}
                and child.id != node.named_children[0].id
            ):
                continue
            if node.type == "type_assertion" and child.type in {
                "type_arguments",
                "type_annotation",
            }:
                continue
            pending.append(
                (child, assigned or (condition is not None and child.id == condition.id))
            )

    return spans


def parse_ts_comment_segment(value: str) -> tuple[list[tuple[int, int]], bool]:
    """Parse a single comment segment, verifying full-segment TS validity.

    Returns (spans, is_valid). Spans are character offsets relative to value.
    """
    stripped = comment_body(value)
    raw_bytes = stripped.encode("utf-8")
    parser = get_ts_parser()
    tree = parser.parse(raw_bytes)
    root = tree.root_node

    fn_decls = validate_ts_function_segment(root)
    if not fn_decls:
        return [], False

    positions = Positions(stripped)
    spans = []
    for decl in fn_decls:
        spans.extend(extract_ts_function_members(decl, raw_bytes, positions))
    return spans, True


def build_comment_segments(text: str, root: Node | None = None) -> list[tuple[int, int, bool]]:
    """Group contiguous comment lines into multi-line segments, matching extraction logic.

    Returns list of (start_char, end_char, is_trailing).
    """
    if root is None:
        root = get_ts_parser().parse(text.encode("utf-8")).root_node
    positions = Positions(text)
    comments = []
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "comment":
            comments.append(n)
        stack.extend(n.children)
    comments.sort(key=lambda n: n.start_byte)

    ts_segments: list[tuple[int, int, bool]] = []
    for node in comments:
        a, b = positions.character(node.start_byte), positions.character(node.end_byte)
        line_start = text.rfind("\n", 0, a) + 1
        is_trailing = bool(text[line_start:a].strip())
        if (
            ts_segments
            and not is_trailing
            and not ts_segments[-1][2]
            and text[a:b].startswith("//")
            and text[ts_segments[-1][0] : ts_segments[-1][1]].startswith("//")
            and not text[ts_segments[-1][1] : a].strip()
        ):
            ts_segments[-1] = (ts_segments[-1][0], b, False)
        else:
            ts_segments.append((a, b, is_trailing))
    return ts_segments


def build_comment_blocks(text: str, root: Node | None = None) -> list[tuple[int, int]]:
    """Group contiguous comment lines including trailing lines into contiguous comment blocks.

    Matches extract.py blocks construction for comment code diagnostic analysis.
    """
    if root is None:
        root = get_ts_parser().parse(text.encode("utf-8")).root_node
    positions = Positions(text)
    comments = []
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "comment":
            comments.append(n)
        stack.extend(n.children)
    comments.sort(key=lambda n: n.start_byte)

    blocks: list[tuple[int, int]] = []
    for node in comments:
        a, b = positions.character(node.start_byte), positions.character(node.end_byte)
        if (
            blocks
            and text[a:b].startswith("//")
            and text[blocks[-1][0] : blocks[-1][1]].startswith("//")
            and not text[blocks[-1][1] : a].strip()
        ):
            blocks[-1] = (blocks[-1][0], b)
        else:
            blocks.append((a, b))
    return blocks


def analyze_ts_comment_segment(segment_text: str, seg_start: int = 0) -> TSCommentSegmentAnalysis:
    """Analyze a single comment segment for complete TypeScript functions and member expressions."""
    stripped = comment_body(segment_text)
    raw_bytes = stripped.encode("utf-8")
    parser = get_ts_parser()
    tree = parser.parse(raw_bytes)
    root = tree.root_node

    fn_decls = validate_ts_function_segment(root)
    if not fn_decls:
        diag = diagnose_comment_snippet(segment_text)
        return TSCommentSegmentAnalysis(
            start=seg_start,
            end=seg_start + len(segment_text),
            text=segment_text,
            is_valid=False,
            functions=[],
            all_member_spans=[],
            diagnostic=diag,
        )

    positions = Positions(stripped)
    fn_details_list = []
    all_members = []

    for decl in fn_decls:
        name_node = decl.child_by_field_name("name")
        func_name = (
            raw_bytes[name_node.start_byte : name_node.end_byte].decode("utf-8")
            if name_node
            else "anonymous"
        )
        fn_s = seg_start + positions.character(decl.start_byte)
        fn_e = seg_start + positions.character(decl.end_byte)

        sig_node = find_explicit_ts_signature_node(decl)
        if sig_node:
            sig_s = seg_start + positions.character(sig_node.start_byte)
            sig_e = seg_start + positions.character(sig_node.end_byte)
        else:
            params = decl.child_by_field_name("parameters")
            if params:
                sig_s = seg_start + positions.character(params.start_byte)
                sig_e = seg_start + positions.character(params.end_byte)
            else:
                sig_s, sig_e = fn_s, fn_e

        local_member_spans = extract_ts_function_members(decl, raw_bytes, positions)
        abs_member_spans = [(seg_start + s, seg_start + e) for s, e in local_member_spans]
        all_members.extend(abs_member_spans)

        fn_details_list.append(
            TSFunctionDetails(
                name=func_name,
                span=(fn_s, fn_e),
                sig_span=(sig_s, sig_e),
                member_spans=abs_member_spans,
            )
        )

    return TSCommentSegmentAnalysis(
        start=seg_start,
        end=seg_start + len(segment_text),
        text=segment_text,
        is_valid=True,
        functions=fn_details_list,
        all_member_spans=all_members,
        diagnostic=None,
    )


def locate_ts_comment_segments(
    text: str, root: Node | None = None
) -> list[TSCommentSegmentAnalysis]:
    """Shared positioning interface for extract.py and evidence.py: find all TS comment segments."""
    segments = build_comment_segments(text, root)
    return [analyze_ts_comment_segment(text[a:b], seg_start=a) for a, b, _ in segments]


def find_enclosing_ts_comment_segment(
    text: str, start: int, end: int, root: Node | None = None
) -> TSCommentSegmentAnalysis | None:
    """Find the analyzed TS comment segment enclosing the given character range [start, end]."""
    segments = build_comment_segments(text, root)
    for a, b, _ in segments:
        if a <= start and end <= b:
            return analyze_ts_comment_segment(text[a:b], seg_start=a)
    return None


def ts_comment_code_spans(stripped: str) -> list[tuple[int, int]]:
    """Find all pure member expression spans in valid top-level TypeScript function declarations."""
    spans, _ = parse_ts_comment_segment(stripped)
    return spans


def diagnose_comment_snippet(value: str) -> CommentDiagnostic:
    """Diagnostic interface for queryable status of comment snippets."""
    from .classification import unresolved_comment_members

    _spans, is_valid = parse_ts_comment_segment(value)
    if is_valid:
        stripped = comment_body(value)
        parser = get_ts_parser()
        tree = parser.parse(stripped.encode("utf-8"))
        fn_decls = validate_ts_function_segment(tree.root_node)
        return CommentDiagnostic(
            status="complete",
            reason="clean_typescript_function",
            is_valid=True,
            function_count=len(fn_decls),
            unresolved_members=[],
        )

    unresolved = unresolved_comment_members(value)
    unresolved_details = [(s, e, value[s:e]) for s, e in unresolved]

    if unresolved:
        return CommentDiagnostic(
            status="pending",
            reason="incomplete_method_or_damaged_code",
            is_valid=False,
            function_count=0,
            unresolved_members=unresolved_details,
        )

    return CommentDiagnostic(
        status="ok",
        reason="no_code_or_pure_text",
        is_valid=True,
        function_count=0,
        unresolved_members=[],
    )
