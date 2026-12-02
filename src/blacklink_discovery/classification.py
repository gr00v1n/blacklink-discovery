"""Classify occurrence evidence, independently of hostname validity.

A successful parse is not enough: ``api.internal`` is also a valid JavaScript
member expression. Only the enclosing language/API role can establish syntax.
Namespace membership is checked independently; a valid TLD is not semantic proof.
"""

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Parser

from .text import Positions


@dataclass(frozen=True)
class Classification:
    category: str
    reason: str


def text_role(value: str, start: int, end: int) -> Classification | None:
    """Recognize source boundaries before IDNA turns punctuation into DNS dots.

    Apply only to non-authority occurrences. A Unicode dot alone, capitalization,
    or an unfamiliar suffix never proves that a candidate is prose.
    """
    raw = value[start:end]
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", raw):
        try:
            ipaddress.ip_address(raw)
        except ValueError:
            return Classification("syntax", "decimal_number_text")
    timestamp = re.search(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:$", value[max(0, start - 32) : start])
    if timestamp and re.fullmatch(r"\d{2}\.\d+[Zz]", raw):
        try:
            datetime.fromisoformat(timestamp[0] + raw.upper())
        except ValueError:
            pass
        else:
            return Classification("syntax", "iso_timestamp_component")
    if re.search(r"\.(?:https?|wss?)$", raw, re.IGNORECASE) and value[end : end + 3] == "://":
        return Classification("syntax", "candidate_overlaps_url_scheme")
    if "。" in raw and value[end : end + 1] in {"，", "：", "；", "！", "？"}:
        clauses = raw.split("。")
        lengths = [len(re.findall(r"[\u3400-\u9fff]", clause)) for clause in clauses]
        if len(lengths) == 2 and min(lengths) >= 3 and sum(lengths) >= 12:
            return Classification("prose", "sentence_followed_by_prose_punctuation")
    before, after = value[max(0, start - 100) : start], value[end : end + 600]
    if (
        re.fullmatch(r"\d+(?:[-–]\d+)?\.DOI", raw, re.IGNORECASE)
        and re.search(r"\b\d{4}\s*[,，].*[:：]\s*$", before)
        and re.match(r"\s*[:：]\s*10\.\d{4,9}/\S+", after, re.IGNORECASE)
    ):
        return Classification("prose", "bibliographic_pages_doi_boundary")
    if "。" in raw:
        clauses = raw.split("。")
        if (
            len(clauses) == 2
            and len(re.findall(r"[\u3400-\u9fff]", clauses[0])) >= 6
            and re.fullmatch(r"[\u3400-\u9fff]{2,}", clauses[1])
            and re.match(r"、[\u3400-\u9fff]{2,}、[\u3400-\u9fff]{2,}", after)
        ):
            return Classification("prose", "sentence_followed_by_enumeration")
    if (
        re.search(r"(?:\[\d+\]|\d+[、.])\s*$", before)
        and re.search(r"\.\d+$", raw)
        and after.startswith(("%", "％"))
        and re.search(r"\[(?:EB/OL|J|R|M)\]", after)
    ):
        return Classification("prose", "bibliographic_title_percentage_boundary")
    if (
        re.search(r"\[\d+\]\s*$", before)
        and re.match(r"[’']s\w", after)
        and re.search(r"\[(?:EB/OL|J|R|M)\]", after)
    ):
        return Classification("prose", "bibliographic_author_title_boundary")
    return None


def comment_body(value: str) -> str:
    """Remove exactly one outer comment layer without changing coordinates."""
    if value.startswith("/*"):
        value = "  " + value[2:]
        if value.endswith("*/"):
            value = value[:-2] + "  "
        return value
    return re.sub(r"(?m)^(\s*)//", lambda m: m[1] + "  ", value)


def comment_code_spans(
    value: str, *, expression: bool = False, container: str | None = None
) -> list[tuple[int, int]]:
    original = value
    value = comment_body(value)
    # Only the original AST can grant an array container, never a successful
    # speculative wrapper around arbitrary prose.
    prefix = "[\n" if container == "array" else ""
    parsed = prefix + value + ("\n]" if prefix else "")
    try:
        data = parsed.encode("utf-8")
    except UnicodeEncodeError:
        return []
    positions = Positions(parsed)
    tree = Parser(Language(tree_sitter_javascript.language())).parse(data)
    if tree.root_node.has_error:
        typed = Parser(Language(tree_sitter_typescript.language_typescript())).parse(data)
        if not typed.root_node.has_error:
            tree = typed
    standalone = comment_code_spans(original, expression=expression) if prefix else []
    if prefix:
        statements = tree.root_node.named_children
        if (
            tree.root_node.has_error
            or len(statements) != 1
            or statements[0].type != "expression_statement"
            or len(statements[0].named_children) != 1
        ):
            return standalone
        array_node = statements[0].named_children[0]
        if (
            array_node.type != "array"
            or array_node.start_byte != 0
            or array_node.end_byte != len(data)
        ):
            return standalone
        if any(
            node.type not in {"object", "ternary_expression", "call_expression", "comment"}
            for node in array_node.named_children
        ):
            return standalone
    # Error recovery in prose can manufacture valid-looking calls/subscripts.
    # Only use complete, clean top-level units, never children of an ERROR.
    pending = [
        (node, expression or bool(prefix))
        for node in tree.root_node.named_children
        if not node.has_error and not (prefix and tree.root_node.has_error)
    ]
    spans = list(standalone)

    def member_span(node):
        # An ancestor such as lookup("example.com").value includes literals.
        # Only a pure dotted identifier chain may own an exclusion interval.
        raw = data[node.start_byte : node.end_byte].decode("utf-8")
        if re.fullmatch(r"[\w$]+(?:\s*\.\s*[\w$]+)+", raw):
            spans.append(
                (
                    positions.character(node.start_byte) - len(prefix),
                    positions.character(node.end_byte) - len(prefix),
                )
            )

    object_arguments = set()

    def short_circuit_members(node):
        stack, members, has_call = [node], [], False
        while stack:
            current = stack.pop()
            if current.type == "call_expression":
                has_call = True
            elif current.type == "member_expression":
                members.append(current)
            elif current.type == "binary_expression":
                operator = current.child_by_field_name("operator")
                if operator and data[operator.start_byte : operator.end_byte] in {b"&&", b"||"}:
                    stack.extend(current.named_children)
        return members if has_call else []

    while pending:
        node, assigned = pending.pop()
        if node.type == "ERROR" or node.has_error:
            continue
        if node.type in {"string", "template_string", "comment"}:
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
                    data[node.start_byte : node.end_byte].rstrip().endswith(b";")
                    or (
                        function
                        and function.type == "member_expression"
                        and function.child_by_field_name("object").type == "call_expression"
                    )
                )
            )
            if not tree.root_node.has_error and node.parent == tree.root_node and call:
                arguments = (
                    call.child_by_field_name("arguments")
                    if call.type == "call_expression"
                    else None
                )
                if arguments:
                    object_arguments.update(
                        child.id for child in arguments.named_children if child.type == "object"
                    )
                if call.type == "binary_expression" and data[
                    node.start_byte : node.end_byte
                ].rstrip().endswith(b";"):
                    for member in short_circuit_members(call):
                        member_span(member)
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
                }
                and not node.has_error
            )
        )
        if node.type == "member_expression" and assigned and not node.has_error:
            member_span(node)
        if node.type == "call_expression" and not node.has_error:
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
            and not node.has_error
            else None
        )
        pending.extend(
            (child, assigned or (condition is not None and child.id == condition.id))
            for child in node.named_children
        )
    return spans


def bound_comment_arguments(node, data: bytes) -> list[tuple[int, int]]:
    """Authorize only direct arguments mirrored by the next call in this function.

    Coordinates are byte offsets into the original source. A complete comment
    call and a simple parameter binding are both required; prose is never parsed
    as an isolated expression selected from a larger comment block.
    """
    block = node.parent
    function = block.parent if block else None
    if (
        not block
        or block.type != "statement_block"
        or not function
        or function.type not in {"function_expression", "function_declaration", "arrow_function"}
        or function.has_error
    ):
        return []
    parameters = function.child_by_field_name("parameters")
    if not parameters or any(child.type != "identifier" for child in parameters.named_children):
        return []
    names = {data[child.start_byte : child.end_byte] for child in parameters.named_children}
    following = node.next_named_sibling
    if not following or following.type != "expression_statement":
        return []
    call = following.named_children[0] if following.named_children else None
    if not call or call.type != "call_expression":
        return []
    arguments = call.child_by_field_name("arguments")
    raw = data[node.start_byte : node.end_byte].decode("utf-8")
    body = comment_body(raw)
    parsed = body.encode("utf-8")
    root = Parser(Language(tree_sitter_javascript.language())).parse(parsed).root_node
    if root.has_error or len(root.named_children) != 1:
        return []
    statement = root.named_children[0]
    if statement.type != "expression_statement" or len(statement.named_children) != 1:
        return []
    commented = statement.named_children[0]
    if commented.type != "call_expression":
        return []
    commented_arguments = commented.child_by_field_name("arguments")
    if not arguments or not commented_arguments:
        return []
    # Comments are named AST children but never consume an argument position.
    proposed = [
        child
        for child in commented_arguments.named_children
        if child.type not in {"comment", "html_comment"}
    ]
    observed = [
        child for child in arguments.named_children if child.type not in {"comment", "html_comment"}
    ]
    # Unknown binding patterns fail closed. This is deliberately not a general
    # scope resolver, and may reject harmless declarations in nested functions.
    pending, conflicting = list(block.named_children), set()
    while pending:
        current = pending.pop()
        if current.type in {
            "variable_declarator",
            "function_declaration",
            "generator_function_declaration",
        }:
            binding = current.child_by_field_name("name")
            if not binding or binding.type != "identifier":
                return []
            spelling = data[binding.start_byte : binding.end_byte]
            if b"\\" in spelling:
                return []
            conflicting.add(spelling)
        if current.type == "for_in_statement" and current.child_by_field_name("kind"):
            return []
        pending.extend(current.named_children)
    result = []
    for candidate, actual in zip(proposed, observed):
        if candidate.type != "member_expression" or actual.type != "member_expression":
            continue
        token = parsed[candidate.start_byte : candidate.end_byte]
        if not re.fullmatch(rb"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+", token):
            continue
        name = token.split(b".", 1)[0]
        if name not in names or token != data[actual.start_byte : actual.end_byte]:
            continue
        if name not in conflicting:
            result.append(
                (node.start_byte + candidate.start_byte, node.start_byte + candidate.end_byte)
            )
    return result


def unresolved_comment_members(value: str) -> list[tuple[int, int]]:
    """Error recovery is evidence of uncertainty, never permission to exclude."""
    value = comment_body(value)
    data = value.encode("utf-8")
    root = Parser(Language(tree_sitter_javascript.language())).parse(data).root_node
    if not root.has_error:
        return []
    positions = Positions(value)
    pending, spans = [(root, False)], []
    while pending:
        node, damaged_code = pending.pop()
        if node.type in {"string", "template_string", "comment"}:
            continue
        damaged_code = damaged_code or (
            node.has_error
            and node.type
            in {
                "function_declaration",
                "function_expression",
                "arrow_function",
                "method_definition",
                "statement_block",
            }
        )
        if node.type == "member_expression" and damaged_code:
            raw = data[node.start_byte : node.end_byte].decode("utf-8")
            if re.fullmatch(r"[\w$]+(?:\s*\.\s*[\w$]+)+", raw):
                spans.append(
                    (positions.character(node.start_byte), positions.character(node.end_byte))
                )
        pending.extend((child, damaged_code) for child in node.named_children)
    return spans


def classify(
    *,
    explicit: bool,
    source: str,
    public_name: bool,
    typed_syntax: bool,
    protected_text: bool,
    comment_code: bool,
    diagnostic_unknown: bool,
    sentence_join: bool,
    file_reference: bool,
    ip_literal: bool,
) -> Classification:
    if explicit:
        return Classification("address", "url_authority")
    if file_reference:
        return Classification("file", "relative_file_reference")
    if protected_text:
        return Classification("address" if ip_literal else "ambiguous", "style_comment_or_string")
    if typed_syntax:
        return Classification("syntax", "parsed_language_role")
    if ip_literal:
        return Classification("address", "ip_literal")
    if source in {"JS_COMMENT", "HTML_COMMENT"} and comment_code:
        return Classification("syntax", "comment_member_in_code_expression")
    if source in {"JS_COMMENT", "HTML_COMMENT"}:
        if public_name:
            return Classification("ambiguous", "comment_text")
        return Classification("ambiguous", "comment_hostname_unknown_suffix")
    if sentence_join and not public_name:
        return Classification("ambiguous", "possible_sentence_join_between_literals")
    if diagnostic_unknown:
        return Classification("ambiguous", "unresolved_diagnostic_text")
    if public_name:
        return Classification("ambiguous", "public_hostname_text")
    return Classification("ambiguous", "hostname_text_unknown_suffix")
