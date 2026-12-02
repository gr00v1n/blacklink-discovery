"""Multi-fragment evidence builder with finite constructor registration chains.

Produces JSON-serializable evidence structures with accurate carrier coordinates,
formal fragment roles, verified/unresolved links, bounded display anchors, and
auditable proof statuses. Does not perform heuristic guessing, use hardcoded
class registries, or auto-classify unproven call usages.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from tree_sitter import Node

from .bindings import (
    Catalog,
    SourceUnit,
    find_call_argument_usages,
    find_enclosing_node,
    find_export_of_symbol,
    find_iife_constructor,
    find_use_call,
    find_variable_owner,
    get_object_read_target_identifiers,
    get_type_assignment_at_node,
    is_write_assignment_target,
    resolve_lexical_binding,
)
from .syntax import (
    build_comment_blocks,
    diagnose_comment_snippet,
    find_enclosing_ts_comment_segment,
)

SCHEMA_VERSION = "evidence.v1"


def _make_fragment(
    unit: SourceUnit,
    start_char: int,
    end_char: int,
    role: str,
    module: str | None = None,
    max_display_len: int = 160,
) -> dict[str, Any]:
    full_text = unit.text[start_char:end_char]
    full_text_hash = hashlib.sha256(full_text.encode("utf-8")).hexdigest()
    c_start, c_end = unit.source_to_carrier(start_char, end_char)
    mod = module or unit.logical_path

    if len(full_text) <= max_display_len:
        display_anchor = full_text
    else:
        prefix = full_text[:100]
        suffix = full_text[-50:]
        display_anchor = f"{prefix} ... {suffix}"

    return {
        "range": [start_char, end_char],
        "carrier_range": [c_start, c_end],
        "role": role,
        "text_hash": full_text_hash,
        "text": display_anchor,
        "display_anchor": display_anchor,
        "full_length": len(full_text),
        "module": mod,
        "source_index": unit.source_index,
        "logical_path": unit.logical_path,
        "source_root": unit.source_root,
        "module_identity": unit.identity_key,
    }


def _make_link(
    source_idx: int,
    target_idx: int,
    rel: str,
    status: str = "verified",
    reason: str | None = None,
) -> dict[str, Any]:
    return {
        "source": source_idx,
        "target": target_idx,
        "rel": rel,
        "status": status,
        "reason": reason,
    }


def audit_binding_chain(ev: dict[str, Any]) -> dict[str, Any]:
    """Provide structured auditing for an evidence object across all target chains.

    Inspects fragment roles, verified/unresolved links, reasons, and module
    dependencies even when proof_status is unresolved or partial.
    """
    fragments = ev.get("fragments", [])
    links = ev.get("links", [])
    proof_status = ev.get("proof_status", "unresolved")

    verified_links = [l for l in links if l.get("status") == "verified"]
    unresolved_links = [l for l in links if l.get("status") == "unresolved"]
    unresolved_reasons = [l["reason"] for l in unresolved_links if l.get("reason") is not None]

    modules = list(dict.fromkeys(f.get("logical_path") for f in fragments if f.get("logical_path")))

    target_chain = [
        {
            "role": f.get("role"),
            "module": f.get("logical_path"),
            "source_index": f.get("source_index"),
            "source_root": f.get("source_root"),
            "module_identity": f.get("module_identity"),
            "range": f.get("range"),
            "carrier_range": f.get("carrier_range"),
            "text_hash": f.get("text_hash"),
            "display_anchor": f.get("display_anchor") or f.get("text"),
        }
        for f in fragments
    ]

    is_complete = proof_status == "verified" and len(unresolved_links) == 0 and len(fragments) > 1

    return {
        "proof_status": proof_status,
        "is_complete_proof": is_complete,
        "total_fragments": len(fragments),
        "total_links": len(links),
        "verified_link_count": len(verified_links),
        "unresolved_link_count": len(unresolved_links),
        "unresolved_reasons": unresolved_reasons,
        "modules_referenced": modules,
        "target_chain": target_chain,
        "diagnostics": ev.get("diagnostics", []),
        "dependency_hashes": ev.get("dependency_hashes", {}),
    }


def build_evidence(
    row: dict[str, Any],
    text: str,
    kind: str = "js",
    catalog: Catalog | None = None,
) -> dict[str, Any]:
    """Construct JSON-serializable evidence for an occurrence row within text or catalog."""
    c_start = int(row["start"])
    c_end = int(row["end"])
    source_kind = str(row.get("source", kind.upper()))
    host = str(row.get("host", ""))
    carrier_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()

    raw_val = text[c_start:c_end]

    occurrence_info = {
        "host": host,
        "start": c_start,
        "end": c_end,
        "source": source_kind,
        "raw": raw_val,
    }

    # Setup Catalog
    if catalog is None:
        if kind == "json" or (text.lstrip().startswith("{") and '"sourcesContent"' in text):
            catalog = Catalog.from_source_map(text)
        else:
            catalog = Catalog.from_text(text, logical_path="carrier.js", kind=kind)

    # Reject if catalog carrier_hash does not match current carrier text hash
    if catalog.carrier_hash is not None and catalog.carrier_hash != carrier_hash:
        return {
            "schema_version": SCHEMA_VERSION,
            "occurrence": occurrence_info,
            "raw": raw_val,
            "source": source_kind,
            "hash": carrier_hash,
            "fragments": [],
            "links": [],
            "proof_status": "unresolved",
            "diagnostics": [
                "Catalog carrier hash mismatch: catalog was built for different carrier text"
            ]
            + catalog.diagnostics,
            "dependency_hashes": catalog.dependency_hashes,
        }

    # Locate source unit covering the occurrence coordinates with unique roundtrip verification
    matching_units: list[tuple[SourceUnit, int, int]] = []
    for unit in catalog.units:
        s_coords = unit.carrier_to_source(c_start, c_end)
        if s_coords is not None:
            s_s, s_e = s_coords
            try:
                rt_c_start, rt_c_end = unit.source_to_carrier(s_s, s_e)
            except ValueError:
                continue
            if (rt_c_start, rt_c_end) == (c_start, c_end):
                matching_units.append((unit, s_s, s_e))

    if len(matching_units) != 1:
        diag_msg = (
            "Could not locate enclosing source unit for occurrence coordinates"
            if not matching_units
            else "Ambiguous occurrence coordinate match across multiple source units"
        )
        return {
            "schema_version": SCHEMA_VERSION,
            "occurrence": occurrence_info,
            "raw": raw_val,
            "source": source_kind,
            "hash": carrier_hash,
            "fragments": [],
            "links": [],
            "proof_status": "unresolved",
            "diagnostics": [diag_msg] + catalog.diagnostics,
            "dependency_hashes": catalog.dependency_hashes,
        }

    target_unit, s_start, s_end = matching_units[0]

    # Dispatch to specific pattern handler
    return _try_analyze_occurrence(
        target_unit,
        s_start,
        s_end,
        raw_val,
        host,
        catalog,
        carrier_hash,
        occurrence_info,
        source_kind,
    )


def _try_analyze_occurrence(
    unit: SourceUnit,
    start: int,
    end: int,
    raw_val: str,
    host: str,
    catalog: Catalog,
    carrier_hash: str,
    occurrence_info: dict[str, Any],
    source_kind: str,
) -> dict[str, Any]:
    tree = unit.get_tree()
    b_start = unit.char_to_byte(start)
    b_end = unit.char_to_byte(end)

    node = tree.root_node.descendant_for_byte_range(b_start, b_end)
    if node is None:
        node = tree.root_node.named_descendant_for_byte_range(b_start, b_end)

    # A candidate's own comment syntax takes precedence over outer same-name bindings.
    for check in (_check_typed_comment_expression, _check_incomplete_comment_code):
        comment_ev = check(
            unit, start, end, node, raw_val, carrier_hash, occurrence_info, source_kind, catalog
        )
        if comment_ev:
            return comment_ev

    # 1. Syntactic Call Usage (fetch, axios, etc.) -> unproven callee semantics
    network_ev = _check_network_usage(
        unit, start, end, node, carrier_hash, occurrence_info, source_kind, catalog
    )
    if network_ev:
        return network_ev

    # 2. Parameter documentation comment (candidate own path, no nested theft)
    param_doc_ev = _check_param_doc_binding(
        unit,
        start,
        end,
        node,
        raw_val,
        carrier_hash,
        occurrence_info,
        source_kind,
        catalog,
    )
    if param_doc_ev:
        return param_doc_ev

    # 3. Object Table Pair & Lexical Subscript read
    table_ev = _check_table_lookup(
        unit, start, end, node, carrier_hash, occurrence_info, source_kind, catalog
    )
    if table_ev:
        return table_ev

    # 4. Constructor Registration Chain (exact AST assignment position, IIFE inner/outer, cross-module)
    ctor_ev = _check_constructor_registration(
        unit,
        start,
        end,
        node,
        raw_val,
        host,
        catalog,
        carrier_hash,
        occurrence_info,
        source_kind,
    )
    if ctor_ev:
        return ctor_ev

    # 7. Fallback unhandled
    frag = _make_fragment(unit, start, end, "candidate_occurrence")
    return {
        "schema_version": SCHEMA_VERSION,
        "occurrence": occurrence_info,
        "raw": raw_val,
        "source": source_kind,
        "hash": carrier_hash,
        "fragments": [frag],
        "links": [],
        "proof_status": "unresolved",
        "diagnostics": ["No proven multi-fragment binding chain identified"] + catalog.diagnostics,
        "dependency_hashes": catalog.dependency_hashes,
    }


def _check_network_usage(
    unit: SourceUnit,
    start: int,
    end: int,
    node: Node | None,
    carrier_hash: str,
    occurrence_info: dict[str, Any],
    source_kind: str,
    catalog: Catalog,
) -> dict[str, Any] | None:
    if not node:
        return None
    if node.type == "comment" or find_enclosing_node(node, {"comment"}):
        return None
    value = node
    while value.parent and value.type not in {"string", "template_string"}:
        if value.type not in {"string_fragment", "escape_sequence"}:
            return None
        value = value.parent
    if value.type != "string":
        return None
    while value.parent and value.parent.type == "parenthesized_expression":
        value = value.parent
    arguments = value.parent
    if not arguments or arguments.type != "arguments":
        return None
    call = arguments.parent
    if not call or call.type not in {"call_expression", "new_expression"}:
        return None
    fn = call.child_by_field_name("function") or call.child_by_field_name("constructor")
    if not fn:
        return None
    fn_name = fn.text.decode("utf-8", errors="replace")
    network_callees = {
        "fetch",
        "axios.get",
        "axios.post",
        "axios",
        "WebSocket",
        "XMLHttpRequest",
        "open",
        "http.get",
    }
    if fn_name in network_callees or any(
        fn_name.endswith("." + k) for k in ["get", "post", "ajax"]
    ):
        occ_frag = _make_fragment(unit, start, end, "candidate_occurrence")
        call_s = unit.byte_to_char(call.start_byte)
        call_e = unit.byte_to_char(call.end_byte)
        call_frag = _make_fragment(unit, call_s, call_e, "possible_call_usage")
        link = _make_link(
            0,
            1,
            "call_argument",
            status="unresolved",
            reason="unproven_callee_semantics",
        )
        return {
            "schema_version": SCHEMA_VERSION,
            "occurrence": occurrence_info,
            "raw": occurrence_info["raw"],
            "source": source_kind,
            "hash": carrier_hash,
            "fragments": [occ_frag, call_frag],
            "links": [link],
            "proof_status": "unresolved",
            "diagnostics": [
                f"Occurrence is an argument to syntactic call '{fn_name}'; callee semantics and network behavior are unproven at runtime"
            ]
            + catalog.diagnostics,
            "dependency_hashes": catalog.dependency_hashes,
        }
    return None


def _resolve_lexical_binding_for_name(
    start_node: Node, name: str, unit: SourceUnit
) -> tuple[Node | None, str | None]:
    """Resolve documentation at its position using the same scope rules as code."""
    return resolve_lexical_binding(start_node, unit, name=name)


def _check_param_doc_binding(
    unit: SourceUnit,
    start: int,
    end: int,
    node: Node | None,
    raw_val: str,
    carrier_hash: str,
    occurrence_info: dict[str, Any],
    source_kind: str,
    catalog: Catalog,
) -> dict[str, Any] | None:
    if not node:
        return None
    comment_node = node if node.type == "comment" else find_enclosing_node(node, {"comment"})
    if not comment_node:
        return None
    prefix = unit.text[unit.byte_to_char(comment_node.start_byte) : start]
    prefix = prefix.removeprefix("//")
    if re.search(r"(?:[a-z][a-z0-9+.-]*:)?//[^\s/]*$", prefix, re.IGNORECASE):
        return None
    segment = find_enclosing_ts_comment_segment(unit.text, start, end, unit.get_tree().root_node)
    if segment and segment.is_valid:
        # A recognized code segment owns literals and type-side text too; these
        # are not documentation of an outer function's same-name parameter.
        return None

    cand_text = unit.text[start:end].strip("`'\" ")
    parts = cand_text.split(".")
    if len(parts) != 2 or not parts[0].isidentifier() or not parts[1].isidentifier():
        return None
    param_name, prop_name = parts[0], parts[1]

    # Resolve lexical binding of param_name at the candidate comment position.
    # Must resolve cleanly to the formal parameter of an enclosing function/method.
    cand_binding, cand_err = _resolve_lexical_binding_for_name(comment_node, param_name, unit)
    if cand_err or cand_binding is None:
        return None

    if (
        not cand_binding.parent
        or cand_binding.parent.type not in {"formal_parameters", "parameters"}
        or not cand_binding.parent.parent
    ):
        return None

    func = cand_binding.parent.parent
    if func.type not in {"function_declaration", "function_expression", "method_definition"}:
        return None
    if func.has_error:
        return None

    param_node = cand_binding

    body = func.child_by_field_name("body")
    if not body:
        return None

    read_nodes: list[Node] = []
    stack = list(body.named_children)
    while stack:
        n = stack.pop()
        if n.type in {
            "function_declaration",
            "function_expression",
            "arrow_function",
            "method_definition",
        }:
            continue
        if n.type == "member_expression":
            obj = n.child_by_field_name("object")
            prop = n.child_by_field_name("property")
            if (
                obj
                and prop
                and obj.type == "identifier"
                and prop.type == "property_identifier"
                and obj.text.decode("utf-8") == param_name
                and prop.text.decode("utf-8") == prop_name
            ):
                resolved_binding, _ = resolve_lexical_binding(obj, unit)
                if resolved_binding == param_node and not is_write_assignment_target(n):
                    read_nodes.append(n)
        stack.extend(n.named_children)

    if not read_nodes:
        return None

    occ_frag = _make_fragment(unit, start, end, "doc_comment_occurrence")
    param_s = unit.byte_to_char(param_node.start_byte)
    param_e = unit.byte_to_char(param_node.end_byte)
    param_frag = _make_fragment(unit, param_s, param_e, "parameter_declaration")

    fragments = [occ_frag, param_frag]
    links = [
        _make_link(0, 1, "parameter_binding", status="verified"),
    ]

    for read_n in read_nodes[:2]:
        r_s = unit.byte_to_char(read_n.start_byte)
        r_e = unit.byte_to_char(read_n.end_byte)
        r_idx = len(fragments)
        fragments.append(_make_fragment(unit, r_s, r_e, "actual_property_read"))
        links.append(_make_link(1, r_idx, "read_in_function_body", status="verified"))

    return {
        "schema_version": SCHEMA_VERSION,
        "occurrence": occurrence_info,
        "raw": occurrence_info["raw"],
        "source": source_kind,
        "hash": carrier_hash,
        "fragments": fragments,
        "links": links,
        "proof_status": "verified",
        "diagnostics": [
            (
                f"Occurrence in parameter documentation bound to formal parameter '{param_name}' "
                f"and verified against {len(read_nodes)} actual read(s) in function body"
            )
        ]
        + catalog.diagnostics,
        "dependency_hashes": catalog.dependency_hashes,
    }


def _check_table_lookup(
    unit: SourceUnit,
    start: int,
    end: int,
    node: Node | None,
    carrier_hash: str,
    occurrence_info: dict[str, Any],
    source_kind: str,
    catalog: Catalog,
) -> dict[str, Any] | None:
    if not node:
        return None
    pair_node = node if node.type == "pair" else find_enclosing_node(node, {"pair"})
    if not pair_node:
        return None

    val_node = pair_node.child_by_field_name("value")
    key_node = pair_node.child_by_field_name("key")
    if not val_node or not key_node:
        return None
    while val_node.type == "parenthesized_expression":
        children = [child for child in val_node.named_children if child.type != "comment"]
        if len(children) != 1:
            return None
        val_node = children[0]
    if val_node.type != "string":
        return None

    # Candidate must be in value
    if not (val_node.start_byte <= node.start_byte and node.end_byte <= val_node.end_byte):
        return None

    key_str = key_node.text.decode("utf-8", errors="replace")
    owner_info = find_variable_owner(pair_node)
    if not owner_info:
        return None
    owner_name, owner_decl = owner_info

    occ_frag = _make_fragment(unit, start, end, "candidate_occurrence")
    key_s = unit.byte_to_char(key_node.start_byte)
    key_e = unit.byte_to_char(key_node.end_byte)
    key_frag = _make_fragment(unit, key_s, key_e, "table_key")

    pair_s = unit.byte_to_char(pair_node.start_byte)
    pair_e = unit.byte_to_char(pair_node.end_byte)
    pair_frag = _make_fragment(unit, pair_s, pair_e, "table_pair")

    owner_s = unit.byte_to_char(owner_decl.start_byte)
    owner_e = unit.byte_to_char(owner_decl.end_byte)
    owner_frag = _make_fragment(unit, owner_s, owner_e, "owner_declaration")

    fragments = [occ_frag, key_frag, pair_frag, owner_frag]
    links = [
        _make_link(0, 2, "value_of", status="verified"),
        _make_link(1, 2, "key_of", status="verified"),
        _make_link(2, 3, "entry_of", status="verified"),
    ]

    # Search for subscript reads of owner using minimal lexical resolver
    tree = unit.get_tree()
    subscript_reads: list[tuple[Node, Node]] = []
    stack = [tree.root_node]

    while stack:
        n = stack.pop()
        if n.type == "subscript_expression":
            obj = n.child_by_field_name("object")
            idx = n.child_by_field_name("index")
            if obj and idx and not is_write_assignment_target(n):
                cand_ids = get_object_read_target_identifiers(obj)
                matched = False
                for curr_id in cand_ids:
                    if curr_id.text.decode("utf-8") == owner_name:
                        resolved_decl, _err = resolve_lexical_binding(curr_id, unit)
                        if resolved_decl == owner_decl:
                            matched = True
                            break
                if matched:
                    subscript_reads.append((n, idx))
        stack.extend(n.named_children)

    dispatch_entry_node: Node | None = None
    dispatch_read_idx: int | None = None

    for sub_node, _idx_node in subscript_reads[:3]:
        r_s = unit.byte_to_char(sub_node.start_byte)
        r_e = unit.byte_to_char(sub_node.end_byte)
        r_idx = len(fragments)
        fragments.append(_make_fragment(unit, r_s, r_e, "decoder_subscript_read"))
        links.append(_make_link(r_idx, 3, "reads_owner", status="verified"))

        # Link from decoder read to pair is unproven for runtime stream index
        links.append(
            _make_link(
                r_idx,
                2,
                "subscript_runtime_index",
                status="unresolved",
                reason="unproven_runtime_subscript",
            )
        )

        ptg_pair = find_enclosing_node(sub_node, {"pair"})
        if ptg_pair and dispatch_entry_node is None:
            dispatch_entry_node = ptg_pair
            dispatch_read_idx = r_idx

    # Search for dispatch table entry containing the decoder read
    if dispatch_entry_node and dispatch_read_idx is not None:
        p_s = unit.byte_to_char(dispatch_entry_node.start_byte)
        p_e = unit.byte_to_char(dispatch_entry_node.end_byte)
        entry_idx = len(fragments)
        fragments.append(_make_fragment(unit, p_s, p_e, "decoder_table_entry"))
        links.append(
            _make_link(entry_idx, dispatch_read_idx, "contains_decoder", status="verified")
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "occurrence": occurrence_info,
        "raw": occurrence_info["raw"],
        "source": source_kind,
        "hash": carrier_hash,
        "fragments": fragments,
        "links": links,
        "proof_status": "partial",
        "diagnostics": [
            (
                f"Table lookup verified: '{occurrence_info['raw']}' belongs to owner '{owner_name}' with key '{key_str}'. "
                f"Decoder subscript read(s) located. Dispatch flow is unproven at runtime."
            )
        ]
        + catalog.diagnostics,
        "dependency_hashes": catalog.dependency_hashes,
    }


def _check_constructor_registration(
    unit: SourceUnit,
    start: int,
    end: int,
    node: Node | None,
    raw_val: str,
    _host: str,
    catalog: Catalog,
    carrier_hash: str,
    occurrence_info: dict[str, Any],
    source_kind: str,
) -> dict[str, Any] | None:
    if not node:
        return None

    # Check if this occurrence is at the EXACT AST type assignment position
    type_assign = get_type_assignment_at_node(node, unit)
    if not type_assign:
        return None

    ctor_name, assign_node, _str_node, ctor_receiver_node = type_assign
    clean_target = raw_val.strip("'\"` ")
    occ_frag = _make_fragment(unit, start, end, "candidate_occurrence")

    a_s = unit.byte_to_char(assign_node.start_byte)
    a_e = unit.byte_to_char(assign_node.end_byte)
    assign_frag = _make_fragment(unit, a_s, a_e, "type_assignment")

    fragments = [occ_frag, assign_frag]
    links = [_make_link(0, 1, "defines_type", status="verified")]

    # Resolve receiver identifier to constructor declaration
    ctor_node, resolve_err = resolve_lexical_binding(ctor_receiver_node, unit)
    if not ctor_node or ctor_node.type not in {"function_declaration", "class_declaration"}:
        return {
            "schema_version": SCHEMA_VERSION,
            "occurrence": occurrence_info,
            "raw": raw_val,
            "source": source_kind,
            "hash": carrier_hash,
            "fragments": fragments,
            "links": links,
            "proof_status": "unresolved",
            "diagnostics": [
                f"Constructor receiver '{ctor_name}' could not be lexically resolved to a constructor declaration: {resolve_err}"
            ]
            + catalog.diagnostics,
            "dependency_hashes": catalog.dependency_hashes,
        }

    c_s = unit.byte_to_char(ctor_node.start_byte)
    c_e = unit.byte_to_char(ctor_node.end_byte)
    c_idx = len(fragments)
    fragments.append(_make_fragment(unit, c_s, c_e, "constructor_declaration"))
    links.append(_make_link(1, c_idx, "binds_constructor", status="verified"))
    last_ctor_idx = c_idx

    # Check enclosing IIFE constructor
    iife_res = find_iife_constructor(assign_node, unit)
    if iife_res:
        outer_name, _inner_name, inner_ctor, ret_stmt, outer_decl, iife_status = iife_res
        if iife_status != "ok":
            links.append(
                _make_link(
                    last_ctor_idx,
                    last_ctor_idx,
                    "iife_return",
                    status="unresolved",
                    reason=iife_status,
                )
            )
        elif inner_ctor != ctor_node:
            links.append(
                _make_link(
                    last_ctor_idx,
                    last_ctor_idx,
                    "iife_return",
                    status="unresolved",
                    reason="returned_ctor_mismatch",
                )
            )
        else:
            r_s = unit.byte_to_char(ret_stmt.start_byte)
            r_e = unit.byte_to_char(ret_stmt.end_byte)
            r_idx = len(fragments)
            fragments.append(_make_fragment(unit, r_s, r_e, "iife_return"))
            links.append(_make_link(last_ctor_idx, r_idx, "returned_by_iife", status="verified"))

            o_s = unit.byte_to_char(outer_decl.start_byte)
            o_e = unit.byte_to_char(outer_decl.end_byte)
            o_idx = len(fragments)
            fragments.append(_make_fragment(unit, o_s, o_e, "outer_declaration"))
            links.append(_make_link(r_idx, o_idx, "binds_iife_return", status="verified"))
            last_ctor_idx = o_idx

            # Check for call argument usages of outer_name in the same unit
            usages = find_call_argument_usages(unit, outer_name)
            verified_usage = None
            for reg_call, arg_n, enc_fn in usages:
                resolved_arg, _ = resolve_lexical_binding(arg_n, unit)
                if resolved_arg == outer_decl:
                    verified_usage = (reg_call, arg_n, enc_fn)
                    break

            if verified_usage:
                reg_call, _arg_n, enc_fn = verified_usage
                rg_s = unit.byte_to_char(reg_call.start_byte)
                rg_e = unit.byte_to_char(reg_call.end_byte)
                rg_idx = len(fragments)
                fragments.append(_make_fragment(unit, rg_s, rg_e, "registration_consumer_call"))
                links.append(
                    _make_link(o_idx, rg_idx, "registered_by_call_argument", status="verified")
                )

                links.append(
                    _make_link(
                        rg_idx,
                        rg_idx,
                        "registry_storage",
                        status="unresolved",
                        reason="unproven_registry_storage",
                    )
                )

                if enc_fn:
                    ef_s = unit.byte_to_char(enc_fn.start_byte)
                    ef_e = unit.byte_to_char(enc_fn.end_byte)
                    ef_idx = len(fragments)
                    fragments.append(_make_fragment(unit, ef_s, ef_e, "install_function"))
                    links.append(
                        _make_link(rg_idx, ef_idx, "enclosed_by_install", status="verified")
                    )

                    fn_name_n = enc_fn.child_by_field_name("name")
                    if fn_name_n:
                        fn_name_str = fn_name_n.text.decode("utf-8", errors="replace")
                        use_n = find_use_call(unit, fn_name_str, expected_install_decl=enc_fn)
                        if use_n:
                            u_s = unit.byte_to_char(use_n.start_byte)
                            u_e = unit.byte_to_char(use_n.end_byte)
                            u_idx = len(fragments)
                            fragments.append(_make_fragment(unit, u_s, u_e, "use_install_call"))
                            links.append(
                                _make_link(ef_idx, u_idx, "installed_by_use", status="verified")
                            )

                return {
                    "schema_version": SCHEMA_VERSION,
                    "occurrence": occurrence_info,
                    "raw": raw_val,
                    "source": source_kind,
                    "hash": carrier_hash,
                    "fragments": fragments,
                    "links": links,
                    "proof_status": "partial",
                    "diagnostics": [
                        (
                            f"Structural consumer registration call identified for {outer_name}, "
                            f"but registry receiver storage chain is unproven; proof status is partial."
                        )
                    ]
                    + catalog.diagnostics,
                    "dependency_hashes": catalog.dependency_hashes,
                }

    # Cross-Module pattern: check export in defining module
    expected_decl = (
        outer_decl if (iife_res and iife_res[5] == "ok" and iife_res[2] == ctor_node) else ctor_node
    )
    export_symbol = (
        outer_name if (iife_res and iife_res[5] == "ok" and iife_res[2] == ctor_node) else ctor_name
    )
    export_info = find_export_of_symbol(unit, export_symbol, expected_decl=expected_decl)
    export_idx: int | None = None
    if export_info:
        exp_kind, exp_name, export_node = export_info
        ex_s = unit.byte_to_char(export_node.start_byte)
        ex_e = unit.byte_to_char(export_node.end_byte)
        export_idx = len(fragments)
        fragments.append(_make_fragment(unit, ex_s, ex_e, "export_declaration"))
        links.append(_make_link(last_ctor_idx, export_idx, "exports_symbol", status="verified"))
    else:
        exp_kind, exp_name = "none", "none"

    # Search catalog for importing module using cached imports
    installer_unit: SourceUnit | None = None
    import_node: Node | None = None
    call_usage: tuple[Node, Node, Node | None] | None = None

    if export_idx is not None:
        for other_unit in catalog.units:
            if other_unit == unit:
                continue
            for imp in catalog.get_imports(other_unit):
                res_unit, _err = catalog.resolve_import(other_unit.logical_path, imp["specifier"])
                if res_unit == unit:
                    matched = (exp_kind == "default" and imp["kind"] == "default") or (
                        exp_kind == "named"
                        and imp["kind"] == "named"
                        and imp["imported_name"] == exp_name
                    )

                    if matched:
                        loc_sym = imp["local_name"]
                        usages = find_call_argument_usages(other_unit, loc_sym)
                        for u_call, u_arg, u_enc in usages:
                            res_binding, _ = resolve_lexical_binding(u_arg, other_unit)
                            if res_binding and (
                                res_binding == imp["node"]
                                or find_enclosing_node(res_binding, {"import_statement"})
                                == imp["node"]
                            ):
                                installer_unit = other_unit
                                import_node = imp["node"]
                                call_usage = (u_call, u_arg, u_enc)
                                break
                    if installer_unit:
                        break
            if installer_unit:
                break

    if installer_unit and import_node and call_usage:
        im_s = installer_unit.byte_to_char(import_node.start_byte)
        im_e = installer_unit.byte_to_char(import_node.end_byte)
        im_idx = len(fragments)
        fragments.append(_make_fragment(installer_unit, im_s, im_e, "import_declaration"))
        if export_idx is not None:
            links.append(_make_link(export_idx, im_idx, "imported_by", status="verified"))

        reg_call, _arg_n, enc_fn = call_usage
        rg_s = installer_unit.byte_to_char(reg_call.start_byte)
        rg_e = installer_unit.byte_to_char(reg_call.end_byte)
        rg_idx = len(fragments)
        fragments.append(_make_fragment(installer_unit, rg_s, rg_e, "registration_consumer_call"))
        links.append(_make_link(im_idx, rg_idx, "registered_by_call_argument", status="verified"))

        if enc_fn:
            ef_s = installer_unit.byte_to_char(enc_fn.start_byte)
            ef_e = installer_unit.byte_to_char(enc_fn.end_byte)
            ef_idx = len(fragments)
            fragments.append(_make_fragment(installer_unit, ef_s, ef_e, "install_function"))
            links.append(_make_link(rg_idx, ef_idx, "enclosed_by_install", status="verified"))

        # Check for unproven registry storage
        links.append(
            _make_link(
                rg_idx,
                rg_idx,
                "registry_storage",
                status="unresolved",
                reason="unproven_registry_storage",
            )
        )

        proof = "verified" if not any(l["status"] == "unresolved" for l in links) else "partial"
        return {
            "schema_version": SCHEMA_VERSION,
            "occurrence": occurrence_info,
            "raw": raw_val,
            "source": source_kind,
            "hash": carrier_hash,
            "fragments": fragments,
            "links": links,
            "proof_status": proof,
            "diagnostics": [
                (
                    f"Cross-module registration chain for {ctor_name} across "
                    f"'{unit.logical_path}' and '{installer_unit.logical_path}'"
                )
            ]
            + catalog.diagnostics,
            "dependency_hashes": catalog.dependency_hashes,
        }

    # If no consumer registration was found, mark as unresolved
    return {
        "schema_version": SCHEMA_VERSION,
        "occurrence": occurrence_info,
        "raw": raw_val,
        "source": source_kind,
        "hash": carrier_hash,
        "fragments": fragments,
        "links": links,
        "proof_status": "unresolved",
        "diagnostics": [
            f"Constructor {ctor_name} defines type '{clean_target}' at candidate AST position but has no verified consumer chain"
        ]
        + catalog.diagnostics,
        "dependency_hashes": catalog.dependency_hashes,
    }


def _check_typed_comment_expression(
    unit: SourceUnit,
    start: int,
    end: int,
    node: Node | None,
    raw_val: str,
    carrier_hash: str,
    occurrence_info: dict[str, Any],
    source_kind: str,
    catalog: Catalog,
) -> dict[str, Any] | None:
    tree = unit.get_tree()
    seg_analysis = find_enclosing_ts_comment_segment(unit.text, start, end, tree.root_node)
    if not seg_analysis or not seg_analysis.is_valid:
        return None

    matching_fn = None
    for fn in seg_analysis.functions:
        for m_s, m_e in fn.member_spans:
            if (m_s <= start and end <= m_e) or (start <= m_s and m_e <= end):
                matching_fn = fn
                break
        if matching_fn:
            break

    if not matching_fn:
        return None

    occ_frag = _make_fragment(unit, start, end, "candidate_occurrence")
    seg_frag = _make_fragment(unit, seg_analysis.start, seg_analysis.end, "comment_segment")
    fn_frag = _make_fragment(
        unit, matching_fn.span[0], matching_fn.span[1], "typed_function_declaration"
    )
    sig_frag = _make_fragment(
        unit, matching_fn.sig_span[0], matching_fn.sig_span[1], "type_signature"
    )

    fragments = [occ_frag, seg_frag, fn_frag, sig_frag]
    links = [
        _make_link(0, 2, "member_of", status="verified"),
        _make_link(3, 2, "signature_of", status="verified"),
        _make_link(2, 1, "contained_in", status="verified"),
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "occurrence": occurrence_info,
        "raw": occurrence_info["raw"],
        "source": source_kind,
        "hash": carrier_hash,
        "fragments": fragments,
        "links": links,
        "proof_status": "verified",
        "diagnostics": [
            f"Occurrence verified as typed member expression in TypeScript function '{matching_fn.name}' within comment segment"
        ]
        + catalog.diagnostics,
        "dependency_hashes": catalog.dependency_hashes,
    }


def _check_incomplete_comment_code(
    unit: SourceUnit,
    start: int,
    end: int,
    node: Node | None,
    raw_val: str,
    carrier_hash: str,
    occurrence_info: dict[str, Any],
    source_kind: str,
    catalog: Catalog,
) -> dict[str, Any] | None:
    tree = unit.get_tree()
    blocks = build_comment_blocks(unit.text, tree.root_node)
    enclosing_block = None
    for b_s, b_e in blocks:
        if b_s <= start and end <= b_e:
            enclosing_block = (b_s, b_e)
            break

    if not enclosing_block:
        return None

    b_s, b_e = enclosing_block
    diag = diagnose_comment_snippet(unit.text[b_s:b_e])
    if diag.status != "pending":
        return None

    is_unresolved_member = any(
        (b_s + m_s <= start and end <= b_s + m_e) or (start <= b_s + m_s and b_s + m_e <= end)
        for m_s, m_e, _ in diag.unresolved_members
    )
    if not is_unresolved_member:
        return None

    occ_frag = _make_fragment(unit, start, end, "candidate_occurrence")
    seg_frag = _make_fragment(unit, b_s, b_e, "comment_segment")
    link = _make_link(0, 1, "comment_code", status="unresolved", reason=diag.reason)

    return {
        "schema_version": SCHEMA_VERSION,
        "occurrence": occurrence_info,
        "raw": occurrence_info["raw"],
        "source": source_kind,
        "hash": carrier_hash,
        "fragments": [occ_frag, seg_frag],
        "links": [link],
        "proof_status": "unresolved",
        "diagnostics": [
            f"Comment snippet code is incomplete or damaged: status={diag.status}, reason={diag.reason}"
        ]
        + catalog.diagnostics,
        "dependency_hashes": catalog.dependency_hashes,
    }
