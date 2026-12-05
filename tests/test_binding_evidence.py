"""Tests for multi-fragment evidence analysis and finite constructor registration chains.

All test scenarios use self-contained inline fixtures without external dependencies.
"""

from __future__ import annotations

import json

import pytest

from blacklink_discovery.bindings import (
    Catalog,
    SourceUnit,
    _scope_has_direct_eval,
    find_export_of_symbol,
    find_exported_symbols,
    find_iife_constructor,
    get_object_read_target_identifiers,
    is_write_assignment_target,
    resolve_lexical_binding,
)
from blacklink_discovery.evidence import (
    SCHEMA_VERSION,
    audit_binding_chain,
    build_evidence,
)
from blacklink_discovery.extract import OriginalSpans
from blacklink_discovery.review_state import canonical

# ---------------------------------------------------------------------------
# Self-contained Fixtures
# ---------------------------------------------------------------------------

TABLE_FIXTURE = """
var Vc = {
  0: "BEEP",
  1: "OPEN",
  647: "OPTIONS.ME",
  753: "OPTION"
};

var Gc = {
  0: "ALPHA",
  335: "GET.MOVIE"
};

function decode(s) {
  return (0 === s[0] ? Gc : Vc)[s[1]];
}

function shadowedScope() {
  var Vc = { 647: "LOCAL.SHADOW" };
  return Vc[647];
}
"""

BUNDLE_IIFE_FIXTURE = """
var OuterBarModel = (function (_super) {
  function InnerBarModel() {}
  InnerBarModel.type = 'series.bar';
  return InnerBarModel;
})();

function install(registers) {
  registers.registerSeriesModel(OuterBarModel);
}

function use(fn) {
  fn();
}

use(install);
"""

SOURCEMAP_JSON_FIXTURE = json.dumps(
    {
        "version": 3,
        "sourceRoot": "src",
        "sources": [
            "missing_first.js",
            "bar/BarSeries.js",
            "null_middle.js",
            "bar/install.js",
            "index.js",
        ],
        "sourcesContent": [
            None,
            "function BarSeries() {}\nBarSeries.type = 'series.bar';\nexport { BarSeries as BarModel };\n",
            None,
            "import { BarModel } from './BarSeries';\nexport function install(reg) { reg(BarModel); }\n",
            "import { install } from './bar/install';\nimport { missing } from './nonexistent';\n",
        ],
        "mappings": "",
    }
)


# ---------------------------------------------------------------------------
# Tests: Table Lookup & Lexical Resolver
# ---------------------------------------------------------------------------


def test_table_lookup_options_me_lexical_resolver():
    """Verify table pair binding resolves to owner declaration and ternary subscript read."""
    text = TABLE_FIXTURE
    target = '"OPTIONS.ME"'
    start = text.index(target) + 1
    end = start + len("OPTIONS.ME")

    row = {
        "start": start,
        "end": end,
        "host": "options.me",
        "source": "JS_STRING",
    }
    ev = build_evidence(row, text, "js")

    assert ev["schema_version"] == SCHEMA_VERSION
    assert ev["raw"] == "OPTIONS.ME"
    assert ev["occurrence"]["raw"] == "OPTIONS.ME"
    assert ev["proof_status"] == "partial"

    roles = [f["role"] for f in ev["fragments"]]
    assert "candidate_occurrence" in roles
    assert "table_key" in roles
    assert "table_pair" in roles
    assert "owner_declaration" in roles
    assert "decoder_subscript_read" in roles

    key_frag = next(f for f in ev["fragments"] if f["role"] == "table_key")
    assert key_frag["text"] == "647"

    owner_frag = next(f for f in ev["fragments"] if f["role"] == "owner_declaration")
    assert owner_frag["text"].startswith("Vc = {")

    decoder_frag = next(f for f in ev["fragments"] if f["role"] == "decoder_subscript_read")
    assert "Vc" in decoder_frag["text"]

    audit = audit_binding_chain(ev)
    assert not audit["is_complete_proof"]
    assert "unproven_runtime_subscript" in audit["unresolved_reasons"]


def test_table_lookup_get_movie():
    text = TABLE_FIXTURE
    target = '"GET.MOVIE"'
    start = text.index(target) + 1
    end = start + len("GET.MOVIE")

    row = {
        "start": start,
        "end": end,
        "host": "get.movie",
        "source": "JS_STRING",
    }
    ev = build_evidence(row, text, "js")

    assert ev["schema_version"] == SCHEMA_VERSION
    assert ev["raw"] == "GET.MOVIE"
    assert ev["occurrence"]["raw"] == "GET.MOVIE"
    assert ev["proof_status"] == "partial"

    key_frag = next(f for f in ev["fragments"] if f["role"] == "table_key")
    assert key_frag["text"] == "335"
    owner_frag = next(f for f in ev["fragments"] if f["role"] == "owner_declaration")
    assert owner_frag["text"].startswith("Gc = {")


# ---------------------------------------------------------------------------
# Tests: Bundle IIFE & Registration Chain
# ---------------------------------------------------------------------------


def test_bundle_iife_different_inner_outer_names():
    """Verify IIFE constructor binding supports different inner/outer names

    and reports partial proof status due to missing registry receiver storage.
    """
    text = BUNDLE_IIFE_FIXTURE
    target = "'series.bar'"
    start = text.index(target) + 1
    end = start + len("series.bar")

    row = {
        "start": start,
        "end": end,
        "host": "series.bar",
        "source": "JS_STRING",
    }
    ev = build_evidence(row, text, "js")

    assert ev["schema_version"] == SCHEMA_VERSION
    assert ev["raw"] == "series.bar"
    assert ev["occurrence"]["raw"] == "series.bar"
    assert ev["proof_status"] == "partial"

    roles = [f["role"] for f in ev["fragments"]]
    assert "candidate_occurrence" in roles
    assert "type_assignment" in roles
    assert "constructor_declaration" in roles
    assert "iife_return" in roles
    assert "outer_declaration" in roles
    assert "registration_consumer_call" in roles
    assert "install_function" in roles
    assert "use_install_call" in roles

    ret_frag = next(f for f in ev["fragments"] if f["role"] == "iife_return")
    assert "return InnerBarModel;" in ret_frag["text"]

    outer_frag = next(f for f in ev["fragments"] if f["role"] == "outer_declaration")
    assert outer_frag["text"].startswith("OuterBarModel =")

    audit = audit_binding_chain(ev)
    assert "unproven_registry_storage" in audit["unresolved_reasons"]


# ---------------------------------------------------------------------------
# Tests: Source Map Parsing, null contents & Missing sources
# ---------------------------------------------------------------------------


def test_sourcemap_null_contents_and_missing_sources():
    """Verify null sourcesContent entries preserve index alignment and carrier spans,

    sources missing from sourcesContent are preserved with content_unavailable=True,
    and dependency keys contain root, index, path, and hash.
    """
    cat = Catalog.from_source_map(SOURCEMAP_JSON_FIXTURE)
    assert cat.source_root == "src"
    assert len(cat.units) == 5

    # Check 1:1 index alignment despite null entries
    assert cat.by_index[0].logical_path == "missing_first.js"
    assert cat.by_index[0].text == ""
    assert cat.by_index[0].content_unavailable is True
    assert cat.by_index[0].carrier_range is None

    assert cat.by_index[1].logical_path == "bar/BarSeries.js"
    assert "function BarSeries" in cat.by_index[1].text
    assert cat.by_index[1].content_unavailable is False
    assert cat.by_index[1].spans is not None
    assert cat.by_index[1].carrier_range is not None

    assert cat.by_index[2].logical_path == "null_middle.js"
    assert cat.by_index[2].text == ""
    assert cat.by_index[2].content_unavailable is True

    assert cat.by_index[3].logical_path == "bar/install.js"
    assert "import { BarModel }" in cat.by_index[3].text
    assert cat.by_index[3].content_unavailable is False

    assert cat.by_index[4].logical_path == "index.js"

    # Dependency key must contain root/index/path/hash
    assert len(cat.dependency_hashes) >= 5
    for key, text_hash in cat.dependency_hashes.items():
        parts = key.split(":")
        assert len(parts) >= 4
        assert text_hash in key
    assert any("bar/BarSeries.js" in k and cat.source_root in k for k in cat.dependency_hashes)


def test_cross_module_alias_export_and_call_argument():
    """Verify cross-module alias export/import matching and call argument registration."""
    text = SOURCEMAP_JSON_FIXTURE
    cat = Catalog.from_source_map(text)

    target = "series.bar"
    start = text.index(target)
    end = start + len(target)

    row = {"start": start, "end": end, "source": "JS_STRING", "host": "series.bar"}
    ev = build_evidence(row, text, "json", catalog=cat)

    assert ev["proof_status"] == "partial"
    roles = [f["role"] for f in ev["fragments"]]
    assert "candidate_occurrence" in roles
    assert "type_assignment" in roles
    assert "constructor_declaration" in roles
    assert "export_declaration" in roles
    assert "import_declaration" in roles
    assert "registration_consumer_call" in roles
    assert "install_function" in roles

    # Arbitrary unlinked index.js imports must NOT be stitched into chain
    assert "unresolved_import_statement" not in roles

    export_frag = next(f for f in ev["fragments"] if f["role"] == "export_declaration")
    assert "BarModel" in export_frag["text"]

    verified_links = [l for l in ev["links"] if l["status"] == "verified"]
    unresolved_links = [l for l in ev["links"] if l["status"] == "unresolved"]

    assert any(l["rel"] == "exports_symbol" for l in verified_links)
    assert any(l["rel"] == "imported_by" for l in verified_links)
    assert any(l["rel"] == "registered_by_call_argument" for l in verified_links)
    assert any(l["reason"] == "unproven_registry_storage" for l in unresolved_links)


def test_sourcemap_cross_module_resolution_and_missing_import():
    cat = Catalog.from_source_map(SOURCEMAP_JSON_FIXTURE)

    unit_install = cat.by_index[3]
    res, err = cat.resolve_import(unit_install.logical_path, "./BarSeries")
    assert err is None
    assert res == cat.by_index[1]

    unit_index = cat.by_index[4]
    res_miss, err_miss = cat.resolve_import(unit_index.logical_path, "./nonexistent")
    assert res_miss is None
    assert err_miss == "missing_module"


# ---------------------------------------------------------------------------
# Tests: Catalog & Resolution Negative Scenarios
# ---------------------------------------------------------------------------


def test_catalog_add_unit_no_duplicate_path_illusion():
    cat = Catalog()
    unit = SourceUnit(logical_path="lib/foo.js", text="var x = 1;")
    cat.add_unit(unit)
    cat.add_unit(unit)

    assert len(cat.by_path["lib/foo.js"]) == 1


def test_catalog_duplicate_module_diagnostic():
    cat = Catalog()
    u1 = SourceUnit(logical_path="lib/foo.js", text="var x = 1;")
    u2 = SourceUnit(logical_path="lib/foo.js", text="var x = 2;")
    cat.add_unit(u1)
    cat.add_unit(u2)

    res, err = cat.resolve_import("entry.js", "./lib/foo")
    assert res is None
    assert err is not None
    assert "duplicate_module" in err


def test_catalog_resolve_import_no_speculative_parent_guessing():
    cat = Catalog()
    u = SourceUnit(logical_path="lib/foo.js", text="export const x = 1;")
    cat.add_unit(u)

    res, err = cat.resolve_import("sub/deep/test.js", "./foo")
    assert res is None
    assert err == "missing_module"


def test_source_to_carrier_no_clamping():
    unit = SourceUnit(
        logical_path="test.js",
        text="abcdefghij",
        carrier_range=(100, 110),
    )
    with pytest.raises(ValueError):
        unit.source_to_carrier(-1, 5)

    with pytest.raises(ValueError):
        unit.source_to_carrier(5, 3)

    with pytest.raises(ValueError):
        unit.source_to_carrier(0, 50)


def test_find_type_assignment_no_crosstalk_at_different_node():
    code = """
var unrelated = 'series.bar';
BarSeriesModel.type = 'series.bar';
"""
    start = code.index("'series.bar'") + 1
    end = start + len("series.bar")

    row = {
        "start": start,
        "end": end,
        "host": "series.bar",
        "source": "JS_STRING",
    }
    ev = build_evidence(row, code, "js")

    assert ev["proof_status"] == "unresolved"
    roles = [f["role"] for f in ev["fragments"]]
    assert "type_assignment" not in roles


def test_param_doc_comment_candidate_own_path_and_no_nested_stealing():
    code = """
function outer(viewBuildCtx) { // Prior note about other.foo and `viewBuildCtx.data`
  function nested(innerCtx) {
    return innerCtx.data;
  }
  var local = viewBuildCtx.data;
  return local;
}
"""
    target = "viewBuildCtx.data`"
    start = code.index(target)
    end = start + len("viewBuildCtx.data")

    row = {
        "start": start,
        "end": end,
        "host": "viewbuildctx.data",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")

    assert ev["schema_version"] == SCHEMA_VERSION
    assert ev["proof_status"] == "verified"
    roles = [f["role"] for f in ev["fragments"]]
    assert "doc_comment_occurrence" in roles
    assert "parameter_declaration" in roles
    assert "actual_property_read" in roles

    read_frag = next(f for f in ev["fragments"] if f["role"] == "actual_property_read")
    assert read_frag["text"] == "viewBuildCtx.data"


def test_possible_call_usage_network_not_refuted():
    code = 'fetch("https://series.bar/api/v1");'
    start = code.find("series.bar")
    end = start + len("series.bar")

    row = {"start": start, "end": end, "source": "JS_STRING"}
    ev = build_evidence(row, code, "js")

    assert ev["proof_status"] == "unresolved"
    roles = [f["role"] for f in ev["fragments"]]
    assert "possible_call_usage" in roles

    link = ev["links"][0]
    assert link["status"] == "unresolved"
    assert link["reason"] == "unproven_callee_semantics"


def test_target_unit_unmapped_no_fallback():
    cat = Catalog()
    unit = SourceUnit(logical_path="main.js", text="var a = 1;", carrier_range=(0, 10))
    cat.add_unit(unit)

    row = {"start": 100, "end": 110, "source": "JS"}
    ev = build_evidence(row, " " * 200, "js", catalog=cat)

    assert ev["proof_status"] == "unresolved"
    assert len(ev["fragments"]) == 0
    assert "Could not locate" in ev["diagnostics"][0]


def test_bounded_display_anchors_and_full_hash():
    large_table = (
        "var BigTable = {\n"
        + "".join(f"  {i}: 'ITEM_{i}',\n" for i in range(1000))
        + "  9999: 'TARGET.NAME'\n};\n"
    )
    start = large_table.index("'TARGET.NAME'") + 1
    end = start + len("TARGET.NAME")

    row = {"start": start, "end": end, "source": "JS_STRING"}
    ev = build_evidence(row, large_table, "js")

    owner_frag = next(f for f in ev["fragments"] if f["role"] == "owner_declaration")
    assert " ... " in owner_frag["text"]
    assert len(owner_frag["text"]) <= 165
    assert owner_frag["full_length"] > 1000
    assert len(owner_frag["text_hash"]) == 64


# ---------------------------------------------------------------------------
# Oracle Part 1: Raw Coordinates, Hashes & Catalog Binding Tests
# ---------------------------------------------------------------------------


def test_top_level_and_occurrence_raw_slice_intact():
    """Top-level raw and occurrence.raw must always remain the exact carrier slice text[start:end]."""
    text = "const a = 'LONG_TOKEN_NAME_1234567890';"
    start = text.index("LONG_TOKEN_NAME_1234567890")
    end = start + len("LONG_TOKEN_NAME_1234567890")

    row = {"start": start, "end": end, "host": "long_token", "source": "JS_STRING"}
    ev = build_evidence(row, text, "js")

    assert ev["raw"] == "LONG_TOKEN_NAME_1234567890"
    assert ev["occurrence"]["raw"] == "LONG_TOKEN_NAME_1234567890"
    frag = ev["fragments"][0]
    assert frag["text_hash"] == frag["text_hash"]
    assert frag["full_length"] == len("LONG_TOKEN_NAME_1234567890")


def test_catalog_carrier_hash_mismatch_rejected():
    """Catalog created from different text must be rejected with mismatch diagnostic."""
    cat = Catalog.from_text("var x = 1;", logical_path="a.js")
    diff_text = "var y = 2;"

    row = {"start": 0, "end": 3, "host": "var", "source": "JS"}
    ev = build_evidence(row, diff_text, "js", catalog=cat)

    assert ev["proof_status"] == "unresolved"
    assert len(ev["fragments"]) == 0
    assert len(ev["links"]) == 0
    assert any("Catalog carrier hash mismatch" in d for d in ev["diagnostics"])


def test_carrier_to_source_no_containment_fallback():
    """Spans mapping must reject non-exact boundary slices without containment fallback."""
    spans = [(10, 15), (15, 20), (20, 25)]
    unit = SourceUnit(logical_path="m.js", text="abc", spans=spans, carrier_range=(10, 25))

    # Exact match [10, 20) matches spans 0 and 1 -> source [0, 2)
    assert unit.carrier_to_source(10, 20) == (0, 2)

    # Partial containment [12, 18) must NOT return a fallback slice
    assert unit.carrier_to_source(12, 18) is None


def test_target_unit_roundtrip_rejection_without_range():
    """Unit without carrier_range or spans cannot claim coordinates by length alone."""
    cat = Catalog()
    unit = SourceUnit(logical_path="no_range.js", text="var Vc = { 1: 'TARGET' };")
    cat.add_unit(unit)

    row = {"start": 0, "end": 3, "host": "var", "source": "JS"}
    ev = build_evidence(row, "var Vc = { 1: 'TARGET' };", "js", catalog=cat)

    # Must be rejected because unit has no carrier_range/spans
    assert ev["proof_status"] == "unresolved"
    assert len(ev["fragments"]) == 0


def test_sourcemap_json_decoder_duplicate_and_nested_rejection():
    """Duplicate top-level sourcesContent is rejected for ambiguity, nested is ignored."""
    dup_sm = json.dumps(
        {
            "version": 3,
            "sources": ["a.js"],
            "sourcesContent": ["var a = 1;"],
            "nested": {"sourcesContent": ["var nested = 2;"]},
        }
    )
    cat = Catalog.from_source_map(dup_sm)
    assert len(cat.units) == 1
    assert "var a = 1;" in cat.units[0].text
    # Nested sourcesContent was not used as top-level
    assert "var nested = 2;" not in cat.units[0].text

    # Now duplicate sourcesContent in raw JSON
    raw_dup = (
        '{"version": 3, "sources": ["a.js"], "sourcesContent": ["v1"], "sourcesContent": ["v2"]}'
    )
    cat_dup = Catalog.from_source_map(raw_dup)
    assert any("duplicate" in d for d in cat_dup.diagnostics)


def test_sourcemap_non_object_and_non_string_diagnostics():
    """Non-object sourcemap and non-string sourcesContent elements record diagnostics."""
    non_obj = Catalog.from_source_map("[1, 2, 3]")
    assert any("invalid_sourcemap_non_object" in d for d in non_obj.diagnostics)

    sm_non_str = json.dumps(
        {"version": 3, "sources": ["a.js", "b.js"], "sourcesContent": [123, None]}
    )
    cat_non_str = Catalog.from_source_map(sm_non_str)
    assert cat_non_str.units[0].content_unavailable is True
    assert cat_non_str.units[1].content_unavailable is True
    assert any("not a string" in d for d in cat_non_str.diagnostics)
    assert any("null" in d for d in cat_non_str.diagnostics)


# ---------------------------------------------------------------------------
# Oracle Part 2: Unified Lexical Resolver Negative Tests
# ---------------------------------------------------------------------------


def test_statement_block_inner_shadowing():
    """Lexical resolver correctly resolves to inner statement_block declaration, shadowing outer."""
    code = """
let x = 'outer';
{
  let x = 'inner';
  console.log(x);
}
"""
    unit = SourceUnit(logical_path="test.js", text=code)
    tree = unit.get_tree()

    # Find the identifier x inside console.log(x)
    ref_node = None
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type == "identifier" and n.text == b"x" and n.parent.type == "arguments":
            ref_node = n
            break
        stack.extend(n.named_children)

    assert ref_node is not None
    decl, err = resolve_lexical_binding(ref_node, unit)
    assert err is None
    assert decl is not None
    decl_text = unit.text[unit.byte_to_char(decl.start_byte) : unit.byte_to_char(decl.end_byte)]
    assert "'inner'" in decl_text


def test_unsupported_constructs_block_immediately():
    """Default parameters, destructuring, arrow functions, catch scopes, and loops block outward resolution."""
    cases = [
        # Default param
        (
            "var x = 1; function foo(x = 2) { return x; }",
            "x",
            "unsupported_default_parameter",
        ),
        # Destructuring in param
        (
            "var x = 1; function foo({ x }) { return x; }",
            "x",
            "unsupported_destructuring",
        ),
        # Arrow function
        (
            "var x = 1; const fn = () => x;",
            "x",
            "unsupported_arrow_function",
        ),
        # Catch scope
        (
            "var x = 1; try {} catch (e) { console.log(x); }",
            "x",
            "unsupported_catch_scope",
        ),
        # Loop scope
        (
            "var x = 1; for (let i = 0; i < 5; i++) { console.log(x); }",
            "x",
            "unsupported_loop_scope",
        ),
    ]

    for code, target_name, expected_err in cases:
        unit = SourceUnit(logical_path="block.js", text=code)
        tree = unit.get_tree()

        # Find target reference inside inner scope
        target_node = None
        stack = [tree.root_node]
        while stack:
            n = stack.pop()
            if (
                n.type == "identifier"
                and n.text == target_name.encode("utf-8")
                and n.parent.type in {"return_statement", "arguments", "arrow_function"}
            ):
                target_node = n
                break
            stack.extend(n.named_children)

        assert target_node is not None, f"Could not find target node for {code}"
        decl, err = resolve_lexical_binding(target_node, unit)
        assert decl is None, f"Expected {expected_err} but resolved to {decl}"
        assert err == expected_err


def test_param_doc_read_pure_assignment_left_not_read():
    """Pure assignment `viewBuildCtx.data = 1` is a write, NOT an actual read."""
    code = """
function outer(viewBuildCtx) { // Prior note about `viewBuildCtx.data`
  viewBuildCtx.data = 123;
  return;
}
"""
    target = "viewBuildCtx.data`"
    start = code.index(target)
    end = start + len("viewBuildCtx.data")

    row = {
        "start": start,
        "end": end,
        "host": "viewbuildctx.data",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")

    assert ev["proof_status"] == "unresolved"
    roles = [f["role"] for f in ev["fragments"]]
    assert "actual_property_read" not in roles
    # Assert no verified read_in_function_body link exists
    verified_links = [l for l in ev["links"] if l["status"] == "verified"]
    assert not any(l["rel"] == "read_in_function_body" for l in verified_links)


def test_param_doc_read_shadowed_param_not_verified():
    """If parameter is shadowed inside function, property read cannot bind to parameter."""
    code = """
function outer(viewBuildCtx) { // Note on `viewBuildCtx.data`
  var viewBuildCtx = { data: 1 };
  return viewBuildCtx.data;
}
"""
    target = "viewBuildCtx.data`"
    start = code.index(target)
    end = start + len("viewBuildCtx.data")

    row = {
        "start": start,
        "end": end,
        "host": "viewbuildctx.data",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")

    assert ev["proof_status"] == "unresolved"
    verified_links = [l for l in ev["links"] if l["status"] == "verified"]
    assert not any(l["rel"] == "read_in_function_body" for l in verified_links)


def test_ctor_receiver_lexical_resolution_no_file_broadcasting():
    """Constructor receiver must resolve lexically to ctor decl; unrelated same-name does not verify."""
    code = """
function Ctor() {}
function scope() {
  var Ctor = 123;
  Ctor.type = 'series.bar';
}
"""
    target = "'series.bar'"
    start = code.index(target) + 1
    end = start + len("series.bar")

    row = {"start": start, "end": end, "host": "series.bar", "source": "JS_STRING"}
    ev = build_evidence(row, code, "js")

    assert ev["proof_status"] == "unresolved"
    verified_links = [l for l in ev["links"] if l["status"] == "verified"]
    # Receiver Ctor resolved to variable declarator `var Ctor = 123`, not a function declaration!
    assert not any(l["rel"] == "binds_constructor" for l in verified_links)


def test_import_shadowed_by_function_local_not_verified():
    """Import Local shadowed by local function cannot produce a verified call argument registration."""
    sm = json.dumps(
        {
            "version": 3,
            "sourceRoot": "src",
            "sources": ["BarSeries.js", "install.js"],
            "sourcesContent": [
                "function BarSeries() {}\nBarSeries.type = 'series.bar';\nexport { BarSeries as BarModel };\n",
                (
                    "import { BarModel } from './BarSeries';\n"
                    "export function install(reg) {\n"
                    "  function BarModel() {}\n"
                    "  reg(BarModel);\n"
                    "}\n"
                ),
            ],
            "mappings": "",
        }
    )
    cat = Catalog.from_source_map(sm)
    target = "series.bar"
    start = sm.index(target)
    end = start + len(target)

    row = {"start": start, "end": end, "source": "JS_STRING", "host": "series.bar"}
    ev = build_evidence(row, sm, "json", catalog=cat)

    assert ev["proof_status"] == "unresolved"
    verified_links = [l for l in ev["links"] if l["status"] == "verified"]
    # The registration call passes the shadowed local function, NOT the imported symbol!
    assert not any(l["rel"] == "registered_by_call_argument" for l in verified_links)


# ---------------------------------------------------------------------------
# Oracle Part 3: IIFE, Exports, Table & Decoder Negative Tests
# ---------------------------------------------------------------------------


def test_iife_ctor_receiver_mismatch_negative():
    """Candidate type defines InnerA, but IIFE returns InnerB: returned_by_iife must NOT be verified."""
    code = """
var Outer = (function () {
  function InnerA() {}
  function InnerB() {}
  InnerA.type = 'series.bar';
  return InnerB;
})();
"""
    target = "'series.bar'"
    start = code.index(target) + 1
    end = start + len("series.bar")

    row = {"start": start, "end": end, "host": "series.bar", "source": "JS_STRING"}
    ev = build_evidence(row, code, "js")

    assert ev["proof_status"] == "unresolved"
    verified_links = [l for l in ev["links"] if l["status"] == "verified"]
    assert not any(l["rel"] == "returned_by_iife" for l in verified_links)

    unresolved_links = [l for l in ev["links"] if l["status"] == "unresolved"]
    assert any(l["reason"] == "returned_ctor_mismatch" for l in unresolved_links)


def test_iife_multiple_or_conditional_returns_unresolved():
    """IIFE with conditional return statement must remain unresolved without verified link."""
    code = """
var Outer = (function () {
  function Inner() {}
  Inner.type = 'series.bar';
  if (true) {
    return Inner;
  }
  return Inner;
})();
"""
    target = "'series.bar'"
    start = code.index(target) + 1
    end = start + len("series.bar")

    row = {"start": start, "end": end, "host": "series.bar", "source": "JS_STRING"}
    ev = build_evidence(row, code, "js")

    assert ev["proof_status"] == "unresolved"
    verified_links = [l for l in ev["links"] if l["status"] == "verified"]
    assert not any(l["rel"] == "returned_by_iife" for l in verified_links)


def test_source_reexport_not_treated_as_local_export():
    """Re-export from external module `export { Bar } from './other'` cannot be treated as local export."""
    code = """
export { BarSeries as BarModel } from './other';
"""
    unit = SourceUnit(logical_path="reexport.js", text=code)
    exports = find_exported_symbols(unit)
    assert len(exports) == 1
    assert exports[0]["is_reexport"] is True

    # find_export_of_symbol must not return it as local export
    local_exp = find_export_of_symbol(unit, "BarSeries")
    assert local_exp is None


def test_export_default_function_correctly_classified():
    """export default function Foo() must be correctly classified as default export."""
    code = """
export default function BarSeries() {}
"""
    unit = SourceUnit(logical_path="def.js", text=code)
    exports = find_exported_symbols(unit)
    assert len(exports) == 1
    assert exports[0]["kind"] == "default"
    assert exports[0]["export_name"] == "default"
    assert exports[0]["local_name"] == "BarSeries"

    local_exp = find_export_of_symbol(unit, "BarSeries")
    assert local_exp is not None
    assert local_exp[0] == "default"


def test_table_no_factory_no_nesting_negative():
    """Pairs wrapped in factory calls or nested objects must NOT claim outer variable as owner."""
    factory_code = """
var Vc = createFactory({
  647: "OPTIONS.ME"
});
"""
    target = '"OPTIONS.ME"'
    start = factory_code.index(target) + 1
    end = start + len("OPTIONS.ME")
    row = {"start": start, "end": end, "host": "options.me", "source": "JS_STRING"}
    ev_fac = build_evidence(row, factory_code, "js")

    assert ev_fac["proof_status"] == "unresolved"
    roles_fac = [f["role"] for f in ev_fac["fragments"]]
    assert "owner_declaration" not in roles_fac

    nested_code = """
var Vc = {
  nested: {
    647: "OPTIONS.ME"
  }
};
"""
    start_n = nested_code.index(target) + 1
    end_n = start_n + len("OPTIONS.ME")
    row_n = {"start": start_n, "end": end_n, "host": "options.me", "source": "JS_STRING"}
    ev_nest = build_evidence(row_n, nested_code, "js")

    assert ev_nest["proof_status"] == "unresolved"
    roles_nest = [f["role"] for f in ev_nest["fragments"]]
    assert "owner_declaration" not in roles_nest


def test_table_subscript_reads_owner_branches_and_no_writes():
    """Subscript read must accept only identifier/ternary branches and exclude writes or wrapper expressions."""
    # Write to subscript Vc[0] = ... is NOT a read
    write_code = """
var Vc = {
  647: "OPTIONS.ME"
};
Vc[0] = 123;
"""
    target = '"OPTIONS.ME"'
    start = write_code.index(target) + 1
    end = start + len("OPTIONS.ME")
    row = {"start": start, "end": end, "host": "options.me", "source": "JS_STRING"}
    ev_w = build_evidence(row, write_code, "js")

    verified_w = [l for l in ev_w["links"] if l["status"] == "verified"]
    assert not any(l["rel"] == "reads_owner" for l in verified_w)

    # factory(Vc)[0], Vc.child[0], (Vc, other)[0] must NOT verify reads_owner
    invalid_reads_code = """
var Vc = {
  647: "OPTIONS.ME"
};
factory(Vc)[0];
Vc.child[0];
(Vc, other)[0];
"""
    start_i = invalid_reads_code.index(target) + 1
    end_i = start_i + len("OPTIONS.ME")
    row_i = {"start": start_i, "end": end_i, "host": "options.me", "source": "JS_STRING"}
    ev_i = build_evidence(row_i, invalid_reads_code, "js")

    verified_i = [l for l in ev_i["links"] if l["status"] == "verified"]
    assert not any(l["rel"] == "reads_owner" for l in verified_i)


def test_contains_decoder_records_real_read_index_and_no_f_search():
    """contains_decoder must point to the actual decoder read fragment index without arbitrary .f() search."""
    code = """
var Vc = {
  647: "OPTIONS.ME"
};
var DispatchTable = {
  entry: Vc[0]
};
function other() {
  obj.f(); // Arbitrary unlinked .f() must NOT become dispatch_call!
}
"""
    target = '"OPTIONS.ME"'
    start = code.index(target) + 1
    end = start + len("OPTIONS.ME")
    row = {"start": start, "end": end, "host": "options.me", "source": "JS_STRING"}
    ev = build_evidence(row, code, "js")

    roles = [f["role"] for f in ev["fragments"]]
    assert "dispatch_call" not in roles

    # Check contains_decoder link targets the real decoder_subscript_read index
    decoder_idx = next(
        i for i, f in enumerate(ev["fragments"]) if f["role"] == "decoder_subscript_read"
    )
    entry_idx = next(i for i, f in enumerate(ev["fragments"]) if f["role"] == "decoder_table_entry")
    cd_link = next(l for l in ev["links"] if l["rel"] == "contains_decoder")
    assert cd_link["source"] == entry_idx
    assert cd_link["target"] == decoder_idx


def test_audit_preserves_index_root_and_identity():
    """Audit target_chain fragments must retain source_index, source_root, and module_identity."""
    text = TABLE_FIXTURE
    target = '"OPTIONS.ME"'
    start = text.index(target) + 1
    end = start + len("OPTIONS.ME")

    row = {"start": start, "end": end, "host": "options.me", "source": "JS_STRING"}
    ev = build_evidence(row, text, "js")
    audit = audit_binding_chain(ev)

    for item in audit["target_chain"]:
        assert "source_index" in item
        assert "source_root" in item
        assert "module_identity" in item
        assert item["module_identity"] is not None


def test_carrier_to_source_original_spans_bounded_no_infinite_loop():
    """Verify carrier_to_source with unescaped OriginalSpans does not enter an infinite loop

    when coordinates fall outside carrier range or do not match, and correctly maps valid spans.
    """
    # OriginalSpans(10, 5) covers carrier offsets 10..15 -> source chars 0..5
    spans = OriginalSpans(10, 5)
    unit = SourceUnit(
        logical_path="no_escape.js",
        text="hello",
        spans=spans,
        carrier_range=(10, 15),
    )

    # 1. Out-of-carrier query must be rejected boundedly without infinite sequence traversal
    assert unit.carrier_to_source(999, 1000) is None
    assert unit.carrier_to_source(0, 5) is None
    assert unit.carrier_to_source(12, 100) is None

    # 2. Valid coordinates within carrier must map properly
    mapped = unit.carrier_to_source(10, 15)
    assert mapped == (0, 5)
    mapped_sub = unit.carrier_to_source(11, 13)
    assert mapped_sub == (1, 3)


def test_sourcemap_candidate_sources_first_call_second_const_no_hang():
    """Verify build_evidence does not hang or crash when sourcesContent contains unescaped sources

    with the first source calling f('main.py') and the second declaring const b=1.
    """
    doc = {
        "version": 3,
        "sources": ["first.js", "second.js"],
        "sourcesContent": ["f('main.py')", "const b=1"],
    }
    json_text = json.dumps(doc)

    target = "'main.py'"
    start = json_text.index(target) + 1
    end = start + len("main.py")
    row = {
        "start": start,
        "end": end,
        "host": "main.py",
        "source": "JS_STRING",
    }

    ev = build_evidence(row, json_text, "json")
    assert ev["schema_version"] == SCHEMA_VERSION
    assert ev["raw"] == "main.py"
    assert ev["proof_status"] == "unresolved"
    assert len(ev["fragments"]) >= 1
    assert ev["fragments"][0]["role"] == "candidate_occurrence"


def test_sourcemap_isolated_surrogate_decoder_rejection_no_fallback_crash():
    """Verify that when an isolated surrogate in sourcesContent is rejected by decoder,

    it does not fall back to construct SourceUnit with the invalid string (avoiding encoding crash),
    marks the invalid unit as content_unavailable=True, and preserves normal units.
    """
    raw_json = r"""{
  "version": 3,
  "sources": ["good.js", "bad.js"],
  "sourcesContent": ["const a = 1;", "\uD800"]
}"""
    cat = Catalog.from_source_map(raw_json)
    assert len(cat.units) == 2

    # Normal unit remains fully functional
    assert cat.units[0].logical_path == "good.js"
    assert cat.units[0].content_unavailable is False
    assert cat.units[0].text == "const a = 1;"

    # Rejected surrogate unit is unavailable with empty text and no encoding crash
    assert cat.units[1].logical_path == "bad.js"
    assert cat.units[1].content_unavailable is True
    assert cat.units[1].text == ""


def test_export_of_symbol_unrelated_inner_ctor_negative():
    """Verify find_export_of_symbol and constructor registration do NOT link an export

    to an unrelated inner constructor declaration sharing the same name.
    """
    code = """
function C() {}
export { C };

function unrelated() {
  function C() {}
  C.type = 'series.bar';
}
"""
    target = "'series.bar'"
    start = code.index(target) + 1
    end = start + len("series.bar")
    row = {
        "start": start,
        "end": end,
        "host": "series.bar",
        "source": "JS_STRING",
    }
    ev = build_evidence(row, code, "js")

    # Negative check: inner C must NOT link to outer export { C }
    exports_links = [l for l in ev["links"] if l["rel"] == "exports_symbol"]
    assert len(exports_links) == 0
    assert not any(l["rel"] == "exports_symbol" for l in ev["links"])

    # Positive check: when outer constructor with type assignment IS exported, link is verified
    pos_code = """
function C() {}
C.type = 'series.bar';
export { C };
"""
    pos_start = pos_code.index(target) + 1
    pos_end = pos_start + len("series.bar")
    pos_row = {
        "start": pos_start,
        "end": pos_end,
        "host": "series.bar",
        "source": "JS_STRING",
    }
    pos_ev = build_evidence(pos_row, pos_code, "js")
    pos_export_links = [
        l for l in pos_ev["links"] if l["rel"] == "exports_symbol" and l["status"] == "verified"
    ]
    assert len(pos_export_links) == 1


def test_use_call_shadowed_install_param_not_verified_negative():
    """Verify find_use_call does NOT verify installed_by_use when argument is a shadowed parameter

    rather than the real install function declaration.
    """
    code = """
var Outer = (function() {
  function Inner() {}
  Inner.type = 'series.bar';
  return Inner;
})();

function install(reg) {
  reg(Outer);
}

function other(install) {
  use([install]);
}
"""
    target = "'series.bar'"
    start = code.index(target) + 1
    end = start + len("series.bar")
    row = {
        "start": start,
        "end": end,
        "host": "series.bar",
        "source": "JS_STRING",
    }
    ev = build_evidence(row, code, "js")

    # Negative check: shadowed install parameter must NOT link to installed_by_use
    installed_links = [l for l in ev["links"] if l["rel"] == "installed_by_use"]
    assert len(installed_links) == 0
    assert not any(l["rel"] == "installed_by_use" for l in ev["links"])


def test_table_lookup_nested_block_hoisted_var_not_reads_owner_negative():
    """Verify resolver recognizes block-nested hoisted var, blocks outward search,

    and does NOT create a verified reads_owner edge linking to global table declaration.
    """
    code = """
var T = { 0: 'OPTIONS.ME' };

function decode(flag) {
  if (flag) {
    var T = {};
  }
  return T[0];
}
"""
    target = "'OPTIONS.ME'"
    start = code.index(target) + 1
    end = start + len("OPTIONS.ME")
    row = {
        "start": start,
        "end": end,
        "host": "options.me",
        "source": "JS_STRING",
    }
    ev = build_evidence(row, code, "js")

    # Negative check: return T[0] in decode must NOT link to global var T via reads_owner
    verified_reads = [
        l for l in ev["links"] if l["rel"] == "reads_owner" and l["status"] == "verified"
    ]
    assert len(verified_reads) == 0
    assert not any(l["rel"] == "reads_owner" for l in ev["links"])
    assert not any(f["role"] == "decoder_subscript_read" for f in ev["fragments"])

    # Direct resolver check on T reference in return T[0]
    unit = SourceUnit(logical_path="test.js", text=code)
    tree = unit.get_tree()
    target_node = None
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type == "identifier" and n.text == b"T" and n.parent.type == "subscript_expression":
            target_node = n
            break
        stack.extend(n.named_children)
    assert target_node is not None
    decl, err = resolve_lexical_binding(target_node, unit)
    assert decl is None
    assert err == "unresolved_block_hoisted_var"


def test_param_doc_arrow_function_shadowing_fails_closed():
    """Inner arrow function shadowing candidate parameter must fail closed to unresolved."""
    code = "function f(p){ const g=(p)=>{/* `p.name` */}; return p.name;}"
    target = "p.name`"
    start = code.index(target)
    end = start + len("p.name")
    row = {
        "start": start,
        "end": end,
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )
    assert not any(f.get("role") == "actual_property_read" for f in ev["fragments"])


def test_param_doc_arrow_function_boundary_fails_closed():
    """Enclosing arrow function boundary must fail closed to unresolved even without parameter."""
    code = "function f(p){ const g=()=>{/* `p.name` */}; return p.name;}"
    target = "p.name`"
    start = code.index(target)
    end = start + len("p.name")
    row = {
        "start": start,
        "end": end,
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )


def test_param_doc_block_let_shadowing_fails_closed():
    """Inner block lexical declaration shadowing parameter must fail closed to unresolved."""
    code = "function f(p){ {let p={}; /* `p.name` */} return p.name;}"
    target = "p.name`"
    start = code.index(target)
    end = start + len("p.name")
    row = {
        "start": start,
        "end": end,
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )
    assert not any(f.get("role") == "actual_property_read" for f in ev["fragments"])


def test_param_doc_non_shadowing_block_passes():
    """Inner block without shadowing parameter still resolves to outer parameter."""
    code = "function f(p){ {let x=1; /* `p.name` */} return p.name;}"
    target = "p.name`"
    start = code.index(target)
    end = start + len("p.name")
    row = {
        "start": start,
        "end": end,
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "verified"
    roles = [f["role"] for f in ev["fragments"]]
    assert "doc_comment_occurrence" in roles
    assert "parameter_declaration" in roles
    assert "actual_property_read" in roles
    assert any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )


# ---------------------------------------------------------------------------
# Oracle Regressions: Rest Pattern, Shadowing, Write Targets, Surrogate Keys & Exports
# ---------------------------------------------------------------------------


def test_param_doc_rest_pattern_blocks_and_fails_closed_no_outer_escape():
    """Rest pattern parameter must fail closed and never escape to outer parameter."""
    code = "function f(p){function g(...p){/* `p.name` */}return p.name;}"
    target = "p.name`"
    start = code.index(target)
    end = start + len("p.name")
    row = {
        "start": start,
        "end": end,
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )
    assert not any(f.get("role") == "actual_property_read" for f in ev["fragments"])

    # Direct resolver check inside g
    code_direct = "function f(p){function g(...p){return p.name;}return p.name;}"
    unit = SourceUnit("t.js", code_direct)
    tree = unit.get_tree()

    # Find the p inside g's return p.name
    fn_f = tree.root_node.named_children[0]
    fn_g = fn_f.child_by_field_name("body").named_children[0]
    ret_g = fn_g.child_by_field_name("body").named_children[0]
    p_in_g = ret_g.named_children[0].child_by_field_name("object")
    assert p_in_g.text == b"p"

    decl, err = resolve_lexical_binding(p_in_g, unit)
    assert decl is None
    assert err == "unsupported_destructuring"

    # Outer return p.name in f must still resolve to f's parameter p
    ret_f = fn_f.child_by_field_name("body").named_children[1]
    p_in_f = ret_f.named_children[0].child_by_field_name("object")
    assert p_in_f.text == b"p"
    decl_f, err_f = resolve_lexical_binding(p_in_f, unit)
    assert err_f is None
    assert decl_f is not None
    assert decl_f.parent.parent == fn_f


def test_sibling_generator_function_shadowing_fails_closed():
    """Sibling generator function declaration must shadow identifier and fail closed."""
    # 1. Inside function body sibling
    code_fn = "function f(p){function* p(){} return p.name;}"
    unit_fn = SourceUnit("gen_fn.js", code_fn)
    tree_fn = unit_fn.get_tree()
    fn_f = tree_fn.root_node.named_children[0]
    ret_stmt = fn_f.child_by_field_name("body").named_children[1]
    p_ident = ret_stmt.named_children[0].child_by_field_name("object")

    decl, err = resolve_lexical_binding(p_ident, unit_fn)
    assert decl is None
    assert err == "unsupported_binding_scope"

    # Evidence check with comment
    code_comm = "function f(p){function* p(){} /* `p.name` */ return p.name;}"
    target = "p.name`"
    row = {
        "start": code_comm.index(target),
        "end": code_comm.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code_comm, "js")
    assert ev["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )

    # 2. Inside nested block sibling
    code_blk = "function f(p){ { function* p(){} const x = p.name; } return p.name; }"
    unit_blk = SourceUnit("gen_blk.js", code_blk)
    tree_blk = unit_blk.get_tree()
    inner_block = tree_blk.root_node.named_children[0].child_by_field_name("body").named_children[0]
    var_decl = inner_block.named_children[1]
    p_in_blk = var_decl.named_children[0].child_by_field_name("value").child_by_field_name("object")

    decl_blk, err_blk = resolve_lexical_binding(p_in_blk, unit_blk)
    assert decl_blk is None
    assert err_blk == "unsupported_binding_scope"

    # 3. At program level
    code_prog = "function* p(){} const x = p.name;"
    unit_prog = SourceUnit("gen_prog.js", code_prog)
    tree_prog = unit_prog.get_tree()
    p_prog = (
        tree_prog.root_node.named_children[1]
        .named_children[0]
        .child_by_field_name("value")
        .child_by_field_name("object")
    )
    decl_prog, err_prog = resolve_lexical_binding(p_prog, unit_prog)
    assert decl_prog is None
    assert err_prog == "unsupported_binding_scope"


def test_sibling_using_declaration_shadowing_fails_closed():
    """Sibling using declaration must shadow identifier and fail closed."""
    # 1. Inside function body sibling
    code_fn = "function f(p){using p = res; return p.name;}"
    unit_fn = SourceUnit("using_fn.js", code_fn)
    tree_fn = unit_fn.get_tree()
    fn_f = tree_fn.root_node.named_children[0]
    ret_stmt = fn_f.child_by_field_name("body").named_children[1]
    p_ident = ret_stmt.named_children[0].child_by_field_name("object")

    decl, err = resolve_lexical_binding(p_ident, unit_fn)
    assert decl is None
    assert err == "unsupported_binding_scope"

    # Evidence check with comment
    code_comm = "function f(p){using p = res; /* `p.name` */ return p.name;}"
    target = "p.name`"
    row = {
        "start": code_comm.index(target),
        "end": code_comm.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code_comm, "js")
    assert ev["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )

    # 2. Inside nested block sibling
    code_blk = "function f(p){ { using p = res; const x = p.name; } return p.name; }"
    unit_blk = SourceUnit("using_blk.js", code_blk)
    tree_blk = unit_blk.get_tree()
    inner_block = tree_blk.root_node.named_children[0].child_by_field_name("body").named_children[0]
    var_decl = inner_block.named_children[1]
    p_in_blk = var_decl.named_children[0].child_by_field_name("value").child_by_field_name("object")

    decl_blk, err_blk = resolve_lexical_binding(p_in_blk, unit_blk)
    assert decl_blk is None
    assert err_blk == "unsupported_binding_scope"

    # 3. At program level
    code_prog = "using p = res; const x = p.name;"
    unit_prog = SourceUnit("using_prog.js", code_prog)
    tree_prog = unit_prog.get_tree()
    p_prog = (
        tree_prog.root_node.named_children[1]
        .named_children[0]
        .child_by_field_name("value")
        .child_by_field_name("object")
    )
    decl_prog, err_prog = resolve_lexical_binding(p_prog, unit_prog)
    assert decl_prog is None
    assert err_prog == "unsupported_binding_scope"


def test_unsupported_formal_parameter_bindings_blocked():
    """All unsupported formal parameter forms must be blocked immediately."""
    cases = [
        ("function f(...p){ return p; }", "unsupported_destructuring"),
        ("function f({p}){ return p; }", "unsupported_destructuring"),
        ("function f([p]){ return p; }", "unsupported_destructuring"),
        ("function f(p=1){ return p; }", "unsupported_default_parameter"),
    ]
    for code, expected_err in cases:
        unit = SourceUnit("param.js", code)
        tree = unit.get_tree()
        ret_stmt = tree.root_node.named_children[0].child_by_field_name("body").named_children[0]
        ret_val = ret_stmt.named_children[0]
        decl, err = resolve_lexical_binding(ret_val, unit)
        assert decl is None
        assert err == expected_err


def test_is_write_assignment_target_parentheses_destructuring_and_delete():
    """Transparent parentheses, destructuring targets, and delete must be pure writes, but updates/reads stay reads."""
    cases = [
        # Pure writes (True)
        ("(p.name) = 1;", True),
        ("((p.name)) = 1;", True),
        ("[p.name] = [];", True),
        ("[[p.name]] = [];", True),
        ("({a: p.name} = {});", True),
        ("({a: (p.name)} = {});", True),
        ("({p: {name: p.name}} = {});", True),
        ("[p.name = 1] = [];", True),
        ("delete p.name;", True),
        ("delete (p.name);", True),
        ("delete ((p.name));", True),
        # Reads (False)
        ("p.name += 1;", False),
        ("(p.name) += 1;", False),
        ("p.name -= 1;", False),
        ("p.name *= 2;", False),
        ("p.name.x = 1;", False),
        ("(p.name).x = 1;", False),
        ("const y = p.name;", False),
        ("({[p.name]: val} = {});", False),
        ("[other = p.name] = [];", False),
    ]

    for snippet, expected in cases:
        unit = SourceUnit("snippet.js", snippet)
        tree = unit.get_tree()

        # Find the member_expression `p.name`
        target_node = None
        stack = [tree.root_node]
        while stack:
            n = stack.pop()
            if n.type == "member_expression" and n.text == b"p.name":
                target_node = n
                break
            stack.extend(n.named_children)

        assert target_node is not None, f"Could not find member_expression in: {snippet}"
        actual = is_write_assignment_target(target_node)
        assert actual == expected, f"Failed for '{snippet}': expected {expected}, got {actual}"


def test_evidence_pure_writes_excluded_but_reads_verified():
    """Evidence pipeline excludes pure write targets from actual_property_read, but keeps compound reads."""
    # 1. Pure writes only -> proof_status unresolved, no actual_property_read
    code_writes = """
function f(p) { // note on `p.name`
  (p.name) = 1;
  [p.name] = [];
  delete p.name;
  delete (p.name);
  return;
}
"""
    target = "p.name`"
    row_w = {
        "start": code_writes.index(target),
        "end": code_writes.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev_w = build_evidence(row_w, code_writes, "js")
    assert ev_w["proof_status"] == "unresolved"
    assert not any(f["role"] == "actual_property_read" for f in ev_w["fragments"])

    # 2. Compound assignment is a read -> verified with actual_property_read
    code_plus = """
function f(p) { // note on `p.name`
  p.name += 1;
  return;
}
"""
    row_plus = {
        "start": code_plus.index(target),
        "end": code_plus.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev_plus = build_evidence(row_plus, code_plus, "js")
    assert ev_plus["proof_status"] == "verified"
    assert any(f["role"] == "actual_property_read" for f in ev_plus["fragments"])

    # 3. Object property write reads p.name -> verified with actual_property_read
    code_sub = """
function f(p) { // note on `p.name`
  p.name.x = 1;
  return;
}
"""
    row_sub = {
        "start": code_sub.index(target),
        "end": code_sub.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev_sub = build_evidence(row_sub, code_sub, "js")
    assert ev_sub["proof_status"] == "verified"
    assert any(f["role"] == "actual_property_read" for f in ev_sub["fragments"])

    # 4. Subscript expression writes vs reads
    code_sub_pure = """
var Vc = { 647: "OPTIONS.ME" };
(Vc[647]) = 1;
[Vc[647]] = [];
delete Vc[647];
"""
    unit_sub = SourceUnit("sub.js", code_sub_pure)
    tree_sub = unit_sub.get_tree()
    sub_nodes = []
    stack = [tree_sub.root_node]
    while stack:
        n = stack.pop()
        if n.type == "subscript_expression":
            sub_nodes.append(n)
        stack.extend(n.named_children)
    assert len(sub_nodes) == 3
    for sn in sub_nodes:
        assert is_write_assignment_target(sn) is True

    code_sub_read = """
var Vc = { 647: "OPTIONS.ME" };
Vc[647] += 1;
Vc[647].x = 1;
"""
    unit_sr = SourceUnit("sub_read.js", code_sub_read)
    tree_sr = unit_sr.get_tree()
    sub_read_nodes = []
    stack = [tree_sr.root_node]
    while stack:
        n = stack.pop()
        if n.type == "subscript_expression":
            sub_read_nodes.append(n)
        stack.extend(n.named_children)
    assert len(sub_read_nodes) == 2
    for sn in sub_read_nodes:
        assert is_write_assignment_target(sn) is False


def test_catalog_duplicate_surrogate_key_escaped_and_canonical_encode():
    """Duplicate JSON keys with isolated surrogates must be safely ASCII-escaped to prevent canonical encode crash."""
    raw_json = r"""{
  "version": 3,
  "sources": ["a.js"],
  "sourcesContent": ["const a = 1;"],
  "\uD800": 1,
  "\uD800": 2
}"""
    cat = Catalog.from_source_map(raw_json)
    assert any(d == r"sourcemap_duplicate_top_level_key_\ud800" for d in cat.diagnostics)
    # Ensure no raw isolated surrogate character remains in diagnostics
    assert not any("\ud800" in d for d in cat.diagnostics)

    # Canonical encode of diagnostics dictionary must succeed without UnicodeEncodeError
    encoded = canonical({"diagnostics": cat.diagnostics}).encode("utf-8")
    assert b"sourcemap_duplicate_top_level_key_\\\\ud800" in encoded

    # Evidence build and canonical encode must also succeed
    row = {"start": 0, "end": 1, "host": "example.com", "source": "JS"}
    ev = build_evidence(row, raw_json, "json", catalog=cat)
    encoded_ev = canonical(ev).encode("utf-8")
    assert len(encoded_ev) > 0


def test_export_statement_declaration_expansion_supports_constructor_type():
    """Program scan expands export_statement.declaration to support export function C(){} C.type='series.bar' preserving node identity."""
    code = """export function C(){}
C.type = 'series.bar';"""

    unit = SourceUnit("exp.js", code)
    tree = unit.get_tree()

    # Receiver C in C.type
    assign_stmt = tree.root_node.named_children[1]
    receiver_c = (
        assign_stmt.named_children[0].child_by_field_name("left").child_by_field_name("object")
    )
    assert receiver_c.text == b"C"

    # Lexical resolution resolves directly to inner function_declaration node (preserving node identity)
    decl, err = resolve_lexical_binding(receiver_c, unit)
    assert err is None
    assert decl is not None
    assert decl.type == "function_declaration"

    # Export of symbol matches the exact decl node identity
    exp_info = find_export_of_symbol(unit, "C", expected_decl=decl)
    assert exp_info is not None
    assert exp_info[0] == "named"
    assert exp_info[1] == "C"

    # Public build_evidence end-to-end verification
    target = "'series.bar'"
    start = code.index(target) + 1
    end = start + len("series.bar")
    row = {"start": start, "end": end, "host": "series.bar", "source": "JS_STRING"}
    ev = build_evidence(row, code, "js")

    roles = [f["role"] for f in ev["fragments"]]
    assert "candidate_occurrence" in roles
    assert "type_assignment" in roles
    assert "constructor_declaration" in roles
    assert "export_declaration" in roles

    verified_links = [l for l in ev["links"] if l["status"] == "verified"]
    assert any(l["rel"] == "binds_constructor" for l in verified_links)
    assert any(l["rel"] == "exports_symbol" for l in verified_links)


def test_reexport_not_treated_as_local_declaration_for_type_assignment():
    """Re-export export { C } from './other' must not be treated as a local declaration."""
    code = """export { C } from './other';
C.type = 'series.bar';"""

    unit = SourceUnit("reexp.js", code)
    tree = unit.get_tree()
    assign_stmt = tree.root_node.named_children[1]
    receiver_c = (
        assign_stmt.named_children[0].child_by_field_name("left").child_by_field_name("object")
    )
    assert receiver_c.text == b"C"

    # Must NOT resolve to re-export as local declaration
    decl, err = resolve_lexical_binding(receiver_c, unit)
    assert decl is None
    assert err == "unresolved_free_identifier_C"

    # End-to-end evidence check remains unresolved without binds_constructor
    target = "'series.bar'"
    start = code.index(target) + 1
    end = start + len("series.bar")
    row = {"start": start, "end": end, "host": "series.bar", "source": "JS_STRING"}
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "unresolved"
    assert not any(
        l["rel"] == "binds_constructor" and l["status"] == "verified" for l in ev["links"]
    )


# ---------------------------------------------------------------------------
# Oracle Batch: Formal Params Comments, Unicode Escape Shadowing, With/Eval,
# Transparent Parens & Generators/Class Static Block
# ---------------------------------------------------------------------------


def test_param_doc_parameters_with_comments_not_destructuring():
    """Formal parameters containing inline comments must be skipped and not treated as destructuring."""
    code = "function render(opt, /* type: ViewBuildCtx */ viewBuildCtx) { // note on `viewBuildCtx.data`\n  return viewBuildCtx.data;\n}"
    target = "viewBuildCtx.data`"
    start = code.index(target)
    end = start + len("viewBuildCtx.data")
    row = {
        "start": start,
        "end": end,
        "host": "viewbuildctx.data",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "verified"
    roles = [f["role"] for f in ev["fragments"]]
    assert "doc_comment_occurrence" in roles
    assert "parameter_declaration" in roles
    assert "actual_property_read" in roles
    assert any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )


def test_param_doc_candidate_inside_formal_parameters_list():
    """Candidate doc comment located inside the formal parameters list itself must verify."""
    # 1. Candidate comment before parameter
    code_pre = "function buildView(/* `viewBuildCtx.data` */ viewBuildCtx) {\n  return viewBuildCtx.data;\n}"
    target = "viewBuildCtx.data`"
    start_pre = code_pre.index(target)
    end_pre = start_pre + len("viewBuildCtx.data")
    row_pre = {
        "start": start_pre,
        "end": end_pre,
        "host": "viewbuildctx.data",
        "source": "JS_COMMENT",
    }
    ev_pre = build_evidence(row_pre, code_pre, "js")
    assert ev_pre["proof_status"] == "verified"
    assert any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified"
        for l in ev_pre["links"]
    )

    # 2. Candidate comment after parameter
    code_post = "function buildView(viewBuildCtx /* `viewBuildCtx.data` */) {\n  return viewBuildCtx.data;\n}"
    start_post = code_post.index(target)
    end_post = start_post + len("viewBuildCtx.data")
    row_post = {
        "start": start_post,
        "end": end_post,
        "host": "viewbuildctx.data",
        "source": "JS_COMMENT",
    }
    ev_post = build_evidence(row_post, code_post, "js")
    assert ev_post["proof_status"] == "verified"
    assert any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified"
        for l in ev_post["links"]
    )


def test_param_doc_unicode_escape_parameter_shadowing_fails_closed():
    """Nested function with Unicode-escaped parameter shadowing outer parameter must fail closed."""
    code = r"function f(p){function g(\u0070){/* `p.name` */}return p.name;}"
    target = "p.name`"
    start = code.index(target)
    end = start + len("p.name")
    row = {
        "start": start,
        "end": end,
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )
    assert not any(f.get("role") == "actual_property_read" for f in ev["fragments"])


def test_param_doc_unicode_escape_lexical_shadowing_fails_closed():
    """Inner block with Unicode-escaped let declaration shadowing parameter must fail closed."""
    code = r"function f(p){ {let \u0070={}; /* `p.name` */} return p.name;}"
    target = "p.name`"
    start = code.index(target)
    end = start + len("p.name")
    row = {
        "start": start,
        "end": end,
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )
    assert not any(f.get("role") == "actual_property_read" for f in ev["fragments"])


def test_param_doc_unicode_escape_var_function_using_import_shadowing_fails_closed():
    """Unicode-escaped bindings across var, function, using, and import must all fail closed."""
    # 1. var \u0070
    code_var = r"function f(p){ var \u0070 = {}; /* `p.name` */ return p.name; }"
    target = "p.name`"
    row_var = {
        "start": code_var.index(target),
        "end": code_var.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev_var = build_evidence(row_var, code_var, "js")
    assert ev_var["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified"
        for l in ev_var["links"]
    )

    # 2. function \u0070
    code_fn = r"function f(p){ function \u0070(){} /* `p.name` */ return p.name; }"
    row_fn = {
        "start": code_fn.index(target),
        "end": code_fn.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev_fn = build_evidence(row_fn, code_fn, "js")
    assert ev_fn["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified"
        for l in ev_fn["links"]
    )

    # 3. using \u0070
    code_using = r"function f(p){ using \u0070 = res; /* `p.name` */ return p.name; }"
    row_using = {
        "start": code_using.index(target),
        "end": code_using.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev_using = build_evidence(row_using, code_using, "js")
    assert ev_using["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified"
        for l in ev_using["links"]
    )

    # 4. import { foo as \u0070 }
    code_imp = r"import { foo as \u0070 } from './mod'; const x = p.name;"
    unit_imp = SourceUnit("imp.js", code_imp)
    tree_imp = unit_imp.get_tree()
    p_ref = (
        tree_imp.root_node.named_children[1]
        .named_children[0]
        .child_by_field_name("value")
        .child_by_field_name("object")
    )
    decl_imp, err_imp = resolve_lexical_binding(p_ref, unit_imp)
    assert decl_imp is None
    assert err_imp == "unsupported_escaped_identifier"


def test_unicode_escaped_identifier_reference_fails_closed():
    """An identifier reference containing Unicode escape sequences fails closed immediately."""
    code = r"let p = 1; return \u0070;"
    unit = SourceUnit("esc_ref.js", code)
    tree = unit.get_tree()
    ret_stmt = tree.root_node.named_children[1]
    ref = ret_stmt.child_by_field_name("argument") or ret_stmt.named_children[0]
    decl, err = resolve_lexical_binding(ref, unit)
    assert decl is None
    assert err == "unsupported_escaped_identifier"


def test_unicode_escape_different_name_does_not_shadow():
    """Unicode-escaped identifier with a different name does not interfere with resolution."""
    code = r"function f(p){ function g(\u0071){} /* `p.name` */ return p.name; }"
    target = "p.name`"
    row = {
        "start": code.index(target),
        "end": code.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "verified"
    assert any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )


def test_with_ancestor_directly_blocks():
    """Identifier reference inside with statement must block immediately without reaching outer parameter."""
    code = "function f(p){if(x)with(obj){/* `p.name` */}return p.name;}"
    target = "p.name`"
    row = {
        "start": code.index(target),
        "end": code.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )

    # Direct resolver check on identifier inside with block
    code_direct = "function f(p){if(x)with(obj){ return p.name; } return p.name;}"
    unit = SourceUnit("with.js", code_direct)
    tree = unit.get_tree()
    if_stmt = tree.root_node.named_children[0].child_by_field_name("body").named_children[0]
    with_stmt = if_stmt.child_by_field_name("consequence")
    ret_in_with = with_stmt.child_by_field_name("body").named_children[0]
    p_in_with = ret_in_with.named_children[0].child_by_field_name("object")
    decl, err = resolve_lexical_binding(p_in_with, unit)
    assert decl is None
    assert err == "dynamic_with_scope"


def test_wrapped_eval_in_scope_blocks():
    """Wrapped eval such as void eval(...) in current scope blocks outward resolution."""
    code = "function f(p){ void eval('var p={}'); /* `p.name` */ return p.name; }"
    target = "p.name`"
    row = {
        "start": code.index(target),
        "end": code.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )


def test_nested_g_void_eval_negative_and_positive_outer():
    """void eval inside nested function g blocks within g, but does not block outer f."""
    # 1. Negative inside nested g
    code_neg = (
        "function f(p){ function g(){ void eval('var p={}'); /* `p.name` */ } return p.name; }"
    )
    target = "p.name`"
    row_neg = {
        "start": code_neg.index(target),
        "end": code_neg.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev_neg = build_evidence(row_neg, code_neg, "js")
    assert ev_neg["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified"
        for l in ev_neg["links"]
    )

    # 2. Positive in outer f (eval inside g is skipped)
    code_pos = (
        "function f(p){ function g(){ void eval('var p={}'); } /* `p.name` */ return p.name; }"
    )
    row_pos = {
        "start": code_pos.index(target),
        "end": code_pos.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev_pos = build_evidence(row_pos, code_pos, "js")
    assert ev_pos["proof_status"] == "verified"
    assert any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified"
        for l in ev_pos["links"]
    )


def test_transparent_parens_with_comments_object_read_targets():
    """get_object_read_target_identifiers ignores comments in parens and requires exactly one expression."""
    code = "var Vc = { 647: 'OPTIONS.ME' }; (/* note */ Vc)[647]; (Vc /* note */)[647]; (/* a */ /* b */ Vc)[647];"
    unit = SourceUnit("parens.js", code)
    tree = unit.get_tree()

    subscripts = [n for n in tree.root_node.named_children if n.type == "expression_statement"]
    for stmt in subscripts:
        expr = stmt.named_children[0]
        obj = expr.child_by_field_name("object")
        targets = get_object_read_target_identifiers(obj)
        assert len(targets) == 1
        assert targets[0].text == b"Vc"

    # Negative: multiple expressions in parens (sequence expression)
    code_multi = "(Vc, other)[647];"
    unit_m = SourceUnit("multi.js", code_multi)
    tree_m = unit_m.get_tree()
    expr_m = tree_m.root_node.named_children[0].named_children[0]
    obj_m = expr_m.child_by_field_name("object")
    assert get_object_read_target_identifiers(obj_m) == []

    # Evidence verification for parenthesized owner with comments
    target = "'OPTIONS.ME'"
    start = code.index(target) + 1
    end = start + len("OPTIONS.ME")
    row = {"start": start, "end": end, "host": "options.me", "source": "JS_STRING"}
    ev = build_evidence(row, code, "js")
    assert any(l.get("rel") == "reads_owner" and l.get("status") == "verified" for l in ev["links"])


def test_iife_stripping_with_comments():
    """find_iife_constructor strips transparent parens with comments around call, function, and return."""
    code = """var Outer = (/* comment 1 */ (function () {
  function Inner() {}
  Inner.type = 'series.bar';
  return (/* comment 2 */ Inner);
})());"""
    unit = SourceUnit("iife_comm.js", code)
    tree = unit.get_tree()
    assign_node = None
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type == "assignment_expression":
            assign_node = n
            break
        stack.extend(n.named_children)
    assert assign_node is not None
    iife_res = find_iife_constructor(assign_node, unit)
    assert iife_res is not None
    assert iife_res[0] == "Outer"
    assert iife_res[1] == "Inner"
    assert iife_res[5] == "ok"

    target = "'series.bar'"
    start = code.index(target) + 1
    end = start + len("series.bar")
    row = {"start": start, "end": end, "host": "series.bar", "source": "JS_STRING"}
    ev = build_evidence(row, code, "js")
    assert any(
        l.get("rel") == "returned_by_iife" and l.get("status") == "verified" for l in ev["links"]
    )
    assert any(
        l.get("rel") == "binds_iife_return" and l.get("status") == "verified" for l in ev["links"]
    )


def test_iife_return_scan_skips_generator_function_and_expression():
    """IIFE return statement scanning skips generator functions and expressions without multiple_returns."""
    code = """var Outer = (function () {
  function* gen() {
    return 1;
  }
  const g = function* () {
    return 2;
  };
  function Inner() {}
  Inner.type = 'series.bar';
  return Inner;
})();"""
    unit = SourceUnit("iife_gen.js", code)
    tree = unit.get_tree()
    assign_node = None
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type == "assignment_expression":
            assign_node = n
            break
        stack.extend(n.named_children)
    assert assign_node is not None
    iife_res = find_iife_constructor(assign_node, unit)
    assert iife_res is not None
    assert iife_res[0] == "Outer"
    assert iife_res[1] == "Inner"
    assert iife_res[5] == "ok"

    target = "'series.bar'"
    start = code.index(target) + 1
    end = start + len("series.bar")
    row = {"start": start, "end": end, "host": "series.bar", "source": "JS_STRING"}
    ev = build_evidence(row, code, "js")
    assert any(
        l.get("rel") == "returned_by_iife" and l.get("status") == "verified" for l in ev["links"]
    )
    assert not any(l.get("reason") == "multiple_returns" for l in ev["links"])


def test_collect_vars_skips_class_and_static_blocks():
    """_collect_function_vars skips class declarations and static blocks, avoiding false hoisted_var."""
    # 1. Class declaration with static block
    code = "function f(p) { class C { static { var p = 123; } } /* `p.name` */ return p.name; }"
    target = "p.name`"
    row = {
        "start": code.index(target),
        "end": code.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev = build_evidence(row, code, "js")
    assert ev["proof_status"] == "verified"
    assert any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev["links"]
    )

    # 2. Class expression with static block
    code_expr = "function f(p) { const C = class { static { var p = 123; } }; /* `p.name` */ return p.name; }"
    row_expr = {
        "start": code_expr.index(target),
        "end": code_expr.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev_expr = build_evidence(row_expr, code_expr, "js")
    assert ev_expr["proof_status"] == "verified"
    assert any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified"
        for l in ev_expr["links"]
    )

    # 3. Control: real hoisted var in nested if block still fails closed
    code_real_hoist = "function f(p) { if (true) { var p = 123; } /* `p.name` */ return p.name; }"
    row_hoist = {
        "start": code_real_hoist.index(target),
        "end": code_real_hoist.index(target) + len("p.name"),
        "host": "p.name",
        "source": "JS_COMMENT",
    }
    ev_hoist = build_evidence(row_hoist, code_real_hoist, "js")
    assert ev_hoist["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified"
        for l in ev_hoist["links"]
    )


def test_for_in_of_var_shadowing_and_implicit_arguments():
    """Verify for-in/for-of var head blocks outward parameter binding and implicit arguments does not penetrate."""
    # 1. for..of var p blocks outward param p binding
    code1 = "function f(p){function g(){for(var p of []){} /* `p.name` */}return p.name;}"
    target1 = "`p.name`"
    start1 = code1.index(target1) + 1
    end1 = start1 + len("p.name")
    row1 = {"start": start1, "end": end1, "host": "p.name", "source": "JS_COMMENT"}
    ev1 = build_evidence(row1, code1, "js")
    assert ev1["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev1["links"]
    )

    # 2. implicit arguments in ordinary function does not penetrate outward param
    code2 = "function f(arguments){function g(){/* `arguments.name` */}return arguments.name;}"
    target2 = "`arguments.name`"
    start2 = code2.index(target2) + 1
    end2 = start2 + len("arguments.name")
    row2 = {"start": start2, "end": end2, "host": "arguments.name", "source": "JS_COMMENT"}
    ev2 = build_evidence(row2, code2, "js")
    assert ev2["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified" for l in ev2["links"]
    )


def test_scope_direct_eval_method_computed_key():
    """Verify _scope_has_direct_eval checks computed method key but skips method body/params."""
    code_comp = "const o = { [eval('var p={}')](){} };"
    unit_comp = SourceUnit("comp.js", code_comp)
    assert _scope_has_direct_eval(unit_comp.get_tree().root_node) is True

    code_body = "const o = { m(){ eval('var p={}'); } };"
    unit_body = SourceUnit("body.js", code_body)
    assert _scope_has_direct_eval(unit_body.get_tree().root_node) is False


def test_iife_chain_unsafe_writes_and_outer_alias():
    """Verify IIFE inner/outer unsafe writes block verification and unproven alias stays unresolved."""
    # 1. Inner unsafe write inside IIFE body blocks verification
    code_reassign = (
        "var O=(function(){function C(){} C.type='series.bar';C={};return C;})();reg(O);"
    )
    target_r = "'series.bar'"
    s_r = code_reassign.index(target_r) + 1
    e_r = s_r + len("series.bar")
    row_r = {"start": s_r, "end": e_r, "host": "series.bar", "source": "JS_STRING"}
    ev_r = build_evidence(row_r, code_reassign, "js")
    assert ev_r["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "returned_by_iife" and l.get("status") == "verified" for l in ev_r["links"]
    )
    assert not any(
        l.get("rel") == "binds_iife_return" and l.get("status") == "verified" for l in ev_r["links"]
    )
    assert not any(
        l.get("rel") == "registered_by_call_argument" and l.get("status") == "verified"
        for l in ev_r["links"]
    )

    # 2. Outer unsafe write in enclosing scope blocks verification
    code_outer_write = (
        "var O=(function(){function C(){} C.type='series.bar';return C;})();O={};reg(O);"
    )
    s_o = code_outer_write.index(target_r) + 1
    e_o = s_o + len("series.bar")
    row_o = {"start": s_o, "end": e_o, "host": "series.bar", "source": "JS_STRING"}
    ev_o = build_evidence(row_o, code_outer_write, "js")
    assert ev_o["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "binds_iife_return" and l.get("status") == "verified" for l in ev_o["links"]
    )

    # 3. Aliases are unprovable and must remain unresolved without adding alias capabilities
    code_alias = """
var Outer = (function() {
  function Inner() {}
  Inner.type = 'series.bar';
  return Inner;
})();
var Alias = Outer;
reg(Alias);
"""
    s_a = code_alias.index(target_r) + 1
    e_a = s_a + len("series.bar")
    row_a = {"start": s_a, "end": e_a, "host": "series.bar", "source": "JS_STRING"}
    ev_a = build_evidence(row_a, code_alias, "js")
    assert ev_a["proof_status"] == "unresolved"
    assert not any(
        l.get("rel") == "registered_by_call_argument" and l.get("status") == "verified"
        for l in ev_a["links"]
    )

    # 4. Control: safe normal IIFE registration without alias verifies
    code_pos = "var Outer=(function(){function Inner(){} Inner.type='series.bar';return Inner;})();reg(Outer);"
    s_p = code_pos.index(target_r) + 1
    e_p = s_p + len("series.bar")
    row_p = {"start": s_p, "end": e_p, "host": "series.bar", "source": "JS_STRING"}
    ev_p = build_evidence(row_p, code_pos, "js")
    assert any(
        l.get("rel") == "returned_by_iife" and l.get("status") == "verified" for l in ev_p["links"]
    )
    assert any(
        l.get("rel") == "binds_iife_return" and l.get("status") == "verified" for l in ev_p["links"]
    )
    assert any(
        l.get("rel") == "registered_by_call_argument" and l.get("status") == "verified"
        for l in ev_p["links"]
    )
