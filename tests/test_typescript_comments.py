import json

import pytest

from blacklink_discovery.evidence import audit_binding_chain, build_evidence
from blacklink_discovery.extract import extract
from blacklink_discovery.review_state import occurrence_evidence
from blacklink_discovery.syntax import diagnose_comment_snippet, parse_ts_comment_segment


def test_apply_name_map_with_preceding_trailing_comment():
    code = """}; // PENDING: `nameMap` will not be supported until some real requirement come.
// /**
//  * Use the alias in geoNameMap.
//  * The input `named` must not be modified.
//  */
// function applyNameMap(
//     named: GeoSVGGraphicRecord['named'],
//     nameMap: NameMap
// ): GeoSVGGraphicRecord['named'] {
//     const result = [] as GeoSVGGraphicRecord['named'];
//     for (let i = 0; i < named.length; i++) {
//         let regionGraphic = named[i];
//         const name = regionGraphic.name;
//         if (nameMap && nameMap.hasOwnProperty(name)) {
//             regionGraphic = extend({}, regionGraphic);
//             regionGraphic.name = name;
//         }
//         result.push(regionGraphic);
//     }
//     return result;
// }"""
    mentions = extract(code, "js")
    rg_matches = [m for m in mentions if m.host == "regiongraphic.name"]
    assert len(rg_matches) == 2
    assert all(m.category == "syntax" for m in rg_matches)


def test_merge_to_backup_option():
    code = """// function mergeToBackupOption(
//     fakeCmptsMap: FakeComponentsMap,
//     tarOption: ECUnitOption,
//     newOption: ECUnitOption,
//     opt: InnerSetOptionOpts
// ): void {
//     fakeCmpt.name = keyInfo.name;
// }"""
    mentions = extract(code, "js")
    names = [m for m in mentions if m.host in {"fakecmpt.name", "keyinfo.name"}]
    assert len(names) == 2
    assert all(m.category == "syntax" for m in names)


def test_mapseries_fill_option_remains_pending():
    code = """}; // _fillOption(option, mapName) {
// Shallow clone
// option = zrUtil.extend({}, option);
// option.data = geoCreator.getFilledRegions(option.data, mapName, option.nameMap);
// return option;
// }"""
    mentions = extract(code, "js")
    option_data = [m for m in mentions if m.host == "option.data"]
    assert option_data
    assert all(
        m.category == "ambiguous" and m.reason == "incomplete_comment_code" for m in option_data
    )

    diag = diagnose_comment_snippet(code[code.index("//") :])
    assert diag.status == "pending"
    assert not diag.is_valid


@pytest.mark.parametrize("kind", ["js", "html", "json"])
def test_carriers_preserve_coordinates_and_roles(kind):
    code = """// function update(target: TargetType): void {
//   target.name = "https://example.com";
//   const host = "https://example.org";
//   // inner.comment https://example.net
// }"""
    if kind == "html":
        full_text = f"<script>\n{code}\n</script>"
    elif kind == "json":
        full_text = json.dumps({"sourcesContent": [code]})
    else:
        full_text = code

    mentions = extract(full_text, kind)
    target_name = next(m for m in mentions if m.host == "target.name")
    assert target_name.category == "syntax"
    assert any(m.host == "example.com" and m.category == "address" for m in mentions)
    assert any(m.host == "example.org" and m.category == "address" for m in mentions)
    assert any(m.host == "example.net" and m.category == "address" for m in mentions)


def test_unicode_and_chinese_in_function_comments():
    code = """// /**
//  * 中文前导注释与说明：
//  * 地区名称映射
//  */
// function applyMap(record: GraphicRecord): void {
//   record.name = "https://例子.中国";
// }"""
    mentions = extract(code, "js")
    name_mention = next(m for m in mentions if m.host == "record.name")
    assert name_mention.category == "syntax"
    assert any("xn--" in m.host and m.category == "address" for m in mentions)


@pytest.mark.parametrize(
    "stripped",
    [
        'const text = "\nfunction ghost(x:T){return example.com;}\n";',
        "const text=`a${`\nfunction ghost(x:T){return example.com;}\n`}`;",
        "const re=/function ghost(x:T){return example.com;}/;",
        "function outer( {\nfunction ghost(x:T){return example.com;}\n}",
        "function example(){return example.com;}",
    ],
)
def test_oracle_counterexamples_produce_no_syntax(stripped):
    spans, is_valid = parse_ts_comment_segment(stripped)
    assert not is_valid
    assert len(spans) == 0

    commented = "\n".join("// " + line for line in stripped.splitlines())
    mentions = extract(commented, "js")
    assert not any(m.category == "syntax" for m in mentions)


@pytest.mark.parametrize("kind", ["js", "html", "json"])
def test_typed_comment_evidence_js_html_json_coordinates(kind):
    """Test public build_evidence/occurrence_evidence across JS, HTML, and JSON carriers."""
    code = """// function update(target: TargetType): void {
//   target.name = "https://example.com";
// }"""
    if kind == "html":
        full_text = f"<div>Header</div><script>\n{code}\n</script>"
    elif kind == "json":
        full_text = json.dumps({"version": 3, "sources": ["a.ts"], "sourcesContent": [code]})
    else:
        full_text = code

    mentions = extract(full_text, kind)
    m = next(m for m in mentions if m.host == "target.name")
    assert m.category == "syntax"
    row = {"start": m.start, "end": m.end, "host": m.host, "source": m.source}

    ev = build_evidence(row, full_text, kind)
    pkg = occurrence_evidence(row, full_text, kind)

    assert ev["proof_status"] == "verified"
    assert pkg["occurrence"] == {**row, "raw": "target.name"}

    roles = [f["role"] for f in ev["fragments"]]
    assert roles == [
        "candidate_occurrence",
        "comment_segment",
        "typed_function_declaration",
        "type_signature",
    ]

    # Verify carrier coordinates point accurately to content
    occ_frag = ev["fragments"][0]
    assert full_text[occ_frag["carrier_range"][0] : occ_frag["carrier_range"][1]] == "target.name"

    sig_frag = ev["fragments"][3]
    assert ": void" in full_text[sig_frag["carrier_range"][0] : sig_frag["carrier_range"][1]]

    fn_frag = ev["fragments"][2]
    assert "function update" in full_text[fn_frag["carrier_range"][0] : fn_frag["carrier_range"][1]]

    seg_frag = ev["fragments"][1]
    assert (
        "// function update"
        in full_text[seg_frag["carrier_range"][0] : seg_frag["carrier_range"][1]]
    )

    audit = audit_binding_chain(ev)
    assert audit["is_complete_proof"] is True
    assert audit["verified_link_count"] == 3
    assert audit["unresolved_link_count"] == 0


def test_typed_comment_evidence_chinese_coordinates_and_literal_domain():
    """Verify Chinese Unicode comments and literal domain preservation."""
    code = """// /**
//  * 中文前导注释与说明：
//  * 地区名称映射
//  */
// function applyMap(record: GraphicRecord): void {
//   record.name = "https://例子.中国";
// }"""
    mentions = extract(code, "js")
    m_syntax = next(m for m in mentions if m.host == "record.name")
    assert m_syntax.category == "syntax"
    row_syntax = {
        "start": m_syntax.start,
        "end": m_syntax.end,
        "host": m_syntax.host,
        "source": m_syntax.source,
    }

    ev_syntax = build_evidence(row_syntax, code, "js")
    pkg_syntax = occurrence_evidence(row_syntax, code, "js")

    assert ev_syntax["proof_status"] == "verified"
    assert pkg_syntax["occurrence"] == {**row_syntax, "raw": "record.name"}
    assert ev_syntax["fragments"][0]["text"] == "record.name"
    assert ev_syntax["fragments"][0]["carrier_range"] == [m_syntax.start, m_syntax.end]
    assert code[m_syntax.start : m_syntax.end] == "record.name"
    assert ev_syntax["fragments"][3]["text"] == ": void"

    # Literal Chinese IDN domain must NOT be faked as syntax or dropped
    m_idn = next(m for m in mentions if m.category == "address")
    row_idn = {"start": m_idn.start, "end": m_idn.end, "host": m_idn.host, "source": m_idn.source}

    ev_idn = build_evidence(row_idn, code, "js")
    pkg_idn = occurrence_evidence(row_idn, code, "js")

    assert ev_idn["proof_status"] == "unresolved"
    assert pkg_idn["occurrence"] == {**row_idn, "raw": "例子.中国"}
    roles = [f["role"] for f in ev_idn["fragments"]]
    assert "typed_function_declaration" not in roles


def test_incomplete_comment_code_preserves_diagnosis():
    """Incomplete comment code preserves pending diagnosis without faking verified."""
    code = """}; // _fillOption(option, mapName) {
// Shallow clone
// option = zrUtil.extend({}, option);
// option.data = geoCreator.getFilledRegions(option.data, mapName, option.nameMap);
// return option;
// }"""
    mentions = extract(code, "js")
    m = next(m for m in mentions if m.host == "option.data")
    assert m.category == "ambiguous"
    assert m.reason == "incomplete_comment_code"

    row = {"start": m.start, "end": m.end, "host": m.host, "source": m.source}
    ev = build_evidence(row, code, "js")
    pkg = occurrence_evidence(row, code, "js")

    assert ev["proof_status"] == "unresolved"
    assert pkg["occurrence"] == {**row, "raw": "option.data"}

    roles = [f["role"] for f in ev["fragments"]]
    assert "candidate_occurrence" in roles
    assert "comment_segment" in roles

    assert any(
        l["rel"] == "comment_code"
        and l["status"] == "unresolved"
        and l["reason"] == "incomplete_method_or_damaged_code"
        for l in ev["links"]
    )
    assert any("incomplete_method_or_damaged_code" in d for d in ev["diagnostics"])

    audit = audit_binding_chain(ev)
    assert audit["proof_status"] == "unresolved"
    assert not audit["is_complete_proof"]
    assert "incomplete_method_or_damaged_code" in audit["unresolved_reasons"]


def test_shadow_negative_examples_via_public_evidence():
    """Shadow negative examples must fail closed to unresolved through build_evidence and occurrence_evidence."""
    # Arrow function shadowing
    code_arrow = "function f(p){ const g=(p)=>{/* `p.name` */}; return p.name;}"
    target = "p.name`"
    start = code_arrow.index(target)
    end = start + len("p.name")
    row_arrow = {"start": start, "end": end, "host": "p.name", "source": "JS_COMMENT"}
    ev_arrow = build_evidence(row_arrow, code_arrow, "js")
    pkg_arrow = occurrence_evidence(row_arrow, code_arrow, "js")
    assert ev_arrow["proof_status"] == "unresolved"
    assert pkg_arrow["occurrence"] == {**row_arrow, "raw": "p.name"}
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified"
        for l in ev_arrow["links"]
    )

    # Block let shadowing
    code_block = "function f(p){ {let p={}; /* `p.name` */} return p.name;}"
    start_b = code_block.index(target)
    end_b = start_b + len("p.name")
    row_block = {"start": start_b, "end": end_b, "host": "p.name", "source": "JS_COMMENT"}
    ev_block = build_evidence(row_block, code_block, "js")
    pkg_block = occurrence_evidence(row_block, code_block, "js")
    assert ev_block["proof_status"] == "unresolved"
    assert pkg_block["occurrence"] == {**row_block, "raw": "p.name"}
    assert not any(
        l.get("rel") == "parameter_binding" and l.get("status") == "verified"
        for l in ev_block["links"]
    )
