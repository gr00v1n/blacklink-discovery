import json

import pytest

from blacklink_discovery.extract import extract
from blacklink_discovery.review_plan import context_parts


def parts(text, kind, host):
    mention = next(m for m in extract(text, kind) if m.host == host)
    row = {"start": mention.start, "end": mention.end, "source": mention.source}
    return context_parts(row, text)


@pytest.mark.parametrize("carrier", ['input type="hidden" value', "menu js-content"])
def test_review_payload_preserves_structure_and_related_fields(tmp_path, carrier):
    import sqlite3
    from html import escape

    from blacklink_discovery.review_plan import plan
    from blacklink_discovery.store import Store

    store = Store(str(tmp_path / "source"))
    run = store.new_run("context")
    fixtures = [
        ('var table={1:"GET.MOVIE",2:"OPEN",3:"CLOSE"};', "js"),
        ('var hosts={1:"host: internal.corp",2:"https://example.com"};', "js"),
        (json.dumps({"version": 3, "names": ["axis.data"], "sources": [], "mappings": ""}), "json"),
        (
            "<"
            + carrier
            + '="'
            + escape(
                json.dumps(
                    [
                        {
                            "URL": "https://chinaconsult.istis.sh.cn/intelligence/login",
                            "path": "tis.sh.cn/intelligence/login",
                        },
                        {"URL": "https://unrelated.example/", "path": "other"},
                    ]
                ),
                quote=True,
            )
            + '">',
            "html",
        ),
    ]
    for i, (text, kind) in enumerate(fixtures):
        store.save(
            run, "https://example.com", f"https://example.com/{i}", text.encode(), text, kind
        )
    store.close()
    store = Store(str(tmp_path / "source"), read_only=True)
    plan(store, run, str(tmp_path / "plan"))
    store.close()
    with sqlite3.connect(tmp_path / "plan/plan.sqlite") as db:
        inputs = {
            host: json.loads(value)
            for host, value in db.execute("SELECT host,review_input FROM groups")
        }
    assert inputs["get.movie"]["structural_context"]["role"] == "numeric_key_string_table"
    assert inputs["axis.data"]["structural_context"]["role"] == "source_map_names_symbol"
    related = inputs["tis.sh.cn"]["structural_context"]["same_object_fields"]
    assert "chinaconsult.istis.sh.cn" in related["URL"]
    assert "unrelated" not in str(related)
    assert (
        inputs["internal.corp"]["structural_context"]["runtime_purpose"]
        == "not_proven_by_structure"
    )


def test_nested_javascript_uses_complete_smallest_statement():
    text = "function wrapper(){" + "void 0;" * 1000 + "MapSeries.type = 'series.map';}"
    assert "".join(parts(text, "js", "series.map")) == "MapSeries.type = 'series.map';"


def test_source_map_decodes_context_without_changing_original_coordinates():
    source = "// 中文说明\nMapSeries.type = 'series.map';\n// unrelated https://example.com"
    text = json.dumps({"sourcesContent": [None, source]}, ensure_ascii=True)
    assert "".join(parts(text, "json", "series.map")) == "MapSeries.type = 'series.map';"
    mention = next(m for m in extract(text, "json") if m.host == "series.map")
    assert text[mention.start : mention.end] == "series.map"


def test_inline_script_context_excludes_page_and_wrapper():
    text = "<html>" + "正文" * 3000 + "<script>function f(){MapSeries.type='series.map';}</script>"
    assert "".join(parts(text, "html", "series.map")) == "MapSeries.type='series.map';"


def test_context_does_not_truncate_a_large_statement():
    text = "const value='" + "x " * 3000 + "main.py';"
    assert "".join(parts(text, "js", "main.py")) == text


@pytest.mark.parametrize("kind", ["js", "html", "json"])
def test_switch_label_context_preserves_discriminant_across_carriers(kind):
    switch = 'switch (datatype) {case "dateTime.tz": read(); break; default: break;}'
    text = "/* 中文😀 */" + switch
    if kind == "html":
        text = "<script>" + text + "</script>"
    elif kind == "json":
        text = json.dumps({"sourcesContent": [text]}, ensure_ascii=True)
    assert "".join(parts(text, kind, "datetime.tz")) == switch
    mention = next(m for m in extract(text, kind) if m.host == "datetime.tz")
    assert text[mention.start : mention.end] == "dateTime.tz"


def test_identical_case_labels_with_different_discriminants_do_not_share_key():
    from blacklink_discovery.review_plan import semantic_key

    keys = []
    for discriminant in ("hostname", "datatype"):
        text = f'switch ({discriminant}) {{case "example.com": use(); break;}}'
        mention = next(m for m in extract(text, "js") if m.host == "example.com")
        row = {
            "host": mention.host,
            "source": mention.source,
            "start": mention.start,
            "end": mention.end,
        }
        keys.append(semantic_key(row, text))
        assert mention.category == "ambiguous"
    assert keys[0] != keys[1]


def test_truncated_transport_does_not_merge_different_complete_contexts():
    from blacklink_discovery.review_plan import semantic_key

    keys = []
    for callee in ("lookupHost", "lookupProp", "lookupHost"):
        text = callee + "(/*" + "x" * 2600 + '*/"api.dev");'
        m = next(m for m in extract(text, "js") if m.host == "api.dev")
        row = {"host": m.host, "source": m.source, "start": m.start, "end": m.end}
        keys.append(semantic_key(row, text))
    assert keys[0] != keys[1]
    assert keys[0] == keys[2]


def test_switch_body_keeps_smallest_statement_and_nested_label_keeps_nearest_switch():
    inner = 'switch (innerType) {case "dateTime.tz": use("example.com"); break;}'
    text = 'switch (outerType) {case "other": ' + inner + " break;}"
    assert "".join(parts(text, "js", "datetime.tz")) == inner
    assert "".join(parts(text, "js", "example.com")) == 'use("example.com");'


def test_large_switch_is_not_truncated_to_an_isolated_case():
    from blacklink_discovery.review_plan import review_context_available
    from blacklink_discovery.review_state import occurrence_evidence, review_state

    text = 'switch (datatype) {case "dateTime.tz":' + "use();" * 1000 + "break;}"
    mention = next(m for m in extract(text, "js") if m.host == "datetime.tz")
    row = {
        "host": mention.host,
        "source": mention.source,
        "start": mention.start,
        "end": mention.end,
    }
    assert "".join(context_parts(row, text)) == text
    assert review_context_available(row, text)
    state = review_state(row, text, context_parts(row, text), occurrence_evidence(row, text))
    assert state["context_before"] == 'switch (datatype) {case "'
    assert len(state["context_after"]) == 2500
    assert state["context_omitted"] == {"before": 0, "after": len(text) - mention.end - 2500}


def test_bibliography_context_retains_whole_entry_not_whole_article():
    entry = "[5]DeborahBach.AI‘forall’:Research[EB/OL].https://example.com/news"
    text = "<p>" + "正文" * 3000 + entry + "[6]Next title[J].</p>"
    assert "".join(parts(text, "html", "deborahbach.ai")) == entry


def test_html_paragraph_deduplicates_template_but_not_different_meanings():
    from blacklink_discovery.review_plan import semantic_key

    keys = []
    for header, paragraph in [
        ("navigation " * 500, "Previous host: api.unknown"),
        ("different navigation", "Previous host: api.unknown"),
        ("navigation", "Property name: api.unknown"),
    ]:
        text = f"<header>{header}</header><p>{paragraph}</p><footer>tail</footer>"
        m = next(m for m in extract(text, "html") if m.host == "api.unknown")
        row = {"host": m.host, "start": m.start, "end": m.end, "source": m.source}
        assert "".join(context_parts(row, text)) == paragraph
        keys.append(semantic_key(row, text))
    assert keys[0] == keys[1]
    assert keys[0] != keys[2]


def test_hidden_json_decodes_field_and_bibliography_without_neighboring_urls():
    from html import escape

    from blacklink_discovery.review_plan import semantic_key

    keys = []
    for neighbor in ["https://first.example/", "https://second.example/"]:
        entry = "[1]Author.Title[EB/OL].https://citation.example/"
        value = json.dumps(
            {"description": "前言😀" + entry + "[2]Next[J].", "link": neighbor}, ensure_ascii=True
        )
        text = '<input type="hidden" value="' + escape(value, quote=True) + '">'
        m = next(m for m in extract(text, "html") if m.host == "author.title")
        row = {"host": m.host, "source": m.source, "start": m.start, "end": m.end}
        assert "".join(context_parts(row, text)) == "description: " + entry
        assert text[m.start : m.end] == "Author.Title"
        keys.append(semantic_key(row, text))
        assert any(
            m.host == "citation.example" and m.category == "address" for m in extract(text, "html")
        )
    assert keys[0] == keys[1]


def test_commented_multiline_code_keeps_domains_and_all_positions():
    text = """// const msg = props.map(item => (
//   item.name
// ));
// if (context.data !== data) {
//   update();
// }
// legacy https://props.map/ and old.example.com
// https://old.example.com
"""
    mentions = extract(text, "js")
    assert next(m for m in mentions if m.host == "context.data").category == "syntax"
    props = [m for m in mentions if m.host == "props.map"]
    assert [m.category for m in props] == ["syntax", "address"]
    assert len([m for m in mentions if m.host == "old.example.com"]) == 2
    assert all(text[m.start : m.end].lower() == m.host for m in mentions)


@pytest.mark.parametrize(
    "text,host",
    [
        ("// Historical domain: example.com(retired in 2010).", "example.com"),
        ("// See example.com[archived] for the old page.", "example.com"),
        ("// Former domains [old.example.com] and [new.example.com].", "old.example.com"),
        ('// Example: const url="https://example.com/";', "example.com"),
        ('// Example: const host="old.example.com";', "old.example.com"),
        ("/* 示例域名：例子.中国 */", "xn--fsqu00a.xn--fiqs8s"),
    ],
)
def test_example_and_historic_domains_are_not_discarded_as_code(text, host):
    matches = [m for m in extract(text, "js") if m.host == host]
    assert len(matches) == 1
    assert matches[0].category in {"address", "ambiguous"}


def test_local_member_evidence_only_downgrades_and_never_crosses_functions():
    text = """function first(){
// Pull data from context.data
context.data = 1;
// historical domain: context.data
// Example https://context.data/
}
function second(){
// Pull data from context.data
}
"""
    mentions = [m for m in extract(text, "js") if m.host == "context.data"]
    assert [m.category for m in mentions] == ["ambiguous", "ambiguous", "address", "ambiguous"]
    assert all(text[m.start : m.end] == "context.data" for m in mentions)


def test_comment_context_keeps_continuation_across_whitespace_only_gaps():
    text = "// `api.style` is legacy,\n// use literal styles instead.\n\n// unrelated"
    assert "".join(parts(text, "js", "api.style")) == text


def test_mapping_context_keeps_owner_instead_of_isolated_pair():
    for owner in ("commands", "hosts"):
        text = f"const {owner}={{647:'OPTIONS.ME'}};"
        assert "".join(parts(text, "js", "options.me")) == text


@pytest.mark.parametrize(
    "code",
    [
        'const x = lookup("example.com").value;',
        'lookup("example.com").open();',
        'const x = {host:"example.com"}.value;',
        "const x = lookup(`example.com`).value;",
        "const x = lookup(`example.com(retired)`).value;",
        "const x = lookup(/* example.com */ arg).value;",
    ],
)
def test_comment_ancestor_cannot_exclude_literal_or_nested_comment_domains(code):
    text = "// " + code
    matches = [m for m in extract(text, "js") if m.host == "example.com"]
    assert len(matches) == 1
    assert matches[0].category in {"address", "ambiguous"}
    assert text[matches[0].start : matches[0].end] == "example.com"


def test_original_array_context_recovers_code_but_preserves_example_domains():
    block = """// {
//   click: p.t.click,
//   host: "example.com",
//   url: "https://old.example.com/"
// },"""
    text = "const entries = [\n" + block + "\n];"
    mentions = extract(text, "js")
    assert next(m for m in mentions if m.host == "p.t.click").category == "syntax"
    assert next(m for m in mentions if m.host == "example.com").category == "ambiguous"
    assert next(m for m in mentions if m.host == "old.example.com").category == "address"
    assert all(text[m.start : m.end] == m.host for m in mentions)
    # Without the original array, do not invent one just to accept this fragment.
    assert next(m for m in extract(block, "js") if m.host == "p.t.click").category != "syntax"


def test_complete_comment_call_members_are_code_but_strings_remain_findings():
    text = '// console.log({target:e.target, host:"example.com"});'
    mentions = extract(text, "js")
    assert next(m for m in mentions if m.host == "e.target").category == "syntax"
    assert next(m for m in mentions if m.host == "example.com").category == "ambiguous"


def test_array_container_alone_does_not_turn_a_domain_list_into_code():
    text = "const entries = [\n// old.example.com, backup.example.com\n];"
    mentions = extract(text, "js")
    assert len(mentions) == 2
    assert all(m.category == "ambiguous" for m in mentions)


@pytest.mark.parametrize(
    "text",
    [
        "// const s = `\n// show(example.com);\n// `;",
        "// const s = `\n\n// show(example.com);\n// `;",
        "// const x = 1; /*\n// show(example.com);\n// */",
        "// const s = `example.com(retired)` xxx;",
        "// return `example.com(retired)` xxx;",
        "// tag `example.com = false` xxx;",
        "// Former domain `example.com(retired)`",
        "const xs = [\n// // show(example.com);\n];",
        "/*\n// show(example.com);\n*/",
        "const xs = [\n/*\n// show(example.com);\n*/\n];",
        "// void `example.com = false` xxx;",
        "// typeof `example.com = false` xxx;",
        "// delete `example.com = false` xxx;",
        "// var x `example.com = false`",
        "// let x `example.com = false`",
        "// const x `example.com = false`",
        "// var `example.com = false`",
        "// const x, `example.com = false`",
        "// var x,\n// `example.com = false`",
        "// var x\n// `example.com = false`",
        "const xs = [\n// ]; example.com, backup.example.com; [\n];",
    ],
)
def test_block_protection_and_array_authority_cannot_be_bypassed(text):
    mentions = extract(text, "js")
    matches = [m for m in mentions if m.host.endswith("example.com")]
    assert matches
    assert all(m.category in {"address", "ambiguous"} for m in matches)
    assert all(text[m.start : m.end] == m.host for m in matches)


@pytest.mark.parametrize(
    "text,host",
    [
        ('// $(e.sender).find("span")', "e.sender"),
        ("const xs = [\n// api.com(\n// );\n];", "api.com"),
    ],
)
def test_complete_code_roles_survive_protection_changes(text, host):
    assert next(m for m in extract(text, "js") if m.host == host).category == "syntax"


def test_inline_markdown_assignment_is_retained_as_ambiguous_not_excluded():
    text = "// Not show label line if `label.normal.show = false`"
    mention = next(m for m in extract(text, "js") if m.host == "label.normal.show")
    assert mention.category == "ambiguous"
    assert text[mention.start : mention.end] == "label.normal.show"


def test_complete_typed_comment_is_code_without_discarding_literal_domains():
    from blacklink_discovery.review_plan import roles, route

    text = '// function f(x: T) {\n// const name = regionGraphic.name;\n// const host="example.com";\n// }'
    mentions = roles(text, "js")
    member = next(m for m in mentions.values() if m.host == "regiongraphic.name")
    assert member.category == "syntax"
    row = {"host": member.host, "start": member.start, "end": member.end, "source": member.source}
    assert route(row, mentions) == ("excluded", "typed_comment_expression")
    assert next(m for m in mentions.values() if m.host == "example.com").category == "ambiguous"


@pytest.mark.parametrize("kind", ["js", "html", "json"])
@pytest.mark.parametrize(
    "code,host",
    [
        ('inspect({sender: e.target, host: "example.com"})', "e.target"),
        (
            "textStyle.host && textStyle.host.dirty && textStyle.host.dirty(false);",
            "textstyle.host",
        ),
    ],
)
def test_clean_comment_expression_roles_preserve_literal_domains(kind, code, host):
    text = "// " + code
    if kind == "html":
        text = "<script>" + text + "\n</script>"
    elif kind == "json":
        text = json.dumps({"sourcesContent": [text]})
    mentions = extract(text, kind)
    assert any(m.host == host and m.category == "syntax" for m in mentions)
    assert all(m.category in {"address", "ambiguous"} for m in mentions if m.host == "example.com")


@pytest.mark.parametrize("kind", ["js", "html", "json"])
@pytest.mark.parametrize(
    "code",
    [
        'inspect({member: "example.com", template: `example.com`, nested: /* example.com */ 1})',
        'ready.host && inspect("example.com", `example.com`, /* example.com */ 1);',
        "example.com",
    ],
)
def test_clean_expression_does_not_exclude_textual_domains(code, kind):
    text = "// " + code
    if kind == "html":
        text = "<script>" + text + "\n</script>"
    elif kind == "json":
        text = json.dumps({"sourcesContent": [text]})
    matches = [m for m in extract(text, kind) if m.host == "example.com"]
    assert len(matches) == (1 if code == "example.com" else 3)
    assert all(m.category in {"address", "ambiguous"} for m in matches)
    assert len({(m.start, m.end) for m in matches}) == len(matches)
    assert all(text[m.start : m.end] == "example.com" for m in matches)


@pytest.mark.parametrize(
    "code",
    [
        "inspect(example.com, {sender: e.target})",
        "ready.host && inspect(example.com);",
        "example.com && inspect()",
        "example.com && other.host;",
        "inspect(example.com)",
        "inspect({sender: example.com})\n// const broken = (",
        "example.com && inspect();\n// const broken = (",
    ],
)
def test_expression_authorization_does_not_leak_to_other_roles(code):
    mention = next(m for m in extract("// " + code, "js") if m.host == "example.com")
    assert mention.category != "syntax"


@pytest.mark.parametrize("kind", ["js", "html", "json"])
def test_comment_argument_uses_parameter_binding_and_adjacent_real_argument(kind):
    text = """/* 中文😀 */ function f(c) {
// old("中文😀", /* example.com */ c.data, "example.com", `example.com`)
newer("中文😀", c.data, "example.com", `example.com`)
}"""
    if kind == "html":
        text = "<script>" + text + "</script>"
    elif kind == "json":
        text = json.dumps({"sourcesContent": [text]})
    mentions = extract(text, kind)
    candidate = next(m for m in mentions if m.host == "c.data" and m.source == "JS_COMMENT")
    assert candidate.category == "syntax"
    assert text[candidate.start : candidate.end] == "c.data"
    domains = [m for m in mentions if m.host == "example.com" and m.source == "JS_COMMENT"]
    assert len(domains) == 3
    assert all(m.category != "syntax" for m in domains)


@pytest.mark.parametrize(
    "text",
    [
        "function f(other){\n// old(c.data)\nnewer(c.data)\n}",
        "function f(c){\n// old(c.data)\nnewer(0,c.data)\n}",
        "function f(c){\n// Historical domain: c.data\nnewer(c.data)\n}",
        "function f(c){\n// explanation\n// old(c.data)\nnewer(c.data)\n}",
        "function f(c){\n// old(c.data)\nother(); newer(c.data)\n}",
        "function f(c){\n// old(c.data)\nnewer(c.other)\n}",
        "function f(c){var c;\n// old(c.data)\nnewer(c.data)\n}",
    ],
)
def test_bound_argument_does_not_authorize_prose_or_unrelated_binding(text):
    mentions = [m for m in extract(text, "js") if m.host == "c.data" and m.source == "JS_COMMENT"]
    assert len(mentions) == 1
    assert mentions[0].category != "syntax"


@pytest.mark.parametrize(
    "declaration",
    [
        "var {c}=source;",
        "var {x:c}=source;",
        "var [c]=source;",
        "for(var c of source){}",
        "function c(){}",
        r"var \u0063=source;",
        r"var \u{63}=source;",
        r"function \u0063(){}",
        r"function* \u0063(){}",
    ],
)
def test_bound_argument_rejects_unsupported_or_conflicting_declarations(declaration):
    text = "function f(c){" + declaration + "\n// old(c.data)\nnewer(c.data)\n}"
    mention = next(
        m for m in extract(text, "js") if m.host == "c.data" and m.source == "JS_COMMENT"
    )
    assert mention.category != "syntax"


@pytest.mark.parametrize(
    "comment,actual",
    [("old(/* note */ c.data)", "newer(0,c.data)"), ("old(0,c.data)", "newer(/* note */ c.data)")],
)
def test_comment_nodes_do_not_shift_argument_identity(comment, actual):
    text = "function f(c){\n// " + comment + "\n" + actual + "\n}"
    mention = next(
        m for m in extract(text, "js") if m.host == "c.data" and m.source == "JS_COMMENT"
    )
    assert mention.category != "syntax"


@pytest.mark.parametrize(
    "comment,actual",
    [
        ("old(\n<!-- note\nc.data)", "newer(0,c.data)"),
        ("old(0,c.data)", "newer(\n<!-- note\nc.data)"),
    ],
)
def test_legacy_js_comment_does_not_shift_argument_identity(comment, actual):
    text = "function f(c){\n/* " + comment + " */\n" + actual + "\n}"
    mention = next(
        m for m in extract(text, "js") if m.host == "c.data" and m.source == "JS_COMMENT"
    )
    assert mention.category != "syntax"
