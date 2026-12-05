import re

import pytest

from blacklink_discovery.extract import extract
from blacklink_discovery.text import Positions


@pytest.mark.parametrize(
    "kind,text,expected",
    [
        ("json", r'{"host":"api\u002eexample\u002enet"}', "api.example.net"),
        ("css", r"url(https://api\2e example\2e net/x)", "api.example.net"),
        ("text", "例子。测试", "xn--fsqu00a.xn--0zwm56d"),
        ("text", "cafe\u0301.example.net", "xn--caf-dma.example.net"),
        ("text", "访问example.com即可", "example.com"),
        ("js", 'const h="cdn.\\\r\nexample.net";', "cdn.example.net"),
        ("html", '<script data-x=">">const h="cdn."+"example.net";</script>', "cdn.example.net"),
        ("js", "const h=`https://api.example.net/${id}`;", "api.example.net"),
    ],
)
def test_standard_text_forms_and_positions(kind, text, expected):
    mentions = extract(text, kind)
    assert expected in {m.host for m in mentions}
    for mention in mentions:
        assert 0 <= mention.start < mention.end <= len(text)
        assert (mention.line, mention.column) == Positions(text).locate(mention.start)


def test_invalid_marked_section_does_not_abort_extraction():
    text = "const x='<![A-Z[api.example.net]]>';"
    assert (
        next(m for m in extract(text, "js") if m.host == "api.example.net").category == "ambiguous"
    )


@pytest.mark.parametrize("tag", ["style", "script", "p"])
@pytest.mark.parametrize("embedded", [False, True])
def test_self_closing_markup_preserves_domains_and_positions(tag, embedded):
    import json

    empty = f"<{tag}/>"
    if embedded:
        empty = "const template=" + json.dumps(empty) + ";"
    assert extract(empty, "js" if embedded else "html") == []
    text = (
        f'<{tag}/><{tag} src="https://cdn.example.net/a" '
        'style="background:url(https://css.internal/a)"/>'
        '<a href="https://cdn.example.net/b">next</a>'
        "<style>a{background:url(https://after.example.org/a)}</style>"
        "<p>mail: ops@mail.internal</p>"
    )
    if embedded:
        text = "const template=" + json.dumps(text) + ";"
    mentions = extract(text, "js" if embedded else "html")
    for host in ("cdn.example.net", "css.internal", "after.example.org", "mail.internal"):
        expected = [m.start() for m in re.finditer(re.escape(host), text)]
        found = [m for m in mentions if m.host == host]
        assert {m.start for m in found} == set(expected)
        for mention in found:
            assert text[mention.start : mention.end] == host
            assert (mention.line, mention.column) == Positions(text).locate(mention.start)


def test_css_lengths_code_members_and_glued_titles_are_not_summary_hosts():
    css = "h3{font-size:1.2em;margin:0} a{background:url(https://cdn.example.net/a)}"
    mentions = extract(css, "css")
    assert next(m for m in mentions if m.host == "1.2em").category == "syntax"
    assert "cdn.example.net" in {m.host for m in mentions if m.host_type == "dns"}

    comment = "// a.src=g; Array.prototype.slice.call(nodes); legacy.example.net"
    mentions = extract(comment, "js")
    assert {m.host for m in mentions if m.category == "ambiguous"} == {
        "legacy.example.net",
    }
    assert {m.host for m in mentions if m.host_type == "syntax_candidate"} >= {
        "a.src",
        "array.prototype.slice.call",
    }
    assert "src.internal" in {m.host for m in extract('const h="src.internal"', "js")}

    glued = (
        "€1.4billioninEuropeanInnovationCouncilfundingin2026.20251111.https://www.zabala.eu/news"
    )
    mentions = extract(glued, "html")
    assert "www.zabala.eu" in {m.host for m in mentions if m.host_type == "dns"}
    assert not any(m.host.endswith(".https") and m.host_type == "dns" for m in mentions)
    assert "axios-http.com" in {
        m.host
        for m in extract('{"homepage":"https://axios-http.com"}', "js")
        if m.host_type == "dns"
    }
    assert "axios-http.com" in {
        m.host
        for m in extract("a{background:url(https://axios-http.com)}", "css")
        if m.host_type == "dns"
    }
    adjacent = "https://eic.ec.europa.eu/x2、€1.4billion.20251111.https://www.zabala.eu/news"
    assert {"eic.ec.europa.eu", "www.zabala.eu"} <= {
        m.host for m in extract(adjacent, "html") if m.host_type == "dns"
    }
    listed = "// Hosts: legacy.example.net, src.internal; https://www.zabala.eu (primary)"
    assert {"legacy.example.net", "src.internal", "www.zabala.eu"} <= {
        m.host for m in extract(listed, "js") if m.category in {"address", "ambiguous"}
    }
    compared = "// e.length&&e.prototype?x:y; index:g.elemIds.length}; legacy.example.net"
    mentions = extract(compared, "js")
    assert {"e.length", "e.prototype"} <= {m.host for m in mentions if m.category == "ambiguous"}
    assert next(m for m in mentions if m.host == "legacy.example.net").category == "ambiguous"
    inline = "<input onclick=\"location.href = 'en/'\">"
    assert "location.href" not in {m.host for m in extract(inline, "html") if m.host_type == "dns"}
    citation = (
        "PetersD.ExistenceoftheCore[EB/OL].(2026-09-12)[2026-09-22].https://arxiv.org/pdf/2609"
    )
    mentions = extract(citation, "html")
    assert "arxiv.org" in {m.host for m in mentions if m.host_type == "dns"}
    assert not any("existence" in m.host and m.host_type == "dns" for m in mentions)
    journal = "etal.Genomicanalyses.Nature.2016;531:47.[5]Next. https://example.org/a"
    mentions = extract(journal, "html")
    assert "example.org" in {m.host for m in mentions if m.host_type == "dns"}
    assert not any("genomicanalyses" in m.host and m.host_type == "dns" for m in mentions)
    marked = "etal.Waterjetguidedlaser[C].LIM,2023. https://example.org/b"
    mentions = extract(marked, "html")
    assert "example.org" in {m.host for m in mentions if m.host_type == "dns"}
    assert not any("waterjet" in m.host and m.host_type == "dns" for m in mentions)
    assert "thin.href" not in {
        m.host
        for m in extract("// thin.href = thin.parseUrl(location.href); legacy.example.net", "js")
        if m.host_type == "dns"
    }
    spaced = "// a.src  =g; legacy.example.net"
    mentions = extract(spaced, "js")
    assert "a.src" in {m.host for m in mentions if m.host_type == "syntax_candidate"}
    assert next(m for m in mentions if m.host == "legacy.example.net").category == "ambiguous"

    lengths = "grid-template-columns: minmax(0, 1.2fr) minmax(280px, 0.8fr); /* 0.5px */"
    mentions = extract(lengths, "css")
    assert not any(m.host in {"1.2fr", "0.8fr"} and m.category == "address" for m in mentions)
    assert any(m.host == "0.5px" for m in mentions)  # Comments are never discarded as CSS units.

    jsdoc = "/** @param opt.silent Whether to suppress events. api.style remains a member. */"
    mentions = extract(jsdoc, "js")
    assert {"opt.silent"} <= {
        m.host for m in mentions if m.category == "ambiguous"
    }  # JSDoc and prose alone do not prove these are not domain mentions.
    assert next(m for m in mentions if m.host == "api.style").category == "ambiguous"

    code = "warnDeprecated('api.style', 'use a literal'); // a=i.height,l=i.width;"
    mentions = extract(code, "js")
    assert {"i.height", "i.width"} <= {
        m.host for m in mentions if m.host_type == "syntax_candidate"
    }
    assert next(m for m in mentions if m.host == "api.style").category == "ambiguous"
    assert "api.style" in {
        m.host for m in extract("const host='https://api.style';", "js") if m.host_type == "dns"
    }
    selectors = "$('section.bookshelf nav>a').click(); e.parents('section.bookshelf');"
    assert [m.category for m in extract(selectors, "js")] == ["syntax", "ambiguous"]
    commented_selector = "// container:$('div.bookshelf-content')[0]; legacy.example.net"
    mentions = extract(commented_selector, "js")
    assert next(m for m in mentions if m.host == "div.bookshelf-content").category == "ambiguous"
    assert next(m for m in mentions if m.host == "legacy.example.net").category == "ambiguous"
    ternary = '// x=ok?"-"+n.distance:n.distance,parseInt(n.distance); legacy.example.net'
    mentions = extract(ternary, "js")
    assert [m.category for m in mentions if m.host == "n.distance"] == [
        "syntax",
        "syntax",
        "ambiguous",
    ]  # The separate call argument is not proven to be an assignment operand.
    assert next(m for m in mentions if m.host == "legacy.example.net").category == "ambiguous"

    authors = "参考文献1.O'Reilly,E.M.,Wainberg,Z.A.,Hendifar,A.E. https://example.org/paper"
    diagnostic = 'warn("deferred.isRejected is deprecated");'
    assert next(m for m in extract(diagnostic, "js")).category == "ambiguous"
    for note in (
        'warn("https://deferred.isRejected is deprecated");',
        "// legacy.example.net is deprecated",
        'const h="old.internal is deprecated";',
    ):
        assert any(m.category in {"address", "ambiguous"} for m in extract(note, "js"))
    mentions = extract(authors, "html")
    assert "example.org" in {m.host for m in mentions if m.host_type == "dns"}
    assert not any(m.host in {"e.m", "a.e", "z.a"} and m.host_type == "dns" for m in mentions)

    versions = "// ECharts 2.x and ec5.0; GPT-5.6 is a model name; legacy.example.net"
    aperture = "0.33NA Low NA https://0.33na/a bare.na"
    mentions = extract(aperture, "html")
    assert [m.host_type for m in mentions if m.host == "0.33na"] == [
        "nonpublic_candidate",
        "nonpublic_candidate",
    ]
    assert next(m for m in mentions if m.host == "bare.na").category == "ambiguous"
    mentions = extract(versions, "js")
    assert {"2.x", "ec5.0", "gpt-5.6"} <= {m.host for m in mentions}
    assert next(m for m in mentions if m.host == "legacy.example.net").category == "ambiguous"

    commented = "// var path = m.substring(2, m.length - 2); thin.href = thin.parseUrl(href);"
    mentions = extract(commented, "js")
    assert {"m.length", "thin.href"} <= {
        m.host for m in mentions if m.host_type == "syntax_candidate"
    }
    titled = "[5]Gartner.Top10StrategicTechnologyTrendsfor2025[OL].https://www.gartner.com/en"
    mentions = extract(titled, "html")
    assert "www.gartner.com" in {m.host for m in mentions if m.host_type == "dns"}
    assert not any("top10strategic" in m.host and m.host_type == "dns" for m in mentions)

    dated = "outcomes/,2026-01-12.3、Next. https://news.example.edu/a"
    mentions = extract(dated, "html")
    assert "news.example.edu" in {m.host for m in mentions if m.host_type == "dns"}
    assert not any(m.host == "2026-01-12.3" and m.host_type == "dns" for m in mentions)
    timestamp = "2026-07-24T14:39:00.000Z https://00.000z/a legacy.example.net"
    mentions = extract(timestamp, "html")
    assert [(m.host_type, timestamp[m.start : m.end]) for m in mentions if m.host == "00.000z"] == [
        ("syntax_candidate", "00.000Z"),
        ("nonpublic_candidate", "00.000z"),
    ]
    assert next(m for m in mentions if m.host == "legacy.example.net").category == "ambiguous"


def test_occurrences_comments_and_code_noise():
    text = 'e.exports; arguments.length; document.createElement; "photo.png"; 0.28; // old-api.example.net'
    mentions = extract(text, "js")
    assert {m.host for m in mentions} == {"photo.png", "old-api.example.net"}
    assert next(m for m in mentions if m.host == "photo.png").host_type == "nonpublic_candidate"
    assert next(m for m in mentions if m.host == "old-api.example.net").source == "JS_COMMENT"
    html = "<!-- <script>// old.example.net</script> api&#46;example&#46;net -->"
    assert {m.source for m in extract(html, "html")} == {"HTML_COMMENT"}
    for kind, text in [
        ("text", "a%2eexample%2enet;a%2eexample%2enet"),
        ("js", r'const x="a\u002eexample\u002enet;a\u002eexample\u002enet"'),
    ]:
        occurrences = [m for m in extract(text, kind) if m.host == "a.example.net"]
        assert len(occurrences) == 2
        assert occurrences[0].end < occurrences[1].start


def test_large_literal_chain_has_no_python_recursion_limit():
    text = "const h=" + "+".join(['"a"'] * 1500 + ['".example.net"']) + ";"
    assert "a" * 1500 + ".example.net" not in {m.host for m in extract(text, "js")}
    text = "const h=" + "+".join(['""'] * 1500 + ['"chain.example.net"']) + ";"
    assert "chain.example.net" in {m.host for m in extract(text, "js")}


def test_oracle_exact_occurrences_and_constant_subexpressions():
    raw = "a.example.net a.example.net"
    encoded = "".join(f"%{byte:02X}" for byte in raw.encode())
    mentions = extract(encoded, "text")
    assert [(m.host, m.start, m.end) for m in mentions] == [
        ("a.example.net", 0, 39),
        ("a.example.net", 42, 81),
    ]
    attribute = r"""<button onclick="f('a\u002eexample\u002enet');g('a\u002eexample\u002enet')">x</button>"""
    mentions = [m for m in extract(attribute, "html") if m.host == "a.example.net"]
    assert len(mentions) == 2
    assert all(attribute[m.start : m.end] == r"a\u002eexample\u002enet" for m in mentions)
    assert mentions[0].end < mentions[1].start
    for js in [
        'const h=("api"+".example.net");',
        'const h=("api"+".example.net")+path;',
        r"const h=`api\u002eexample.net/${id}`;",
    ]:
        assert "api.example.net" in {m.host for m in extract(js, "js")}
    assert "xn--fsqu00a.example.com" in {m.host for m in extract("// 例子.example.com", "js")}
    assert "xn--abc-uc0e315c.example.com" in {
        m.host for m in extract("// 例子abc.example.com", "js")
    }
    css = r"<style>a{background:url(https://api\2e example\2e net/a)}</style>"
    assert "api.example.net" in {m.host for m in extract(css, "html")}


def test_comment_cannot_declare_response_encoding():
    from blacklink_discovery.text import decode_body

    body = b"// charset=utf-16\n// api.example.net"
    text, encoding, warning = decode_body(body, "application/javascript")
    assert (encoding, warning) == ("utf-8", "")
    assert "api.example.net" in {m.host for m in extract(text, "js")}


def test_unknown_nested_chain_retains_constant_subexpression():
    text = "const h=" + '(""+' * 1500 + '("api"+".example.net")+unknown' + ")" * 1500 + ";"
    assert "api.example.net" in {m.host for m in extract(text, "js")}


def test_comments_survive_successful_concat_and_member_call():
    text = '("api." + /* hidden.example.net */ "example.com").toString();'
    mentions = extract(text, "js")
    comment = next(m for m in mentions if m.host == "hidden.example.net")
    assert comment.source == "JS_COMMENT"
    assert text[comment.start : comment.end] == "hidden.example.net"
    assert "api.example.com" in {m.host for m in mentions}
    assert "api.example.com" in {
        m.host for m in extract('const h=("api." /* note */)+"example.com";', "js")
    }


def test_bare_idn_with_unicode_marks_is_not_truncated():
    host = "उदाहरण.भारत"
    expected = "xn--p1b6ci4b4b3a.xn--h2brj9c"
    for text, kind in [(host, "text"), ("// " + host, "js"), ("<!-- " + host + " -->", "html")]:
        mentions = extract(text, kind)
        assert {m.host for m in mentions} == {expected}
        assert all(text[m.start : m.end] == host for m in mentions)


def test_large_encoded_text_retains_positions_without_per_character_mapping():
    import tracemalloc

    raw = " " * 1_000_000 + r"api%2eexample%2enet"
    tracemalloc.start()
    try:
        mentions = extract(raw, "text")
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert [(m.host, m.start, m.end) for m in mentions] == [
        ("api.example.net", 1_000_000, len(raw))
    ]
    assert peak < 20 * 1024 * 1024


def test_svg_paths_in_js_do_not_become_domains_or_hide_neighboring_mentions():
    text = """const icons = [
        "M12.5 10.2c0-1.487-3.043 2.3 4.5 6.7z",
        "m0 0 1.2.3h-1.2v.4a1.5 2.5 0 0 1 3.5 4.5z",
        "M1e2 -2.5E-1 Q1.2 2.3 4.5 6.7T8.9 10.2Z",
        "M0 0C1.2 3.4 5.6 7.8 9.1 2.3S4.5 6.7 8.9 1.2L3.4 5.6",
    ];
    // legacy.example.net M1.internal 0-1.3
    const host = "M1.internal";
    const short = "M1.2";
    const url = "https://0-1.3/help";
    const ip = "http://192.0.2.1/";
    const concat = "cdn." + "unknownsuffix";
    const note = "M1.internal historical.example.net";
    const escaped = "M0 0L1\\u002e2 3.4";
    const arc = `M0 0a1.5 2.5 0 011.5 2.5z`;
    const joined = "M0 0" + /* retained.example.net */ "L1.2 3.4";
    """
    mentions = extract(text, "js")
    assert {m.host for m in mentions} == {
        "legacy.example.net",
        "m1.internal",
        "0-1.3",
        "cdn.unknownsuffix",
        "historical.example.net",
        "m1.2",
        "192.0.2.1",
        "retained.example.net",
    }
    for host in ("legacy.example.net", "retained.example.net"):
        comment = next(m for m in mentions if m.host == host)
        assert comment.source == "JS_COMMENT"
        assert text[comment.start : comment.end] == host
    assert any(m.host == "0-1.3" and m.source == "JS_STRING" for m in mentions)
    for mention in mentions:
        assert (mention.line, mention.column) == Positions(text).locate(mention.start)


def test_style_and_embedded_svg_syntax_preserves_domain_evidence():
    css = """/* legacy.example.net 1.25em */
    svg.svg-inline--fa, body.toast {width:1.25em; transition:all 0.08s;
      background:url(https://cdn.internal/image); content:"1.25em api.unknown";}
    a[href="https://link.internal"] {color:red}
    @media print {body.nested {width:2.5em} a.second {height:1.25rem}}
    """
    expected = {"legacy.example.net", "cdn.internal", "api.unknown", "link.internal"}
    assert {
        m.host for m in extract(css, "css") if m.category in {"address", "ambiguous"}
    } == expected | {"1.25em"}
    import json

    text = "element.style.cssText=" + json.dumps(css) + ";\n"
    text += """const cls="tracking-[0.08em]";
    const size="1.25em";
    const url="https://1.25em/path";
    const path="path://M0 0L1.2 3.4z";
    const markup='<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0L1.2 3.4z"/></svg><!-- other.internal -->';
    // saved.internal 1.25em
    """
    mentions = extract(text, "js")
    assert {m.host for m in mentions if m.category in {"address", "ambiguous"}} == expected | {
        "www.w3.org",
        "other.internal",
        "saved.internal",
        "1.25em",
        "0.08em",
    }
    assert any(m.host == "saved.internal" and m.source == "JS_COMMENT" for m in mentions)
    assert {
        m.host
        for m in extract('<p style="width:1.25em">body.internal</p>', "html")
        if m.category == "ambiguous"
    } == {"body.internal"}
    for m in mentions:
        assert (m.line, m.column) == Positions(text).locate(m.start)


def test_js_style_values_and_entity_quoted_html_attributes():
    text = """const view={style:{transition:"stroke-dasharray 0.6s ease 0s", margin:"1.6rem 2px"}};
    element.style.cssText="width:100%;font-size:14px;line-height:1.6rem;";
    element.style.transition="stroke 0.6s ease";
    const note="legacy.internal 0.6s";
    // history.internal 0.6s
    const url="https://0.6s/path";
    """
    mentions = extract(text, "js")
    assert {m.host for m in mentions if m.category in {"address", "ambiguous"}} == {
        "legacy.internal",
        "history.internal",
        "0.6s",
    }
    assert any(
        m.host == "0.6s" and m.host_type == "nonpublic_candidate" and m.source == "JS_STRING"
        for m in mentions
    )
    for token in ("0.6s", "1.6rem"):
        for match in re.finditer(re.escape(token), text):
            mention = next(m for m in mentions if m.start == match.start())
            if text[match.start() - 8 : match.start()] == "https://":
                assert mention.category == "address"
            elif mention.source == "JS_COMMENT" or text.index("const note") < mention.start:
                assert mention.category == "ambiguous"
            else:
                assert mention.category == "syntax"
    raw = '<p style="font-family: &quot;Microsoft YaHei&quot;;font-size:14.6667px;background:url(https://cdn.internal/a)">article.internal</p>'
    for html in (raw, "<script>const markup=" + repr(raw) + ";</script>"):
        mentions = extract(html, "html")
        assert {m.host for m in mentions if m.category in {"address", "ambiguous"}} == {
            "cdn.internal",
            "article.internal",
        }
        assert all(html[m.start : m.end] == m.host for m in mentions)


def test_component_filenames_and_time_formats_are_not_domain_summary_candidates():
    text = """const file="packages/popover/src/main.vue";
    const component="src/Visitor.tsx";
    const host="https://main.vue/path";
    const format="YYYY-MM-DD[T]HH:mm:ss.SSS[Z]";
    const iso="YYYY-MM-DDTHH:mm:ss.SSSZ";
    const bare="ss.SSS";
    // historic.internal HH:mm:ss.SSS
    """
    mentions = extract(text, "js")
    assert [m.host_type for m in mentions if m.host == "main.vue"] == [
        "file_candidate",
        "nonpublic_candidate",
    ]
    assert next(m for m in mentions if m.host == "visitor.tsx").host_type == "file_candidate"
    assert all(m.category == "ambiguous" for m in mentions if m.host == "ss.sss")
    assert any(m.host == "ss.sss" and m.source == "JS_COMMENT" for m in mentions)
    assert any(m.host == "ss.sss" and m.source == "JS_STRING" for m in mentions)


def test_code_keys_are_auditable_but_not_domains_and_real_hosts_survive():
    text = """t.$t("menu.SYe"); model.get("itemStyle.color");
    this.dispatch("Form", "el.form.change", "payload.internal");
    node.on("click.menuPanel", handler); Symbol.for("react.element");
    const watch={"$route.path":function(){}};
    const text="[Symbol.iterator]() is a method";
    const hosts=["menu.SYe", "api.unknown", "https://el.form.change/help"];
    http.get("bare.internal");
    // menu.SYe api.unknown
    """
    mentions = extract(text, "js")
    classified = {(m.host, m.host_type) for m in mentions}
    assert {
        ("menu.sye", "nonpublic_candidate"),
        ("itemstyle.color", "nonpublic_candidate"),
        ("el.form.change", "nonpublic_candidate"),
        ("click.menupanel", "nonpublic_candidate"),
        ("react.element", "syntax_candidate"),
        ("symbol.iterator", "nonpublic_candidate"),
    } <= classified
    assert {
        ("menu.sye", "nonpublic_candidate"),
        ("api.unknown", "nonpublic_candidate"),
        ("el.form.change", "nonpublic_candidate"),
        ("payload.internal", "nonpublic_candidate"),
        ("bare.internal", "nonpublic_candidate"),
    } <= classified
    mismatches = [
        (m.host, text[m.start : m.end]) for m in mentions if text[m.start : m.end].lower() != m.host
    ]
    assert mismatches == []


def test_source_map_parses_embedded_code_and_preserves_json_positions():
    import json

    text = json.dumps(
        {
            "sourcesContent": [
                'const emoji="😀"; this.element = 1; // legacy.example.net\nconst h="api.unknown";',
                None,
                'obj.$t("menu.SYe"); const h="https://api.example.net";',
            ]
        }
    )
    mentions = extract(text, "json")
    assert not any(m.host == "this.element" for m in mentions)
    assert next(m for m in mentions if m.host == "legacy.example.net").source == "JS_COMMENT"
    assert next(m for m in mentions if m.host == "menu.sye").category == "ambiguous"
    assert {m.host for m in mentions} >= {"api.example.net", "api.unknown"}
    assert all(text[m.start : m.end].lower() == m.host for m in mentions)
    assert all((m.line, m.column) == Positions(text).locate(m.start) for m in mentions)
    assert extract('{"sourcesContent":["\\ud800"]}', "json") == []


def test_protocol_relative_host_boundaries_preserve_internal_urls():
    text = """<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN">
    <script src="chrome-extension://extensionid/inspector.js"></script>
    <a href="//intranet/path">internal</a><a href="http://localhost/">local</a>"""
    mentions = extract(text, "html")
    assert {m.host for m in mentions if m.host_type == "nonpublic_candidate"} >= {
        "intranet",
        "localhost",
    }


def test_invalid_port_invalidates_only_that_authority():
    text = '<a href="//node:service"></a><a href="//node:65535/x"></a><i data="//[::1]:65536/x"></i><a href="//[::1]:443/x">ok</a>'
    assert [(m.host, m.category) for m in extract(text, "html")] == [
        ("node", "ambiguous"),
        ("node", "address"),
        ("::1", "ambiguous"),
        ("::1", "address"),
    ]


def test_regex_and_shader_delimiters_are_not_authorities():
    text = r"""const shader=`float normal = 0.5;
    //Normal calculation
    //https://origin.example/path
    // //node/docs
    `; const rx=/x\//gi; const code=".replace(/x\\//gi, '')"; const u="//gi:443/path";"""
    found = extract(text, "js")
    assert [(m.category, m.reason) for m in found if m.host == "gi"] == [
        ("syntax", "regex_flags"),
        ("syntax", "regex_flags"),
        ("address", "url_authority"),
    ]
    assert [
        (m.host, m.category) for m in found if m.host in {"normal", "origin.example", "node"}
    ] == [("normal", "ambiguous"), ("origin.example", "address"), ("node", "address")]
    assert all(
        text[m.start : m.end].lower() == m.host for m in found if m.host in {"gi", "normal", "node"}
    )


def test_release_table_owns_only_its_keys_and_local_references():
    text = """const pkg={versions:{"2.3.4.5":{file:"//2.3.4.5/v"},"2.4.0.0":{file:"foo"}},
    aliases:{stable:"2.3.4.5",foreign:"10.1.2.3"}}; const other={aliases:{x:"2.3.4.5"}};
    const routes={"2.3.4.5":"/main"}; const incomplete={versions:{"2.3.4.5":42}};"""
    found = extract(text, "js")
    assert [m.category for m in found if m.host == "2.3.4.5"] == [
        "syntax",
        "address",
        "syntax",
        "address",
        "address",
        "ambiguous",
    ]
    assert [m.category for m in found if m.host == "10.1.2.3"] == ["address"]


def test_template_syntax_candidates_do_not_hide_comment_or_url_hosts():
    text = """<p :title="userInfo.cardFN" class="h-0.5 tracking-[0.08em]">{{item.v6}}</p>
    <!-- legacy.example.net 例子.测试 -->
    <a href="https://item.v6/path">domain</a>"""
    mentions = extract(text, "html")
    assert {m.host for m in mentions if m.host_type == "syntax_candidate"} >= {
        "userinfo.cardfn",
        "item.v6",
        "h-0.5",
        "0.08em",
    }
    assert any(m.host == "item.v6" and m.host_type == "nonpublic_candidate" for m in mentions)
    assert any(m.host == "legacy.example.net" and m.source == "HTML_COMMENT" for m in mentions)
    assert any(m.address_type == "dns" and m.host.startswith("xn--") for m in mentions)

    component = (
        "<!-- component -->\n<template>"
        + text
        + "</template>\n<script>// saved.internal\n</script>"
    )
    mentions = extract(component, "js")
    assert next(m for m in mentions if m.host == "userinfo.cardfn").host_type == "syntax_candidate"
    assert any(m.host == "saved.internal" and m.source == "JS_COMMENT" for m in mentions)
    assert all((m.line, m.column) == Positions(component).locate(m.start) for m in mentions)


def test_binary_data_urls_do_not_invent_hosts_and_network_urls_keep_positions():
    text = """a {background:url("data:image/png;base64,ABC//5owI/0zYQ//8/K1CMB4j");
    src:url(//cdn.internal/font);}
    /* legacy.example.net */
    b {background:url("data:image/svg+xml,%3Csvg%3Ehttps://svg.example.net/a%3C/svg%3E");}"""
    mentions = extract(text, "css")
    assert {m.host for m in mentions} == {"cdn.internal", "legacy.example.net", "svg.example.net"}
    assert all(text[m.start : m.end] == m.host for m in mentions)
    assert all((m.line, m.column) == Positions(text).locate(m.start) for m in mentions)


def test_known_code_keys_with_public_suffixes_remain_auditable():
    text = """const labels=["$vuetify.pagination.ariaLabel.page","bs.tab","shown.bs.select",
    "progid:DXImageTransform.Microsoft"];
    const attrs={"aria-activedescendant":Object(helper)(menu,"activeTile.id")};
    const files=["CHANGELOG.md"];
    const urls=["https://bs.tab/","https://activeTile.id/","https://changelog.md/"];
    // bs.tab activeTile.id historic.example.net
    """
    mentions = extract(text, "js")
    assert {m.host for m in mentions if m.category in {"address", "ambiguous"}} >= {
        "vuetify.pagination.arialabel.page",
        "bs.tab",
        "shown.bs.select",
        "dximagetransform.microsoft",
        "activetile.id",
    }
    assert {m.host for m in mentions if m.host_type == "dns"} >= {
        "bs.tab",
        "activetile.id",
        "changelog.md",
    }
    assert next(m for m in mentions if m.host == "historic.example.net").category == "ambiguous"
    assert any(m.host == "changelog.md" and m.category == "address" for m in mentions)
    assert any(
        m.host == "bs.tab" and m.source == "JS_COMMENT" and m.category == "ambiguous"
        for m in mentions
    )
    assert all((m.line, m.column) == Positions(text).locate(m.start) for m in mentions)


def test_delegated_selectors_and_matching_console_labels_are_not_hosts():
    text = """menu.on("click","li.disabled a, .popover-title",handler);
    console.log("res.data",c.data,c.data.total);
    console.log("legacy.example.net",c.data);
    console.log("https://res.data/",c.data);
    const bare="li.disabled";
    // res.data legacy.example.net
    """
    mentions = extract(text, "js")
    # A suffix shared with a property is not proof of the string's meaning.
    assert next(m for m in mentions if m.host == "res.data").category == "ambiguous"
    assert {m.host for m in mentions if m.host_type == "dns"} == {"res.data"}
    assert all(m.category == "ambiguous" for m in mentions if m.host == "legacy.example.net")
    assert all(text[m.start : m.end] == m.host for m in mentions)


def test_module_ids_replacements_and_code_after_chinese_are_not_hosts():
    text = """__webpack_require__("//Fk");
    href.replace('//rs','/rs');
    const url="//cdn.internal/font";
    // 所有的.img-box元素
    // 所以在window.onload 事件中初始化
    // 例子.测试 legacy.example.net
    """
    mentions = extract(text, "js")
    assert any(m.host == "fk" and m.reason == "url_authority" for m in mentions)
    assert any(m.host == "rs" and m.reason == "url_authority" for m in mentions)
    # Chinese-adjacent candidates must not be destructively rewritten as code.
    from blacklink_discovery.extract import normalize

    for raw in ("所有的.img-box元素", "所以在window.onload"):
        found = next(m for m in mentions if m.host == normalize(raw)[0])
        assert text[found.start : found.end] == raw
        assert found.category == "ambiguous"
    assert {m.host for m in mentions if m.category == "address"} >= {
        "cdn.internal",
    }
    assert next(m for m in mentions if m.host == "legacy.example.net").category == "ambiguous"
    assert any(m.host.startswith("xn--") and m.address_type == "dns" for m in mentions)
    assert all(
        text[m.start : m.end].lower() == m.host or m.host.startswith("xn--") for m in mentions
    )

    markup = """<a :href=\"externalLinks.BasicInfoUrl.replace('//rs','/rs')\"></a><!-- legacy.example.net -->"""
    mentions = extract(markup, "html")
    assert any(m.host == "rs" and m.reason == "url_authority" for m in mentions)
    assert any(m.host == "legacy.example.net" and m.source == "HTML_COMMENT" for m in mentions)


def test_issue_numbers_credits_and_library_fixtures_are_not_domain_summaries():
    text = """【讲座】上图发布 vol.538｜标题
    // thx d.walsh
    new URL("b?a=1","http://a");
    t.exports=!r((function(){var t=new URL("b?a=1&b=2&c=3","http://a")}));
    new URL("https://a@b").username;
    "x" !== new URL("http://x", void 0).host;
    "xn--e1aybc" !== new URL("http://тест").host;
    const real = "https://legacy.example.net/path";
    """
    mentions = extract(text, "js")
    noise = {"vol.538"}
    assert not any(m.host in noise and m.host_type == "dns" for m in mentions)
    assert any(m.host == "d.walsh" and m.category == "ambiguous" for m in mentions)
    assert {"a", "b", "x", "xn--e1aybc"} <= {
        m.host for m in mentions if m.reason == "url_authority"
    }
    assert any(m.host == "legacy.example.net" and m.host_type == "dns" for m in mentions)


@pytest.mark.parametrize("kind", ["text", "html", "js", "json"])
def test_prose_and_citation_boundaries_preserve_real_hosts(kind):
    import json

    raw = (
        "英国政府官网.https://www.gov.uk/ "
        "年度减负近1000美元。政策出台背景：生活成本高企。 "
        "参考文献：[1]KaifShaikh.World’sfirstmotorway[EB/OL]."
        "https://interestingengineering.com/transportation/ "
        "https://kaifshaikh.world/ https://例子。中国/ 例子。测试"
    )
    text = json.dumps(raw, ensure_ascii=False) if kind in {"js", "json"} else raw
    if kind == "js":
        text = "const text=" + text + ";"
    mentions = extract(text, kind)
    for fragment, category in [
        ("英国政府官网.https", "syntax"),
        ("年度减负近1000美元。政策出台背景", "prose"),
        ("KaifShaikh.World", "prose"),
    ]:
        matched = [m for m in mentions if text[m.start : m.end] == fragment]
        assert matched and all(m.category == category for m in matched)
    assert {"www.gov.uk", "interestingengineering.com", "kaifshaikh.world"} <= {
        m.host for m in mentions if m.category == "address"
    }
    assert any(m.reason == "url_authority" and "xn--" in m.host for m in mentions)
    assert any(text[m.start : m.end] == "例子。测试" and m.category != "prose" for m in mentions)


def test_decimal_and_sentence_enumeration_do_not_hide_real_domains_or_ips():
    text = (
        "// Solve 0.1 + 0.2 === 0.30000000000000004. "
        "See https://0.30000000000000004.com/\n"
        "强化数字生态主导权。谷歌、苹果、微软等巨头。 "
        "127.0.0.1 https://例子。中国/ 例子。测试"
    )
    mentions = extract(text, "text")
    assert any(m.host == "0.30000000000000004" and m.category == "syntax" for m in mentions)
    assert any(m.reason == "sentence_followed_by_enumeration" for m in mentions)
    assert {"0.30000000000000004.com", "127.0.0.1"} <= {
        m.host for m in mentions if m.category == "address"
    }
    assert any(text[m.start : m.end] == "例子。测试" and m.category != "prose" for m in mentions)


def test_percentage_in_reference_title_is_not_a_hostname_suffix():
    text = "6、publisher.example.90%ofresearch[EB/OL]. https://publisher.example/90-of-research"
    mentions = extract(text, "text")
    assert any(m.reason == "bibliographic_title_percentage_boundary" for m in mentions)
    assert any(m.host == "publisher.example" and m.reason == "url_authority" for m in mentions)


@pytest.mark.parametrize(
    "raw",
    [
        "为核心的特斯拉餐厅。这个项目历经七年构思与筹备",
        "的AI平台。官方于2024年12月启动该平台的测试访问",
    ],
)
def test_sentence_with_comma_is_prose_but_explicit_idn_is_retained(raw):
    text = raw + "，后续说明。 https://例子。中国/ 例子。测试，其他内容"
    mentions = extract(text, "text")
    assert any(text[m.start : m.end] == raw and m.category == "prose" for m in mentions)
    assert any(m.reason == "url_authority" for m in mentions)
    assert any(text[m.start : m.end] == "例子。测试" and m.category != "prose" for m in mentions)


def test_program_routing_handles_timestamp_and_commented_resource_paths():
    text = '<!-- <script src="js/html5.js"></script> -->2026-07-24T14:39:00.000Z 1.1.1'
    mentions = extract(text, "html")
    assert any(m.host == "html5.js" and m.category == "file" for m in mentions)
    assert any(m.reason == "iso_timestamp_component" for m in mentions)
    assert any(m.host == "1.1.1" and m.category == "syntax" for m in mentions)


@pytest.mark.parametrize(
    "raw", ["example.com", "https://example.com", "例子.中国", " example.com", " example.com "]
)
def test_html_comment_delimiters_do_not_consume_hostname(raw):
    text = "<!--" + raw + "-->"
    mentions = extract(text, "html")
    assert len(mentions) == 1
    mention = mentions[0]
    expected = raw.strip().removeprefix("https://")
    assert text[mention.start : mention.end] == expected
    assert mention.source == "HTML_COMMENT"
    assert mention.category == ("address" if raw.startswith("https://") else "ambiguous")


def test_bibliographic_page_doi_requires_both_citation_and_identifier():
    text = (
        "[1]作者.标题[J].期刊,2024,12(3):135-143.DOI:10.1234/abcd "
        "https://135-143.doi/ 135-143.DOI:unknown "
        "[2]example.com[EB/OL].https://example.com/"
    )
    matches = [m for m in extract(text, "text") if m.host == "135-143.doi"]
    assert [m.category for m in matches] == ["prose", "address", "ambiguous"]
    assert [m.category for m in extract(text, "text") if m.host == "example.com"] == [
        "ambiguous",
        "address",
    ]


def test_typed_comment_assignment_keeps_same_name_url_and_bare_mention():
    text = (
        "// const option: ModelOption = model.option;\n"
        '// const url: string = "https://model.option/";\n'
        "void 0;\n// historical hostname: model.option\n"
    )
    matches = [m for m in extract(text, "js") if m.host == "model.option"]
    assert [m.category for m in matches] == ["syntax", "address", "ambiguous"]
    assert all(text[m.start : m.end] == "model.option" for m in matches)


def test_nested_comment_delimiters_do_not_confirm_chinese_hosts():
    from blacklink_discovery.extract import normalize

    text = '// disabled(); //保存配置\n// //tobe done\n// old https://服务.内网/\n// const url="//intranet/";\n// old.example.com'
    mentions = extract(text, "js")
    for word in ["保存配置", "tobe"]:
        m = next(m for m in mentions if m.host == normalize(word)[0])
        assert m.category == "ambiguous"
        assert text[m.start : m.end] == word
    assert {normalize("服务.内网")[0], "intranet"} <= {
        m.host for m in mentions if m.category == "address"
    }
    assert next(m for m in mentions if m.host == "old.example.com").category == "ambiguous"
    assert (
        next(m for m in extract('const url="//intranet/";', "js") if m.host == "intranet").category
        == "address"
    )


def test_single_host_labels_do_not_extract_schemes_or_layout_values():
    mentions = extract(
        "origin: center; url: https://example.com/; host: https://api.internal/; host: top", "text"
    )
    assert {m.host for m in mentions} == {"example.com", "api.internal", "top"}
    assert next(m for m in mentions if m.host == "top").category == "ambiguous"


@pytest.mark.parametrize(
    "text,expected",
    [
        ("[1]Example.NET.Title[EB/OL].https://www.example.net/article", True),
        ("[1]例子.中国.标题[EB/OL].https://例子.中国/article", True),
        ("[1]Example.NET.Title[EB/OL].https://other.net/article", False),
        ("[1]Example.NET.Title[EB/OL].[2]https://example.net/article", False),
        ("Example.NET.Title[EB/OL].https://example.net/article", False),
        ("[1]Example.NET.Title https://example.net/article", False),
        ("jquery.support.boxmodel; el.style.opacity", False),
    ],
)
def test_citation_subspan_requires_own_url_and_citation_boundaries(text, expected):
    # The original glued occurrence stays; only a corroborated prefix is added.
    mentions = extract(text, "text")
    first_end = text.index(".Title") if ".Title" in text else text.find(".标题")
    added = [m for m in mentions if m.end == first_end]
    assert bool(added) == expected
    if expected:
        assert added[0].category == "address"
        assert any(m.start == added[0].start and m.end > added[0].end for m in mentions)
    if text.startswith("jquery"):
        assert {m.host for m in mentions} == {"jquery.support.boxmodel", "el.style.opacity"}


def test_css_relative_urls_and_selector_values_do_not_confirm_hosts():
    text = 'a[data-state="status.online"] {background:url(asset.dev); mask:url("asset.dev"); content:"status.online"; border-image:url(https://asset.dev/x);}'
    mentions = extract(text, "css")
    assert [m.category for m in mentions if m.host == "asset.dev"] == ["file", "file", "address"]
    assert [m.category for m in mentions if m.host == "status.online"] == ["syntax", "ambiguous"]


@pytest.mark.parametrize(
    "expression", ['"api.dev"', '("api.dev")', '"api." + "dev"', '(("api." + "dev"))']
)
def test_unknown_call_argument_role_survives_parentheses_and_concatenation(expression):
    mentions = extract(f"lookup({expression});", "js")
    matches = [m for m in mentions if m.host == "api.dev"]
    assert matches and all(m.category == "ambiguous" for m in matches)


@pytest.mark.parametrize(
    "expression,host,category",
    [
        ("`https://api.${suffix}/v1`", "api", "ambiguous"),
        ('"https://api." + suffix', "api", "ambiguous"),
        ('"https://api.example.com" + suffix', "api.example.com", "ambiguous"),
        ("`https://${prefix}api.example.com/v1`", "api.example.com", "ambiguous"),
        ("`https://api.example.com/${id}`", "api.example.com", "address"),
        ('"https://api.example.com/" + path', "api.example.com", "address"),
        ('"https://api." + "example.com/"', "api.example.com", "address"),
    ],
)
def test_dynamic_hostname_fragments_remain_evidence_not_confirmed_hosts(expression, host, category):
    text = f"const value = {expression};"
    matches = [m for m in extract(text, "js") if m.host == host]
    assert matches and all(m.category == category for m in matches)


def test_event_parser_owns_attribute_and_mailto_domain_is_not_file_syntax():
    text = '<button onclick="config.style = value; lookup(&quot;api.dev&quot;); location.href=&quot;https://real.example.com/&quot;">go</button><a href="mailto:ops@api.internal">mail</a>'
    mentions = extract(text, "html")
    assert next(m for m in mentions if m.host == "config.style").category == "syntax"
    assert next(m for m in mentions if m.host == "api.dev").category == "ambiguous"
    assert next(m for m in mentions if m.host == "real.example.com").category == "address"
    mail = next(m for m in mentions if m.host == "api.internal")
    assert (mail.category, mail.reason) == ("address", "email_domain")
    for m in mentions:
        assert text[m.start : m.end] == m.host


@pytest.mark.parametrize(
    "text,kind",
    [
        ("联系 ops+audit@api.internal 或 用户@例子.中国", "text"),
        ('<a href="mailto:ops+audit@api.internal?cc=用户@例子.中国">mail</a>', "html"),
        ('const email = "ops+audit@api.internal"; const cc = "用户@例子.中国";', "js"),
    ],
)
def test_email_domains_are_address_mentions_including_internal_and_idn(text, kind):
    from blacklink_discovery.extract import normalize

    mentions = extract(text, kind)
    for host in ["api.internal", normalize("例子.中国")[0]]:
        assert any(
            m.host == host and m.category == "address" and m.reason == "email_domain"
            for m in mentions
        )


def test_package_versions_are_not_email_domains():
    mentions = extract("// TYPE ts@4.1; package@1.2.3; contact ops@api.internal", "js")
    assert all(m.category != "address" for m in mentions if m.host in {"4.1", "1.2.3"})
    assert next(m for m in mentions if m.host == "api.internal").reason == "email_domain"


def test_dotted_ipv6_owns_its_tail_but_not_an_independent_ipv4():
    text = (
        'let note = "1:2:3:4:5:6::192.0.2.9 ::192.0.2.9 1:2:3:4:5:6:192.0.2.9 " +\n'
        '"host:192.0.2.9 https://[::ffff:192.0.2.9]:443,api.net http://[::192.0.2.9]:bad/";'
    )
    mentions = extract(text, "js")
    assert any(m.host == "api.net" for m in mentions)
    ips = [m for m in mentions if m.address_type == "ip"]
    assert [(text[m.start : m.end], m.reason) for m in ips] == [
        ("::192.0.2.9", "ip_literal"),
        ("1:2:3:4:5:6:192.0.2.9", "ip_literal"),
        ("192.0.2.9", "ip_literal"),
        ("::ffff:192.0.2.9", "url_authority"),
        ("::192.0.2.9", "invalid_url_authority"),
    ]
    assert ips[0].host == "::c000:209" and ips[-1].category == "ambiguous"


def test_scoped_mixed_ipv6_preserves_the_whole_source_span():
    text = '<a href="http://[fe80::192.0.2.9%25eth0.10]/">fe80&#58;&#58;192.0.2.9%eth1</a>'
    assert [(text[m.start : m.end], m.host) for m in extract(text, "html")] == [
        ("fe80::192.0.2.9%25eth0.10", "fe80::c000:209%eth0.10"),
        ("fe80&#58;&#58;192.0.2.9%eth1", "fe80::c000:209%eth1"),
    ]
