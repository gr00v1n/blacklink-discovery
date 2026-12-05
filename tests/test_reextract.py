import hashlib
import json
import socket
import sqlite3

import pytest

from blacklink_discovery.extract import extract, normalize
from blacklink_discovery.reextract import publish, reextract
from blacklink_discovery.store import Store


@pytest.mark.parametrize("newline", ["\r", "\f", "\r\n"])
def test_css_token_coordinates_follow_original_newlines(newline):
    text = f"a{{{newline}width:1.2em}} /* retained.example.net */"
    mentions = extract(text, "css")
    assert next(m for m in mentions if m.host == "1.2em").start == text.index("1.2em")
    assert next(m for m in mentions if m.host == "retained.example.net").category == "ambiguous"


@pytest.mark.parametrize(
    "text,kind,host",
    [
        ("// see (legacy.example.net)", "js", "legacy.example.net"),
        ("// legacy.example.net\t(retired)", "js", "legacy.example.net"),
        ("// legacy.example.net / backup.example.net", "js", "legacy.example.net"),
        ("const css='a{content:\"window.internal\"} /* archive.zip */';", "js", "window.internal"),
        ("<p style=\"content:'1.25em';/* window.internal */\">ok</p>", "html", "1.25em"),
        ("document.querySelector('a[href=\"archive.zip\"]');", "js", "archive.zip"),
        ('const endpoint="//intranet/api";', "js", "intranet"),
        ("https://İ.example.net", "text", normalize("İ.example.net")[0]),
        (r'const u="https://\u0130.example.net";', "js", normalize("İ.example.net")[0]),
    ],
)
def test_oracle_recall_counterexamples(text, kind, host):
    mentions = [m for m in extract(text, kind) if m.host == host]
    assert len(mentions) == 1
    assert mentions[0].category == (
        "ambiguous"
        if host in {"window.internal", "1.25em", "legacy.example.net"}
        else "syntax"
        if host == "archive.zip"
        else "address"
    )
    assert 0 <= mentions[0].start < mentions[0].end <= len(text)


def test_url_and_concat_evidence_are_not_suppressed_by_other_candidates():
    text = "https://a.example.net,https://b.example.net https://a.example.net,backup.example.net"
    assert {m.host for m in extract(text, "text")} >= {
        "a.example.net",
        "b.example.net",
        "backup.example.net",
    }
    text = 'const h="https://cdn."+/* cdn.example.net */"example.net";'
    mentions = [m for m in extract(text, "js") if m.host == "cdn.example.net"]
    assert {(m.source, m.reason) for m in mentions} == {
        ("JS_EXPRESSION", "url_authority"),
        ("JS_COMMENT", "comment_text"),
    }
    assert len({(m.start, m.end) for m in mentions}) == 2
    text = 'const h="https://"+"window.internal";'
    mentions = [m for m in extract(text, "js") if m.host == "window.internal"]
    assert len(mentions) == 1 and mentions[0].reason == "url_authority"
    assert text[mentions[0].start : mentions[0].end] == "window.internal"


def test_context_pipeline_preserves_domains_and_all_locations():
    text = """// legacy.example.net (retired)
// `legacy.example.net`
/** @deprecated migrate to legacy.example.net */
// window.internal archive.zip changelog.md
// 例子abc.com
const routes={"api.example.net":"/"};
find("other.example.net");
const u="//user:password@archive.zip/path";
const h="https://cdn."+"example.net https://cdn."+"example.net";
"""
    mentions = extract(text, "js")
    expected = {
        "legacy.example.net": 3,
        "window.internal": 1,
        "archive.zip": 2,
        "changelog.md": 1,
        "api.example.net": 1,
        "other.example.net": 1,
        normalize("例子abc.com")[0]: 1,
        "cdn.example.net": 2,
    }
    for host, count in expected.items():
        found = [m for m in mentions if m.host == host and m.category in {"address", "ambiguous"}]
        assert len(found) == count, (host, found)
        assert len({(m.start, m.end) for m in found}) == count
        assert all(m.address_type == "dns" for m in found)
        if host == "window.internal":
            assert all(m.category == "ambiguous" for m in found)
    for m in mentions:
        assert 0 <= m.start < m.end <= len(text)
    css = '/* archive.zip 1.25em */ a{content:"changelog.md 1.25em";width:1.25em}'
    dimensions = [m for m in extract(css, "css") if m.host == "1.25em"]
    assert [m.category for m in dimensions] == ["ambiguous", "ambiguous", "syntax"]
    assert all(css[m.start : m.end] == "1.25em" for m in dimensions)
    meta = '<meta id="opaque" r="m" content="abc.def"><a href="https://abc.def">x</a>'
    found = [m for m in extract(meta, "html") if m.host == "abc.def"]
    assert [(m.category, m.reason) for m in found] == [
        ("ambiguous", "hostname_text_unknown_suffix"),
        ("address", "url_authority"),
    ]


def test_reextract_is_offline_read_only_and_reports_occurrence_changes(tmp_path, monkeypatch):
    source, destination = tmp_path / "source", tmp_path / "analysis"
    store = Store(str(source))
    run = store.new_run("fixture")
    text = "// legacy.example.net (retired)\n// legacy.example.net\n"
    resource = store.save(
        run, "https://example.net/", "https://example.net/app.js", text.encode(), text, "js"
    )
    store.db.execute("DELETE FROM findings WHERE resource_id=? AND line=2", (resource,))
    store.db.execute("UPDATE findings SET host_type='syntax_candidate'")
    store.db.commit()
    store.close()
    before = {
        p: hashlib.sha256(p.read_bytes()).hexdigest() for p in source.rglob("*") if p.is_file()
    }

    def forbidden(*args, **kwargs):
        raise AssertionError("offline reextract attempted network access")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    store = Store(str(source), read_only=True)
    try:
        report = reextract(store, run, str(destination))
        assert report["added"] == 1 and report["reclassified"] == 1
        assert report["removed"] == 0 and report["resources"] == 1
        with pytest.raises(ValueError, match="already exists"):
            reextract(store, run, str(destination))
        with pytest.raises(ValueError, match="separate"):
            reextract(store, run, str(source / "nested"))
    finally:
        store.close()
    assert before == {
        p: hashlib.sha256(p.read_bytes()).hexdigest() for p in source.rglob("*") if p.is_file()
    }
    with sqlite3.connect(destination / "analysis.sqlite") as db:
        assert (
            json.loads(db.execute("SELECT value FROM metadata WHERE key='state'").fetchone()[0])
            == "complete"
        )
        assert db.execute("SELECT count(*) FROM mentions").fetchone()[0] == 2
        assert db.execute("SELECT count(DISTINCT start) FROM changes").fetchone()[0] == 2


def test_publish_same_type_change_preserves_source_and_review(tmp_path):
    from openpyxl import load_workbook

    from blacklink_discovery.decisions import apply_review
    from blacklink_discovery.review_plan import plan

    root, analysis, target = (tmp_path / s for s in ("source", "analysis", "published"))
    store = Store(root)
    run = store.new_run("history")
    text = 'const a="sample.internal"; const b="sample.internal";'
    rid = store.save(run, "site", "file.js", text.encode(), text, "js")
    store.db.execute("UPDATE finding_classifications SET category='address',reason='old_rule'")
    store.db.commit()
    store.close()
    store = Store(root, read_only=True)
    first = store.db.execute("SELECT * FROM effective_findings ORDER BY start").fetchone()
    item = {k: first[k] for k in ("resource_id", "host", "start", "end", "source")}
    item.update(text_sha256=hashlib.sha256(text.encode()).hexdigest(), decision="hostname")
    manual = tmp_path / "human.json"
    manual.write_text(json.dumps({"run": run, "items": [item]}))
    apply_review(store, run, str(manual))
    store.close()
    store = Store(root, read_only=True)
    old_export = store.export(run)
    original = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    report = reextract(store, run, str(analysis))
    assert report["reclassified"] == 2
    with sqlite3.connect(report["analysis_database"]) as db:
        before, after = db.execute(
            "SELECT before_state,after_state FROM changes ORDER BY start DESC"
        ).fetchone()
        assert json.loads(before)["decision"] == "hostname"
        assert json.loads(after)["review_scope"] == "index_only"
    result = publish(store, run, analysis, target)
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == original
    assert old_export.is_dir()
    store.close()
    output = Store(target, read_only=True)
    assert [
        (r[0], r[1])
        for r in output.db.execute(
            "SELECT decision,review_scope FROM associated_findings WHERE resource_id=? ORDER BY start",
            (rid,),
        )
    ] == [("hostname", "decided"), ("uncertain", "index_only")]
    planned = plan(output, run, str(tmp_path / "plan"))
    assert planned["address"] == planned["index_only"] == 1
    output.close()
    from pathlib import Path

    with (Path(result["export"]) / "results.xlsx").open("rb") as stream:
        book = load_workbook(stream, read_only=True)
        assert list(book["域名汇总"].values)[1][-1] == 1
        book.close()
    store = Store(root, read_only=True)
    item["decision"] = "not_hostname"
    manual.write_text(json.dumps({"run": run, "items": [item]}))
    apply_review(store, run, str(manual))
    with pytest.raises(ValueError, match="stale"):
        publish(store, run, analysis, tmp_path / "late")
    store.close()


@pytest.mark.parametrize(
    "member", ["panel.pixelWidth", "widget.clientExtent", "custom.sampleValue"]
)
def test_diagnostics_use_parsed_member_evidence_not_names(member):
    text = (
        f'const size={member};console.warn("Please check {member}. " + '
        '"It must not be 0." + "Another example: legacy.example.net api.internal " + '
        '"https://api.internal/path https://axios-http.com");'
        f'// {member}\nconst host="{member}";'
    )
    mentions = extract(text, "js")
    found = [m for m in mentions if m.host == member.lower()]
    assert [m.category for m in found] == ["ambiguous", "ambiguous", "ambiguous"]
    assert found[0].reason == "unresolved_diagnostic_text"
    assert len({m.start for m in found}) == 3
    joined = next(m for m in mentions if m.host == "0.another")
    assert joined.category == "ambiguous"
    assert joined.reason == "possible_sentence_join_between_literals"
    assert text[joined.start : joined.end] == '0." + "Another'
    assert next(m for m in mentions if m.host == "axios-http.com").category == "address"
    assert next(m for m in mentions if m.host == "legacy.example.net").category == "ambiguous"
    assert {m.category for m in mentions if m.host == "api.internal"} == {"address", "ambiguous"}


def test_concat_hosts_unknown_suffix_and_ip_are_retained_without_dns():
    text = (
        'const a="cdn."+"example.net";const b="cdn."+"internal";'
        'const c="https://"+"cdn."+"internal";'
        "// legacy.privatezone 192.0.2.42\n"
        'console.warn("Please check widget.clientExtent");'
    )
    mentions = extract(text, "js")
    assert next(m for m in mentions if m.host == "cdn.example.net").category == "ambiguous"
    assert {m.category for m in mentions if m.host == "cdn.internal"} == {"address", "ambiguous"}
    assert next(m for m in mentions if m.host == "legacy.privatezone").category == "ambiguous"
    assert next(m for m in mentions if m.host == "192.0.2.42").category == "address"
    assert next(m for m in mentions if m.host == "widget.clientextent").category == "ambiguous"
    for m in mentions:
        assert 0 <= m.start < m.end <= len(text)


@pytest.mark.parametrize(
    "text,kind,hosts",
    [
        ("https://a.internal,https://b.internal", "text", {"a.internal", "b.internal"}),
        ("https://intranet;https://backup", "text", {"intranet", "backup"}),
        ("https://intranet,[https://backup]", "text", {"intranet", "backup"}),
        ("https://a.internal,[https://b.internal]", "text", {"a.internal", "b.internal"}),
        ("https://intranethttps://backup", "text", {"intranet", "backup"}),
        ("https://a.internal、https://b.internal", "text", {"a.internal", "b.internal"}),
        ("https://user:p,a;ss@api.internal/path", "text", {"api.internal"}),
        ("https://[2001:db8::1]:8443/path", "text", {"2001:db8::1"}),
        ("<a :href=\"x.replace('old','//intranet/path')\">x</a>", "html", {"intranet"}),
        ('<p style="content:&quot;api.com{notice}&quot;">ok</p>', "html", {"api.com"}),
        (r'a{content:"\"api.com{notice}";width:1.3em}', "css", {"api.com"}),
        ('const note="backup.example.net {temporarily offline}";', "js", {"backup.example.net"}),
        ('const hosts=" 0."+"COM 1."+"NET ";', "js", {"0.com", "1.net"}),
    ],
)
def test_language_ownership_preserves_url_and_text_hosts(text, kind, hosts):
    mentions = extract(text, kind)
    category = "address" if "//" in text else "ambiguous"
    assert hosts <= {m.host for m in mentions if m.category == category}
    for host in hosts:
        m = next(m for m in mentions if m.host == host and m.category == category)
        assert 0 <= m.start < m.end <= len(text)
        if kind != "js":
            assert text[m.start : m.end].lower() == host
    if "width:1.3em" in text:
        m = next(m for m in mentions if m.host == "1.3em")
        assert m.category == "syntax" and text[m.start : m.end] == "1.3em"


def test_unrelated_code_cannot_reclassify_a_diagnostic_hostname():
    original = 'console.log("Connecting to api.com");'
    extended = original + "function unrelated(){return api.com;}"
    before = next(m for m in extract(original, "js") if m.host == "api.com")
    after = next(m for m in extract(extended, "js") if m.host == "api.com")
    assert (before.category, before.reason, before.start, before.end) == (
        after.category,
        after.reason,
        after.start,
        after.end,
    )
    assert after.category == "ambiguous"


@pytest.mark.parametrize("embedded", [False, True])
@pytest.mark.parametrize(
    "markup,host,raw_host",
    [
        (
            r'<p style="content:&quot;\61pi.com{notice}&quot;;width:1.3em">ok</p>',
            "api.com",
            r"\61pi.com",
        ),
        (
            r'<p style="background:url(https://api\2e internal/x)">ok</p>',
            "api.internal",
            r"api\2e internal",
        ),
    ],
)
def test_html_owned_css_decoding_keeps_original_host_evidence(embedded, markup, host, raw_host):
    text = "const markup=" + json.dumps(markup) + ";" if embedded else markup
    mentions = extract(text, "js" if embedded else "html")
    found = [m for m in mentions if m.host == host]
    assert len(found) == 1
    assert found[0].category == ("address" if "https://" in markup else "ambiguous")
    expected = json.dumps(raw_host)[1:-1] if embedded else raw_host
    assert text[found[0].start : found[0].end] == expected
    assert not {"api", "61pi.com"} & {m.host for m in mentions}
