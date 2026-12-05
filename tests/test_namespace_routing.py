import json
import socket
import sqlite3

import httpx
import pytest

from blacklink_discovery.extract import extract, normalize
from blacklink_discovery.jev import MODEL, review
from blacklink_discovery.review_plan import plan
from blacklink_discovery.store import Store


def test_full_source_routing_preserves_whitespace_and_same_name_evidence(tmp_path):
    from blacklink_discovery.review_plan import roles, route

    store = Store(str(tmp_path))
    try:
        run = store.new_run("full-source")
        cases = [
            ("host: api.internal", "review"),
            ("中文\r\nhost: " + " \r\n" * 100 + "api.internal", "review"),
            ("&#20013; host:&quot;" + "&nbsp;" * 100 + "api.internal&quot;", "review"),
            ("host is " + " " * 100 + "api.internal", "review"),
            ("host: unrelated " + " " * 100 + "api.internal", "index_only"),
            ("https://api.internal/", "decided"),
        ]
        for n, (text, scope) in enumerate(cases):
            rid = store.save(run, "site", str(n), text.encode(), text, "text")
            row = store.db.execute(
                "SELECT * FROM effective_findings WHERE resource_id=? AND host='api.internal'",
                (rid,),
            ).fetchone()
            assert row["review_scope"] == scope
            routed, _ = route(row, roles(text, "text"), text)
            assert (
                routed
                == {"review": "uncertain", "index_only": "index_only", "decided": "address"}[scope]
            )
        assert store.db.execute("SELECT COUNT(*) FROM associated_findings").fetchone()[0] == len(
            cases
        )
    finally:
        store.close()


@pytest.mark.parametrize("kind", ["text", "html", "css", "js"])
def test_public_suffix_is_candidate_not_semantic_confirmation(kind):
    text = "[1]Smith.Science[J].2024. The property key is config.style, not a hostname."
    if kind == "js":
        text = "// " + text
    elif kind == "css":
        text = "/* " + text + " */"
    elif kind == "html":
        text = "<p>" + text + "</p>"
    matches = [m for m in extract(text, kind) if m.host in {"smith.science", "config.style"}]
    assert {m.host for m in matches} == {"smith.science", "config.style"}
    assert all(m.category == "ambiguous" for m in matches)
    assert all(text[m.start : m.end].lower() == m.host for m in matches)


def test_discovery_queue_is_not_the_evidence_index(tmp_path):
    store = Store(str(tmp_path / "source"))
    run = store.new_run("boundary")
    for n, text in enumerate(
        [
            "严重者需依赖轮椅。该病的根源在于",
            "api.internal",
            "历史域名：api.internal",
            "https://api.internal/",
            "例子。中国",
            "Author.Title[EB/OL].https://example.com/",
            "host element style.text; origin point el.position; cfg.domain",
        ]
    ):
        store.save(
            run, "https://example.com/", f"https://example.com/{n}", text.encode(), text, "text"
        )
    store.close()
    store = Store(str(tmp_path / "source"), read_only=True)
    try:
        report = plan(store, run, str(tmp_path / "plan"))
        assert report["index_only"] == 6
        assert report["uncertain"] == 1
        assert report["address"] == 2
        assert report["insufficient_context"] == 1
        assert report["api_requests"] == 0
        assert store.db.execute("SELECT COUNT(*) FROM effective_findings").fetchone()[0] == 10
        assert (
            store.db.execute(
                "SELECT COUNT(*) FROM associated_findings WHERE host='api.internal'"
            ).fetchone()[0]
            == 3
        )
        assert (
            store.db.execute(
                "SELECT decision FROM effective_findings WHERE review_scope='index_only' LIMIT 1"
            ).fetchone()[0]
            == "uncertain"
        )
    finally:
        store.close()


@pytest.mark.parametrize(
    "text,kind,host",
    [
        ('const apiHost="api.internal";', "js", "api.internal"),
        ('const api_host="api.internal";', "js", "api.internal"),
        ("api.internal is our internal hostname", "text", "api.internal"),
        ("host: intranet", "text", "intranet"),
        ("服务.内网是内部主机", "text", "服务.内网"),
    ],
)
def test_internal_address_evidence_reaches_review_without_model(tmp_path, text, kind, host):
    store = Store(str(tmp_path))
    try:
        run = store.new_run("recall")
        rid = store.save(
            run, "https://example.com/", "https://example.com/a", text.encode(), text, kind
        )
        normalized = normalize(host)[0]
        row = store.db.execute(
            "SELECT * FROM effective_findings WHERE resource_id=? AND host=?", (rid, normalized)
        ).fetchone()
        assert row is not None
        assert (row["decision"], row["review_scope"]) == ("uncertain", "review")
        assert text[row["start"] : row["end"]] == host
    finally:
        store.close()


def test_public_namespace_and_source_roles_are_independent():
    cases = [
        ("console.log", "text", "console.log", "nonpublic_candidate"),
        ("英国政府官网.https", "text", normalize("英国政府官网.https")[0], "nonpublic_candidate"),
        ('import "./main.py";', "js", "main.py", "file_candidate"),
        ('<script src="main.py"></script>', "html", "main.py", "syntax_candidate"),
        ('const file="main.py";', "js", "main.py", "ambiguous_candidate"),
        ('const url="https://main.py/";', "js", "main.py", "dns"),
        ("//# sourceMappingURL=app.js.map", "js", "app.js.map", "file_candidate"),
        ('MapSeries.type = "series.map";', "js", "series.map", "ambiguous_candidate"),
        ("// `series.data` is not specified", "js", "series.data", "ambiguous_candidate"),
        ("/* Different from `zrUtil.map(axis)` */", "js", "zrutil.map", "ambiguous_candidate"),
        (
            "// Array.prototype.slice.call(nodes)",
            "js",
            "array.prototype.slice.call",
            "syntax_candidate",
        ),
        ("// https://old.example.com", "js", "old.example.com", "dns"),
        ("http://intranet/", "text", "intranet", "nonpublic_candidate"),
        ("http://192.0.2.42/", "text", "192.0.2.42", "ip"),
    ]
    for text, kind, host, expected in cases:
        matches = [m for m in extract(text, kind) if m.host == host]
        assert len(matches) == 1 and matches[0].host_type == expected, (text, matches)
        assert text[matches[0].start : matches[0].end].lower() == host or host.startswith("xn--")
    for dot in ".。．｡":
        assert normalize(f"例子{dot}中国{dot}") == normalize("例子.中国")
    assert normalize("example.com..") is None
    assert normalize("example..com") is None


def test_plan_reextracts_zero_finding_resources_and_groups_without_losing_positions(
    tmp_path, monkeypatch
):
    source = tmp_path / "source"
    store = Store(str(source))
    run = store.new_run("fixture")
    text = (
        "// possible main.py reference\nvoid 0;\n" * 10
        + '// console.log\nconst url="https://example.com";'
    )
    store.save(run, "https://example.com", "https://example.com/a.js", text.encode(), text, "js")
    store.db.execute("DELETE FROM findings")
    store.db.commit()
    store.close()

    def forbidden(*args, **kwargs):
        pytest.fail("offline planning must not use network")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    store = Store(str(source), read_only=True)
    directory = tmp_path / "plan"
    report = plan(store, run, str(directory))
    assert report["uncertain"] == 10 and report["uncertain_groups"] == 1
    assert report["index_only"] == 1 and report["address"] == 1
    assert report["api_requests"] == 0
    assert store.db.execute("SELECT count(*) FROM findings").fetchone()[0] == 0
    calls = []

    def post(*args, **kwargs):
        calls.append(kwargs["json"])
        return httpx.Response(
            200,
            json={
                "model": MODEL,
                "answers": {
                    "role": {
                        "type": "choice",
                        "choice": "uncertain",
                        "confidence": 1,
                        "probabilities": {"hostname": 0, "not_hostname": 0, "uncertain": 1},
                    }
                },
            },
        )

    monkeypatch.setattr(httpx.Client, "post", post)
    monkeypatch.setenv("Jev_Key", "test-only")
    with pytest.raises(ValueError, match="offline --plan"):
        review(store, run, str(tmp_path / "denied"), allow_remote=True)
    reviewed = review(
        store,
        run,
        str(tmp_path / "review"),
        allow_remote=True,
        plan_directory=str(directory),
        max_requests=1,
    )
    assert len(calls) == reviewed["api_requests"] == 1
    assert reviewed["reviewed"] == 10 and reviewed["reused"] == 9
    assert "start" not in calls[0]["state"] and "resource_url" not in calls[0]["state"]
    with sqlite3.connect(tmp_path / "review" / "review.sqlite") as db:
        assert db.execute("SELECT count(*) FROM reviews").fetchone()[0] == 10
    with sqlite3.connect(directory / "plan.sqlite") as db:
        db.execute("UPDATE metadata SET value=? WHERE key='state'", (json.dumps("failed"),))
    with pytest.raises(ValueError, match="incomplete, stale"):
        review(
            store, run, str(tmp_path / "denied2"), allow_remote=True, plan_directory=str(directory)
        )
    assert len(calls) == 1
    store.close()


def test_group_transport_budget_survives_positions_resume_and_new_batch(tmp_path, monkeypatch):
    store = Store(str(tmp_path / "source"))
    run = store.new_run("fixture")
    text = "// possible main.py reference\nvoid 0;\n" * 10
    store.save(run, "https://example.com", "https://example.com/a.js", text.encode(), text, "js")
    store.close()
    store = Store(str(tmp_path / "source"), read_only=True)
    directory = tmp_path / "plan"
    plan(store, run, str(directory))
    calls = []

    def post(*args, **kwargs):
        calls.append(1)
        raise httpx.ReadTimeout("mock timeout")

    monkeypatch.setenv("Jev_Key", "test-only")
    monkeypatch.setattr(httpx.Client, "post", post)
    monkeypatch.setattr("blacklink_discovery.jev.time.sleep", lambda _: None)
    first = review(
        store,
        run,
        str(tmp_path / "review"),
        allow_remote=True,
        plan_directory=str(directory),
        max_requests=4,
    )
    assert len(calls) == first["api_requests"] == 4 and first["errors"] == 10
    for target, resume in (("review", True), ("another-batch", False)):
        result = review(
            store,
            run,
            str(tmp_path / target),
            allow_remote=True,
            plan_directory=str(directory),
            max_requests=4,
            resume_existing=resume,
        )
        assert result["api_requests"] == 0 and result["errors"] == 10
    assert len(calls) == 4
    store.close()
