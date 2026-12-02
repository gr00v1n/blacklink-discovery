import json

from blacklink_discovery.browser_policy import inert, pattern, receipt
from blacklink_discovery.browser_shadow import replay
from blacklink_discovery.rounds import attach
from blacklink_discovery.store import Store
from blacklink_discovery.supervise import browser_wave, coverage, status, verify


def test_strict_data_languages_and_headers():
    assert inert(" \r\n3250 ") == "count-v1"
    assert inert('@article{a, url={https://example.org}, title="Book"}') == "bibtex-v1"
    assert inert("<table><tbody><tr><td></td></tr></tbody></table>") == "empty-table-v1"
    for body in (
        "１２",
        "-1",
        "3 2",
        "@article{a,title={x}}tail",
        "@article{a,title={<svg>}}",
        "@article{a,title=}",
        '<table onclick="x"></table>',
        "<table><!--x--></table>",
        "<table>",
    ):
        assert not inert(body)
    h = {"content-type": "text/html", "content-length": "1"}
    assert receipt(h, b"1", "1", "") == "count-v1"
    for extra in (
        {"refresh": "0"},
        {"content-length": "2"},
        {"cf-mitigated": "challenge"},
        {"link": "<x>"},
    ):
        assert not receipt(h | extra, b"1", "1", "")
    sig = lambda path: pattern("s", "https://e.org/" + path)
    assert sig("CN/abstract10.shtml?id=12&type=A") == sig("CN/abstract11.shtml?type=A&id=99")
    assert sig("Y2020/42?fileType=x") != sig("Y2021/43?fileType=x")
    assert sig("matrix.do?type=A") != sig("matrix.do?type=B")
    for key in ("type", "fileType", "articleId"):
        assert sig(f"x?{key}=1&{key}=2") != sig(f"x?{key}=2&{key}=1")


def test_shadow_and_policy_transitions(tmp_path, monkeypatch):
    store = Store(str(tmp_path))
    db = store.db
    site = "https://example.org/"
    config = {
        "sites": [site],
        "browser_crawl": True,
        "asset_hosts": [],
        "browser_skip_inert": True,
        "browser_sample_per_pattern": 1,
        "browser_max_depth": 3,
        "depth": 3,
    }
    run = store.new_run("static")
    db.execute("INSERT INTO run_configs VALUES(?,?)", (run, json.dumps(config)))

    def page(i, text, depth=1):
        url = site + f"abstract{i}.html"
        key = run, site, url
        db.execute("INSERT OR IGNORE INTO queue VALUES(?,?,?,?,0,'done',NULL)", (*key, depth))
        for source in ("static", "static_received"):
            rid = store.save(*key, text.encode(), text, "html", collector=source, encoding="utf8")
        req = db.execute(
            "INSERT INTO static_requests(run_id,site,url,status,resource_id) VALUES(?,?,?,200,?)",
            (*key, rid),
        ).lastrowid
        db.execute("INSERT INTO browser_receipts VALUES(?,?)", (req, inert(text) or "ordinary-v1"))
        db.commit()
        return url

    async def render(store, url, *args, **kwargs):
        child = store.new_run("browser")
        db.execute("INSERT INTO queue VALUES(?,?,?,0,0,'done',NULL)", (child, url, url))
        db.commit()
        return child

    monkeypatch.setattr("blacklink_discovery.browser.collect_browser", render)
    a = page(1, "0")
    b = page(2, "<p>Hello</p>")
    c = page(3, "<p>World</p>")
    d = page(4, '<script src="https://cdn.example.net/a.js"></script>')
    e = page(5, "<script>extra()</script>", 4)
    browser_wave(store, run, config)

    def states():
        return dict(db.execute("SELECT url,state FROM browser_fallbacks WHERE run_id=?", (run,)))

    assert states() == {
        a: "skipped_browser_inert",
        b: "captured",
        c: "skipped_browser_pattern",
        d: "captured",
        e: "skipped_browser_depth",
    }
    report = coverage(store, run)
    assert (
        report["browser_skip_reasons"]
        == status(store, run)["browser_skip_reasons"]
        == {"count-v1": 1, "pattern": 1, "depth": 1}
    )
    assert verify(store, run)["integrity_ok"] and not verify(store, run)["coverage_clear"]
    attach(store, "policy", run)
    assert (
        "skipped_browser_depth" in (store.export(round_name="policy") / "扫描覆盖.csv").read_text()
    )
    assert report["workflow_exhausted"] and not report["coverage_clear"]
    page(1, "<script>changed()</script>")
    browser_wave(store, run, config)
    assert states()[a] == "captured"
    # A started URL owns one slot. Resuming it must not consume the other slot.
    config["browser_sample_per_pattern"] = 5
    f = page(8, "<p>Hello</p>")
    g = page(9, "<p>Hello</p>")
    db.execute(
        "UPDATE browser_fallbacks SET state='partial' WHERE run_id=? AND state='captured'", (run,)
    )
    db.execute(
        "INSERT INTO browser_fallbacks(run_id,site,url,state) VALUES(?,?,?,'started')",
        (run, site, f),
    )
    db.commit()
    # Three partials plus the already-started visit leave one slot for g.
    browser_wave(store, run, config)
    assert states()[f] == "captured" and states()[g] == "captured"
    h = page(10, "<p>Hello</p>")
    browser_wave(store, run, config)
    assert states()[h] == "skipped_browser_pattern"
    db.execute(
        "UPDATE browser_fallbacks SET state='partial' WHERE run_id=? AND state='captured'", (run,)
    )
    i = page(11, "<p>Hello</p>")
    browser_wave(store, run, config)
    assert states()[i] == "captured"
    page(6, "0")
    page(7, "0")
    child = store.new_run("browser")
    url = site + "abstract6.html"
    db.execute(
        "INSERT INTO browser_fallbacks VALUES(?,?,?,?,?)", (run, site, url, child, "captured")
    )
    dom = '<a href="https://dom.example.net/link">link</a><script>go()</script>'
    store.save(child, url, url + "#dom", dom.encode(), dom, "html", collector="browser_dom")
    db.execute(
        "INSERT INTO request_observations(run_id,page,url,state,resource_type) VALUES(?,?,?,'captured','script')",
        (child, url, "https://req.example.net/a.js"),
    )
    db.commit()
    before = (tmp_path / "discovery.sqlite").read_bytes()
    shadow = replay(tmp_path, run)
    assert before == (tmp_path / "discovery.sqlite").read_bytes()
    for result in shadow["dimensions"].values():
        assert result == {"comparable_pages": 1, "missing_pages": 1, "pages_with_dynamic_only": 1}
    # Multiple DOM versions are evidence, even if the other version is empty.
    store.save(child, url, url + "#dom", b"0", "0", "html", collector="browser_dom")
    db.commit()
    assert replay(tmp_path, run)["dimensions"] == shadow["dimensions"]
    db.execute(
        "DELETE FROM resources WHERE collector='browser_dom' AND evidence_path!=(SELECT evidence_path FROM resources WHERE collector='static' AND url=? LIMIT 1)",
        (url,),
    )
    for wrong in (
        None,
        db.execute(
            "SELECT id FROM resources WHERE collector='static' AND url!=? LIMIT 1", (url,)
        ).fetchone()[0],
    ):
        db.execute(
            "UPDATE request_observations SET url=?,resource_type='document',resource_id=? WHERE run_id=?",
            (url, wrong, child),
        )
        db.commit()
        dims = replay(tmp_path, run)["dimensions"]
        assert (
            dims["requests"]["pages_with_dynamic_only"] == 0
            and dims["dom_links"]["pages_with_dynamic_only"] == 0
        )
        assert (
            dims["hosts"]["pages_with_dynamic_only"] is None
            and dims["scripts"]["pages_with_dynamic_only"] is None
        )
    asset = site + "runtime.js"
    for code in ("// retired.example.org", "// current.example.org"):
        store.save(run, site, asset, code.encode(), code, "js", collector="static", encoding="utf8")
    rid = store.save(
        run, site, asset, code.encode(), code, "js", collector="browser_response", encoding="utf8"
    )
    store.edge(run, site, url, asset, "browser_response", parent_resource_id=rid)
    db.execute(
        "UPDATE request_observations SET url=?,resource_type='script',status=200,resource_id=? WHERE run_id=?",
        (asset, rid, child),
    )
    db.commit()
    # A static copy of the script elsewhere in the run is not a reference from this numeric page.
    dims = replay(tmp_path, run)["dimensions"]
    assert (
        dims["hosts"]["pages_with_dynamic_only"] == 1
        and dims["scripts"]["pages_with_dynamic_only"] == 1
    )
    code = "// later.example.org"
    newer = store.save(
        run, site, asset, code.encode(), code, "js", collector="browser_response", encoding="utf8"
    )
    store.edge(run, site, url, asset, "browser_response", parent_resource_id=newer)
    db.commit()
    hosts = replay(tmp_path, run)["examples"]["hosts"][0]["values"]
    assert "later.example.org" in hosts and "current.example.org" in hosts
    exported = store.export(run)
    csv = (exported / "浏览器策略覆盖.csv").read_text(encoding="utf-8-sig")
    assert (
        "skipped_browser_depth" in csv
        and "skipped_browser_pattern" in csv
        and "new_host_or_script" in csv
    )
    db.execute("DROP TABLE browser_receipts")
    db.commit()
    legacy = replay(tmp_path, run)
    assert legacy["counts"]["body_only_unverified"] == 2 and "inert" not in legacy["counts"]
    db.execute("UPDATE browser_fallbacks SET state='partial' WHERE url=?", (url,))
    db.commit()
    partial = replay(tmp_path, run)
    assert all(s["pages_with_dynamic_only"] is None for s in partial["dimensions"].values())
    assert partial["partial_with_dynamic_only"] == {
        "hosts": 1,
        "requests": 1,
        "scripts": 1,
        "dom_links": 0,
    }


def test_default_and_late_foreign_body(tmp_path, monkeypatch):
    store = Store(str(tmp_path))
    site = "https://example.org/"
    config = {"sites": [site], "asset_hosts": [], "depth": 2, "browser_crawl": True}
    visited = []

    async def render(store, url, *args, **kwargs):
        visited.append(url)
        child = store.new_run("browser")
        store.db.execute("INSERT INTO queue VALUES(?,?,?,0,0,'done',NULL)", (child, url, url))
        store.db.commit()
        return child

    monkeypatch.setattr("blacklink_discovery.browser.collect_browser", render)
    for enabled in (False, True):
        run = store.new_run("static")
        cfg = config | ({"browser_skip_inert": True} if enabled else {})
        store.db.execute("INSERT INTO run_configs VALUES(?,?)", (run, json.dumps(cfg)))
        store.db.execute("INSERT INTO queue VALUES(?,?,?,2,0,'done',NULL)", (run, site, site))
        rid = store.save(
            run, site, site, b"0", "0", "html", encoding="utf8", collector="static_received"
        )
        req = store.db.execute(
            "INSERT INTO static_requests(run_id,site,url,status,resource_id) VALUES(?,?,?,200,?)",
            (run, site, site, rid),
        ).lastrowid
        store.db.execute("INSERT INTO browser_receipts VALUES(?,'count-v1')", (req,))
        store.db.commit()
        browser_wave(store, run, cfg)
        if not enabled:
            assert "browser_skip_reasons" not in status(store, run) and visited == [site]
        else:
            assert coverage(store, run)["browser_skip_reasons"] == {"count-v1": 1}
            store.save(
                run,
                site,
                site,
                b"<script>x()</script>",
                "<script>x()</script>",
                "html",
                collector="katana",
            )
            browser_wave(store, run, cfg)
            assert visited == [site, site] and not coverage(store, run)["browser_skip_reasons"]


def test_static_findings_survive_browser_skip(tmp_path, mock_static_http):
    import httpx

    from blacklink_discovery.collect import crawl

    site = "https://example.org/"
    body = b"@article{a, url={https://citation.example.net/p}}"
    mock_static_http(
        lambda req: (
            httpx.Response(200, content=body, headers={"content-type": "text/html"})
            if str(req.url) == site
            else httpx.Response(404)
        )
    )
    store = Store(str(tmp_path))
    run = store.new_run("static")
    config = {"sites": [site], "browser_crawl": True, "browser_skip_inert": True}
    crawl(store, run, [site], 0, 0, set(), 1024)
    browser_wave(store, run, config)
    assert (
        store.db.execute("SELECT state FROM browser_fallbacks WHERE url=?", (site,)).fetchone()[0]
        == "skipped_browser_inert"
    )
    assert (
        store.db.execute(
            "SELECT COUNT(*) FROM findings WHERE host=?", ("citation.example.net",)
        ).fetchone()[0]
        > 0
    )


def test_receipt_transport_encodings_and_framing():
    import httpx

    h_plain = {"content-type": "text/html"}
    # Gzip with compressed wire content-length != len(decompressed body)
    assert (
        receipt(
            h_plain | {"content-encoding": "gzip", "content-length": "23"},
            b"123",
            "123",
            "",
        )
        == "count-v1"
    )
    assert (
        receipt(
            h_plain | {"content-encoding": "gzip", "content-length": "99"},
            b"<p>hello</p>",
            "<p>hello</p>",
            "",
        )
        == "ordinary-v1"
    )
    assert (
        receipt(
            h_plain | {"content-encoding": "x-gzip", "content-length": "20"},
            b"",
            "",
            "",
        )
        == "ordinary-v1"
    )
    # Compressed + chunked without content-length
    for enc in ("br", "deflate", "zstd"):
        assert (
            receipt(
                h_plain | {"content-encoding": enc, "transfer-encoding": "chunked"},
                b"<p>ok</p>",
                "<p>ok</p>",
                "",
            )
            == "ordinary-v1"
        )
    # Chunked alone without content-length
    assert receipt(h_plain | {"transfer-encoding": "chunked"}, b"42", "42", "") == "count-v1"
    # HTTP/2+ framing without content-length or transfer-encoding
    for hv in (3, 30, "HTTP/2", "HTTP/2.0", "HTTP/3"):
        assert receipt(h_plain, b"7", "7", "", http_version=hv) == "count-v1"
        assert (
            receipt(h_plain | {"content-encoding": "gzip"}, b"", "", "", http_version=hv)
            == "ordinary-v1"
        )
    # Explicit identity with matching length
    assert (
        receipt(
            h_plain | {"content-encoding": "identity", "content-length": "1"},
            b"1",
            "1",
            "",
        )
        == "count-v1"
    )

    # Rejections
    assert not receipt(h_plain | {"content-length": "2"}, b"1", "1", "")
    assert not receipt(
        h_plain | {"content-encoding": "identity", "content-length": "2"}, b"1", "1", ""
    )
    for hv in (None, 2, "HTTP/1.1", True):
        assert not receipt(h_plain, b"1", "1", "", http_version=hv)
    assert not receipt(h_plain | {"content-encoding": "gzip"}, b"", "", "")
    assert not receipt(
        h_plain | {"transfer-encoding": "chunked", "content-length": "1"}, b"1", "1", ""
    )
    for bad_ce in ("gzip, br", "lz4"):
        assert not receipt(
            h_plain | {"content-encoding": bad_ce, "content-length": "1"}, b"1", "1", ""
        )
    for bad_te in ("gzip", "gzip, chunked", "identity"):
        assert not receipt(h_plain | {"transfer-encoding": bad_te}, b"1", "1", "")
    assert not receipt(h_plain | {"content-encoding": "gzip", "content-length": "0"}, b"1", "1", "")
    assert not receipt(
        httpx.Headers(
            [
                ("content-length", "1"),
                ("content-length", "1"),
                ("content-type", "text/html"),
            ]
        ),
        b"1",
        "1",
        "",
    )
    assert not receipt(
        httpx.Headers(
            [
                ("transfer-encoding", "chunked"),
                ("transfer-encoding", "chunked"),
                ("content-type", "text/html"),
            ]
        ),
        b"1",
        "1",
        "",
    )
    assert not receipt(
        httpx.Headers(
            [
                ("content-encoding", "gzip"),
                ("content-encoding", "gzip"),
                ("content-length", "10"),
                ("content-type", "text/html"),
            ]
        ),
        b"1",
        "1",
        "",
    )
    for forbidden in (
        {"refresh": "0"},
        {"link": "<x>"},
        {"location": "/next"},
        {"content-range": "bytes 0-0/1"},
        {"cf-mitigated": "challenge"},
        {"www-authenticate": "Bearer"},
        {"x-amzn-waf-action": "challenge"},
        {"x-datadome": "protected"},
    ):
        assert not receipt(
            h_plain | {"content-encoding": "gzip", "content-length": "23"} | forbidden,
            b"1",
            "1",
            "",
        )
        assert not receipt(
            h_plain | {"transfer-encoding": "chunked"} | forbidden,
            b"1",
            "1",
            "",
        )


def test_pattern_typeid_folding():
    sig = lambda path: pattern("s", "https://e.org/" + path)
    assert sig("CN/comment/showCommentList.do?type=article&typeId=1000") == sig(
        "CN/comment/showCommentList.do?type=article&typeId=1001"
    )
    assert sig("CN/comment/showCommentList.do?type=article&typeId=1000") != sig(
        "CN/comment/showCommentList.do?type=journal&typeId=1000"
    )
    assert sig("CN/comment/showCommentList.do?type=article&typeId=abc") != sig(
        "CN/comment/showCommentList.do?type=article&typeId=1000"
    )
    assert sig("x?typeId=1&typeId=2") != sig("x?typeId=2&typeId=1")


def test_gzip_and_chunked_enable_inert_and_pattern_policy(tmp_path, mock_static_http, monkeypatch):
    import gzip

    import httpx

    from blacklink_discovery.collect import crawl

    class ChunkedStream(httpx.SyncByteStream):
        def __init__(self, chunks):
            self._chunks = chunks

        def __iter__(self):
            yield from self._chunks

    site = "https://example.org/"
    seed_html = (
        b'<a href="/count">count</a>'
        b'<a href="/CN/comment/showCommentList.do?type=article&amp;typeId=1001">c1</a>'
        b'<a href="/CN/comment/showCommentList.do?type=article&amp;typeId=1002">c2</a>'
        b'<a href="/CN/comment/showCommentList.do?type=article&amp;typeId=1003">c3</a>'
    )
    count_url = site + "count"
    c1_url = site + "CN/comment/showCommentList.do?type=article&typeId=1001"
    c2_url = site + "CN/comment/showCommentList.do?type=article&typeId=1002"
    c3_url = site + "CN/comment/showCommentList.do?type=article&typeId=1003"

    def handler(req):
        u = str(req.url)
        if u == site:
            return httpx.Response(
                200,
                content=gzip.compress(seed_html),
                headers={"content-type": "text/html", "content-encoding": "gzip"},
            )
        if u == count_url:
            return httpx.Response(
                200,
                content=gzip.compress(b"42"),
                headers={"content-type": "text/html", "content-encoding": "gzip"},
            )
        if u == c1_url:
            return httpx.Response(
                200,
                content=gzip.compress(b"<p>Comment 1</p>"),
                headers={"content-type": "text/html", "content-encoding": "gzip"},
            )
        if u == c2_url:
            return httpx.Response(
                200,
                stream=ChunkedStream([b"<p>Comment ", b"2</p>"]),
                headers={"content-type": "text/html", "transfer-encoding": "chunked"},
            )
        if u == c3_url:
            return httpx.Response(
                200,
                content=gzip.compress(b'<script src="https://cdn.example.net/widget.js"></script>'),
                headers={"content-type": "text/html", "content-encoding": "gzip"},
            )
        return httpx.Response(404)

    mock_static_http(handler)
    store = Store(str(tmp_path))
    run = store.new_run("static")
    config = {
        "sites": [site],
        "asset_hosts": [],
        "depth": 2,
        "browser_crawl": True,
        "browser_skip_inert": True,
        "browser_sample_per_pattern": 1,
    }
    store.db.execute("INSERT INTO run_configs VALUES(?,?)", (run, json.dumps(config)))
    store.db.commit()

    async def render(store, url, *args, **kwargs):
        child = store.new_run("browser")
        store.db.execute("INSERT INTO queue VALUES(?,?,?,0,0,'done',NULL)", (child, url, url))
        store.db.commit()
        return child

    monkeypatch.setattr("blacklink_discovery.browser.collect_browser", render)
    crawl(store, run, [site], 2, 0, set(), 65536)
    browser_wave(store, run, config)

    states = dict(
        store.db.execute("SELECT url, state FROM browser_fallbacks WHERE run_id=?", (run,))
    )
    reasons = dict(
        store.db.execute("SELECT url, reason FROM browser_policy_pages WHERE run_id=?", (run,))
    )
    assert states[count_url] == "skipped_browser_inert"
    assert reasons[count_url] == "count-v1"
    assert states[c1_url] == "captured"
    assert states[c2_url] == "skipped_browser_pattern"
    assert reasons[c2_url] == "pattern"
    assert states[c3_url] == "captured"
    assert reasons[c3_url] == "new_host_or_script"
    assert "missing_evidence" not in reasons.values()
