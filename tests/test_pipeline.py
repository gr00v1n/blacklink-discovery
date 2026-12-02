import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from openpyxl import load_workbook

from blacklink_discovery.collect import crawl
from blacklink_discovery.extract import extract
from blacklink_discovery.store import Store


def test_spa_fallback_stops_expansion_but_keeps_relative_assets_and_evidence(tmp_path):
    requests = []
    fallback = (
        '<!-- ops@mail.internal --><script src="./js/app.js"></script>'
        '<link rel="stylesheet" href="./static/app.css">'
    )
    pages = {
        "/": ("text/html", '<a href="/one/">one</a><a href="/two/">two</a>'),
        "/robots.txt": ("text/plain", ""),
        "/sitemap.xml": ("application/xml", "<urlset/>"),
        "/one/": ("text/html", fallback),
        "/two/": ("text/html", fallback),
        "/one/js/app.js": ("application/javascript", 'import "./deep.js";'),
        "/one/js/deep.js": ("application/javascript", 'import "./deeper.js";'),
        "/one/js/deeper.js": ("application/javascript", "// https://real.example.net/"),
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            mime, text = pages.get(self.path, ("text/html", fallback))
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.end_headers()
            self.wfile.write(text.encode())

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    store = Store(str(tmp_path))
    site = f"http://127.0.0.1:{server.server_port}/"
    try:
        run = store.new_run("spa-fallback")
        # A cap makes a broken implementation fail without an unbounded test crawl.
        crawl(store, run, [site], 1, 0, set(), 100000, max_urls=30)
        assert set(requests) == set(pages) | {
            "/one/static/app.css",
            "/two/js/app.js",
            "/two/static/app.css",
        }
        assert len(requests) == 11
        assert (
            store.db.execute("SELECT COUNT(*) FROM queue WHERE state='pending'").fetchone()[0] == 0
        )
        assert (
            store.db.execute("SELECT COUNT(*) FROM queue WHERE state='skipped_depth'").fetchone()[0]
            == 6
        )
        resources = store.db.execute(
            "SELECT r.url,r.kind,r.evidence_path FROM resources r WHERE r.collector='static'"
        ).fetchall()
        html = [
            r
            for r in resources
            if r["url"].removeprefix(site)
            in {"one/static/app.css", "two/js/app.js", "two/static/app.css"}
        ]
        assert len(html) == 3 and all(r["kind"] == "html" for r in html)
        assert all(
            (store.directory / r["evidence_path"]).read_bytes() == fallback.encode() for r in html
        )
        assert (
            store.db.execute(
                "SELECT COUNT(DISTINCT resource_id) FROM findings WHERE host='mail.internal'"
            ).fetchone()[0]
            == 5
        )
        assert (
            store.db.execute(
                "SELECT COUNT(*) FROM findings WHERE host='real.example.net'"
            ).fetchone()[0]
            > 0
        )
        before = list(requests)
        crawl(store, run, [site], 1, 0, set(), 100000, max_urls=30)
        assert requests == before
        # Legacy pending rows are retained, but cannot restart the fallback chain.
        from blacklink_discovery.collect import enqueue

        enqueue(store, run, site, site + "legacy/js/js/app.js", 19, True)
        crawl(store, run, [site], 1, 0, set(), 100000, max_urls=30)
        assert requests == before + ["/legacy/js/js/app.js"]
        assert (
            store.db.execute("SELECT COUNT(*) FROM queue WHERE state='pending'").fetchone()[0] == 0
        )
        assert all(
            (store.directory / r["evidence_path"]).read_bytes() == fallback.encode() for r in html
        )
    finally:
        store.close()
        server.shutdown()
        server.server_close()
        thread.join()


def test_mentions_and_original_locations():
    text = """// 老平台：https://legacy.example.com
// old-api.example.com
const api = "https://api.example.com/v1";
const host = "cdn." + "example.com";
/* https://partner.example.com */
const escaped = "escaped\\u002eexample.com";
"""
    mentions = extract(text, "js")
    assert {
        "legacy.example.com",
        "old-api.example.com",
        "api.example.com",
        "cdn.example.com",
        "partner.example.com",
        "escaped.example.com",
    } <= {m.host for m in mentions}
    legacy = next(m for m in mentions if m.host == "legacy.example.com")
    assert legacy.source == "JS_COMMENT" and legacy.line == 1
    concat = next(m for m in mentions if m.host == "cdn.example.com")
    assert text[concat.start : concat.end] == 'cdn." + "example.com'
    assert concat.line == 4
    assert any(
        m.host_type == "nonpublic_candidate" for m in extract("https://intranet/help", "text")
    )
    assert any(m.host_type == "ip" for m in extract("http://[::1]/", "text"))
    assert any(m.host == "xn--fsqu00a.xn--0zwm56d" for m in extract("例子.测试", "text"))
    inline = extract(
        '<html>\n<script>\n// inline.example.net\nconst h="cdn."+"example.net";\n</script></html>',
        "html",
    )
    assert any(
        m.host == "inline.example.net" and m.source == "JS_COMMENT" and m.line == 3 for m in inline
    )
    assert any(m.host == "cdn.example.net" and m.line == 4 for m in inline)
    assert len(extract("https://one.example.net/path", "text")) == 1
    assert len(extract("one.example.net one.example.net", "text")) == 2
    assert any(
        m.host == "legacy.example.net" for m in extract("Old host: legacy.example.net.", "text")
    )


def test_scan_resume_resources_scope_and_export(tmp_path):
    requests = []
    pages = {
        "/": (
            "text/html",
            '<!-- archive.example.net --><a href="/page">more</a><script src="/app.js"></script><form method="post" action="/submit"></form><a href="http://localhost:1/forbidden">external</a>',
        ),
        "/page": ("text/html", '<script src="/app.js"></script><p>article.example.net</p>'),
        "/app.js": (
            "application/javascript",
            '// legacy.example.net\nconst host="cdn."+"example.net";\n//# sourceMappingURL=/app.js.map',
        ),
        "/app.js.map": ("application/json", json.dumps({"sourcesContent": ["// map.example.net"]})),
        "/robots.txt": ("text/plain", ""),
        "/sitemap.xml": ("application/xml", "<urlset/>"),
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(("GET", self.path))
            mime, body = pages.get(self.path, ("text/plain", "missing"))
            self.send_response(200 if self.path in pages else 404)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.end_headers()
            self.wfile.write(body.encode())

        def do_POST(self):
            requests.append(("POST", self.path))
            self.send_response(500)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    store = Store(str(tmp_path))
    site = f"http://127.0.0.1:{server.server_port}/"
    pages["/page"] = (
        "text/html",
        pages["/page"][1]
        + '<script>const next="'
        + site.replace("/", r"\u002F")
        + 'js-only?q=a%2Fb";</script>',
    )
    pages["/js-only?q=a%2Fb"] = ("text/html", "<p>newly-found.example.net</p>")
    try:
        run = store.new_run("test")
        crawl(store, run, [site], 6, 0, set(), 100000, max_urls=1)
        assert (
            store.db.execute("SELECT COUNT(*) FROM queue WHERE state='pending'").fetchone()[0] > 0
        )
        crawl(store, run, [site], 6, 0, set(), 100000)
        hosts = {row[0] for row in store.db.execute("SELECT host FROM findings")}
        assert {
            "archive.example.net",
            "legacy.example.net",
            "cdn.example.net",
            "map.example.net",
            "article.example.net",
            "newly-found.example.net",
        } <= hosts
        assert (
            store.db.execute(
                "SELECT COUNT(*) FROM edges WHERE child LIKE '%/app.js' AND relation='script.src'"
            ).fetchone()[0]
            == 2
        )
        assert requests.count(("GET", "/app.js")) == 1
        assert requests.count(("GET", "/js-only?q=a%2Fb")) == 1
        assert all(method == "GET" for method, _ in requests)
        assert (
            store.db.execute("SELECT COUNT(*) FROM queue WHERE state='skipped_scope'").fetchone()[0]
            == 1
        )
        target = store.export()
        book = load_workbook(target / "results.xlsx", read_only=True)
        assert book.sheetnames == ["域名汇总", "发现明细", "扫描覆盖", "引用关系", "域名全部出现"]
        assert sum(1 for _ in book["发现明细"].rows) > 5
        book.close()
    finally:
        store.close()
        server.shutdown()
        server.server_close()
        thread.join()


def test_javascript_page_urls_preserve_source_scope_and_depth(tmp_path):
    from blacklink_discovery.collect import process, references

    site = "https://sd.library.sh.cn/"
    literal = r'"https:\u002F\u002Fsd.library.sh.cn\u002Fsd\u002Fhome\u002Findex"'
    text = (
        "<p>中文😀</p><script>const home=" + literal + ";"
        'const join=("https://sd.library.sh.cn/" + "joined");'
        'const foreign="https://other.example.net/page";'
        'const asset="https://cdn.example.net/bundle.js";'
        'const dynamic="https://sd.library.sh.cn/prefix/" + user;'
        "const template=`https://sd.library.sh.cn/${user}`;"
        'const quoted="text with https://sd.library.sh.cn/not-a-url";'
        '// "https://sd.library.sh.cn/comment-only"\n'
        "</script>"
    )
    refs = [r for r in references(text, site, "html") if r[2] == "js_url_literal"]
    assert {r[0] for r in refs} == {
        site + "sd/home/index",
        site + "joined",
        "https://other.example.net/page",
        "https://cdn.example.net/bundle.js",
    }
    home = next(r for r in refs if r[0] == site + "sd/home/index")
    assert text[home[3] : home[4]] == literal
    store = Store(str(tmp_path))
    try:
        run = store.new_run("js-pages")
        process(store, run, site, site, text.encode(), text, "html", 0, 1, {"cdn.example.net"})
        queued = {r["url"]: dict(r) for r in store.db.execute("SELECT * FROM queue")}
        assert queued[site + "sd/home/index"]["state"] == "pending"
        assert queued[site + "sd/home/index"]["depth"] == 1
        assert queued[site + "sd/home/index"]["asset"] == 0
        assert queued["https://other.example.net/page"]["state"] == "skipped_scope"
        assert queued["https://cdn.example.net/bundle.js"]["state"] == "pending"
        # A URL inside a comment remains a finding, but isn't a navigation instruction.
        assert (
            store.db.execute(
                "SELECT COUNT(*) FROM findings WHERE source='JS_COMMENT' AND host='sd.library.sh.cn'"
            ).fetchone()[0]
            == 1
        )
        limited = store.new_run("depth-limited")
        process(store, limited, site, site, text.encode(), text, "html", 0, 0, set())
        assert (
            store.db.execute(
                "SELECT state FROM queue WHERE run_id=? AND url=?",
                (limited, site + "sd/home/index"),
            ).fetchone()[0]
            == "skipped_depth"
        )
    finally:
        store.close()
