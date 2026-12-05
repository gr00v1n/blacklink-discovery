import json
import sqlite3
from collections import Counter
from contextlib import closing
from html import escape

import httpx
import pytest

from blacklink_discovery.cli import main
from blacklink_discovery.store import Store

SITE = "https://site.example/"
STUDY = SITE + "Study.xhtml"
APP = SITE + "javax.faces.resource/app.js"


@pytest.fixture
def cli(tmp_path, monkeypatch, capsys):
    def invoke(*args, exit_code=None):
        monkeypatch.setattr("sys.argv", ["blacklink-discovery", "--output", str(tmp_path), *args])
        if exit_code is None:
            main()
        else:
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == exit_code
        return capsys.readouterr()

    return invoke


def scan(cli, tmp_path, *flags, sites=(SITE,)):
    seeds = tmp_path / "sites.txt"
    seeds.write_text("\n".join(sites) + "\n", encoding="utf-8")
    cli("scan", "--sites", str(seeds), "--delay", "0", *flags)


def rows(tmp_path, sql, *params):
    with closing(sqlite3.connect(tmp_path / "discovery.sqlite")) as db:
        return db.execute(sql, params).fetchall()


def seed_responses(site, body):
    return {
        site: ("text/html", body),
        site + "robots.txt": ("text/plain", ""),
        site + "sitemap.xml": ("application/xml", "<urlset/>"),
    }


def install_http(mock_static_http, responses):
    requested = []

    def handler(request):
        url = str(request.url)
        assert request.method == "GET"
        requested.append(url)
        assert url in responses, f"Unexpected mock request: {url}"
        mime, text = responses[url]
        return httpx.Response(200, text=text, headers={"content-type": mime})

    mock_static_http(handler)
    return requested


@pytest.fixture
def browser_visits(monkeypatch):
    visited = []

    async def render(store, url, *_args, **_kwargs):
        visited.append(url)
        child = store.new_run("browser")
        store.db.execute(
            "INSERT INTO queue(run_id,site,url,depth,asset,state) VALUES(?,?,?,0,0,'done')",
            (child, url, url),
        )
        store.db.commit()
        return child

    monkeypatch.setattr("blacklink_discovery.browser.collect_browser", render)
    return visited


def markup(tag, url):
    attr = "href" if tag == "a" else "src"
    return f'<{tag} {attr}="{escape(url)}"></{tag}>'


@pytest.mark.parametrize("route_order", [None, "first", "last"])
def test_queue_aliases_keep_every_source_occurrence(tmp_path, cli, mock_static_http, route_order):
    groups = [
        [f"{STUDY};jsessionid=s{n:03}?studyId={study}" for n in range(6)] for study in (17, 263)
    ] + [
        [f"{APP}?v=1&rand={rand}" for rand in (101, 102)],
        [f"{APP}?v=2&rand=101"],
    ]
    children = {url for group in groups for url in group}
    links = [
        (url, url + fragment, "script" if url.startswith(APP) else "a")
        for group in groups
        for url in group
        for fragment in ("", "#section")
        for _ in range(2)
    ]
    html = "\n".join(markup(tag, source_url) for _, source_url, tag in links)
    seeds = seed_responses(SITE, html)
    requested = install_http(
        mock_static_http,
        seeds
        | {
            url: ("text/javascript", "const app = 1;")
            if url.startswith(APP)
            else ("text/html", "<p>Study</p>")
            for url in children
        },
    )
    used = ("--jsessionid-route", STUDY, "--static-rand-route", APP)
    unused = ("--jsessionid-route", SITE + "Other.xhtml", "--static-rand-route", SITE + "other.js")
    flags = {None: (), "first": used + unused, "last": unused + used}[route_order]
    if route_order:
        # One entry, robots, sitemap, and four distinct representatives, not 60 spans.
        flags += ("--site-queue-limit", "7")
    scan(cli, tmp_path, *flags)

    # Compare the original href/src text at the saved spans, not just distinct edge URLs.
    edges = rows(
        tmp_path,
        """SELECT e.child, e.start, e.end, t.path FROM edges e
           JOIN resources r ON r.id=e.parent_resource_id AND r.url=e.parent
           JOIN text_views t ON t.resource_id=r.id
           WHERE e.run_id=1 AND e.parent=? AND e.relation IN ('a.href', 'script.src')""",
        SITE,
    )
    assert len(edges) == len({(start, end) for _, start, end, _ in edges}) == 60
    expected = Counter((raw, escape(source)) for raw, source, _ in links)
    actual = Counter()
    for child, start, end, path in edges:
        source = (tmp_path / path).read_text(encoding="utf-8")[start:end]
        actual[child, source.split('"')[1]] += 1
    assert actual == expected

    fetched = Counter(url for url in requested if url not in seeds)
    assert sum(fetched.values()) == (4 if route_order else 15)
    for group in groups:
        assert sum(fetched[url] for url in group) == (1 if route_order else len(group)), fetched
    report = json.loads(cli("status", "--run", "1").out)
    assert report["workflow_exhausted"]
    assert report["coverage_clear"] == (route_order is None)
    if route_order:
        unfetched = report["queue_aliases_unfetched"]
        assert type(unfetched) is int
        assert unfetched == len(children - fetched.keys())
    else:
        assert "queue_aliases_unfetched" not in report
    assert rows(
        tmp_path,
        "SELECT url FROM queue WHERE run_id=1 AND state='done' AND depth>0 ORDER BY url",
    ) == [(url,) for url in sorted(fetched)]
    assert rows(
        tmp_path,
        "SELECT url FROM resources WHERE run_id=1 AND collector='static_received' ORDER BY url",
    ) == [(url,) for url in sorted(set(fetched) | seeds.keys())]


def test_queue_aliases_apply_only_to_exact_unambiguous_routes(tmp_path, cli, mock_static_http):
    # Distinct meaningful matrix values must survive even if jsessionid is removed.
    pages = [
        f"{STUDY};jsessionid=abc;region={region}?studyId=17" for region in ("west", "east")
    ] + [
        f"{route};{key}={token}?studyId=17"
        for route, key in ((SITE + "Other.xhtml", "jsessionid"), (STUDY, "phpsessid"))
        for token in ("abc", "def")
    ]
    scripts = [
        f"{prefix}{suffix.format(n=n)}"
        for prefix, suffix in (
            (APP, "?v=1&rand={n}&rand=999"),
            (APP, "?v=1&%72and={n}"),
            (APP, "?v=1&rand={n}&sig=signature"),
            (APP, "?v=1&rand={n}&unknown=feature"),
            (SITE + "other.js", "?v=1&rand={n}"),
            (APP.replace("https:", "http:"), "?v=1&rand={n}"),
            (APP.replace("site.example", "cdn.example"), "?v=1&rand={n}"),
        )
        for n in (101, 102)
    ] + [APP + "?v=2&v=1&rand=101", APP + "?v=1&v=2&rand=101"]
    outside = APP.replace("site.example", "outside.example") + "?v=1&rand=101"
    seeds = seed_responses(
        SITE,
        "\n".join(
            [
                *(markup("a", url) for url in pages),
                *(markup("script", url) for url in [*scripts, outside]),
            ]
        ),
    )
    responses = (
        seeds
        | dict.fromkeys(pages, ("text/html", "<p>Study</p>"))
        | dict.fromkeys(scripts, ("text/javascript", "const app = 1;"))
    )
    requested = install_http(mock_static_http, responses)
    scan(
        cli,
        tmp_path,
        "--jsessionid-route",
        STUDY,
        "--static-rand-route",
        APP,
        "--asset-host",
        "cdn.example",
    )

    assert Counter(requested) == Counter(responses.keys())
    assert rows(
        tmp_path, "SELECT child FROM edges WHERE run_id=1 AND parent=? AND child=?", SITE, outside
    ) == [(outside,)]


JSF = SITE + "catalog/"
JSF_SECOND = SITE + "archive/"
JSF_STUDY = JSF + "StudyPage.xhtml"
JSF_LIST = JSF + "StudyListingPage.xhtml"
JSF_JS = JSF + "javax.faces.resource/yui-min.js"
JSF_CSS = JSF_SECOND + "javax.faces.resource/theme.css"


def jsf_session(route, query, token):
    return f"{route};jsessionid={token}?{query}"


@pytest.mark.parametrize("use_prefix", [False, True], ids=["legacy-v1", "jsf-prefix"])
def test_jsf_prefix_schedules_by_business_values_but_gets_observed_urls(
    tmp_path, cli, mock_static_http, use_prefix
):
    pairs = (
        [
            [jsf_session(route, query.format(token=token), token) for token in ("a111", "b222")]
            for route, query in (
                (JSF_STUDY, "studyId=1044&versionNumber=1"),
                (JSF_STUDY, "studyId=1045&versionNumber=1"),
                (JSF_STUDY, "studyId=1044&versionNumber=2"),
                (JSF_LIST, "mode=1&collectionId=10"),
                (JSF_LIST, "mode=1&collectionId=11"),
                (JSF_LIST, "mode=2&collectionId=10"),
                (JSF_STUDY, "globalId=hdl:10.1234/A&studyListingIndex=0_{token}"),
                (JSF_STUDY, "globalId=hdl:10.1234/B&studyListingIndex=0_{token}"),
                (JSF_STUDY, "globalId=hdl:10.1234/A&studyListingIndex=9_{token}"),
            )
        ]
        + [
            [jsf_session(route, f"{query}&rand={n}", f"a{n}") for n in (101, 102)]
            for route, query in (
                (JSF_JS, "ln=yui/3_1_1&v=1"),
                (JSF_JS, "ln=yui/3_1_1&v=2"),
                (JSF_JS, "ln=yui/3_1_2&v=1"),
            )
        ]
        + [[f"{JSF_CSS}?ln=yui/3_1_1&v=1&rand={n}" for n in (101, 102)]]
    )
    # These must not collide even if identical after sorting the query or removing matrix parts.
    singles = [
        jsf_session(JSF_STUDY, "versionNumber=1&studyId=1044", "a111"),
        JSF_STUDY + ";jsessionid=a111;region=east?studyId=1044&versionNumber=1",
        JSF_STUDY + ";jsessionid=a111;region=west?studyId=1044&versionNumber=1",
    ]
    children = {url for group in pairs for url in group} | set(singles)

    def tag(url):
        if url.startswith(JSF_JS):
            return markup("script", url)
        if url.startswith(JSF_CSS):
            return f'<link rel="stylesheet" href="{escape(url)}">'
        return markup("a", url)

    seeds = seed_responses(SITE, "\n".join(tag(url) for url in sorted(children)))
    requested = install_http(
        mock_static_http, seeds | dict.fromkeys(children, ("text/plain", "synthetic response"))
    )
    if use_prefix:
        flags = ("--jsf-prefix", JSF, "--jsf-prefix", JSF_SECOND)
    else:
        # Exact route v1 is deliberately still too narrow for these business queries and ln.
        flags = ("--jsessionid-route", JSF_STUDY, "--static-rand-route", JSF_JS)
    scan(cli, tmp_path, *flags)

    fetched = Counter(url for url in requested if url not in seeds)
    for pair in pairs:
        assert sum(fetched[url] for url in pair) == (1 if use_prefix else 2), pair
    assert all(fetched[url] == 1 for url in singles)
    assert sum(fetched.values()) == len(pairs) * (1 if use_prefix else 2) + len(singles)
    assert Counter(
        url
        for (url,) in rows(tmp_path, "SELECT child FROM edges WHERE run_id=1 AND parent=?", SITE)
    ) == Counter(children)
    report = json.loads(cli("status", "--run", "1").out)
    assert report["workflow_exhausted"]
    assert report["coverage_clear"] == (not use_prefix)
    assert report["queue_aliases_unfetched"] == len(children - fetched.keys())


def test_jsf_prefix_leaves_ambiguous_urls_and_boundary_neighbors_distinct(
    tmp_path, cli, mock_static_http
):
    tokens = ("a111", "b222")
    pages = [
        jsf_session(route, query, token)
        for route, query in (
            (JSF_STUDY, "globalId=hdl:10.1234/A&studyListingIndex=0_wrong"),
            (JSF_STUDY + ";jsessionid=old", "globalId=hdl:10.1234/A&studyListingIndex=0_old"),
            (JSF_STUDY, "studyId=1044&%76ersionNumber=1"),
            (JSF_STUDY, "studyId=1044&versionNumber=%31"),
            (JSF_STUDY, "studyId=1044&versionNumber=1&versionNumber=2"),
            (JSF_STUDY, "studyId=1044&versionNumber=1&sig=signed"),
            (JSF_STUDY, "studyId=1044&versionNumber=1&unknown=choice"),
            (JSF + "%53tudyPage.xhtml", "studyId=1044&versionNumber=1"),
            (SITE + "catalog-next/StudyPage.xhtml", "studyId=1044&versionNumber=1"),
            (JSF + "StudyPage.html", "studyId=1044&versionNumber=1"),
        )
        for token in tokens
    ]
    cdn = JSF_JS.replace("site.example", "cdn.example")
    scripts = [
        f"{route}?{query.format(rand=n)}"
        for route, query in (
            (JSF_JS, "ln=yui/3_1_1&rand={rand}&rand=900"),
            (JSF_JS, "ln=yui/3_1_1&%72and={rand}"),
            (JSF_JS, "ln=yui%2F3_1_1&rand={rand}"),
            (JSF_JS, "ln=yui/3_1_1&v=1/2&rand={rand}"),
            (JSF_JS, "ln=yui/3_1_1&rand={rand}&sig=signed"),
            (JSF_JS, "ln=yui/3_1_1&rand={rand}&unknown=choice"),
            (JSF + "app.js", "ln=yui/3_1_1&rand={rand}"),
            (JSF + "javax.faces.resource-extra/app.js", "ln=yui/3_1_1&rand={rand}"),
            (cdn, "ln=yui/3_1_1&rand={rand}"),
        )
        for n in (101, 102)
    ]
    outside = JSF_STUDY.replace("site.example", "outside.example")
    seeds = seed_responses(
        SITE,
        "\n".join(
            [
                *(markup("a", url) for url in [*pages, outside]),
                *(markup("script", url) for url in scripts),
            ]
        ),
    )
    responses = seeds | dict.fromkeys(pages + scripts, ("text/plain", "synthetic response"))
    requested = install_http(mock_static_http, responses)
    scan(cli, tmp_path, "--jsf-prefix", JSF, "--asset-host", "cdn.example")
    assert Counter(requested) == Counter(responses.keys())
    assert rows(tmp_path, "SELECT child FROM edges WHERE run_id=1 AND child=?", outside) == [
        (outside,)
    ]
    assert json.loads(cli("status", "--run", "1").out)["queue_aliases_unfetched"] == 0


@pytest.mark.parametrize(
    "nested", [False, True], ids=["resource-directory", "resource-subdirectory"]
)
def test_jsf_resource_prefix_applies_to_assets_only_inside_selected_directory(
    tmp_path, cli, mock_static_http, nested
):
    resource_dir = SITE + "data/faces/javax.faces.resource/"
    prefix = resource_dir + "library/" if nested else resource_dir
    sibling = (
        resource_dir + "library-other/"
        if nested
        else SITE + "data/faces-other/javax.faces.resource/"
    )
    assets = [
        [
            jsf_session(root + "yui-min.js", f"ln=yui/3_1_1&rand={rand}", f"s{rand}")
            for rand in (101, 102)
        ]
        for root in (prefix, sibling)
    ]
    pages = [
        jsf_session(prefix + "StudyPage.xhtml", "studyId=1044&versionNumber=1", token)
        for token in ("a111", "b222")
    ]
    seeds = seed_responses(
        SITE,
        "\n".join(
            [
                *(markup("script", url) for group in assets for url in group),
                *(markup("a", url) for url in pages),
            ]
        ),
    )
    allowed = seeds | dict.fromkeys(assets[0] + assets[1] + pages, ("text/plain", "raw fixture"))
    requested = install_http(mock_static_http, allowed)
    scan(cli, tmp_path, "--jsf-prefix", prefix)

    visited = set(requested) & set(assets[0])
    assert len(visited) == 1
    assert Counter(requested) == Counter(seeds.keys() | visited | set(assets[1] + pages))
    report = json.loads(cli("status", "--run", "1").out)
    assert report["workflow_exhausted"] and not report["coverage_clear"]
    assert report["queue_aliases_unfetched"] == 1


@pytest.mark.parametrize(
    "prefix",
    [
        SITE,
        JSF[:-1],
        JSF + "?x=1",
        JSF + "#section",
        "http://site.example/catalog/",
        "https://cdn.example/catalog/",
    ],
)
def test_jsf_prefix_requires_seed_origin_and_bounded_directory(
    tmp_path, cli, mock_static_http, prefix
):
    requested = install_http(mock_static_http, {})
    seeds = tmp_path / "sites.txt"
    seeds.write_text(SITE + "\n", encoding="utf-8")
    result = cli("scan", "--sites", str(seeds), "--jsf-prefix", prefix, exit_code=2)
    assert "unrecognized arguments:" not in result.err
    assert not requested


def test_jsf_browser_sampling_groups_entities_without_folding_fetches(
    tmp_path, cli, mock_static_http, browser_visits
):
    study = [
        jsf_session(JSF_STUDY, f"studyId={entity}&versionNumber={version}", f"s{entity}")
        for entity, version in ((1044, 1), (1045, 1), (1046, 2), (1047, 1), (1048, 1))
    ]
    listing = [jsf_session(JSF_LIST, f"mode={mode}&collectionId=10", "s1000") for mode in (1, 2)]
    indexed = [
        jsf_session(JSF_STUDY, f"globalId=hdl:10.1234/A&studyListingIndex={index}_s1000", "s1000")
        for index in (0, 9)
    ]
    other_leaf = [JSF + f"Other.xhtml?studyId={entity}&versionNumber=1" for entity in (1044, 1045)]
    pages = study + listing + indexed + other_leaf
    seeds = seed_responses(SITE, "\n".join(markup("a", url) for url in pages))
    responses = (
        seeds
        | dict.fromkeys(pages, ("text/html", "<p>Study</p>"))
        | {
            study[3]: ("text/html", "<script>const newInlineCode = true;</script>"),
            study[4]: ("text/html", markup("a", "https://novel.example/link")),
        }
    )
    requested = install_http(mock_static_http, responses)
    scan(cli, tmp_path, "--jsf-prefix", JSF, "--browser-crawl", "--browser-sample-per-pattern", "1")
    skipped = {study[1], indexed[1]}
    assert Counter(requested) == Counter(responses.keys())
    assert Counter(browser_visits) == Counter([SITE, *(url for url in pages if url not in skipped)])
    statuses = json.loads(cli("status", "--run", "1").out)["browser_fallbacks"]
    assert {item["url"] for item in statuses if item["state"] == "skipped_browser_pattern"} == skipped


def test_jsf_vdc_context_stays_distinct_and_legacy_id_only_samples_browser(
    tmp_path, cli, mock_static_http, browser_visits
):
    contexts = [
        [
            jsf_session(JSF_STUDY, f"studyId=1044&versionNumber=1&vdcId={vdc}", token)
            for token in ("a111", "b222")
        ]
        for vdc in (23, 71)
    ]
    legacy = [f"{JSF_STUDY}?id={entity}" for entity in (17, 19)]
    ambiguous = [
        f"{JSF_STUDY}?{query.format(entity=entity)}"
        for query in ("id={entity}&id=99", "studyId={entity}&versionNumber=1&unknown=x")
        for entity in (17, 19)
    ]
    pages = contexts[0] + contexts[1] + legacy + ambiguous
    seeds = seed_responses(SITE, "\n".join(markup("a", url) for url in pages))
    requested = install_http(
        mock_static_http, seeds | dict.fromkeys(pages, ("text/html", "<p>Study</p>"))
    )
    scan(cli, tmp_path, "--jsf-prefix", JSF, "--browser-crawl", "--browser-sample-per-pattern", "1")

    reps = [set(requested) & set(group) for group in contexts]
    assert all(len(group) == 1 for group in reps)
    assert Counter(requested) == Counter(seeds.keys() | set(legacy + ambiguous) | set.union(*reps))
    legacy_sample = set(browser_visits) & set(legacy)
    assert len(legacy_sample) == 1
    assert Counter(browser_visits) == Counter({SITE, *ambiguous} | legacy_sample | set.union(*reps))


@pytest.mark.parametrize("use_prefix", [True, False], ids=["jsf-prefix", "budget-only"])
def test_katana_alias_bodies_keep_reachable_frontier_and_resume_pins(
    tmp_path, cli, mock_static_http, monkeypatch, use_prefix
):
    query = "studyId=1044&versionNumber=1"
    first, second, orphan = (
        jsf_session(JSF_STUDY, query, token) for token in ("a111", "b222", "c333")
    )
    child_a, child_b, forbidden_a, forbidden_b = (
        SITE + part
        for part in ("reachable-a", "reachable-b", "unconnected-child", "out-of-scope-child")
    )
    outside = "https://outside.example/StudyPage.xhtml"
    seed_body = "\n".join(markup("a", url) for url in (first, second, outside))
    bodies = {
        SITE: seed_body,
        first: markup("a", child_a),
        second: markup("a", child_b),
        orphan: markup("a", forbidden_a),
        outside: markup("a", forbidden_b),
    }
    snapshot = tmp_path / "snapshot.jsonl"
    raw_snapshot = "\n".join(
        json.dumps(
            {
                "request": {"endpoint": url},
                "response": {
                    "body": body,
                    "status_code": 200,
                    "headers": {"content-type": "text/html"},
                },
            }
        )
        for url, body in bodies.items()
    )
    snapshot.write_text(raw_snapshot, encoding="utf-8")
    seeds = tmp_path / "sites.txt"
    seeds.write_text(SITE + "\n", encoding="utf-8")
    base_args = (
        "scan",
        "--sites",
        str(seeds),
        "--delay",
        "0",
        "--round",
        "prefix-round",
        "--resume-latest",
        "--katana-jsonl",
        str(snapshot),
        "--site-queue-limit",
    )
    policy = ("--jsf-prefix", JSF) if use_prefix else ()
    scan_args = (*base_args, "4", *policy)
    allowed = seed_responses(SITE, "<p>Static seed omits snapshot links</p>") | dict.fromkeys(
        [first, second, child_a, child_b], ("text/html", "<p>Static capture</p>")
    )
    requested = install_http(mock_static_http, allowed)

    def unexpected_review(*_args, **_kwargs):
        pytest.fail("A paused Katana round must not start review")

    monkeypatch.setattr("blacklink_discovery.opencode.workflow", unexpected_review)
    cli(*scan_args)
    paused_requests = Counter(requested)
    assert len(requested) == len(paused_requests) == 4
    paused = json.loads(cli("status", "--run", "1").out)
    assert paused["queue_budget_paused"] and not paused["workflow_exhausted"]
    assert not json.loads(cli("round-status", "--round", "prefix-round").out)["collection_complete"]
    cli("finalize", "--round", "prefix-round", exit_code=2)

    saved = rows(
        tmp_path, "SELECT url,evidence_path FROM resources WHERE run_id=1 AND collector='katana'"
    )
    captures = {url: (tmp_path / path).read_text(encoding="utf-8") for url, path in saved}
    assert {url: captures[url] for url in (first, second)} == {
        url: bodies[url] for url in (first, second)
    }
    edge_sql = (
        "SELECT e.parent,e.child,e.start,e.end FROM edges e JOIN resources r ON r.id=e.parent_resource_id "
        "WHERE e.run_id=1 AND r.collector='katana' ORDER BY e.parent,e.child,e.start,e.end"
    )
    edges = rows(tmp_path, edge_sql)
    for parent, child in ((first, child_a), (second, child_b)):
        (span,) = [
            (start, end)
            for source, target, start, end in edges
            if (source, target) == (parent, child)
        ]
        assert captures[parent][slice(*span)] == f'<a href="{child}">'

    pin = paused["config"]
    changed_prefix = (*base_args, "4", "--jsf-prefix", JSF_SECOND)
    cli(*changed_prefix, exit_code=2)
    snapshot.write_text(raw_snapshot + "\n", encoding="utf-8")
    cli(*scan_args, exit_code=2)
    snapshot.write_text(raw_snapshot, encoding="utf-8")
    cli(*scan_args)
    assert Counter(requested) == paused_requests
    assert json.loads(cli("status", "--run", "1").out)["config"] == pin

    raised_limit = 6 if use_prefix else 7
    cli("resume", "--run", "1", "--raise-site-queue-limit", str(raised_limit))
    studies = set(requested) & {first, second}
    assert len(studies) == (1 if use_prefix else 2)
    assert Counter(requested) == Counter(
        {SITE, SITE + "robots.txt", SITE + "sitemap.xml", child_a, child_b} | studies
    )
    assert rows(tmp_path, edge_sql) == edges
    finished = json.loads(cli("round-status", "--round", "prefix-round").out)
    assert finished["run_ids"] == [1] and finished["collection_complete"]

    # A Step 3 restart presents the original pin, not the explicitly raised runtime ceiling.
    completed_requests = requested.copy()
    cli(*scan_args)
    assert requested == completed_requests
    assert json.loads(cli("round-status", "--round", "prefix-round").out)["collection_complete"]
    cli(*base_args, str(raised_limit), *policy, exit_code=2)
    cli(*changed_prefix, exit_code=2)
    assert requested == completed_requests
    assert rows(tmp_path, edge_sql) == edges
    restarted = json.loads(cli("round-status", "--round", "prefix-round").out)
    assert restarted["run_ids"] == [1] and restarted["collection_complete"]
    status = json.loads(cli("status", "--run", "1").out)
    assert status["site_queue_budget"][SITE]["limit"] == raised_limit
    assert status["coverage_clear"] == (not use_prefix)
    assert status["queue_aliases_unfetched"] == int(use_prefix)


def test_site_queue_pause_survives_restart_and_blocks_finalize(
    tmp_path, cli, mock_static_http, monkeypatch, browser_visits
):
    light = "https://light.example/"
    heavy_children = [f"{SITE}chapter/{n:02}" for n in range(16)]
    light_children = [light + "one", light + "two"]
    # A descendant of the last seed link detects resuming only already-admitted rows.
    tail = SITE + "tail"
    responses = (
        seed_responses(SITE, "\n".join(markup("a", url) for url in heavy_children))
        | seed_responses(light, "\n".join(markup("a", url) for url in light_children))
        | dict.fromkeys(heavy_children + light_children + [tail], ("text/html", "<p>Article</p>"))
        | {heavy_children[-1]: ("text/html", markup("a", tail))}
    )
    requested = install_http(mock_static_http, responses)

    def unexpected_review(*_args, **_kwargs):
        pytest.fail("A paused round must not start review")

    monkeypatch.setattr("blacklink_discovery.opencode.workflow", unexpected_review)
    scan(
        cli,
        tmp_path,
        "--site-queue-limit",
        "18",
        "--round",
        "bounded",
        "--browser-crawl",
        sites=(SITE, light),
    )
    before = Counter(requested)
    assert len({url for url in before if url.startswith(SITE)}) == 18
    assert tail not in before
    assert not browser_visits
    saved_links = rows(
        tmp_path, "SELECT child FROM edges WHERE run_id=1 AND parent=? AND relation='a.href'", SITE
    )
    assert Counter(url for (url,) in saved_links) == Counter(heavy_children)
    (unfetched,) = set(heavy_children) - before.keys()
    assert rows(tmp_path, "SELECT state FROM queue WHERE run_id=1 AND url=?", unfetched) == [
        ("pending",)
    ]
    report = json.loads(cli("status", "--run", "1").out)
    assert report["queue_budget_paused"]
    assert SITE in json.dumps(report["site_queue_budget"])
    assert not report["queue_exhausted"] and not report["workflow_exhausted"]
    assert not report["coverage_clear"]
    assert not json.loads(cli("round-status", "--round", "bounded").out)["collection_complete"]
    assert "finish collection" in cli("finalize", "--round", "bounded", exit_code=2).err
    assert not (tmp_path / "rounds/bounded/current.json").exists()

    cli("resume", "--run", "1")
    assert Counter(requested) == before
    assert json.loads(cli("status", "--run", "1").out)["queue_budget_paused"]
    cli("resume", "--run", "1", "--raise-site-queue-limit", "18", exit_code=2)
    assert Counter(requested) == before
    assert not browser_visits

    # Raising by one adds one admission, not a fresh budget of 19.
    cli("resume", "--run", "1", "--raise-site-queue-limit", "19")
    assert Counter(url for url in requested if url.startswith(SITE)) == Counter(
        url for url in responses if url.startswith(SITE) and url != tail
    )
    assert rows(tmp_path, "SELECT state FROM queue WHERE run_id=1 AND url=?", tail) == [
        ("pending",)
    ]
    assert json.loads(cli("status", "--run", "1").out)["queue_budget_paused"]
    assert not browser_visits

    cli("resume", "--run", "1", "--raise-site-queue-limit", "20")
    assert Counter(requested) == Counter(responses.keys())
    report = json.loads(cli("status", "--run", "1").out)
    assert not report["queue_budget_paused"]
    assert report["queue_exhausted"] and report["workflow_exhausted"] and report["coverage_clear"]
    assert json.loads(cli("round-status", "--round", "bounded").out)["collection_complete"]
    pages = [url for url, (mime, _) in responses.items() if mime == "text/html"]
    assert Counter(browser_visits) == Counter(pages)
    edges = rows(tmp_path, "SELECT site,parent,child,relation,start,end FROM edges WHERE run_id=1")
    assert len(edges) == len(set(edges)) == 19
    cli("resume", "--run", "1")
    assert Counter(requested) == Counter(responses.keys())
    assert Counter(browser_visits) == Counter(pages)
    assert set(
        rows(tmp_path, "SELECT site,parent,child,relation,start,end FROM edges WHERE run_id=1")
    ) == set(edges)


@pytest.mark.parametrize("limit", [5, 6], ids=["exact", "below-limit"])
def test_site_queue_limit_counts_first_dispatches_not_retries(
    tmp_path, cli, mock_static_http, limit
):
    second = "https://second.example/"
    retry_url = SITE + "retry"
    responses = {}
    for site in (SITE, second):
        children = [site + "retry", site + "other"]
        responses.update(seed_responses(site, "\n".join(markup("a", url) for url in children)))
        responses.update(dict.fromkeys(children, ("text/html", "<p>Article</p>")))
    requests = Counter()

    def handler(request):
        url = str(request.url)
        requests[url] += 1
        mime, text = responses[url]
        status = 403 if url == retry_url and requests[url] == 1 else 200
        return httpx.Response(status, text=text, headers={"content-type": mime})

    mock_static_http(handler)
    scan(cli, tmp_path, "--site-queue-limit", str(limit), sites=(SITE, second))

    assert requests == Counter(responses.keys()) + Counter([retry_url])
    report = json.loads(cli("status", "--run", "1").out)
    assert not report["queue_budget_paused"]
    assert report["queue_exhausted"] and report["workflow_exhausted"] and report["coverage_clear"]


def test_resume_legacy_configuration_without_queue_policy(tmp_path, cli, mock_static_http):
    urls = [f"{STUDY};jsessionid={token}?studyId=17" for token in ("abc", "def")]
    responses = seed_responses(SITE, "") | dict.fromkeys(urls, ("text/html", "<p>Study</p>"))
    requested = install_http(mock_static_http, responses)
    with closing(Store(str(tmp_path))) as store:
        run = store.new_run("anonymous-static")
        config = {"sites": [SITE], "depth": 2, "delay": 0, "asset_hosts": [], "max_bytes": 65536}
        store.db.execute("INSERT INTO run_configs VALUES(?,?)", (run, json.dumps(config)))
        store.db.executemany(
            "INSERT INTO queue(run_id,site,url,depth,asset) VALUES(?,?,?,1,0)",
            [(run, SITE, url) for url in urls],
        )
        store.db.commit()

    report = json.loads(cli("resume", "--run", str(run)).out)
    assert report["workflow_exhausted"] and report["coverage_clear"]
    assert Counter(requested) == Counter(responses.keys())


@pytest.mark.parametrize(
    "flags",
    [(), ("--site-queue-limit", "12"), ("--jsessionid-route", STUDY), ("--static-rand-route", APP)],
    ids=["unconfigured", "budget-only", "unrelated-session-route", "unrelated-rand-route"],
)
def test_browser_id_template_sampling_unchanged_by_unrelated_policy(
    tmp_path, cli, mock_static_http, browser_visits, flags
):
    baseline = SITE + "article.xhtml?id=17"
    candidate = SITE + "article.xhtml?id=19"
    responses = seed_responses(SITE, markup("a", baseline) + markup("a", candidate)) | {
        baseline: ("text/html", "<p>Article</p>"),
        candidate: ("text/html", "<p>Article</p>"),
    }
    requested = install_http(mock_static_http, responses)
    scan(cli, tmp_path, "--browser-crawl", "--browser-sample-per-pattern", "1", *flags)

    assert Counter(requested) == Counter(responses.keys())
    assert Counter(browser_visits) == Counter([SITE, baseline])
    report = json.loads(cli("status", "--run", "1").out)
    states = {entry["url"]: entry["state"] for entry in report["browser_fallbacks"]}
    assert states[candidate] == "skipped_browser_pattern"


@pytest.mark.parametrize("policy", [None, "rand", "session-and-rand"])
def test_browser_sample_requires_matching_captured_script_bytes(
    tmp_path, cli, mock_static_http, browser_visits, policy
):
    # Configure through scan, but stop after a non-HTML seed so no sample is taken yet.
    responses = seed_responses(SITE, "") | {SITE: ("text/plain", "seed")}
    requested = install_http(mock_static_http, responses)
    flags = ("--static-rand-route", APP) if policy else ()
    if policy == "session-and-rand":
        flags += ("--jsessionid-route", APP)
    scan(
        cli,
        tmp_path,
        "--browser-crawl",
        "--browser-sample-per-pattern",
        "2",
        "--max-urls",
        "1",
        *flags,
    )

    original = "const app = 1;"

    def script_url(rand, version=1):
        session = f";jsessionid=s{rand}" if policy == "session-and-rand" else ""
        return f"{APP}{session}?v={version}&rand={rand}"

    scripts = [
        (script_url(101), original),  # first baseline
        (script_url(101), original),  # second baseline, needed to fill quota
        (script_url(102), original),  # session and/or rand differ, exact bytes match
        (script_url(103), "const app = 2;"),  # same identity, changed bytes
        (script_url(104), None),  # no body for this exact reference
        (script_url(105, version=2), original),  # meaningful version, even with same bytes
        (script_url(106), original),  # a failed response is not proof
        (script_url(101), original),  # exact known script also skips without approval
    ]
    pages = [SITE + f"article{n:02}.html" for n in range(1, len(scripts) + 3)]

    # Install receipts/bytes directly, since the static queue may normally fetch
    # only one representative. These stand for already observed exact versions.
    def add_pages(indices):
        with closing(Store(str(tmp_path))) as store:
            for index in indices:
                page = pages[index]
                script, body = scripts[min(index, len(scripts) - 1)]
                if body is not None:
                    captured(store, script, body, "js", 2, status=503 if index == 6 else 200)
                html = markup("script", script)
                if page == pages[-2]:
                    html += markup("a", "https://new-host.example/novel")
                if page == pages[-1]:
                    html += "<script>const inlineNovelty = true;</script>"
                captured(store, page, html, "html", 1)
            store.db.commit()

    def captured(store, url, text, kind, depth, status=200):
        asset = kind == "js"
        store.db.execute(
            "INSERT OR IGNORE INTO queue(run_id,site,url,depth,asset,state) VALUES(1,?,?,?,?,?)",
            (SITE, url, depth, int(asset), "done" if status == 200 else "failed"),
        )
        args = (1, SITE, url, text.encode(), text, kind, status)
        resource = store.save(*args, collector="static", encoding="utf-8")
        store.db.execute(
            "INSERT OR IGNORE INTO expansions(resource_id,depth) VALUES(?,?)", (resource, depth)
        )
        received = store.save(*args, collector="static_received", encoding="utf-8")
        request = store.db.execute(
            "INSERT INTO static_requests(run_id,site,url,status,resource_id) VALUES(1,?,?,?,?)",
            (SITE, url, status, received),
        ).lastrowid
        if not asset:
            store.db.execute("INSERT INTO browser_receipts VALUES(?,'ordinary-v1')", (request,))

    add_pages(range(2))
    cli("resume", "--run", "1")
    assert Counter(browser_visits) == Counter(pages[:2])
    add_pages(range(2, len(pages)))
    report = json.loads(cli("resume", "--run", "1").out)
    skipped = {pages[-3]}
    if policy:
        skipped.add(pages[2])
    assert Counter(browser_visits) == Counter(page for page in pages if page not in skipped)
    states = {entry["url"]: entry["state"] for entry in report["browser_fallbacks"]}
    assert states == {
        page: "skipped_browser_pattern" if page in skipped else "captured" for page in pages
    }
    assert Counter(requested) == Counter(responses.keys())


def test_jsf_prefix_normalizes_empty_query_xhtml_and_mount_routes(tmp_path, cli, mock_static_http):
    tokens = ("a111", "b222")
    collapsed_groups = [
        [f"{SITE}catalog;jsessionid={token}" for token in tokens],
        [f"{JSF}dv/tushuguanzazhi;jsessionid={token}" for token in tokens],
        [f"{JSF}AdvSearchPage.xhtml;jsessionid={token}" for token in tokens],
        [f"{JSF}Building.xhtml;jsessionid={token}" for token in tokens],
    ]
    distinct = [
        f"{SITE}catalog-other;jsessionid={token}" for token in tokens
    ] + [
        f"{JSF}dv/tushuguanzazhi.bak;jsessionid={token}" for token in tokens
    ] + [
        f"{JSF}dv/tushuguanzazhi;jsessionid=a111;region={region}" for region in ("east", "west")
    ] + [
        f"{JSF}AdvSearchPage.xhtml;jsessionid={token}?tab=unexpected" for token in tokens
    ]
    children = {url for group in collapsed_groups for url in group} | set(distinct)
    seeds = seed_responses(SITE, "\n".join(markup("a", url) for url in sorted(children)))
    requested = install_http(
        mock_static_http, seeds | dict.fromkeys(children, ("text/plain", "synthetic response"))
    )
    scan(cli, tmp_path, "--jsf-prefix", JSF)

    fetched = Counter(url for url in requested if url not in seeds)
    for group in collapsed_groups:
        assert sum(fetched[url] for url in group) == 1, group
    assert all(fetched[url] == 1 for url in distinct)


def test_jsf_prefix_supports_tab_subsetting_login_and_hex_study_listing_index(
    tmp_path, cli, mock_static_http
):
    tokens = ("a111", "b222")
    hex_a = "4691a545fd331add9bf9438c10ce"
    hex_b = "51807be5f28de7b7e28ba228a4ad"
    collapsed_groups = [
        [
            jsf_session(
                JSF_STUDY,
                f"globalId=hdl:20.500/101&tab=files&studyListingIndex=0_{token}",
                token,
            )
            for token in tokens
        ],
        [
            jsf_session(
                JSF + "subsetting/SubsettingPage.xhtml",
                f"dtId=34&studyListingIndex=0_{token}&versionNumber=1",
                token,
            )
            for token in tokens
        ],
        [
            jsf_session(JSF + "login/LoginPage.xhtml", "redirect=true&vdcId=10", token)
            for token in tokens
        ],
        [f"{JSF_LIST}?studyListingIndex=21_{token}" for token in (hex_a, hex_b)],
    ]
    distinct = [
        jsf_session(
            JSF_STUDY,
            "globalId=hdl:20.500/101&tab=metrics&studyListingIndex=0_a111",
            "a111",
        ),
        jsf_session(JSF + "login/LoginPage.xhtml", "redirect=true&vdcId=48", "a111"),
        f"{JSF_LIST}?studyListingIndex=21_shorta",
        f"{JSF_LIST}?studyListingIndex=21_shortb",
    ]
    children = {url for group in collapsed_groups for url in group} | set(distinct)
    seeds = seed_responses(SITE, "\n".join(markup("a", url) for url in sorted(children)))
    requested = install_http(
        mock_static_http, seeds | dict.fromkeys(children, ("text/plain", "synthetic response"))
    )
    scan(cli, tmp_path, "--jsf-prefix", JSF)

    fetched = Counter(url for url in requested if url not in seeds)
    for group in collapsed_groups:
        assert sum(fetched[url] for url in group) == 1, group
    assert all(fetched[url] == 1 for url in distinct)


def test_jsf_browser_sampling_folds_study_listing_index_and_empty_query_routes(
    tmp_path, cli, mock_static_http, browser_visits
):
    indexed = [
        jsf_session(JSF_STUDY, f"globalId=hdl:20.500/{idx}&studyListingIndex={idx}_s{idx}", f"s{idx}")
        for idx in (0, 1, 103)
    ]
    subsetting = [
        jsf_session(JSF + "SubsettingPage.xhtml", f"dtId={dt}&versionNumber=1", f"t{dt}")
        for dt in (11, 22)
    ]
    adv = [f"{JSF}AdvSearchPage.xhtml;jsessionid={tok}" for tok in ("s1", "s2")]
    pages = indexed + subsetting + adv
    seeds = seed_responses(SITE, "\n".join(markup("a", url) for url in pages))
    requested = install_http(
        mock_static_http, seeds | dict.fromkeys(pages, ("text/html", "<p>Study</p>"))
    )
    scan(cli, tmp_path, "--jsf-prefix", JSF, "--browser-crawl", "--browser-sample-per-pattern", "1")

    fetched_adv = set(requested) & set(adv)
    assert len(fetched_adv) == 1
    assert Counter(requested) == Counter(seeds.keys() | set(indexed + subsetting) | fetched_adv)
    assert Counter(browser_visits) == Counter([SITE, indexed[0], subsetting[0], *fetched_adv])
