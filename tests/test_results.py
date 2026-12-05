import hashlib
import json
import subprocess

import pytest

from blacklink_discovery.store import Store


def test_small_run_status_does_not_scan_another_runs_findings(tmp_path):
    from blacklink_discovery.supervise import status

    store = Store(str(tmp_path))
    try:
        small, large = store.new_run("browser"), store.new_run("parent")
        for run, n in [(small, 2), (large, 1500)]:
            text = "https://news.example.org/\n" * n
            store.save(run, "site", "page", text.encode(), text, "text")
        # A generous SQL instruction budget for the two-row result, independent of wall time.
        # Even one scan of the unrelated occurrences exhausts it on the old query.
        store.db.set_progress_handler(lambda: 1, 20_000)
        report = status(store, small)
        assert (report["findings"], report["domains"]) == (2, 1)
    finally:
        store.close()


def test_citation_hostname_subspan_is_retained_and_exported(tmp_path):
    import csv

    from blacklink_discovery.results import findings

    text = '<input type="hidden" value="[1]GOV.UK.BackingBritishIndustry:Growth[EB/OL].(2025.7.13).https://www.gov.uk/news">'
    store = Store(str(tmp_path))
    try:
        run = store.new_run("citation")
        store.save(
            run, "https://site.example/", "https://site.example/", text.encode(), text, "html"
        )
        rows = findings(store, run, None, None, None, 50, 0)["items"]
        assert any(r["host"] == "gov.uk.backingbritishindustry" for r in rows)
        short = next(r for r in rows if r["host"] == "gov.uk")
        assert text[short["start"] : short["end"]] == "GOV.UK"
        assert short["decision"] == "hostname"
        exported = store.export(run)
        with (exported / "域名全部出现.csv").open(encoding="utf-8-sig") as stream:
            linked = list(csv.DictReader(stream))
        assert any(r["host"] == "gov.uk" and int(r["start"]) == short["start"] for r in linked)
    finally:
        store.close()


@pytest.mark.parametrize(
    "confirmation", ['fetch("https://api.unknown/path")', 'const email="ops@api.unknown";']
)
def test_confirmed_name_associates_all_occurrences_only_in_same_run(tmp_path, confirmation):
    import csv

    from blacklink_discovery.results import findings

    store = Store(str(tmp_path))
    try:
        run = store.new_run("association")
        other = store.new_run("separate")
        for current, site, text in [
            (run, "https://first.example/", confirmation),
            (
                run,
                "https://second.example/",
                'const x="api.unknown";\n// api.unknown();\n// sub.api.unknown();',
            ),
            (other, "https://third.example/", 'const x="api.unknown";'),
        ]:
            store.save(current, site, site + "app.js", text.encode(), text, "js")
        linked = findings(store, run, None, None, None, 50, 0, related_confirmed=True)
        assert linked["total"] == 3
        assert {r["host"] for r in linked["items"]} == {"api.unknown"}
        assert {r["decision"] for r in linked["items"]} == {"hostname", "not_hostname", "uncertain"}
        assert len({r["site"] for r in linked["items"]}) == 2
        assert (
            next(r for r in linked["items"] if r["decision"] == "uncertain")["review_scope"]
            == "index_only"
        )
        assert (
            findings(store, run, None, "api.unknown", None, 50, 0, category="review")["total"] == 0
        )
        assert findings(store, other, None, None, None, 50, 0, related_confirmed=True)["total"] == 0
        exported = store.export(run)
        with (exported / "域名全部出现.csv").open(encoding="utf-8-sig") as stream:
            rows = list(csv.DictReader(stream))
        assert len(rows) == 3
        assert {r["decision"] for r in rows} == {r["decision"] for r in linked["items"]}
    finally:
        store.close()


def test_results_cli_filters_pages_and_evidence(tmp_path):
    store = Store(str(tmp_path))
    run = store.new_run("query-test")
    other = store.new_run("other-run")
    site = "https://business.example/"
    text = '// 中文说明\n// https://legacy.example.net\nconst h="cdn."+"example.net";\n// https://legacy.example.net\n'
    store.save(run, site, site + "app.js", text.encode(), text, "js")
    store.save(
        other, site, site + "other.js", b"// other.example.net", "// other.example.net", "js"
    )
    store.save(
        run,
        "https://second.example/",
        "https://second.example/app.js",
        b"// legacy.example.net",
        "// legacy.example.net",
        "js",
    )
    store.close()

    def cli(*args, code=0, output=tmp_path):
        result = subprocess.run(
            ["blacklink-discovery", "--output", str(output), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == code, result.stderr + result.stdout
        return json.loads(result.stdout) if code == 0 else result.stderr

    before = hashlib.sha256((tmp_path / "discovery.sqlite").read_bytes()).hexdigest()
    summary = cli(
        "domains",
        "--run",
        str(run),
        "--site",
        site,
        "--source",
        "JS_COMMENT",
        "--domain",
        "LEGACY.EXAMPLE.NET.",
    )
    assert summary["total"] == 1
    assert summary["items"][0]["occurrences"] == 2
    assert summary["items"][0]["domain"] == "legacy.example.net"
    first = cli(
        "findings", "--run", str(run), "--site", site, "--source", "JS_COMMENT", "--limit", "1"
    )
    assert first["total"] == 2 and first["next_offset"] == 1
    second = cli(
        "findings",
        "--run",
        str(run),
        "--site",
        site,
        "--source",
        "JS_COMMENT",
        "--limit",
        "1",
        "--offset",
        "1",
    )
    assert second["next_offset"] is None
    token = first["items"][0]["finding_id"]
    assert token != second["items"][0]["finding_id"]
    context = cli("evidence", "--run", str(run), "--finding", token, "--context-lines", "0")
    assert context["text"] == "// https://legacy.example.net"
    assert context["line"] == 2 and context["context_first_line"] == 2
    assert context["integrity_ok"] and not context["truncated"]
    assert cli("findings", "--run", str(run), "--domain", "other.example.net")["total"] == 0
    assert cli("findings", "--run", str(run), "--site", "' OR 1=1 --")["total"] == 0
    assert cli("findings", "--run", str(run), "--offset", "999")["items"] == []
    cli("findings", "--run", str(run), "--limit", "501", code=2)
    cli("findings", "--run", str(run), "--offset", "-1", code=2)
    cli("evidence", "--run", str(other), "--finding", token, code=2)
    cli("domains", "--run", "999", code=2)
    after = hashlib.sha256((tmp_path / "discovery.sqlite").read_bytes()).hexdigest()
    assert before == after  # Query commands must not initialize/mutate or export.
    assert not (tmp_path / "results.xlsx").exists()
    missing = tmp_path / "absent"
    cli("domains", "--run", "1", code=2, output=missing)
    assert not missing.exists()
    decoded = tmp_path / context["decoded_text_path"]
    decoded.write_text("tampered")
    assert "hash mismatch" in cli("evidence", "--run", str(run), "--finding", token, code=2)


def test_evidence_long_lines_stale_ids_and_safe_paths(tmp_path):
    store = Store(str(tmp_path))
    run = store.new_run("evidence-test")
    site = "https://business.example/"
    text = "// " + "x " * 3000 + "legacy.example.net" + " x" * 3000
    store.save(run, site, site + "app.js", text.encode(), text, "js")
    store.close()

    def cli(*args, code=0):
        result = subprocess.run(
            ["blacklink-discovery", "--output", str(tmp_path), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == code, result.stderr + result.stdout
        return json.loads(result.stdout) if code == 0 else result.stderr

    token = cli("findings", "--run", str(run), "--domain", "legacy.example.net")["items"][0][
        "finding_id"
    ]
    context = cli("evidence", "--run", str(run), "--finding", token, "--max-chars", "100")
    assert len(context["text"]) <= 100 and "legacy.example.net" in context["text"]
    assert context["truncated"]
    store = Store(str(tmp_path))
    replacement = "// replacement.example.net"
    store.save(run, site, site + "app.js", replacement.encode(), replacement, "js")
    store.close()
    assert cli("evidence", "--run", str(run), "--finding", token)["host"] == "legacy.example.net"
    token = cli("findings", "--run", str(run))["items"][0]["finding_id"]
    store = Store(str(tmp_path))
    store.db.execute("UPDATE text_views SET path='../outside'")
    store.db.commit()
    store.close()
    token = cli("findings", "--run", str(run))["items"][0]["finding_id"]
    assert "unsafe" in cli("evidence", "--run", str(run), "--finding", token, code=2)


def test_legacy_cr_position_evidence_stays_readable(tmp_path):
    from blacklink_discovery.results import evidence, findings
    from blacklink_discovery.supervise import verify

    store = Store(str(tmp_path))
    text = "// header\r// legacy.example.net"
    try:
        run = store.new_run("legacy")
        resource = store.save(
            run,
            "https://site.example/",
            "https://site.example/app.js",
            text.encode(),
            text,
            "js",
            collector="legacy",
        )
        store.db.execute("UPDATE findings SET line=1,col=14 WHERE resource_id=?", (resource,))
        store.db.commit()
        token = findings(store, run, None, None, None, 50, 0)["items"][0]["finding_id"]
        assert evidence(store, run, token, 5, 4000)["host"] == "legacy.example.net"
        assert verify(store, run)["integrity_ok"]
    finally:
        store.close()


def test_applied_review_is_consistent_preserves_evidence_and_exposes_conflicts(tmp_path):
    import csv

    import pytest
    from openpyxl import load_workbook

    from blacklink_discovery.decisions import apply_review
    from blacklink_discovery.extract import extract
    from blacklink_discovery.results import domains, evidence, findings
    from blacklink_discovery.supervise import status

    root = tmp_path / "source"
    store = Store(str(root))
    run = store.new_run("decisions")
    other = store.new_run("other")
    text = '// possible main.py reference\n// source file main.py\nconst x="https://service.internal/api";'
    resource = store.save(
        run, "https://example.com/", "https://example.com/a.js", text.encode(), text, "js"
    )
    # An older extractor missed this resource entirely. Import must retain it too.
    extra_text = "// possible another.py reference"
    extra = store.save(
        run,
        "https://example.com/",
        "https://example.com/b.js",
        extra_text.encode(),
        extra_text,
        "js",
        mentions=[],
    )
    rows = []
    for rid, value, host in [(resource, text, "main.py"), (extra, extra_text, "another.py")]:
        m = next(m for m in extract(value, "js") if m.host == host)
        rows.append(
            {
                "resource_id": rid,
                "host": host,
                "start": m.start,
                "end": m.end,
                "source": m.source,
                "text_sha256": hashlib.sha256(value.encode()).hexdigest(),
                "decision": "hostname",
            }
        )
    second = text.index("main.py", text.index("main.py") + 1)
    rows.append({**rows[0], "start": second, "end": second + 7, "decision": "not_hostname"})
    store.close()
    original = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    review_file = tmp_path / "review.json"
    review_file.write_text(json.dumps({"run": run, "items": rows}))
    store = Store(str(root), read_only=True)
    with pytest.raises(ValueError, match="another run"):
        apply_review(store, other, str(review_file))
    invalid = tmp_path / "invalid.json"
    invalid.write_text(
        json.dumps({"run": run, "items": [rows[0], {**rows[1], "text_sha256": "bad"}]})
    )
    with pytest.raises(ValueError, match="hash mismatch"):
        apply_review(store, run, str(invalid))
    assert not (root / "decisions.sqlite").exists()
    applied = subprocess.run(
        [
            "blacklink-discovery",
            "--output",
            str(root),
            "apply-review",
            "--run",
            str(run),
            "--review",
            str(review_file),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(applied.stdout)["applied"] == 3
    assert apply_review(store, run, str(review_file))["applied"] == 0
    store.close()
    store = Store(str(root), read_only=True)
    assert {i["domain"] for i in domains(store, run, None, None, None, 50, 0)["items"]} == {
        "main.py",
        "another.py",
        "service.internal",
    }
    details = findings(store, run, None, None, None, 50, 0)
    assert details["total"] == status(store, run)["findings"] == 4
    assert status(store, run)["domains"] == 3
    assert [i["decision"] for i in details["items"] if i["host"] == "main.py"] == [
        "hostname",
        "not_hostname",
    ]
    for item in details["items"]:
        assert evidence(store, run, item["finding_id"], 1, 4000)["integrity_ok"]
    exported = store.export(run)
    with (exported / "域名汇总.csv").open(encoding="utf-8-sig") as f:
        assert {r["host"] for r in csv.DictReader(f)} == {
            "main.py",
            "another.py",
            "service.internal",
        }
    book = load_workbook(exported / "results.xlsx", read_only=True)
    assert {r[2] for r in list(book["域名汇总"].values)[1:]} == {
        "main.py",
        "another.py",
        "service.internal",
    }
    book.close()
    review_file.write_text(
        json.dumps({"run": run, "items": [{**rows[0], "decision": "not_hostname"}]})
    )
    apply_review(store, run, str(review_file))
    store.close()
    store = Store(str(root), read_only=True)
    item = findings(store, run, None, "main.py", None, 50, 0)["items"][0]
    assert (item["decision"], item["decision_source"]) == ("uncertain", "conflict")
    assert status(store, run)["domains"] == 2
    assert findings(store, run, None, None, None, 50, 0, category="ambiguous")["total"] == 1
    store.close()
    assert all(p.read_bytes() == data for p, data in original.items())


def test_domain_summary_excludes_syntax_but_details_keep_it(tmp_path):
    from openpyxl import load_workbook

    from blacklink_discovery.results import domains, findings
    from blacklink_discovery.supervise import status

    store = Store(str(tmp_path))
    try:
        run = store.new_run("semantic-candidates")
        text = 'Symbol.for("react.element");console.log("api.unknown");\n// https://legacy.example.net\nconst h="api.unknown";'
        store.save(
            run, "https://test.example/", "https://test.example/app.js", text.encode(), text, "js"
        )
        summary = domains(store, run, None, None, None, 50, 0)
        assert {r["domain"] for r in summary["items"]} == {"legacy.example.net"}
        assert summary["ambiguous_groups"] == 1
        details = findings(store, run, None, "react.element", None, 50, 0)
        assert details["items"][0]["host_type"] == "syntax_candidate"
        unresolved = findings(store, run, None, None, None, 50, 0, category="nonpublic")
        assert unresolved["total"] == 3
        assert {r["host"] for r in unresolved["items"]} == {"api.unknown", "react.element"}
        assert status(store, run)["domains"] == 1
        book = load_workbook(store.export(run) / "results.xlsx", read_only=True)
        try:
            rows = list(book["域名汇总"].values)
            assert {row[2] for row in rows[1:]} == {"legacy.example.net"}
            assert len(list(book["发现明细"].values)) == 5
        finally:
            book.close()
    finally:
        store.close()
