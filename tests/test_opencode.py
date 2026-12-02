import csv
import hashlib
import json
from pathlib import Path

import httpx
import pytest

from blacklink_discovery.opencode import MODEL, workflow
from blacklink_discovery.results import findings
from blacklink_discovery.store import Store


def source(tmp_path, count=9):
    root = tmp_path / "source"
    store = Store(str(root))
    run = store.new_run("opencode")
    for n in range(count):
        text = f"// Possible main.py reference number {n}"
        for suffix in ["a", "b"]:
            store.save(
                run,
                "https://example.com/",
                f"https://example.com/{n}{suffix}.js",
                text.encode(),
                text,
                "js",
            )
    store.close()
    return root, run


def response(inputs, decision="not_hostname"):
    return {
        "model": MODEL,
        "choices": [
            {
                "finish_reason": "stop",
                "message": {
                    "content": json.dumps(
                        {
                            "items": [
                                {
                                    "id": i["id"],
                                    "decision": decision,
                                    "reason": "test context decision",
                                }
                                for i in inputs
                            ]
                        }
                    )
                },
            }
        ],
        "usage": {"total_tokens": 100},
    }


@pytest.mark.parametrize("convert_at_checkpoint", [False, True])
def test_workflow_budget_resume_apply_and_export(tmp_path, monkeypatch, convert_at_checkpoint):
    root, run = source(tmp_path)
    original = {
        p: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()
    }
    monkeypatch.setenv("ANTHROPIC_OPENCODE_TOKEN", "private-test-secret")
    with pytest.raises(ValueError, match="allow-remote"):
        workflow(root, run)
    calls = []

    def post(client, url, **kwargs):
        data = kwargs["json"]
        assert data["model"] == MODEL and data["reasoning_effort"] == "max"
        assert kwargs["headers"]["x-opencode-session"]
        inputs = json.loads(data["messages"][1]["content"])["items"]
        calls.append(inputs)
        return httpx.Response(
            200, json=response(inputs, "hostname" if len(inputs) == 1 else "not_hostname")
        )

    monkeypatch.setattr(httpx.Client, "post", post)
    first = workflow(root, run, True, 1)
    assert not first["complete"] and first["pending_groups"] == 1 and first["requests_used"] == 1
    assert first["applied"]["selected"] == 16
    if convert_at_checkpoint:
        from blacklink_discovery.native_store import convert

        # Only this fixture changes physical format; keep the plan, budget and decisions in place.
        db = root / "discovery.sqlite"
        converted = root / "converted.sqlite"
        convert(db, converted)
        old = tmp_path / "original.sqlite"
        db.rename(old)
        original[old] = original.pop(db)
        converted.rename(db)
    repeated = workflow(root, run, True, 1)
    assert not repeated["complete"] and len(calls) == 1
    final = workflow(root, run, True, 2)
    assert final["complete"] and final["reviewed_groups"] == 9 and final["requests_used"] == 2
    assert final["uncertain_groups"] == 0 and len(calls) == 2
    assert workflow(root, run, True, 2)["applied"]["applied"] == 0
    assert len(calls) == 2
    store = Store(str(root), read_only=True)
    page = findings(store, run, None, None, None, 100, 0)
    assert page["total"] == 18
    assert sum(i["decision"] == "hostname" for i in page["items"]) == 2
    assert all(i["decision_source"] == "opencode" for i in page["items"])
    from blacklink_discovery.review_plan import plan

    replanned = plan(store, run, str(tmp_path / "replanned"))
    assert replanned.get("uncertain", 0) == 0
    assert replanned["uncertain_groups"] == 0
    store.close()
    with (Path(final["export"]) / "域名汇总.csv").open(encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 1 and rows[0]["host"] == "main.py" and rows[0]["occurrences"] == "2"
    assert all(
        hashlib.sha256(p.read_bytes()).hexdigest() == digest for p, digest in original.items()
    )
    assert all(
        b"private-test-secret" not in p.read_bytes() for p in root.parent.rglob("*") if p.is_file()
    )


def test_nonpublic_review_preserves_truncation_and_raw_evidence(tmp_path, monkeypatch):
    root = tmp_path / "source"
    store = Store(str(root))
    run = store.new_run("unknown-suffix")
    text = 'const description="' + "context " * 400 + "host: api.unknown" + ' tail";'
    store.save(run, "https://example.com/", "https://example.com/a.js", text.encode(), text, "js")
    store.close()
    monkeypatch.setenv("ANTHROPIC_OPENCODE_TOKEN", "test")

    def post(client, url, **kwargs):
        inputs = json.loads(kwargs["json"]["messages"][1]["content"])["items"]
        assert len(inputs) == 1
        item = inputs[0]
        assert item["candidate"] == "api.unknown"
        assert len(item["context_before"]) == 2500
        assert item["context_omitted"] == {"before": text.index("api.unknown") - 2500, "after": 0}
        return httpx.Response(200, json=response(inputs, "hostname"))

    monkeypatch.setattr(httpx.Client, "post", post)
    report = workflow(root, run, True, 1)
    assert report["complete"] and report["unresolved_occurrences"] == 0
    store = Store(str(root), read_only=True)
    try:
        result = findings(store, run, None, "api.unknown", None, 50, 0)
        assert result["items"][0]["decision"] == "hostname"
    finally:
        store.close()


@pytest.mark.parametrize("mode", ["timeout", "http", "duplicate", "truncated", "null", "uncertain"])
def test_invalid_answers_are_bounded_and_transport_errors_do_not_retry(tmp_path, monkeypatch, mode):
    root, run = source(tmp_path, 2)
    monkeypatch.setenv("ANTHROPIC_OPENCODE_TOKEN", "test")
    calls = []

    def post(client, url, **kwargs):
        inputs = json.loads(kwargs["json"]["messages"][1]["content"])["items"]
        calls.append(inputs)
        if mode == "timeout":
            raise httpx.ReadTimeout("not persisted")
        if mode == "http":
            return httpx.Response(429)
        data = response(inputs, "uncertain")
        if mode == "duplicate":
            data = response([inputs[0], inputs[0]])
        if mode == "truncated":
            data["choices"][0]["finish_reason"] = "length"
        if mode == "null":
            data["choices"] = [None]
        return httpx.Response(200, json=data)

    monkeypatch.setattr(httpx.Client, "post", post)
    result = workflow(root, run, True, 1)
    assert result["complete"] == (mode == "uncertain")
    assert result["errors"] == (0 if mode == "uncertain" else 1)
    expected = 3 if mode in {"duplicate", "truncated", "null"} else 1
    assert workflow(root, run, True, 10)["requests_used"] == expected
    assert len(calls) == expected
    assert workflow(root, run, True, 10)["requests_used"] == expected
    assert len(calls) == expected
    store = Store(str(root), read_only=True)
    assert {i["decision"] for i in findings(store, run, None, None, None, 50, 0)["items"]} == {
        "uncertain"
    }
    store.close()


def test_explicit_error_retry_preserves_failed_reply_and_budget(tmp_path, monkeypatch):
    import sqlite3

    root, run = source(tmp_path, 2)
    monkeypatch.setenv("ANTHROPIC_OPENCODE_TOKEN", "test")
    calls = []

    def post(client, url, **kwargs):
        inputs = json.loads(kwargs["json"]["messages"][1]["content"])["items"]
        calls.append(inputs)
        return httpx.Response(200, json=response(inputs[:1] if len(calls) == 1 else inputs))

    monkeypatch.setattr(httpx.Client, "post", post)
    first = workflow(root, run, True, 1)
    assert not first["complete"]
    assert not workflow(root, run, True, 1, retry_errors=True)["complete"]
    assert len(calls) == 1
    final = workflow(root, run, True, 2, retry_errors=True)
    assert final["complete"] and final["requests_used"] == 2 and len(calls) == 2
    with sqlite3.connect(Path(final["directory"]) / "requests.sqlite") as db:
        failed = json.loads(db.execute("SELECT response FROM failed_attempts").fetchone()[0])
        assert len(json.loads(failed["choices"][0]["message"]["content"])["items"]) == 1
    assert workflow(root, run, True, 2, retry_errors=True)["requests_used"] == 2
    assert len(calls) == 2


@pytest.mark.parametrize("recover", [True, False])
@pytest.mark.parametrize("mode", ["json", "wrong_id", "empty", "missing", "extra"])
def test_malformed_batch_recovers_or_isolates_without_stopping_later_groups(
    tmp_path, monkeypatch, recover, mode
):
    import sqlite3

    root, run = source(tmp_path, 9)
    monkeypatch.setenv("ANTHROPIC_OPENCODE_TOKEN", "test")
    sizes = []
    failed_bodies = []

    def post(client, url, **kwargs):
        inputs = json.loads(kwargs["json"]["messages"][1]["content"])["items"]
        sizes.append(len(inputs))
        if len(inputs) == 8 and (not recover or len(sizes) == 1):
            altered = [dict(item) for item in inputs]
            if mode == "wrong_id":
                altered[-1]["id"] = "invented-id"
            elif mode == "missing":
                altered.pop()
            elif mode == "extra":
                altered.append(altered[0])
            data = response(altered)
            if mode == "empty":
                data["choices"][0]["message"]["content"] = None
            bad = (
                httpx.Response(200, text="{broken JSON")
                if mode == "json"
                else httpx.Response(200, json=data)
            )
            failed_bodies.append(bad.text)
            return bad
        return httpx.Response(200, json=response(inputs))

    monkeypatch.setattr(httpx.Client, "post", post)
    result = workflow(root, run, True, 4)
    assert sizes == ([8, 8, 1] if recover else [8, 8, 8, 1])
    assert result["complete"] == recover
    assert result["reviewed_groups"] == (9 if recover else 1)
    assert not result["blocked"]
    with sqlite3.connect(Path(result["directory"]) / "requests.sqlite") as db:
        failures = db.execute(
            "SELECT response,error FROM failed_attempts ORDER BY rowid"
        ).fetchall()
        assert len(failures) == (1 if recover else 2)
        assert [row[0] for row in failures] == failed_bodies[: len(failures)]
        expected_error = {
            "json": "JSONDecodeError",
            "wrong_id": "missing=1, unexpected=1",
            "empty": "empty or non-text",
            "missing": "expected 8, got 7",
            "extra": "expected 8, got 9",
        }[mode]
        assert all(expected_error in row[1] for row in failures)
    store = Store(str(root), read_only=True)
    page = findings(store, run, None, None, None, 100, 0)
    assert sum(row["decision"] == "not_hostname" for row in page["items"]) == (18 if recover else 2)
    store.close()


def test_changed_evidence_blocks_cached_review(tmp_path, monkeypatch):
    root, run = source(tmp_path, 1)
    monkeypatch.setenv("ANTHROPIC_OPENCODE_TOKEN", "test")
    monkeypatch.setattr(
        httpx.Client,
        "post",
        lambda client, url, **kw: httpx.Response(
            200, json=response(json.loads(kw["json"]["messages"][1]["content"])["items"])
        ),
    )
    workflow(root, run, True, 1)
    next((root / "evidence").glob("*.utf8")).write_text("corrupted")
    with pytest.raises(ValueError, match="hash mismatch"):
        workflow(root, run, True, 1)


def test_selected_suggestions_require_explicit_application(tmp_path, monkeypatch):
    import sqlite3

    from blacklink_discovery.decisions import apply_review
    from blacklink_discovery.review_plan import plan

    root, run = source(tmp_path, 3)
    store = Store(str(root), read_only=True)
    plan(store, run, str(tmp_path / "plan"))
    store.close()
    with sqlite3.connect(tmp_path / "plan/plan.sqlite") as db:
        selected = db.execute(
            "SELECT semantic_key FROM groups ORDER BY semantic_key LIMIT 1"
        ).fetchone()[0]
    original = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    monkeypatch.setenv("ANTHROPIC_OPENCODE_TOKEN", "test")
    calls = []

    def post(client, url, **kwargs):
        inputs = json.loads(kwargs["json"]["messages"][1]["content"])["items"]
        calls.append(inputs)
        assert [i["id"] for i in inputs] == [selected]
        return httpx.Response(200, json=response(inputs))

    monkeypatch.setattr(httpx.Client, "post", post)
    report = workflow(root, run, True, 1, suggestions_only=True, selected_groups=[selected])
    assert report["applied"] is None and report["export"] is None
    assert report["reviewed_groups"] == 1
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == original
    workflow(root, run, True, 1, suggestions_only=True, selected_groups=[selected])
    assert len(calls) == 1
    store = Store(str(root), read_only=True)
    # A later human decision affects just one position of the cached group.
    first = json.loads(Path(report["review_file"]).read_text())["items"][0]
    manual = tmp_path / "manual.json"
    manual.write_text(json.dumps({"run": run, "items": [{**first, "decision": "hostname"}]}))
    apply_review(store, run, str(manual))
    applied = apply_review(store, run, report["review_file"])
    store.close()
    assert applied["applied"] == applied["skipped_stale"] == 1
    resumed = workflow(root, run, True, 1, selected_groups=[selected])
    assert len(calls) == 1 and resumed["applied"]["applied"] == 0
    store = Store(str(root), read_only=True)
    page = findings(store, run, None, "main.py", None, 100, 0)
    assert page["total"] == 6  # Excluding two positions must not exclude their namesakes.
    assert sum(i["decision"] == "uncertain" for i in page["items"]) == 4
    assert (
        sum(
            i["decision"] == "hostname" and i["decision_source"] == "agent_review"
            for i in page["items"]
        )
        == 1
    )
    store.close()


def test_scan_cli_automatically_reviews_and_exports(tmp_path, monkeypatch, capsys):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from blacklink_discovery.cli import main

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b'<script>const possibleHost = "main.py";</script>')

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        site = tmp_path / "sites.txt"
        site.write_text(f"http://127.0.0.1:{server.server_port}/")
        root = tmp_path / "scan"
        monkeypatch.setenv("ANTHROPIC_OPENCODE_TOKEN", "test")
        monkeypatch.setattr(
            httpx.Client,
            "post",
            lambda client, url, **kw: httpx.Response(
                200,
                json=response(
                    json.loads(kw["json"]["messages"][1]["content"])["items"], "hostname"
                ),
            ),
        )
        monkeypatch.setattr(
            "sys.argv",
            [
                "blacklink-discovery",
                "--output",
                str(root),
                "scan",
                "--sites",
                str(site),
                "--depth",
                "0",
                "--delay",
                "0",
                "--llm-review",
                "--allow-remote",
                "--llm-max-requests",
                "1",
            ],
        )
        main()
        report = json.loads(capsys.readouterr().out.splitlines()[-1])
        assert report["complete"] and report["requests_used"] == 1
        with (Path(report["export"]) / "域名汇总.csv").open(encoding="utf-8-sig") as f:
            assert any(r["host"] == "main.py" for r in csv.DictReader(f))
        assert (root / "current.json").exists()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
