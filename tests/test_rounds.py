import csv
import hashlib
import json

import httpx
import pytest

from blacklink_discovery.cli import main
from blacklink_discovery.decisions import apply_review
from blacklink_discovery.extract import extract
from blacklink_discovery.store import Store


def invoke(monkeypatch, root, *args):
    monkeypatch.setattr("sys.argv", ["blacklink-discovery", "--output", str(root), *args])
    main()


def test_round_all_positions_restart_and_scoped_pointers(tmp_path, monkeypatch):
    root = tmp_path / "out"
    store = Store(str(root))
    k, s, child, history = [
        store.new_run(label) for label in ("katana", "static", "browser", "old")
    ]
    for run, text in (
        (k, 'const url="https://main.py/";'),
        (s, "// possible main.py reference"),
        (child, "// source file main.py"),
        (history, 'const url="https://history.example.com/"; // possible main.py reference'),
    ):
        store.save(
            run,
            "https://site.example/",
            f"https://site.example/{run}.js",
            text.encode(),
            text,
            "js",
        )
    store.db.execute(
        "INSERT INTO browser_fallbacks VALUES(?,?,?,?,?)",
        (s, "https://site.example/", "https://site.example/", child, "done"),
    )
    store.db.commit()
    # A previously unparsed browser response is present only through a review supplement.
    text = "// source file main.py"
    extra = store.save(
        child,
        "https://site.example/",
        "https://site.example/missed.js",
        text.encode(),
        text,
        "js",
        mentions=[],
    )
    m = next(m for m in extract(text, "js") if m.host == "main.py")
    review = tmp_path / "review.json"
    review.write_text(
        json.dumps(
            {
                "run": child,
                "items": [
                    {
                        "resource_id": extra,
                        "host": m.host,
                        "start": m.start,
                        "end": m.end,
                        "source": m.source,
                        "text_sha256": hashlib.sha256(text.encode()).hexdigest(),
                        "decision": "not_hostname",
                    }
                ],
            }
        )
    )
    store.close()
    store = Store(str(root), read_only=True)
    apply_review(store, child, str(review))
    store.close()
    original = {
        p: hashlib.sha256(p.read_bytes()).hexdigest() for p in (root / "evidence").iterdir()
    }
    invoke(monkeypatch, root, "round-add", "--round", "today", "--run", str(k))
    invoke(monkeypatch, root, "round-add", "--round", "today", "--run", str(s))
    invoke(monkeypatch, root, "export", "--round", "today")
    pointer = root / "rounds/today/current.json"
    before = pointer.read_bytes()
    manifest = json.loads(before)
    assert manifest["run_ids"] == [k, s, child]
    with (root / manifest["path"] / "域名全部出现.csv").open(encoding="utf-8-sig") as f:
        rows = [r for r in csv.DictReader(f) if r["host"] == "main.py"]
    assert {int(r["run_id"]) for r in rows} == {k, s, child}
    assert len(rows) == 4
    assert any(int(r["resource_id"]) == extra and r["decision"] == "not_hostname" for r in rows)
    assert {r["decision"] for r in rows} == {"hostname", "uncertain", "not_hostname"}
    assert (root / manifest["path"] / "manifest.json").read_bytes() == before
    invoke(monkeypatch, root, "export", "--run", str(history))
    assert pointer.read_bytes() == before
    assert json.loads((root / f"runs/{history}/current.json").read_text())["run_id"] == history
    last_export = (root / "current.json").read_bytes()
    with monkeypatch.context() as patch:

        def disk_failure(*args, **kwargs):
            raise OSError("disk full")

        patch.setattr("blacklink_discovery.store.Workbook.save", disk_failure)
        with pytest.raises(OSError, match="disk full"):
            invoke(patch, root, "export", "--round", "today")
    assert pointer.read_bytes() == before
    assert (root / "current.json").read_bytes() == last_export
    with pytest.raises(SystemExit):
        invoke(monkeypatch, root, "round-add", "--round", "other", "--run", str(child))
    assert all(
        hashlib.sha256(p.read_bytes()).hexdigest() == digest for p, digest in original.items()
    )


def test_katana_import_can_resume_without_manual_configuration(
    tmp_path, monkeypatch, mock_static_http
):
    root = tmp_path / "out"
    source = tmp_path / "crawl.jsonl"
    source.write_text(
        json.dumps(
            {
                "request": {"endpoint": "https://site.example/"},
                "response": {
                    "status_code": 200,
                    "headers": {"content-type": "text/html"},
                    "body": '<a href="/next">next</a>',
                },
            }
        )
        + "\n"
    )
    mock_static_http(
        lambda request: httpx.Response(
            200, text="https://real.example.com/", headers={"content-type": "text/plain"}
        )
    )
    invoke(
        monkeypatch,
        root,
        "import-katana",
        "--site",
        "https://site.example/",
        "--jsonl",
        str(source),
    )
    invoke(monkeypatch, root, "resume", "--run", "1")
    store = Store(str(root), read_only=True)
    assert not store.db.execute("SELECT 1 FROM queue WHERE state='pending'").fetchone()
    assert store.db.execute("SELECT 1 FROM findings WHERE host='real.example.com'").fetchone()
    count = store.db.execute("SELECT COUNT(*) FROM resources").fetchone()[0]
    store.close()
    invoke(
        monkeypatch,
        root,
        "import-katana",
        "--site",
        "https://site.example/",
        "--jsonl",
        str(source),
        "--resume",
        "1",
    )
    store = Store(str(root), read_only=True)
    assert store.db.execute("SELECT COUNT(*) FROM resources").fetchone()[0] == count
    assert store.db.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
    store.close()
    source.write_text(source.read_text() + "\n")
    with pytest.raises(SystemExit):
        invoke(
            monkeypatch,
            root,
            "import-katana",
            "--site",
            "https://site.example/",
            "--jsonl",
            str(source),
            "--resume",
            "1",
        )


def test_cli_rejects_competing_writer(tmp_path, monkeypatch):
    import fcntl

    root = tmp_path / "out"
    root.mkdir()
    with (root / ".writer.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(SystemExit):
            invoke(monkeypatch, root, "export")
    assert not (root / "discovery.sqlite").exists()


def test_round_verifies_shared_evidence_and_detects_later_tampering(tmp_path):
    from blacklink_discovery.rounds import attach, inspect

    root = tmp_path / "out"
    store = Store(str(root))
    text = "https://real.example.com/"
    for _ in range(3):
        run = store.new_run("static")
        attach(store, "today", run)
        store.save(
            run, "https://site.example/", "https://site.example/a", text.encode(), text, "text"
        )
    first = inspect(store, "today")
    assert first["integrity_ok"]
    path = next((root / "evidence").glob("*.utf8"))
    path.write_text("x" * len(text))
    second = inspect(store, "today")
    assert not second["integrity_ok"]
    assert all(
        any("hash mismatch" in issue["problem"] for issue in check["issues"])
        for check in second["verification"]
    )
    store.close()


def test_resume_latest_is_scoped_to_round(tmp_path, monkeypatch, mock_static_http):
    root = tmp_path / "out"
    sites = tmp_path / "sites.txt"
    sites.write_text("https://site.example/\n")
    mock_static_http(
        lambda request: httpx.Response(200, text="", headers={"content-type": "text/plain"})
    )
    for name in ("old", "today", "old", "today"):
        invoke(
            monkeypatch,
            root,
            "scan",
            "--sites",
            str(sites),
            "--round",
            name,
            "--resume-latest",
            "--delay",
            "0",
        )
    store = Store(str(root), read_only=True)
    assert store.db.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 2
    assert [tuple(row) for row in store.db.execute("SELECT * FROM round_runs ORDER BY run_id")] == [
        ("old", 1),
        ("today", 2),
    ]
    store.close()


def test_round_finalize_refuses_incomplete_import_without_network(tmp_path, monkeypatch):
    root = tmp_path / "out"
    store = Store(str(root))
    run = store.new_run("katana-import")
    store.close()
    invoke(monkeypatch, root, "round-add", "--round", "today", "--run", str(run))

    def forbidden(*args, **kwargs):
        pytest.fail("incomplete collection must not call the provider")

    monkeypatch.setattr(httpx.Client, "post", forbidden)
    with pytest.raises(SystemExit):
        invoke(monkeypatch, root, "finalize", "--round", "today", "--allow-remote")
    assert not (root / "rounds/today/current.json").exists()


def test_round_finalize_resumes_budget_without_publishing_partial_round(tmp_path, monkeypatch):
    from blacklink_discovery.opencode import MODEL

    root = tmp_path / "out"
    store = Store(str(root))
    for label, count in (("first", 9), ("second", 1), ("history", 1)):
        run = store.new_run(label)
        for n in range(count):
            text = f"// Possible main.py reference {label} number {n}"
            store.save(
                run,
                "https://site.example/",
                f"https://site.example/{label}/{n}.js",
                text.encode(),
                text,
                "js",
            )
    store.close()
    for run in (1, 2):
        invoke(monkeypatch, root, "round-add", "--round", "today", "--run", str(run))
    monkeypatch.setenv("ANTHROPIC_OPENCODE_TOKEN", "test-secret")
    sent = []

    def post(client, url, **kwargs):
        items = json.loads(kwargs["json"]["messages"][1]["content"])["items"]
        sent.extend(item["id"] for item in items)
        return httpx.Response(
            200,
            json={
                "model": MODEL,
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "content": json.dumps(
                                {
                                    "items": [
                                        {
                                            "id": item["id"],
                                            "decision": "not_hostname",
                                            "reason": "source filename",
                                        }
                                        for item in items
                                    ]
                                }
                            )
                        },
                    }
                ],
            },
        )

    monkeypatch.setattr(httpx.Client, "post", post)
    with pytest.raises(SystemExit):
        invoke(
            monkeypatch,
            root,
            "finalize",
            "--round",
            "today",
            "--allow-remote",
            "--max-requests",
            "1",
        )
    assert not (root / "rounds/today/current.json").exists()
    invoke(
        monkeypatch, root, "finalize", "--round", "today", "--allow-remote", "--max-requests", "2"
    )
    assert len(sent) == 10
    manifest = json.loads((root / "rounds/today/current.json").read_text())
    assert manifest["run_ids"] == [1, 2]
    assert manifest["round_status"]["review_pending_occurrences"] == 0
    invoke(
        monkeypatch, root, "finalize", "--round", "today", "--allow-remote", "--max-requests", "2"
    )
    assert len(sent) == 10


def test_round_isolates_malformed_run_and_reviews_next_run(tmp_path, monkeypatch, capsys):
    from blacklink_discovery.opencode import MODEL

    root = tmp_path / "out"
    store = Store(str(root))
    for count in (8, 1):
        run = store.new_run("static")
        for n in range(count):
            text = f"// possible main.py reference {run} {n}"
            store.save(
                run,
                "https://site.example/",
                f"https://site.example/{n}.js",
                text.encode(),
                text,
                "js",
            )
    store.close()
    for run in (1, 2):
        invoke(monkeypatch, root, "round-add", "--round", "today", "--run", str(run))
    capsys.readouterr()
    monkeypatch.setenv("ANTHROPIC_OPENCODE_TOKEN", "test")
    sizes = []

    def post(client, url, **kwargs):
        items = json.loads(kwargs["json"]["messages"][1]["content"])["items"]
        sizes.append(len(items))
        if len(items) == 8:
            return httpx.Response(200, text="{broken")
        return httpx.Response(
            200,
            json={
                "model": MODEL,
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "content": json.dumps(
                                {
                                    "items": [
                                        {
                                            "id": items[0]["id"],
                                            "decision": "not_hostname",
                                            "reason": "file",
                                        }
                                    ]
                                }
                            )
                        },
                    }
                ],
            },
        )

    monkeypatch.setattr(httpx.Client, "post", post)
    with pytest.raises(SystemExit):
        invoke(
            monkeypatch,
            root,
            "finalize",
            "--round",
            "today",
            "--allow-remote",
            "--max-requests",
            "4",
        )
    report = json.loads(capsys.readouterr().out)
    assert sizes == [8, 8, 8, 1]
    assert [r["complete"] for r in report["reviews"]] == [False, True]
    assert not report["complete"] and report["export"] is None
    assert not (root / "rounds/today/current.json").exists()
