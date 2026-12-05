import hashlib
import json

import httpx
import pytest

from blacklink_discovery import jev
from blacklink_discovery.store import Store


@pytest.fixture(autouse=True)
def prepared_review_plan(monkeypatch):
    from blacklink_discovery.review_plan import plan

    original = jev.review

    def with_plan(store, run, destination, *args, **kwargs):
        if kwargs.get("allow_remote") and "plan_directory" not in kwargs:
            directory = store.directory.parent / "offline-plan"
            if not directory.exists():
                plan(store, run, str(directory))
            kwargs["plan_directory"] = str(directory)
        return original(store, run, destination, *args, **kwargs)

    monkeypatch.setattr(jev, "review", with_plan)


@pytest.mark.parametrize("mode", ["ok", "malformed", "rate_limit", "corrupt"])
def test_review_preserves_occurrences_and_source(tmp_path, monkeypatch, mode):
    source, target = tmp_path / "source", tmp_path / "review"
    store = Store(str(source))
    run = store.new_run("fixture")
    text = "// 历史主机 main.py\r\n// possible main.py reference"
    store.save(run, "https://example.com/", "https://example.com/app.js", text.encode(), text, "js")
    store.close()
    if mode == "corrupt":
        from blacklink_discovery.review_plan import plan

        prepared = Store(str(source), read_only=True)
        try:
            plan(prepared, run, str(tmp_path / "offline-plan"))
        finally:
            prepared.close()
        path = next((source / "evidence").rglob("*.utf8"))
        path.write_bytes(b"tampered")
    before = {
        p: hashlib.sha256(p.read_bytes()).hexdigest() for p in source.rglob("*") if p.is_file()
    }
    calls = []

    def post(client, url, **kwargs):
        calls.append(kwargs["json"])
        assert url == jev.ENDPOINT
        assert "expected" not in kwargs["json"]["state"]
        if mode == "rate_limit":
            return httpx.Response(429)
        if mode == "malformed":
            return httpx.Response(200, json={"model": jev.MODEL, "answers": None})
        return httpx.Response(
            200,
            json={
                "model": jev.MODEL,
                "answers": {
                    "role": {
                        "type": "choice",
                        "choice": "not_hostname",
                        "confidence": 1,
                        "probabilities": {"hostname": 0, "not_hostname": 1, "uncertain": 0},
                    }
                },
            },
        )

    monkeypatch.setenv("Jev_Key", "test-private-key")
    monkeypatch.setattr(httpx.Client, "post", post)
    store = Store(str(source), read_only=True)
    with pytest.raises(ValueError, match="allow-remote"):
        jev.review(store, run, str(target))
    assert not target.exists()
    report = jev.review(store, run, str(target), category="all", allow_remote=True)
    store.close()
    assert before == {
        p: hashlib.sha256(p.read_bytes()).hexdigest() for p in source.rglob("*") if p.is_file()
    }
    page = jev.reviews(str(target), limit=1)
    assert page["total"] == (1 if mode == "rate_limit" else 2)
    assert "test-private-key" not in json.dumps(page)
    if mode == "ok":
        assert report["reviewed"] == 2 and report["errors"] == 0
        assert page["items"][0]["choice"] == "not_hostname"
        assert page["next_offset"] == 1
        assert calls[0]["state"]["raw_candidate_span"] == "main.py"
        assert calls[0]["state"] != calls[1]["state"]
        assert "start" not in calls[0]["state"]
    elif mode == "corrupt":
        assert not calls and report["errors"] == 2
    else:
        assert report["errors"] == page["total"]
    from blacklink_discovery.decisions import apply_review
    from blacklink_discovery.results import findings

    store = Store(str(source), read_only=True)
    applied = apply_review(store, run, str(target))
    assert applied["applied"] == (2 if mode == "ok" else 0)
    assert applied["skipped_errors"] == report["errors"]
    store.close()
    store = Store(str(source), read_only=True)
    items = findings(store, run, None, None, None, 50, 0)["items"]
    assert {i["decision"] for i in items} == ({"not_hostname"} if mode == "ok" else {"uncertain"})
    store.close()
    assert all(hashlib.sha256(p.read_bytes()).hexdigest() == digest for p, digest in before.items())


def test_workflow_routes_only_uncertain_and_reuses_completed_batches(tmp_path, monkeypatch):
    from blacklink_discovery.supervise import resume, save_config

    source = tmp_path / "source"
    store = Store(str(source))
    run = store.new_run("fixture")
    text = "// https://certain.example.com/a\n// bare.example.com\n// bare.example.com"
    store.save(run, "https://example.com/", "https://example.com/app.js", text.encode(), text, "js")
    save_config(
        store,
        run,
        {
            "sites": [],
            "depth": 1,
            "delay": 0,
            "asset_hosts": [],
            "max_bytes": 10000,
            "jev_review": True,
        },
    )
    calls = []
    dynamic_finished = []

    def post(client, url, **kwargs):
        assert dynamic_finished
        state = kwargs["json"]["state"]
        calls.append(state)
        return httpx.Response(
            200,
            json={
                "model": jev.MODEL,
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

    monkeypatch.setenv("Jev_Key", "private-test-key")
    monkeypatch.setattr(httpx.Client, "post", post)
    monkeypatch.setattr("blacklink_discovery.supervise.crawl", lambda *args: None)
    monkeypatch.setattr("blacklink_discovery.supervise.replay_expansions", lambda *args: None)
    monkeypatch.setattr(
        "blacklink_discovery.supervise.browser_wave", lambda *args: dynamic_finished.append(True)
    )
    config = json.loads(
        store.db.execute("SELECT config FROM run_configs WHERE run_id=?", (run,)).fetchone()[0]
    )
    config["browser_crawl"] = True
    store.db.execute("UPDATE run_configs SET config=? WHERE run_id=?", (json.dumps(config), run))
    store.db.commit()
    resume(store, run)
    assert not calls
    resume(store, run)
    assert not calls
    event = store.db.execute(
        "SELECT detail FROM run_events WHERE event='jev_pending' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert "explicitly approve" in event[0]
    assert store.db.execute("SELECT count(*) FROM findings").fetchone()[0] == 3
    store.close()


@pytest.mark.parametrize(
    "text,host,expected",
    [
        ("https://a.example.com/path", "a.example.com", True),
        ("https://a.example.com:bad/path", "a.example.com", False),
        ("https://a.example.com:99999/path", "a.example.com", False),
        ("//about:blank", "about", False),
        ("a.example.com", "a.example.com", False),
        ("https://a.example.com/ then a.example.com", "a.example.com", False),
    ],
)
def test_certain_authority_requires_exact_occurrence_and_valid_port(text, host, expected):
    a = text.rfind(host)
    assert jev.certain_address({"host": host, "start": a, "end": a + len(host)}, text) == expected


@pytest.mark.parametrize("exhaust", [False, True])
@pytest.mark.parametrize("failure", [httpx.ReadTimeout, httpx.RemoteProtocolError])
def test_timeout_retries_are_durable_and_successes_reused(tmp_path, monkeypatch, exhaust, failure):
    source, target = tmp_path / "source", tmp_path / "review"
    store = Store(str(source))
    run = store.new_run("fixture")
    text = "// possible main.py reference"
    store.save(run, "https://example.com/", "https://example.com/a.js", text.encode(), text, "js")
    store.close()
    calls, sleeps = [], []

    def post(client, url, **kwargs):
        calls.append(url)
        if exhaust or len(calls) < 4:
            raise failure("test transport failure")
        return httpx.Response(
            200,
            json={
                "model": jev.MODEL,
                "answers": {
                    "role": {
                        "type": "choice",
                        "choice": "hostname",
                        "confidence": 1,
                        "probabilities": {"hostname": 1, "not_hostname": 0, "uncertain": 0},
                    }
                },
            },
        )

    monkeypatch.setenv("Jev_Key", "test-private-key")
    monkeypatch.setattr(httpx.Client, "post", post)
    monkeypatch.setattr(jev.time, "sleep", sleeps.append)
    store = Store(str(source), read_only=True)
    first = jev.review(store, run, str(target), category="all", allow_remote=True)
    assert len(calls) == 4 and sleeps == [1, 2, 4]
    assert first["errors"] == int(exhaust)
    second = jev.review(
        store, run, str(target), category="all", allow_remote=True, resume_existing=True
    )
    assert len(calls) == 4
    assert second["errors"] == int(exhaust)
    assert second["reused"] == int(not exhaust)
    store.close()


def test_resume_legacy_partial_batch_only_retries_failed_occurrence(tmp_path, monkeypatch):
    import sqlite3

    source, target = tmp_path / "source", tmp_path / "review"
    store = Store(str(source))
    run = store.new_run("fixture")
    text = "// first main.py reference\n// second main.py reference"
    store.save(run, "https://example.com/", "https://example.com/a.js", text.encode(), text, "js")
    store.close()
    calls = []

    def post(client, url, **kwargs):
        start = kwargs["json"]["state"]["context_before"]
        calls.append(start)
        if len(calls) > 1:
            raise httpx.ReadTimeout("test timeout")
        return httpx.Response(
            200,
            json={
                "model": jev.MODEL,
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

    monkeypatch.setenv("Jev_Key", "test-private-key")
    monkeypatch.setattr(httpx.Client, "post", post)
    monkeypatch.setattr(jev.time, "sleep", lambda _: None)
    store = Store(str(source), read_only=True)
    first = jev.review(store, run, str(target), category="all", allow_remote=True)
    assert first["reviewed"] == first["errors"] == 1
    with sqlite3.connect(target / "review.sqlite") as db:
        db.execute("DROP TABLE attempts")  # Simulate the pre-retry database format.
    calls.clear()

    def resumed_post(client, url, **kwargs):
        pytest.fail("exhausted group must not gain new retries on resume")

    monkeypatch.setattr(httpx.Client, "post", resumed_post)
    second = jev.review(
        store, run, str(target), category="all", allow_remote=True, resume_existing=True
    )
    assert not calls
    assert second["reviewed"] == 1 and second["reused"] == 1 and second["errors"] == 1
    store.close()


def test_old_findings_with_prose_boundaries_never_reach_provider(tmp_path, monkeypatch):
    import sqlite3

    source, target = tmp_path / "source", tmp_path / "review"
    store = Store(str(source))
    run = store.new_run("fixture")
    text = (
        "英国政府官网.https://www.gov.uk/ "
        "年度减负近1000美元。政策出台背景：生活成本 "
        "[1]KaifShaikh.World’sfirstmotorway[EB/OL]."
    )
    store.save(run, "https://example.com/", "https://example.com/a.js", text.encode(), text, "text")
    # Exercise pre-upgrade rows, whose old categories still selected them for Jev.
    store.db.execute("UPDATE findings SET host_type='ambiguous_candidate'")
    store.db.commit()
    store.close()
    monkeypatch.setenv("Jev_Key", "test-private-key")

    def post(*args, **kwargs):
        pytest.fail("deterministic prose must not be sent to Jev")

    monkeypatch.setattr(httpx.Client, "post", post)
    store = Store(str(source), read_only=True)
    report = jev.review(store, run, str(target), category="all", allow_remote=True)
    assert report["selected"] == 0 and report["errors"] == 0
    with sqlite3.connect(target / "review.sqlite") as db:
        assert (
            db.execute("SELECT count(*) FROM exclusions WHERE category!='address'").fetchone()[0]
            == 0
        )
    store.close()


def test_offline_plan_groups_contexts_and_remote_cache_keeps_all_positions(tmp_path, monkeypatch):
    from blacklink_discovery.review_plan import plan

    store = Store(str(tmp_path / "source"))
    run = store.new_run("fixture")
    text = "// possible main.py reference\n// https://example.com/"
    for name in ("a.js", "b.js"):
        store.save(
            run, "https://example.com/", "https://example.com/" + name, text.encode(), text, "js"
        )
    store.close()
    calls = []

    def post(client, url, **kwargs):
        calls.append(kwargs["json"])
        return httpx.Response(
            200,
            json={
                "model": jev.MODEL,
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
    monkeypatch.setenv("Jev_Key", "test-private-key")
    store = Store(str(tmp_path / "source"), read_only=True)
    report = plan(store, run, str(tmp_path / "plan"))
    assert report["uncertain"] == 2 and report["uncertain_groups"] == 1
    assert report["address"] == 2 and report["api_requests"] == 0 and not calls
    reviewed = jev.review(store, run, str(tmp_path / "review"), category="all", allow_remote=True)
    assert len(calls) == 1 and reviewed["reviewed"] == 2 and reviewed["reused"] == 1
    assert jev.reviews(str(tmp_path / "review"))["total"] == 2
    store.close()


def test_explicit_request_ceiling_includes_retries(tmp_path, monkeypatch):
    store = Store(str(tmp_path / "source"))
    run = store.new_run("fixture")
    text = "// possible main.py reference"
    store.save(run, "https://example.com/", "https://example.com/a.js", text.encode(), text, "js")
    store.close()
    calls = []

    def post(*args, **kwargs):
        calls.append(1)
        raise httpx.ReadTimeout("timeout")

    monkeypatch.setenv("Jev_Key", "test-private-key")
    monkeypatch.setattr(httpx.Client, "post", post)
    monkeypatch.setattr(jev.time, "sleep", lambda _: None)
    store = Store(str(tmp_path / "source"), read_only=True)
    report = jev.review(store, run, str(tmp_path / "review"), allow_remote=True, max_requests=1)
    assert len(calls) == report["api_requests"] == 1
    assert report["errors"] == 1
    store.close()
