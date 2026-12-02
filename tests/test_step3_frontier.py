import json
import sys

import httpx
import pytest

from blacklink_discovery.cli import main
from blacklink_discovery.store import Store


@pytest.mark.parametrize("connected", [False, True])
def test_seed_specific_body_and_endpoint_observations(tmp_path, monkeypatch, connected):
    root = "http://localhost/"
    seeds = [root + "a", root + "b"]
    path = tmp_path / "sites"
    path.write_text("\n".join(seeds))
    out = tmp_path / "out"
    args = [
        "bl",
        "--output",
        str(out),
        "scan",
        "--sites",
        str(path),
        "--round",
        "new",
        "--resume-latest",
    ]
    for i, seed in enumerate(seeds):
        items = [
            {"request": {"endpoint": seed}},
            {
                "request": {"endpoint": root + "image.pdf"},
                "response": {"body": "binary fixture", "status_code": 200},
            },
            {
                "request": {
                    "endpoint": root + "shared",
                    "source": seed if connected or not i else seeds[0],
                },
                "response": {"body": "shared fixture", "status_code": 200},
            },
        ]
        p = tmp_path / str(i)
        p.write_text("\n".join(map(json.dumps, items)))
        args.extend(["--katana-jsonl", str(p)])
    monkeypatch.setattr(sys, "argv", args)
    monkeypatch.setattr("blacklink_discovery.cli.resume", lambda *_: None)
    if connected:
        main()
    else:
        with pytest.raises(SystemExit):
            main()
    store = Store(str(out))
    db = store.db
    assert (
        bool(db.execute("select 1 from run_events where event='import_finished'").fetchone())
        == connected
    )
    assert {
        (s, u) for s, u in db.execute("select site,url from resources where collector='katana_url'")
    } == {(s, u + "#observed-url") for s in seeds for u in [s, root + "image.pdf"]}
    assert not db.execute("select 1 from resources where collector like 'static%'").fetchone()
    store.close()


def test_frontier_interrupt_resume(tmp_path, monkeypatch, mock_static_http, capsys):
    out = tmp_path / "out"
    seed = "https://one.example/"
    other = "https://two.example/"
    sites = tmp_path / "sites"
    sites.write_text(seed + "\n" + other)
    files = [tmp_path / str(i) for i in range(2)]
    for site, file in zip((seed, other), files):
        records = [
            (site + "page", site, '<a href="/too-deep">x</a><script src="/a.js"></script>'),
            (site, "", '<a href="/missed">x</a><a href="https://outside.example/">y</a>'),
        ]
        file.write_text(
            "\n".join(
                json.dumps(
                    {
                        "request": {"endpoint": url, "source": src},
                        "response": {
                            "body": body,
                            "status_code": 200,
                            "headers": {"content-type": "text/html"},
                        },
                    }
                )
                for url, src, body in records
            )
        )
    argv = [
        "bl",
        "--output",
        str(out),
        "scan",
        "--round",
        "new",
        "--resume-latest",
        "--shared-storage",
        "--sites",
        str(sites),
        "--depth",
        "1",
        "--delay",
        "0",
    ]
    for file in files:
        argv.extend(["--katana-jsonl", str(file)])
    monkeypatch.setattr(sys, "argv", argv)
    calls = []

    def serve(req):
        calls.append(str(req.url))
        return httpx.Response(200, text="raw fixture", headers={"content-type": "text/plain"})

    mock_static_http(serve)
    from blacklink_discovery import cli

    real = cli.import_katana_frontier

    def interrupt(store, data, site, *args):
        if site == other:
            raise KeyboardInterrupt
        real(store, data, site, *args)

    with monkeypatch.context() as patch:
        patch.setattr(cli, "import_katana_frontier", interrupt)
        with pytest.raises(KeyboardInterrupt):
            main()
    assert not calls
    with monkeypatch.context() as patch:
        patch.setattr(sys, "argv", ["bl", "--output", str(out), "round-status", "--round", "new"])
        main()
        report = json.loads(capsys.readouterr().out)
        assert report["incomplete_imports"] == report["run_ids"] == [1]
        assert report["collection_complete"] is False
        patch.setattr(sys, "argv", ["bl", "--output", str(out), "resume", "--run", "1"])
        with pytest.raises(SystemExit):
            main()
        # Losing the snapshot arguments on restart must not start a second deep crawl.
        patch.setattr(sys, "argv", argv[: argv.index("--katana-jsonl")])
        with pytest.raises(SystemExit):
            main()
        assert not calls
    with files[0].open("a") as f:
        f.write("\n")
    with pytest.raises(SystemExit):
        main()
    files[0].write_bytes(files[0].read_bytes()[:-1])
    main()
    main()
    for site in (seed, other):
        assert all(calls.count(site + p) == 1 for p in ("", "page", "missed", "a.js"))
    assert not any("outside" in url or "too-deep" in url for url in calls)
    store = Store(str(out))
    assert store.native
    assert [r[0] for r in store.db.execute("select label from runs")] == ["katana-frontier"]
    assert {
        r[0] for r in store.db.execute("select collector from resources where url=?", (seed,))
    } == {"static", "static_received", "katana"}
    assert (
        store.db.execute("select count(*) from edges where relation='katana_reference'").fetchone()[
            0
        ]
        == 2
    )
    store.close()
