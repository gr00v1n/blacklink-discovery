import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest

from blacklink_discovery.decisions import apply_review
from blacklink_discovery.extract import extract
from blacklink_discovery.native_analysis import publish, reextract
from blacklink_discovery.native_store import convert
from blacklink_discovery.store import Store


def test_native_occurrence_publication_and_concurrent_handles(tmp_path):
    root = tmp_path / "source"
    db = root / "discovery.sqlite"
    text = "// asset.example.com"
    raw = text.encode()
    mentions = extract(text, "js")
    m = mentions[0]
    with closing(Store(root)) as s:
        run = s.new_run("migration")
        historical = s.save(
            run,
            "site",
            "one",
            raw,
            text,
            "js",
            collector="static_received",
            mentions=[replace(m, method="old")],
        )
        s.db.execute("UPDATE findings SET rowid=57")
        s.db.commit()
        received = s.save(
            run, "site", "two", raw, text, "js", collector="static_received", mentions=[]
        )
        reviewed = s.save(
            run, "site", "three", raw, text, "js", collector="static_received", mentions=[]
        )
    review = tmp_path / "review.json"
    review.write_text(
        json.dumps(
            {
                "run": run,
                "items": [
                    {
                        "resource_id": reviewed,
                        "host": m.host,
                        "start": m.start,
                        "end": m.end,
                        "source": m.source,
                        "text_sha256": hashlib.sha256(raw).hexdigest(),
                        "decision": "hostname",
                    }
                ],
            }
        )
    )
    with closing(Store(root, True)) as s:
        apply_review(s, run, str(review))
    convert(db, root / "converted")
    db.rename(root / "original")
    (root / "converted").rename(db)
    with closing(Store(root)) as a, closing(Store(root, True)) as reader, closing(Store(root)) as b:
        for s, url, body in [(a, "four", raw), (b, "five", text.encode("utf-16"))]:
            s.save(run, "site", url, body, text, "js")
        new_receipt = a.save(
            run, "site", "six", raw, text, "js", collector="browser_received", mentions=[]
        )
        assert reader.db.execute(
            "SELECT count(distinct item),count(*) FROM occurrences WHERE resource_id>?", (reviewed,)
        ).fetchone()[:] == (1, 2)
        assert (
            reader.db.execute(
                "SELECT rowid FROM effective_findings WHERE resource_id=?", (reviewed,)
            ).fetchone()[0]
            == -1
        )
    analysis = tmp_path / "analysis"
    dest = tmp_path / "published"
    with closing(Store(root, True)) as s:
        report = reextract(s, run, analysis)
        with closing(sqlite3.connect(report["analysis_database"])) as preview:
            assert {i[0] for i in preview.execute("SELECT resource_id FROM mentions")} == {
                historical,
                4,
                5,
            }
        publish(s, run, analysis, dest)
    with closing(Store(dest, True)) as s:
        assert s.native
        assert tuple(
            s.db.execute(
                "SELECT rowid,method FROM findings WHERE resource_id=?", (historical,)
            ).fetchone()
        ) == (57, m.method)
        assert (
            s.db.execute(
                "SELECT count(*) FROM findings WHERE resource_id IN (?,?)", (received, reviewed)
            ).fetchone()[0]
            == 0
        )
        assert not s.resource_mentions(new_receipt)
        assert (
            s.db.execute(
                "SELECT rowid FROM effective_findings WHERE resource_id=?", (reviewed,)
            ).fetchone()[0]
            == -1
        )
        assert s.db.execute("SELECT count(distinct item) FROM occurrences").fetchone()[0] == 1
    with pytest.raises(FileExistsError):
        convert(root / "original", db)
