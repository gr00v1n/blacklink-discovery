"""Native-format offline analysis. Historical plan construction stays on its original policy."""

import json
import shutil
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from . import reextract as legacy
from .native_store import FIELDS, bind
from .review_plan import policy_version
from .store import Store


def reextract(store, run, destination):
    if not store.native:
        return legacy.reextract(store, run, destination)
    if not store.read_only or store.db.in_transaction:
        raise ValueError("analysis requires an idle read-only source")
    # The legacy analysis enumerates text_views. Hide receipt-only resources
    # just on this connection, not from reports, historical plans or decisions.
    store.db.execute("""CREATE TEMP VIEW text_views AS SELECT t.* FROM main.text_views t
        WHERE NOT EXISTS(SELECT 1 FROM receipt_only s WHERE s.resource_id=t.resource_id)""")
    try:
        return legacy.reextract(store, run, destination)
    finally:
        store.db.execute("DROP VIEW temp.text_views")


def apply_preview(db, run):
    db.execute("CREATE INDEX preview.mentions_by_resource ON mentions(resource_id)")
    db.execute("CREATE INDEX preview.changes_by_resource ON changes(resource_id)")
    next_id, next_class = db.execute(
        "SELECT coalesce(max(id),0)+1,coalesce(max(class_id),0)+1 FROM occurrences"
    ).fetchone()
    for rid, path, kind in db.execute(
        "SELECT r.id,t.path,r.kind FROM resources r JOIN text_views t ON t.resource_id=r.id JOIN preview.resources p ON p.resource_id=r.id WHERE r.run_id=? AND NOT EXISTS(SELECT 1 FROM receipt_only s WHERE s.resource_id=r.id) ORDER BY r.id",
        (run,),
    ):
        old = {}
        for row in db.execute(
            "SELECT o.id,class_id,"
            + ",".join("i." + f for f in FIELDS.split(","))
            + " FROM occurrences o JOIN extraction_items i ON i.id=o.item WHERE resource_id=? ORDER BY o.id",
            (rid,),
        ):
            old[(row[2], row[5], row[6], row[9])] = (tuple(row[2:]), tuple(row[:2]))
        # Keep an already-addressable review supplement at its negative rowid.
        # The original evidence identity must not turn into a new positive ID.
        supplemental = {
            tuple(r)
            for r in db.execute(
                "SELECT host,start,end,source FROM supplemental WHERE resource_id=? AND text_sha256=?",
                (rid, Path(path).name.removesuffix(".utf8")),
            )
        }
        fresh = dict(old)
        for key in db.execute(
            "SELECT host,start,end,source FROM preview.changes WHERE resource_id=? AND change='removed' AND after_state='null'",
            (rid,),
        ):
            fresh.pop(tuple(key), None)
        for row in db.execute(
            "SELECT " + FIELDS + " FROM preview.mentions WHERE resource_id=? ORDER BY rowid", (rid,)
        ):
            key = (row[0], row[3], row[4], row[7])
            if key in supplemental and key not in old:
                continue
            ids = old.get(key, (None, (None, None)))[1]
            fid, cid = ids
            if fid is None:
                fid = next_id
                next_id += 1
            if cid is None:
                cid = next_class
                next_class += 1
            fresh[key] = (tuple(row), (fid, cid))
        if fresh != old:
            db.execute("DELETE FROM occurrences WHERE resource_id=?", (rid,))
            ordered = sorted(fresh.values(), key=lambda x: x[1][0])
            bind(
                db,
                rid,
                path,
                kind,
                policy_version(),
                [r for r, _ in ordered],
                [ids for _, ids in ordered],
            )


def publish(store, run, analysis, destination):
    if not store.native:
        return legacy.publish(store, run, analysis, destination)
    root, preview, target = (Path(p).resolve() for p in (store.directory, analysis, destination))
    if (
        not store.read_only
        or store.db.in_transaction
        or target.exists()
        or any(target.is_relative_to(p) for p in (root, preview))
    ):
        raise ValueError("requires idle read-only source and new separate destination")
    file = preview / "analysis.sqlite"
    checksum = (preview / "analysis.sha256").read_text().strip()
    if checksum != legacy.file_digest(file):
        raise ValueError("changed analysis")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        # Index a private preview copy; never modify the checked input.
        copy = Path(tmp) / "preview.sqlite"
        shutil.copyfile(file, copy)
        if legacy.file_digest(copy) != checksum:
            raise ValueError("changed analysis")
        with closing(sqlite3.connect(copy)) as p:
            meta = {k: json.loads(v) for k, v in p.execute("SELECT key,value FROM metadata")}
        if [meta.get(k) for k in ("state", "source", "run", "policy_version", "source_state")] != [
            "complete",
            str(root),
            run,
            policy_version(),
            legacy.source_state(root),
        ]:
            raise ValueError("stale or incomplete analysis")
        stage = Path(tmp) / "results"
        stage.mkdir()
        with closing(sqlite3.connect(stage / "discovery.sqlite")) as d:
            store.db.backup(d)
        if (root / "decisions.sqlite").exists():
            with (
                closing(
                    sqlite3.connect((root / "decisions.sqlite").as_uri() + "?mode=ro", uri=True)
                ) as src,
                closing(sqlite3.connect(stage / "decisions.sqlite")) as dst,
            ):
                src.backup(dst)
        (stage / "evidence").mkdir()
        for (rel,) in store.db.execute(
            "SELECT evidence_path FROM resources UNION SELECT path FROM text_views"
        ):
            if not rel:
                continue
            path = (root / rel).resolve()
            if Path(rel).parent != Path("evidence") or not path.is_relative_to(root):
                raise ValueError("unsafe evidence path")
            dest = stage / rel
            shutil.copyfile(path, dest)
            if legacy.file_digest(dest) != dest.name.removesuffix(".utf8"):
                raise ValueError("evidence hash mismatch")
        with closing(Store(stage)) as output:
            output.db.execute("ATTACH ? AS preview", (str(copy),))
            apply_preview(output.db, run)
            output.db.commit()
            generation = output.export(run).relative_to(stage)
        if legacy.source_state(root) != meta["source_state"] or target.exists():
            raise ValueError("source, reviews or destination changed during publication")
        (stage / "analysis-origin.json").write_text(
            json.dumps({**meta, "analysis_sha256": checksum})
        )
        stage.rename(target)
    return {"output": str(target), "export": str(target / generation), "run": run}
