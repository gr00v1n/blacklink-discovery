"""Online occurrence store. Convert a closed discovery DB to a NEW file only.

python -m blacklink_discovery.native_store SOURCE_FILE NEW_FILE
Copy decisions.sqlite and evidence unchanged beside the new discovery.sqlite.
"""

import argparse
import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

FIELDS = "host,registered,host_type,start,end,line,col,source,method,evidence,address_type,category,reason"
DDL = """
CREATE TABLE receipt_only(resource_id INTEGER PRIMARY KEY);
CREATE TABLE extraction_sets(id INTEGER PRIMARY KEY,path TEXT NOT NULL,kind TEXT NOT NULL,policy TEXT NOT NULL,digest BLOB NOT NULL,UNIQUE(path,kind,policy,digest));
CREATE TABLE extraction_items(id INTEGER PRIMARY KEY,set_id INTEGER NOT NULL,host,registered,host_type,start,end,line,col,source,method,evidence,address_type,category,reason);
CREATE INDEX items_by_set ON extraction_items(set_id);
CREATE TABLE occurrences(id INTEGER PRIMARY KEY,resource_id INTEGER NOT NULL,item INTEGER NOT NULL,host,start,end,source,class_id INTEGER UNIQUE, UNIQUE(resource_id,host,start,end,source));
CREATE VIEW findings AS SELECT o.id AS rowid,o.resource_id,o.host,i.registered,i.host_type,o.start,o.end,i.line,i.col,o.source,i.method,i.evidence FROM occurrences o JOIN extraction_items i ON i.id=o.item;
CREATE VIEW finding_classifications AS SELECT class_id AS rowid,resource_id,host,start,end,source,
 (SELECT address_type FROM extraction_items WHERE id=o.item) AS address_type,
 (SELECT category FROM extraction_items WHERE id=o.item) AS category,
 (SELECT reason FROM extraction_items WHERE id=o.item) AS reason FROM occurrences o WHERE class_id IS NOT NULL;
"""


def bind(db, rid, path, kind, policy, rows, ids=None):
    """Bind exact ordered extraction output. Parsing, not just text, can be contextual."""
    if not rows:
        return
    key = (
        path,
        kind,
        policy,
        hashlib.sha256(json.dumps(rows, separators=(",", ":")).encode()).digest(),
    )
    entity = db.execute(
        "SELECT id FROM extraction_sets WHERE path=? AND kind=? AND policy=? AND digest=?", key
    ).fetchone()
    if entity:
        items = list(
            db.execute(
                "SELECT id," + FIELDS + " FROM extraction_items WHERE set_id=? ORDER BY id",
                (entity[0],),
            )
        )
        if [tuple(i[1:]) for i in items] != rows:
            raise ValueError("extraction hash collision")
        item_ids = [i[0] for i in items]
    else:
        entity = db.execute(
            "INSERT INTO extraction_sets(path,kind,policy,digest) VALUES(?,?,?,?)", key
        ).lastrowid
        item_ids = [
            db.execute(
                "INSERT INTO extraction_items(set_id,"
                + FIELDS
                + ") VALUES("
                + ",".join("?" * 14)
                + ")",
                (entity, *row),
            ).lastrowid
            for row in rows
        ]
    if ids is None:
        first = db.execute("SELECT coalesce(max(class_id),0)+1 FROM occurrences").fetchone()[0]
        ids = [(None, first + i) for i in range(len(rows))]
    db.executemany(
        "INSERT INTO occurrences(id,class_id,resource_id,item,host,start,end,source) VALUES(?,?,?,?,?,?,?,?)",
        (
            (fid, cid, rid, item, row[0], row[3], row[4], row[7])
            for (fid, cid), item, row in zip(ids, item_ids, rows, strict=True)
        ),
    )


def save(db, rid, path, kind, mentions, receipt):
    from .review_plan import policy_version

    seen = set()
    rows = []
    for m in mentions:
        key = m.host, m.start, m.end, m.source
        if key not in seen:
            seen.add(key)
            rows.append(
                (
                    m.host,
                    m.registered,
                    m.host_type,
                    m.start,
                    m.end,
                    m.line,
                    m.column,
                    m.source,
                    m.method,
                    m.evidence,
                    m.address_type,
                    m.category,
                    m.reason,
                )
            )
    if receipt and not rows:
        db.execute("INSERT INTO receipt_only VALUES(?)", (rid,))
    bind(db, rid, path, kind, policy_version(), rows)


def projection(db):
    # result_view defines reviews and negative evidence IDs. Only the physical
    # row projection differs: a SQLite view includes its explicit rowid in *.
    db.execute("DROP VIEW temp.output_occurrences")
    db.execute("""CREATE TEMP VIEW output_occurrences AS
        SELECT f.*,r.run_id FROM findings f JOIN resources r ON r.id=f.resource_id
        UNION ALL SELECT s.rowid,s.resource_id,s.host,s.registered,s.host_type,s.start,s.end,s.line,s.col,s.source,s.method,s.evidence,r.run_id
        FROM supplemental s JOIN resources r ON r.id=s.resource_id JOIN text_views t ON t.resource_id=s.resource_id AND t.path='evidence/'||s.text_sha256||'.utf8'
        WHERE NOT EXISTS(SELECT 1 FROM occurrences o WHERE o.resource_id=s.resource_id AND o.host=s.host AND o.start=s.start AND o.end=s.end AND o.source=s.source)""")


def initialize(directory):
    """Opt in before the first scan. Never convert or write an existing legacy DB."""
    directory = Path(directory).resolve()
    target = directory / "discovery.sqlite"
    if target.exists():
        with closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)) as db:
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='extraction_sets'"
            ).fetchone():
                raise ValueError("--shared-storage requires a new or already shared database")
        return
    if any(
        (directory / sidecar).exists()
        for sidecar in (
            "decisions.sqlite",
            "evidence",
            "discovery.sqlite-wal",
            "discovery.sqlite-journal",
        )
    ):
        raise ValueError("refusing to initialize beside evidence of an existing database")
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        path = Path(tmp) / target.name
        with closing(sqlite3.connect(path)) as db:
            db.executescript(DDL)
        # Store installs the common collection tables on first writable open.
        os.link(path, target)


def convert(source, target):
    source, target = Path(source).resolve(), Path(target).absolute()
    if target.exists():
        raise FileExistsError(target)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        path = Path(tmp) / "new.sqlite"
        src = sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)
        db = sqlite3.connect(path)
        try:
            src.execute("BEGIN")
            tables = ("findings", "finding_classifications")
            # A count check cannot detect a future column whose values would be lost.
            for table, columns in zip(
                tables,
                (
                    "resource_id,host,registered,host_type,start,end,line,col,source,method,evidence",
                    "resource_id,host,start,end,source,address_type,category,reason",
                ),
                strict=True,
            ):
                if {r[1] for r in src.execute(f"PRAGMA table_xinfo({table})")} != set(
                    columns.split(",")
                ):
                    raise ValueError(f"unsupported columns in {table}; source left unchanged")
            schema = list(
                src.execute(
                    "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY rowid"
                )
            )
            if any(
                k not in ("table", "index")
                or n.startswith("sqlite_")
                or (k == "index" and owner in tables)
                for k, n, owner, _ in schema
            ):
                raise ValueError("unsupported legacy schema object")
            # Copy all non-extraction rows with their explicit rowids. VACUUM can
            # renumber implicit IDs, including in unrelated history tables.
            for ty, n, _, sql in schema:
                if ty != "table" or n in tables:
                    continue
                db.execute(sql)
                name = '"' + n.replace('"', '""') + '"'
                cur = src.execute(f"SELECT rowid,* FROM {name} ORDER BY rowid")
                cols = ",".join('"' + c[0].replace('"', '""') + '"' for c in cur.description[1:])
                marks = ",".join("?" for _ in cur.description)
                db.executemany(f"INSERT INTO {name}(rowid,{cols}) VALUES({marks})", cur)
            for ty, _, _, sql in schema:
                if ty == "index":
                    db.execute(sql)
            db.executescript(DDL)
            for rid, path_key, kind in src.execute(
                "SELECT id,path,kind FROM resources JOIN text_views ON resource_id=id"
            ):
                raw = list(
                    src.execute(
                        "SELECT f.rowid,c.rowid,f.host,f.registered,f.host_type,f.start,f.end,f.line,f.col,f.source,f.method,f.evidence,c.address_type,c.category,c.reason FROM findings f LEFT JOIN finding_classifications c USING(resource_id,host,start,end,source) WHERE f.resource_id=? ORDER BY f.rowid",
                        (rid,),
                    )
                )
                bind(
                    db,
                    rid,
                    path_key,
                    kind,
                    "legacy-snapshot-v1",
                    [r[2:] for r in raw],
                    [r[:2] for r in raw],
                )
            for table in tables:
                if (
                    db.execute(f"SELECT count(*) FROM {table}").fetchone()
                    != src.execute(f"SELECT count(*) FROM {table}").fetchone()
                ):
                    raise ValueError("orphan or missing extraction row")
            # Freeze the historical stage once. Later parser removals on a genuinely
            # extracted received resource must not turn it into a receipt-only record.
            db.execute(
                "INSERT INTO receipt_only SELECT id FROM resources r WHERE r.collector GLOB '*_received' AND NOT EXISTS(SELECT 1 FROM occurrences o WHERE o.resource_id=r.id)"
            )
            db.commit()
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError("invalid converted DB")
        finally:
            src.close()
            db.close()
        os.link(path, target)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source")
    p.add_argument("target")
    convert(**vars(p.parse_args()))
