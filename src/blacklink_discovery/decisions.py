"""Append-only review decisions beside, never inside, the original evidence database."""

import hashlib
import json
import sqlite3
from dataclasses import asdict
from functools import lru_cache
from pathlib import Path

from .namespace import public_suffix_allowed, review_candidate


def result_view(db, directory):
    """All output surfaces use this view; collection continues to use raw findings."""

    @lru_cache(maxsize=2)
    def source_text(path):
        root = Path(directory).resolve()
        source = (root / path).resolve()
        if not source.is_relative_to(root):
            raise ValueError("unsafe source path")
        data = source.read_bytes()
        if hashlib.sha256(data).hexdigest() != source.name.removesuffix(".utf8"):
            raise ValueError("source hash mismatch")
        return data.decode("utf-8")

    def eligible(host, evidence, start, end, path):
        if public_suffix_allowed(host):
            return True
        if path:
            return review_candidate(host, source_text(path), start, end, full_text=True)
        return review_candidate(host, evidence, start, end)

    db.create_function("public_namespace", 1, public_suffix_allowed, deterministic=True)
    db.create_function("review_candidate", 5, eligible, deterministic=True)
    db.execute(
        "CREATE TEMP TABLE supplemental(rowid INTEGER,resource_id INTEGER,host,registered,host_type,start,end,line,col,source,method,evidence,text_sha256)"
    )
    db.execute(
        "CREATE TEMP TABLE reviewed(resource_id INTEGER,host,start,end,source,text_sha256,decision,authority)"
    )
    path = Path(directory) / "decisions.sqlite"
    if path.is_file():
        with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True) as saved:
            rows = saved.execute(
                "SELECT resource_id,host,start,end,source,text_sha256,"
                "CASE WHEN COUNT(DISTINCT NULLIF(decision,'uncertain'))=1 "
                "THEN MIN(NULLIF(decision,'uncertain')) ELSE 'uncertain' END,"
                "CASE WHEN COUNT(DISTINCT NULLIF(decision,'uncertain'))>1 THEN 'conflict' "
                "ELSE GROUP_CONCAT(DISTINCT authority) END FROM decisions "
                "GROUP BY resource_id,host,start,end,source,text_sha256"
            )
            db.executemany("INSERT INTO reviewed VALUES(?,?,?,?,?,?,?,?)", rows)
            for rowid, resource, snapshot, digest in saved.execute(
                "SELECT MIN(rowid),resource_id,snapshot,text_sha256 FROM decisions WHERE snapshot IS NOT NULL "
                "GROUP BY resource_id,host,start,end,source,text_sha256"
            ):
                m = json.loads(snapshot)
                db.execute(
                    "INSERT INTO supplemental VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        -rowid,
                        resource,
                        m["host"],
                        m["registered"],
                        m["host_type"],
                        m["start"],
                        m["end"],
                        m["line"],
                        m["column"],
                        m["source"],
                        m["method"],
                        m["evidence"],
                        digest,
                    ),
                )
    db.execute("CREATE INDEX supplemental_resource ON supplemental(resource_id)")
    db.execute("""CREATE TEMP VIEW output_occurrences AS
        SELECT f.rowid,f.*,r.run_id FROM resources r JOIN findings f ON f.resource_id=r.id
        UNION ALL
        SELECT s.rowid,s.resource_id,s.host,s.registered,s.host_type,s.start,s.end,
          s.line,s.col,s.source,s.method,s.evidence,r.run_id FROM resources r
        JOIN supplemental s ON r.id=s.resource_id
        JOIN text_views t ON t.resource_id=s.resource_id AND t.path='evidence/'||s.text_sha256||'.utf8'
        WHERE NOT EXISTS(SELECT 1 FROM findings f WHERE f.resource_id=s.resource_id
          AND f.host=s.host AND f.start=s.start AND f.end=s.end AND f.source=s.source)""")
    db.execute(
        "CREATE INDEX reviewed_identity ON reviewed(resource_id,host,start,end,source,text_sha256)"
    )
    # Old databases without recorded rules remain readable, without writing a migration.
    classified = db.execute(
        "SELECT 1 FROM sqlite_master WHERE name='finding_classifications'"
    ).fetchone()
    if not classified:
        db.execute(
            "CREATE TEMP TABLE finding_classifications(resource_id,host,start,end,source,address_type,category,reason)"
        )
    db.execute("""
        CREATE TEMP VIEW decided_findings AS
        SELECT f.*,
          COALESCE(c.address_type,CASE WHEN f.host_type='ip' THEN 'ip'
            WHEN INSTR(f.host,'.')=0 THEN 'single_label' ELSE 'dns' END) AS address_type,
          CASE WHEN f.host_type='ip' THEN 'ip' WHEN public_namespace(f.host)
            THEN 'public' ELSE 'nonpublic' END AS namespace,
          COALESCE(c.category,CASE WHEN f.host_type IN ('dns','ip','single_label')
            THEN 'address' ELSE 'ambiguous' END) AS category,
          COALESCE(c.reason,'legacy_classification') AS reason,
          COALESCE(d.decision,CASE
            WHEN c.category='address' OR f.host_type IN ('dns','ip','single_label') THEN 'hostname'
            WHEN c.category IN ('syntax','file','prose') OR f.host_type IN
              ('syntax_candidate','file_candidate','prose_candidate') THEN 'not_hostname'
            ELSE 'uncertain' END) AS decision,
          COALESCE(d.authority,'rule') AS decision_source
        FROM output_occurrences f
        LEFT JOIN finding_classifications c USING(resource_id,host,start,end,source)
        LEFT JOIN text_views t ON t.resource_id=f.resource_id
        LEFT JOIN reviewed d ON d.resource_id=f.resource_id AND d.host=f.host
          AND d.start=f.start AND d.end=f.end AND d.source=f.source
          AND t.path='evidence/'||d.text_sha256||'.utf8'
    """)
    db.execute("""CREATE TEMP VIEW effective_findings AS
        SELECT f.*, CASE
          WHEN decision!='uncertain' THEN 'decided'
          WHEN decision_source!='rule' OR review_candidate(host,evidence,start,end,t.path) THEN 'review'
          ELSE 'index_only' END AS review_scope
        FROM decided_findings f LEFT JOIN text_views t ON t.resource_id=f.resource_id""")
    db.execute("""CREATE TEMP VIEW confirmed_hosts AS
        SELECT DISTINCT run_id,host FROM effective_findings WHERE decision='hostname'""")
    db.execute("""CREATE TEMP VIEW associated_findings AS
        SELECT f.* FROM effective_findings f
        JOIN confirmed_hosts h ON h.run_id=f.run_id AND h.host=f.host""")
    db.commit()


def apply_review(store, run: int, filename: str):
    """Validate an entire review before appending it; conflicts never silently win."""
    if not store.read_only or store.db.in_transaction:
        raise ValueError("applying review requires an idle read-only source")
    if not store.db.execute("SELECT 1 FROM runs WHERE id=?", (run,)).fetchone():
        raise ValueError("run does not exist")
    path = Path(filename).resolve()
    if path.is_dir():
        path /= "review.sqlite"
    if not path.is_file():
        raise ValueError("review file does not exist")
    batch = hashlib.sha256(path.read_bytes()).hexdigest()
    skipped = 0
    if path.suffix == ".json":
        document = json.loads(path.read_text())
        if document.get("run") != run:
            raise ValueError("review belongs to another run")
        rows = document["items"]
        authority = document.get("reviewer", "agent_review")
        if authority not in {"agent_review", "opencode"}:
            raise ValueError("unknown review authority")
    else:
        from .jev import validate_answer

        with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as reviewed:
            reviewed.row_factory = sqlite3.Row
            metadata = {k: json.loads(v) for k, v in reviewed.execute("SELECT * FROM metadata")}
            if metadata.get("run") != run:
                raise ValueError("review belongs to another run")
            rows = [
                dict(r)
                for r in reviewed.execute(
                    "SELECT resource_id,host,start,end,source,text_sha256,choice AS decision,"
                    "model||':'||prompt_sha256 AS basis,response_json FROM reviews WHERE status='reviewed'"
                )
            ]
            for row in rows:
                answer = validate_answer(json.loads(row["response_json"]))
                if answer["choice"] != row["decision"]:
                    raise ValueError("review decision does not match response")
            skipped = reviewed.execute(
                "SELECT COUNT(*) FROM reviews WHERE status!='reviewed'"
            ).fetchone()[0]
        authority = "jev"
    validated = []
    stale = 0
    checked = {}
    parsed = {}
    wanted = {(r["host"], r["start"], r["end"], r["source"]) for r in rows}
    root = store.directory.resolve()
    store.db.execute("BEGIN")
    try:
        for row in rows:
            identity = tuple(row[k] for k in ("resource_id", "host", "start", "end", "source"))
            if row["decision"] not in {"hostname", "not_hostname", "uncertain"}:
                raise ValueError("invalid review decision")
            original = store.db.execute(
                "SELECT t.path,r.kind FROM resources r JOIN text_views t ON t.resource_id=r.id "
                "WHERE r.run_id=? AND r.id=?",
                (run, row["resource_id"]),
            ).fetchone()
            if original is None:
                raise ValueError("review resource not found in this run")
            evidence = (root / original["path"]).resolve()
            if not evidence.is_relative_to(root) or not evidence.is_file():
                raise ValueError("missing or unsafe evidence")
            if evidence not in checked:
                data = evidence.read_bytes()
                checked[evidence] = hashlib.sha256(data).hexdigest(), data.decode("utf-8")
            digest, text = checked[evidence]
            if digest != row["text_sha256"] or digest != evidence.name.removesuffix(".utf8"):
                raise ValueError("review evidence hash mismatch")
            if not 0 <= row["start"] < row["end"] <= len(text):
                raise ValueError("invalid review coordinates")
            if "raw_source" in row and text[row["start"] : row["end"]] != row["raw_source"]:
                raise ValueError("review source text mismatch")
            exists = store.db.execute(
                "SELECT 1 FROM findings WHERE resource_id=? AND host=? AND start=? AND end=? AND source=?",
                identity,
            ).fetchone()
            snapshot = None
            if not exists or authority == "opencode":
                from .extract import extract

                key = digest, original["kind"]
                if key not in parsed:
                    parsed[key] = {
                        (m.host, m.start, m.end, m.source): m
                        for m in extract(text, original["kind"])
                        if (m.host, m.start, m.end, m.source) in wanted
                    }
                mention = parsed[key].get(identity[1:])
                if authority == "opencode":
                    from .review_plan import route, semantic_key

                    current = {**row, "kind": original["kind"]}
                    if route(current, parsed[key], text)[0] != "uncertain" or row.get(
                        "semantic_key"
                    ) != semantic_key(current, text):
                        stale += 1
                        continue
                if mention is None:
                    raise ValueError("review occurrence not found by extraction")
                if not exists:
                    snapshot = json.dumps(asdict(mention), ensure_ascii=False)
            validated.append(
                (
                    *identity,
                    digest,
                    row["decision"],
                    authority,
                    row.get("basis", ""),
                    batch,
                    snapshot,
                )
            )
    finally:
        store.db.rollback()
    with sqlite3.connect(root / "decisions.sqlite") as output:
        output.execute("""CREATE TABLE IF NOT EXISTS decisions(
            resource_id INTEGER,host TEXT,start INTEGER,end INTEGER,source TEXT,text_sha256 TEXT,
            decision TEXT,authority TEXT,basis TEXT,batch TEXT,snapshot TEXT,
            UNIQUE(resource_id,host,start,end,source,text_sha256,decision,authority,batch))""")
        before = output.total_changes
        output.execute("BEGIN IMMEDIATE")
        for item in validated:
            if (
                authority == "opencode"
                and output.execute(
                    "SELECT 1 FROM decisions WHERE resource_id=? AND host=? AND start=? AND end=? AND source=? "
                    "AND text_sha256=? AND decision!='uncertain' LIMIT 1",
                    item[:6],
                ).fetchone()
            ):
                stale += 1
                continue
            output.execute("INSERT OR IGNORE INTO decisions VALUES(?,?,?,?,?,?,?,?,?,?,?)", item)
        added = output.total_changes - before
    return {
        "run": run,
        "applied": added,
        "selected": len(validated),
        "skipped_stale": stale,
        "skipped_errors": skipped,
        "source_unchanged": True,
        "note": "Reopen queries to read decisions; conflicting reviews remain uncertain.",
    }
