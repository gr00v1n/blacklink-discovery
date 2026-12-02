"""Offline analysis of immutable evidence. Never resumes queues or writes source results."""

import hashlib
import json
import shutil
import sqlite3
import tempfile
from pathlib import Path

from .extract import extract
from .namespace import IANA_SHA256, IANA_VERSION, review_candidate
from .review_state import canonical, evidence_digest, occurrence_evidence, requires_evidence
from .store import Store
from .supervise import require_run

ANALYSIS_VERSION = "occurrence-decisions-v5"


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def source_state(root):
    state = {}
    for name in ("discovery.sqlite", "decisions.sqlite"):
        for suffix in ("", "-wal"):
            path = root / (name + suffix)
            if path.is_file():
                state[path.name] = file_digest(path)
    return state


def analyzed_resources(store: Store, run: int):
    """One offline extraction pass per unique content/kind; preserve every resource."""
    root = store.directory.resolve()
    previous = None
    for row in store.db.execute(
        "SELECT r.id,r.site,r.url,r.kind,t.path FROM resources r "
        "JOIN text_views t ON t.resource_id=r.id WHERE r.run_id=? ORDER BY t.path,r.kind,r.id",
        (run,),
    ):
        key = (row["path"], row["kind"])
        if key != previous:
            path = (root / row["path"]).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                raise ValueError(f"missing or unsafe evidence for resource {row['id']}")
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if digest != path.name.removesuffix(".utf8"):
                raise ValueError(f"evidence hash mismatch for resource {row['id']}")
            text = data.decode("utf-8")
            mentions = extract(text, row["kind"])
            previous = key
        yield row, text, digest, mentions


def reextract(store: Store, run: int, destination: str) -> dict:
    from .review_plan import policy_version

    if not store.read_only or store.db.in_transaction:
        raise ValueError("reextract requires an idle read-only source connection")
    require_run(store, run)
    root = store.directory.resolve()
    target = Path(destination).resolve()
    if target == root or target.is_relative_to(root):
        raise ValueError("analysis directory must be separate from source results")
    if target.exists():
        raise ValueError("analysis directory already exists; use a new directory")
    target.mkdir(parents=True)
    db = sqlite3.connect(target / "analysis.sqlite")
    db.executescript("""
        CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT);
        CREATE TABLE resources(resource_id INTEGER PRIMARY KEY,site TEXT,url TEXT,kind TEXT,
            text_path TEXT,text_sha256 TEXT);
        CREATE TABLE mentions(resource_id INTEGER,host TEXT,registered TEXT,address_type TEXT,
            category TEXT,reason TEXT,host_type TEXT,start INTEGER,end INTEGER,line INTEGER,
            col INTEGER,source TEXT,method TEXT,evidence TEXT);
        CREATE TABLE changes(resource_id INTEGER,host TEXT,start INTEGER,end INTEGER,
            source TEXT,change TEXT,old_type TEXT,new_type TEXT,before_state TEXT,after_state TEXT);
        CREATE TABLE evidence_packages(resource_id INTEGER,host TEXT,start INTEGER,end INTEGER,
            source TEXT,digest TEXT,payload TEXT,
            PRIMARY KEY(resource_id,host,start,end,source));
    """)
    versions = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in (
            Path(__file__),
            Path(__file__).with_name("extract.py"),
            Path(__file__).with_name("classification.py"),
            Path(__file__).with_name("namespace.py"),
            Path(__file__).with_name("syntax.py"),
            Path(__file__).with_name("review_state.py"),
        )
    }
    metadata = {
        "version": ANALYSIS_VERSION,
        "source": str(root),
        "source_state": source_state(root),
        "policy_version": policy_version(),
        "run": run,
        "code_hashes": versions,
        "iana_version": IANA_VERSION,
        "iana_sha256": IANA_SHA256,
        "state": "running",
    }
    db.executemany(
        "INSERT INTO metadata VALUES(?,?)", [(k, json.dumps(v)) for k, v in metadata.items()]
    )
    db.commit()
    report = {
        "resources": 0,
        "unique_texts": 0,
        "mentions": 0,
        "added": 0,
        "removed": 0,
        "reclassified": 0,
    }
    seen = set()
    try:
        # A consistent read transaction includes both resource inventory and old findings.
        store.db.execute("BEGIN")
        for row, text, digest, mentions in analyzed_resources(store, run):
            seen.add((digest, row["kind"]))
            db.execute(
                "INSERT INTO resources VALUES(?,?,?,?,?,?)",
                (row["id"], row["site"], row["url"], row["kind"], row["path"], digest),
            )
            old = {
                (r["host"], r["start"], r["end"], r["source"]): {
                    k: r[k]
                    for k in (
                        "host_type",
                        "address_type",
                        "category",
                        "reason",
                        "decision",
                        "decision_source",
                        "review_scope",
                    )
                }
                for r in store.db.execute(
                    "SELECT * FROM effective_findings WHERE resource_id=?", (row["id"],)
                )
            }
            new = {}
            for m in mentions:
                if requires_evidence(m):
                    identity_row = {
                        "host": m.host,
                        "start": m.start,
                        "end": m.end,
                        "source": m.source,
                        "kind": row["kind"],
                    }
                    package = occurrence_evidence(identity_row, text)
                    db.execute(
                        "INSERT INTO evidence_packages VALUES(?,?,?,?,?,?,?)",
                        (
                            row["id"],
                            m.host,
                            m.start,
                            m.end,
                            m.source,
                            evidence_digest(package),
                            canonical(package),
                        ),
                    )
                db.execute(
                    "INSERT INTO mentions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        row["id"],
                        m.host,
                        m.registered,
                        m.address_type,
                        m.category,
                        m.reason,
                        m.host_type,
                        m.start,
                        m.end,
                        m.line,
                        m.column,
                        m.source,
                        m.method,
                        m.evidence,
                    ),
                )
                identity = (m.host, m.start, m.end, m.source)
                prior = old.get(identity, {})
                authority = prior.get("decision_source", "rule")
                decision = (
                    prior["decision"]
                    if authority != "rule"
                    else "hostname"
                    if m.category == "address"
                    else "uncertain"
                    if m.category == "ambiguous"
                    else "not_hostname"
                )
                scope = (
                    "decided"
                    if decision != "uncertain"
                    else "review"
                    if authority != "rule"
                    or review_candidate(m.host, text, m.start, m.end, full_text=True)
                    else "index_only"
                )
                new[identity] = {
                    "host_type": m.host_type,
                    "address_type": m.address_type,
                    "category": m.category,
                    "reason": m.reason,
                    "decision": decision,
                    "decision_source": authority,
                    "review_scope": scope,
                }
            for identity in sorted(old.keys() | new.keys()):
                before, after = old.get(identity), new.get(identity)
                if before == after:
                    continue
                change = (
                    "added" if before is None else "removed" if after is None else "reclassified"
                )
                report[change] += 1
                db.execute(
                    "INSERT INTO changes VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (
                        row["id"],
                        *identity,
                        change,
                        before and before["host_type"],
                        after and after["host_type"],
                        canonical(before),
                        canonical(
                            before
                            if after is None and before["decision_source"] != "rule"
                            else after
                        ),
                    ),
                )
            report["resources"] += 1
            report["mentions"] += len(mentions)
            db.commit()
        report["unique_texts"] = len(seen)
        if source_state(root) != metadata["source_state"]:
            raise ValueError("source or reviews changed during analysis")
        report["analysis_database"] = str(target / "analysis.sqlite")
        db.execute("UPDATE metadata SET value=? WHERE key='state'", (json.dumps("complete"),))
        db.execute("INSERT INTO metadata VALUES('report',?)", (json.dumps(report),))
        db.commit()
        (target / "analysis.sha256").write_text(file_digest(target / "analysis.sqlite") + "\n")
        return report
    except BaseException:
        db.rollback()
        db.execute("UPDATE metadata SET value=? WHERE key='state'", (json.dumps("failed"),))
        db.commit()
        raise
    finally:
        store.db.rollback()
        db.close()


def publish(store, run, analysis, destination):
    """Materialize a checked preview in a new, self-contained results directory."""
    from .review_plan import policy_version

    root, preview, target = (Path(p).resolve() for p in (store.directory, analysis, destination))
    if not store.read_only or store.db.in_transaction:
        raise ValueError("publication requires an idle read-only source")
    if target.exists() or any(target.is_relative_to(p) for p in (root, preview)):
        raise ValueError("publication requires a new separate output directory")
    analysis_db = preview / "analysis.sqlite"
    checksum = preview / "analysis.sha256"
    if (
        not checksum.is_file()
        or not analysis_db.is_file()
        or file_digest(analysis_db) != checksum.read_text().strip()
    ):
        raise ValueError("incomplete or changed analysis; reextract before publishing")
    with sqlite3.connect(analysis_db.as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        meta = {k: json.loads(v) for k, v in db.execute("SELECT * FROM metadata")}
    if (meta.get("state"), meta.get("source"), meta.get("run"), meta.get("policy_version")) != (
        "complete",
        str(root),
        run,
        policy_version(),
    ) or source_state(root) != meta.get("source_state"):
        raise ValueError("stale or incomplete analysis; reextract before publishing")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        stage = Path(tmp) / "results"
        stage.mkdir()
        with sqlite3.connect(stage / "discovery.sqlite") as dest:
            store.db.backup(dest)
        if (root / "decisions.sqlite").is_file():
            with (
                sqlite3.connect((root / "decisions.sqlite").as_uri() + "?mode=ro", uri=True) as src,
                sqlite3.connect(stage / "decisions.sqlite") as dest,
            ):
                src.backup(dest)
        for (rel,) in store.db.execute(
            "SELECT evidence_path FROM resources UNION SELECT path FROM text_views"
        ):
            if not rel:
                continue
            path = (root / rel).resolve()
            if Path(rel).parent != Path("evidence") or not path.is_relative_to(root):
                raise ValueError("unsafe evidence path")
            (stage / "evidence").mkdir(exist_ok=True)
            copy = shutil.copyfile(path, stage / rel)
            if file_digest(copy) != copy.name.removesuffix(".utf8"):
                raise ValueError("evidence hash mismatch")
        output = Store(str(stage))
        try:
            db = output.db
            db.execute("ATTACH ? AS preview", (analysis_db.as_uri() + "?mode=ro&immutable=1",))
            # A parser removal is not a revocation of an applied review. Other
            # removed rows remain available in the original and the preview diff.
            db.execute("""DELETE FROM findings WHERE (resource_id,host,start,end,source) IN
                (SELECT resource_id,host,start,end,source FROM preview.changes
                 WHERE change='removed' AND after_state='null')""")
            db.execute("""INSERT INTO findings SELECT resource_id,host,registered,host_type,start,end,line,col,source,method,evidence
                FROM preview.mentions WHERE true ON CONFLICT(resource_id,host,start,end,source) DO UPDATE SET
                registered=excluded.registered,host_type=excluded.host_type,line=excluded.line,col=excluded.col,
                method=excluded.method,evidence=excluded.evidence""")
            db.execute("""INSERT OR REPLACE INTO finding_classifications
                SELECT resource_id,host,start,end,source,address_type,category,reason FROM preview.mentions""")
            db.commit()
            generation = output.export(run).relative_to(stage)
        finally:
            output.close()
        if source_state(root) != meta["source_state"] or target.exists():
            raise ValueError("source, reviews or destination changed during publication")
        (stage / "analysis-origin.json").write_text(
            canonical({**meta, "analysis_sha256": checksum.read_text().strip()})
        )
        stage.rename(target)
    return {"output": str(target), "export": str(target / generation), "run": run}
