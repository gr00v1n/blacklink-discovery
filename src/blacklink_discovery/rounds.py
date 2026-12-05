"""Explicit collection membership, including persistent browser descendants."""

import re
import sys
import time


def attach(store, name, run):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", name):
        raise ValueError("round must be 1-80 letters, digits, underscores or hyphens")
    if not store.db.execute("SELECT 1 FROM runs WHERE id=?", (run,)).fetchone():
        raise ValueError("run does not exist")
    assigned = store.db.execute(
        """WITH RECURSIVE family(id) AS (
          SELECT ? UNION
          SELECT b.browser_run_id FROM browser_fallbacks b JOIN family f ON b.run_id=f.id
          WHERE b.browser_run_id IS NOT NULL UNION
          SELECT b.run_id FROM browser_fallbacks b JOIN family f ON b.browser_run_id=f.id
        ) SELECT round_name FROM round_runs WHERE run_id IN (SELECT id FROM family)
          AND round_name!=? LIMIT 1""",
        (run, name),
    ).fetchone()
    if assigned:
        raise ValueError("run already belongs to another round")
    store.db.execute("INSERT OR IGNORE INTO scan_rounds(name) VALUES(?)", (name,))
    store.db.execute("INSERT OR IGNORE INTO round_runs(round_name,run_id) VALUES(?,?)", (name, run))
    store.db.commit()


def members(store, name):
    exists = store.db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='round_runs'"
    ).fetchone()
    if not exists:
        raise ValueError("round does not exist")
    rows = store.db.execute(
        """WITH RECURSIVE selected(id) AS (
          SELECT run_id FROM round_runs WHERE round_name=?
          UNION
          SELECT b.browser_run_id FROM browser_fallbacks b JOIN selected s ON b.run_id=s.id
          WHERE b.browser_run_id IS NOT NULL
        ) SELECT id FROM selected ORDER BY id""",
        (name,),
    ).fetchall()
    if not rows:
        raise ValueError("round has no runs")
    return [row[0] for row in rows]


def inspect(store, name):
    from .supervise import status, verify

    runs = members(store, name)
    statuses, checks, hashes = [], [], {}
    for number, run in enumerate(runs, 1):
        started = time.monotonic()
        print(
            f"round={name} inspect {number}/{len(runs)} run={run} status",
            file=sys.stderr,
            flush=True,
        )
        report = status(store, run)
        statuses.append(report)
        print(f"round={name} run={run} verify", file=sys.stderr, flush=True)
        checks.append(verify(store, run, report=report, hashes=hashes))
        print(
            f"round={name} run={run} checked seconds={time.monotonic() - started:.2f}",
            file=sys.stderr,
            flush=True,
        )
    incomplete_imports = [
        row["run"]["id"]
        for row in statuses
        if row["run"]["label"] in {"katana-import", "katana-frontier"}
        and not store.db.execute(
            "SELECT 1 FROM run_events WHERE run_id=? AND event='import_finished'",
            (row["run"]["id"],),
        ).fetchone()
    ]
    return {
        "round": name,
        "run_ids": runs,
        "runs": statuses,
        "verification": checks,
        "incomplete_imports": incomplete_imports,
        "collection_complete": not incomplete_imports
        and all(
            row["workflow_exhausted"]
            and not any(child["state"] == "started" for child in row["browser_fallbacks"])
            for row in statuses
        ),
        "integrity_ok": all(row["integrity_ok"] for row in checks),
        "coverage_clear": all(row["coverage_clear"] for row in statuses),
        "review_pending_occurrences": sum(
            row["review_scopes"].get("review", 0) for row in statuses
        ),
    }


def finalize(directory, name, allow_remote, max_requests, *, retry_errors=False):
    from .opencode import workflow
    from .store import Store

    with_store = Store(directory, read_only=True)
    try:
        before = inspect(with_store, name)
    finally:
        with_store.close()
    if not before["collection_complete"] or not before["integrity_ok"]:
        raise ValueError("finish collection and repair integrity before round review")
    reports = []
    for run in before["run_ids"]:
        report = workflow(directory, run, allow_remote, max_requests, retry_errors=retry_errors)
        reports.append({"run_id": run, **report})
        if not report["complete"] and report.get("blocked", True):
            return {"round": name, "complete": False, "reviews": reports, "export": None}
    if any(not report["complete"] for report in reports):
        return {"round": name, "complete": False, "reviews": reports, "export": None}
    output = Store(directory, read_only=True)
    try:
        target = output.export(round_name=name)
        import json

        state = json.loads((target / "manifest.json").read_text())["round_status"]
        return {
            **state,
            "complete": state["review_pending_occurrences"] == 0,
            "reviews": reports,
            "export": str(target),
        }
    finally:
        output.close()
