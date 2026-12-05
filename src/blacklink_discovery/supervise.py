"""Machine-readable supervision contracts. No network requests in inspection commands."""

import asyncio
import hashlib
import json
from importlib.metadata import version
from urllib.parse import urlsplit

from .browser_policy import Samples, evidence, pattern
from .collect import crawl, enqueue, process, record_expansion, redirect_contexts
from .static_http import DEFAULT_FINGERPRINTS, validate_fingerprints
from .store import Store
from .trap_guard import (
    budget_paused,
    enabled,
    initialize_frontier,
    raw_katana_frontier,
    site_budget,
    unfetched_aliases,
)
from .urls import authorized, canonical_url, non_text_url, normalize_hosts


def require_run(store: Store, run: int):
    row = store.db.execute("SELECT * FROM runs WHERE id=?", (run,)).fetchone()
    if row is None:
        raise ValueError(f"run {run} does not exist")
    return row


def event(store: Store, run: int, name: str, detail: str = ""):
    store.db.execute(
        "INSERT INTO run_events(run_id,event,detail) VALUES(?,?,?)", (run, name, detail)
    )
    store.db.commit()


def save_config(store: Store, run: int, config: dict):
    require_run(store, run)
    config = dict(config, tool_version=version("blacklink-discovery"))
    config.setdefault("user_agent", None)
    config["fingerprints"] = validate_fingerprints(config.get("fingerprints", DEFAULT_FINGERPRINTS))
    with store.db:
        # The insert opens the transaction; the guarded config is not visible
        # until its frontier schema has also been installed successfully.
        store.db.execute("INSERT INTO run_configs VALUES(?,?)", (run, json.dumps(config)))
        if enabled(config):
            initialize_frontier(store.db)


def load_config(store: Store, run: int) -> dict:
    require_run(store, run)
    row = store.db.execute("SELECT config FROM run_configs WHERE run_id=?", (run,)).fetchone()
    if row is None:
        raise ValueError(
            "no saved static configuration; resume via scan with explicitly authorized sites"
        )
    return json.loads(row[0])


def coverage(store: Store, run: int) -> dict:
    row = require_run(store, run)
    counts = dict(
        store.db.execute("SELECT state,COUNT(*) FROM queue WHERE run_id=? GROUP BY state", (run,))
    )
    config_row = store.db.execute(
        "SELECT config FROM run_configs WHERE run_id=?", (run,)
    ).fetchone()
    fallback = (
        [
            dict(item)
            for item in store.db.execute(
                "SELECT site,url,browser_run_id,state FROM browser_fallbacks WHERE run_id=? ORDER BY site,url",
                (run,),
            )
        ]
        if store.db.execute("SELECT 1 FROM sqlite_master WHERE name='browser_fallbacks'").fetchone()
        else []
    )
    config = json.loads(config_row[0]) if config_row else None
    aliases = unfetched_aliases(store, run, config["sites"]) if config and enabled(config) else None
    limit = config.get("site_queue_limit") if config else None
    budget = site_budget(store, run, limit) if limit else {}
    paused = budget_paused(budget)
    exhausted = counts.get("pending", 0) == 0
    browser_pending = (
        len(browser_candidates(store, run, config))
        if config and (config.get("browser_crawl") or config.get("browser_fallback"))
        else 0
    )
    return {
        "run": dict(row),
        **(
            {
                "browser_skip_reasons": dict(
                    store.db.execute(
                        "SELECT p.reason,COUNT(*) FROM browser_policy_pages p JOIN browser_fallbacks b USING(run_id,site,url) WHERE p.run_id=? AND b.state IN ('skipped_browser_inert','skipped_browser_depth','skipped_browser_pattern') GROUP BY p.reason",
                        (run,),
                    )
                )
            }
            if config
            and (
                config.get("browser_skip_inert")
                or config.get("browser_sample_per_pattern")
                or config.get("browser_max_depth") is not None
            )
            else {}
        ),
        "config": config,
        "queue": counts,
        **({"queue_aliases_unfetched": aliases} if aliases is not None else {}),
        **({"site_queue_budget": budget, "queue_budget_paused": paused} if limit else {}),
        "browser_fallbacks": fallback,
        "browser_pending": browser_pending,
        "queue_exhausted": exhausted,
        "workflow_exhausted": exhausted and browser_pending == 0,
        "coverage_clear": bool(counts)
        and not aliases
        and all(state in {"done", "skipped_type"} for state in counts)
        and all(item["state"] == "captured" for item in fallback)
        and browser_pending == 0,
    }


def status(store: Store, run: int) -> dict:
    report = coverage(store, run)
    latest = store.db.execute(
        "SELECT time,event,detail FROM run_events WHERE run_id=? ORDER BY id DESC LIMIT 1", (run,)
    ).fetchone()
    tables = {r[0] for r in store.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    stats = store.db.execute(
        "SELECT review_scope,COUNT(*),COUNT(DISTINCT CASE WHEN decision='hostname' THEN host END) "
        "FROM effective_findings WHERE run_id=? GROUP BY review_scope",
        (run,),
    ).fetchall()
    return {
        **report,
        "review_scopes": {scope: count for scope, count, _ in stats},
        "resources": store.db.execute(
            "SELECT COUNT(*) FROM resources WHERE run_id=?", (run,)
        ).fetchone()[0],
        "findings": sum(count for _, count, _ in stats),
        # Confirmed hosts all belong to the 'decided' scope.
        "domains": sum(hosts for _, _, hosts in stats),
        "last_event": dict(latest) if latest else None,
        "jev": [
            dict(item)
            for item in store.db.execute(
                "SELECT time,event,detail FROM run_events WHERE run_id=? "
                "AND event IN ('jev_pending','jev_started','jev_finished','jev_error') ORDER BY id DESC LIMIT 1",
                (run,),
            )
        ],
        "request_observations": dict(
            store.db.execute(
                "SELECT state,COUNT(*) FROM request_observations WHERE run_id=? GROUP BY state",
                (run,),
            )
        )
        if "request_observations" in tables
        else {},
        "static_requests": [
            dict(item)
            for item in store.db.execute(
                "SELECT fingerprint,status,COUNT(*) AS count FROM static_requests WHERE run_id=? GROUP BY fingerprint,status",
                (run,),
            )
        ]
        if "static_requests" in tables
        else [],
        "note": "Queue exhaustion is not a claim of whole-site completeness; process liveness must be checked separately.",
    }


def failures(store: Store, run: int, limit: int, offset: int = 0) -> dict:
    require_run(store, run)
    rows = store.db.execute(
        "SELECT q.site,q.url,q.state,q.error,COALESCE(a.count,0) AS attempts FROM queue q "
        "LEFT JOIN attempts a ON a.run_id=q.run_id AND a.site=q.site AND a.url=q.url "
        "WHERE q.run_id=? AND q.state NOT IN ('done','pending') ORDER BY q.site,q.url LIMIT ? OFFSET ?",
        (run, limit, offset),
    ).fetchall()
    total = store.db.execute(
        "SELECT COUNT(*) FROM queue WHERE run_id=? AND state NOT IN ('done','pending')", (run,)
    ).fetchone()[0]
    return {
        "run_id": run,
        "total": total,
        "items": [dict(row) for row in rows],
        "truncated": total > offset + len(rows),
        "offset": offset,
        "next_offset": offset + len(rows) if offset + len(rows) < total else None,
    }


def retry(store: Store, run: int, max_attempts: int, urls: list[str]) -> dict:
    # Retry only queues requests; resume performs the actual network work.
    load_config(store, run)
    rows = store.db.execute(
        "SELECT q.site,q.url,COALESCE(a.count,0) AS attempts FROM queue q LEFT JOIN attempts a "
        "ON a.run_id=q.run_id AND a.site=q.site AND a.url=q.url WHERE q.run_id=? AND q.state='failed'",
        (run,),
    ).fetchall()
    selected = [
        row
        for row in rows
        if "#sourcesContent/" not in row["url"]
        and row["attempts"] < max_attempts
        and (not urls or row["url"] in urls)
    ]
    for row in selected:
        store.db.execute(
            "UPDATE queue SET state='pending',error=NULL WHERE run_id=? AND site=? AND url=?",
            (run, row["site"], row["url"]),
        )
    event(
        store,
        run,
        "retry_queued",
        json.dumps({"count": len(selected), "max_attempts": max_attempts}),
    )
    return {"run_id": run, "queued": len(selected), "network_started": False}


def merge_browser(store: Store, run: int, browser_run: int, site: str, depth: int, config: dict):
    # Import successful response and DOM evidence into the original site's queue.
    # Failed challenge documents are retained in their browser batch, never expanded.
    rows = store.db.execute(
        "SELECT r.*,t.path AS text_path FROM resources r JOIN text_views t ON t.resource_id=r.id "
        "WHERE r.run_id=? AND r.collector='browser_dom' AND r.status>=200 AND r.status<300",
        (browser_run,),
    ).fetchall()
    for row in rows:
        if not authorized(
            row["url"], site, row["kind"] != "html", normalize_hosts(config["asset_hosts"])
        ):
            continue
        mentions = store.resource_mentions(row["id"])
        resource = process(
            store,
            run,
            site,
            row["url"],
            (store.directory / row["evidence_path"]).read_bytes(),
            (store.directory / row["text_path"]).read_bytes().decode("utf-8"),
            row["kind"],
            depth + browser_depth(store, browser_run, row["url"]),
            config["depth"],
            normalize_hosts(config["asset_hosts"]),
            row["status"],
            collector="browser_supplement",
            encoding=row["encoding"],
            mentions=mentions,
            parent_resource_id=row["id"] if enabled(config) else 0,
            config=config,
        )
        store.edge(
            run, site, row["url"], row["url"], "browser_supplement", parent_resource_id=row["id"]
        )
        event(
            store,
            run,
            "browser_merged",
            json.dumps(
                {
                    "browser_run_id": browser_run,
                    "resource_id": resource,
                    "source_resource_id": row["id"],
                }
            ),
        )


def browser_depth(store: Store, run: int, url: str) -> int:
    row = store.db.execute(
        "SELECT depth FROM browser_depths WHERE run_id=? AND url=?", (run, canonical_url(url))
    ).fetchone()
    return row[0] if row else 0


def replay_expansions(store: Store, run: int, config: dict):
    # A shorter discovered path changes expansion eligibility, not the HTTP request outcome.
    guarded = enabled(config)
    limit = config.get("site_queue_limit")
    hosts = normalize_hosts(config["asset_hosts"])
    origin_depth = (
        "COALESCE((SELECT MIN(a.navigation_depth) FROM frontier_aliases a "
        "WHERE a.run_id=origin.run_id AND a.site=origin.site AND a.representative=origin.url),origin.depth)"
        if guarded
        else "origin.depth"
    )
    # The import traversal deserialized each raw URL independently. Re-evaluate a
    # trusted capture only at that URL's depth, never at an alias representative's.
    katana = bool(config.get("katana_sha256"))
    exact_import = raw_katana_frontier(config)
    katana_eligible = (
        "e.resource_id IS NOT NULL" if exact_import else "q.state IN ('pending','done','failed')"
    )
    raw_depth = (
        "CASE WHEN r.collector='katana' THEN "
        "(SELECT MIN(a.depth) FROM frontier_aliases a WHERE a.run_id=r.run_id AND a.site=r.site AND a.url=r.url) "
        "ELSE q.depth END"
        if exact_import
        else "q.depth"
    )
    while True:
        redirected = False
        if guarded:
            for edge in store.db.execute(
                """SELECT e.site,e.parent,e.child,h.id,q.depth,q.asset,x.depth AS expanded
                FROM edges e JOIN resources h ON h.id=e.parent_resource_id AND h.collector='static_header'
                JOIN queue q ON q.run_id=e.run_id AND q.site=e.site AND q.url=e.parent
                LEFT JOIN expansions x ON x.resource_id=h.id
                WHERE e.run_id=? AND e.relation='redirect' AND h.status IN (301,302,303,307,308)
                AND e.parent!=e.child AND (x.depth IS NULL OR q.depth<x.depth)""",
                (run,),
            ).fetchall():
                site, source, target, header, depth, asset, expanded = edge
                if site not in config["sites"] or non_text_url(target):
                    continue
                contexts = redirect_contexts(
                    store, run, site, source, target, depth, asset, hosts, config
                )
                if not contexts or (
                    expanded is not None and min(level for level, _ in contexts) >= expanded
                ):
                    continue
                for context in contexts:
                    redirected |= enqueue(
                        store, run, site, target, *context, config=config, redirect=True
                    )
                record_expansion(store, header, min(level for level, _ in contexts))
                if limit and budget_paused(site_budget(store, run, limit)):
                    return
        rows = store.db.execute(
            "WITH candidates AS (SELECT r.*,t.path AS text_path, "
            f"MIN(COALESCE(CASE WHEN NOT ? OR r.collector!='browser_supplement' THEN {raw_depth} END,2147483647), "
            f"COALESCE({origin_depth}+COALESCE(bd.depth,0),2147483647)) AS depth, "
            "e.depth AS expanded_depth FROM resources r "
            "JOIN text_views t ON t.resource_id=r.id "
            "LEFT JOIN queue q ON q.run_id=r.run_id AND q.site=r.site "
            "AND (r.url=q.url OR r.url=q.url||'#dom') "
            "LEFT JOIN resources source ON source.id=r.parent_resource_id "
            "LEFT JOIN browser_fallbacks b ON b.run_id=r.run_id AND b.site=r.site "
            "AND b.browser_run_id=source.run_id "
            "LEFT JOIN queue origin ON origin.run_id=b.run_id AND origin.site=b.site AND origin.url=b.url "
            "LEFT JOIN browser_depths bd ON bd.run_id=source.run_id "
            "AND (source.url=bd.url OR source.url=bd.url||'#dom') "
            "LEFT JOIN expansions e ON e.resource_id=r.id "
            "WHERE r.run_id=? AND r.status>=200 AND r.status<300 "
            "AND (r.collector IN ('static','browser_supplement') OR "
            f"(? AND r.collector='katana' AND COALESCE(r.error,'')='' AND {katana_eligible}))) "
            "SELECT * FROM candidates WHERE depth<2147483647 AND (expanded_depth IS NULL OR depth<expanded_depth) ORDER BY depth,id",
            (guarded, run, katana),
        ).fetchall()
        if not rows:
            if redirected:
                continue
            return
        for row in rows:
            try:
                resource = process(
                    store,
                    run,
                    row["site"],
                    row["url"],
                    (store.directory / row["evidence_path"]).read_bytes(),
                    (store.directory / row["text_path"]).read_bytes().decode("utf-8"),
                    row["kind"],
                    row["depth"],
                    config["depth"],
                    hosts,
                    row["status"],
                    collector=row["collector"],
                    encoding=row["encoding"],
                    parent_resource_id=row["parent_resource_id"],
                    mentions=store.resource_mentions(row["id"]),
                    config=config,
                )
                if resource is None:
                    # Old batches may contain binary records; do not replay them forever.
                    record_expansion(store, row["id"], row["depth"])
            except ValueError as error:
                event(
                    store,
                    run,
                    "expansion_failed",
                    json.dumps({"resource_id": row["id"], "error": str(error)}),
                )
            if limit and budget_paused(site_budget(store, run, limit)):
                return


def resume(store: Store, run: int, max_urls: int = 0, *, raise_site_queue_limit=None):
    config = load_config(store, run)
    if (
        "katana_sha256" in config
        and not store.db.execute(
            "SELECT 1 FROM run_events WHERE run_id=? AND event='import_finished'", (run,)
        ).fetchone()
    ):
        raise ValueError("unfinished Katana import; repeat the scan with the same seed snapshots")
    limit = config.get("site_queue_limit")
    if raise_site_queue_limit is not None:
        if limit is None or raise_site_queue_limit <= limit:
            raise ValueError("--raise-site-queue-limit must exceed a previously configured limit")
        config["site_queue_limit"] = raise_site_queue_limit
        store.db.execute(
            "UPDATE run_configs SET config=? WHERE run_id=?", (json.dumps(config), run)
        )
        event(
            store,
            run,
            "site_queue_limit_raised",
            json.dumps({"from": limit, "to": raise_site_queue_limit}),
        )
        limit = raise_site_queue_limit
    event(store, run, "started", "resume with saved authorization and configuration")
    try:
        used = 0
        while True:
            if limit and budget_paused(site_budget(store, run, limit)):
                break
            replay_expansions(store, run, config)
            if limit and budget_paused(site_budget(store, run, limit)):
                break
            before = store.db.execute(
                "SELECT COALESCE(SUM(count),0) FROM attempts WHERE run_id=?", (run,)
            ).fetchone()[0]
            crawl(
                store,
                run,
                config["sites"],
                config["depth"],
                config["delay"],
                normalize_hosts(config["asset_hosts"]),
                config["max_bytes"],
                max_urls - used if max_urls else 0,
                config.get("user_agent"),
                config.get("fingerprints", DEFAULT_FINGERPRINTS),
            )
            after = store.db.execute(
                "SELECT COALESCE(SUM(count),0) FROM attempts WHERE run_id=?", (run,)
            ).fetchone()[0]
            used += after - before
            if limit and budget_paused(site_budget(store, run, limit)):
                break
            if config.get("browser_fallback") or config.get("browser_crawl"):
                browser_wave(store, run, config)
            if limit and budget_paused(site_budget(store, run, limit)):
                break
            replay_expansions(store, run, config)
            report = coverage(store, run)
            if (
                report.get("queue_budget_paused")
                or (max_urls and used >= max_urls)
                or (
                    not report["queue"].get("pending")
                    and (not enabled(config) or not report["browser_pending"])
                )
            ):
                break
    except KeyboardInterrupt:
        store.db.rollback()
        event(store, run, "interrupted", "pending queue retained")
        raise
    except Exception:
        store.db.rollback()
        event(store, run, "error", "resume failed; inspect process logs")
        raise
    report = coverage(store, run)
    event(
        store,
        run,
        "queue_exhausted" if report["queue_exhausted"] else "paused",
        "site queue budget reached; resume with --raise-site-queue-limit N"
        if report.get("queue_budget_paused")
        else "check coverage before declaring completion",
    )
    if config.get("jev_review") and report["workflow_exhausted"]:
        event(
            store,
            run,
            "jev_pending",
            "collection complete; run offline jev-plan and explicitly approve remote review",
        )


def browser_candidates(store: Store, run: int, config: dict):
    approved = {canonical_url(site) for site in config["sites"]}
    revisit = ""
    if config.get("browser_skip_inert") or config.get("browser_sample_per_pattern"):
        revisit = " OR (b.state IN ('skipped_browser_inert','skipped_browser_pattern') AND EXISTS (SELECT 1 FROM browser_policy_pages p JOIN static_requests s USING(run_id,site,url) WHERE p.run_id=q.run_id AND p.site=q.site AND p.url=q.url AND s.id>p.request_id))"
        revisit += " OR (b.state IN ('skipped_browser_inert','skipped_browser_pattern') AND EXISTS(SELECT 1 FROM resources x WHERE x.run_id=q.run_id AND x.site=q.site AND x.url=q.url AND x.collector NOT IN ('browser_url','katana_url','static','static_received') AND (x.status IS NOT 200 OR COALESCE(x.error,'')!='' OR NOT EXISTS(SELECT 1 FROM resources s WHERE s.run_id=q.run_id AND s.site=q.site AND s.url=q.url AND s.collector='static_received' AND s.evidence_path=x.evidence_path))))"
    rand_proof = (config.get("static_rand_routes") or config.get("jsf_prefixes")) and config.get(
        "browser_sample_per_pattern"
    )
    if rand_proof:
        revisit += " OR b.state='skipped_browser_pattern'"
    navigation = (
        "COALESCE((SELECT MIN(navigation_depth) FROM frontier_aliases a WHERE "
        "a.run_id=q.run_id AND a.site=q.site AND a.representative=q.url),CASE WHEN q.asset=0 THEN q.depth END)"
        if enabled(config)
        else "CASE WHEN q.asset=0 THEN q.depth END"
    )
    rows = store.db.execute(
        f"SELECT DISTINCT r.site,r.url,{navigation} AS depth,b.state FROM resources r JOIN queue q ON q.run_id=r.run_id AND q.site=r.site AND q.url=r.url LEFT JOIN browser_fallbacks b USING(run_id,site,url) WHERE r.run_id=? AND ((r.status=403 AND q.state='failed') OR (? AND r.status>=200 AND r.status<300)) AND r.kind='html' AND q.state IN ('failed','done') AND (b.state IS NULL OR b.state='started' OR (b.state='skipped_browser_depth' AND {navigation}<=?)"
        + revisit
        + ") AND depth IS NOT NULL ORDER BY depth,r.site,r.url",
        (run, bool(config.get("browser_crawl")), config.get("browser_max_depth")),
    ).fetchall()
    selected = []
    for row in rows:
        if row["depth"] is None:
            continue
        path = urlsplit(row["url"]).path.lower()
        if (
            canonical_url(row["site"]) not in approved
            or not authorized(row["url"], row["site"], False, set())
            or path.endswith(("robots.txt", ".xml", ".xml.gz"))
            or "sitemap" in path
        ):
            continue
        if rand_proof and row["state"] == "skipped_browser_pattern":
            key = run, row["site"], row["url"]
            prior = store.db.execute(
                "SELECT features,request_id FROM browser_policy_pages WHERE run_id=? AND site=? AND url=?",
                key,
            ).fetchone()
            _, features, stamp = evidence(store, key, config=config)
            if (
                prior
                and prior[0] is not None
                and features == set(json.loads(prior[0]))
                and stamp == prior[1]
            ):
                continue
        selected.append(row)
    return selected


def browser_wave(store: Store, run: int, config: dict):
    from .browser import collect_browser

    depth = config.get("browser_max_depth")
    quota = config.get("browser_sample_per_pattern")
    limit = config.get("site_queue_limit")
    if limit and budget_paused(site_budget(store, run, limit)):
        return
    samples = Samples(store, run, config) if quota else None
    for row in browser_candidates(store, run, config):
        key = run, row["site"], row["url"]
        sig = pattern(*key[1:], config=config)
        render_reason = "render"
        reason, features, stamp = None, None, 0
        if depth is not None and row["depth"] > depth:
            reason = "depth"
        elif samples or config.get("browser_skip_inert"):
            rule, features, stamp = evidence(store, key, config=config)
            if row["state"] != "started":
                if rule and config.get("browser_skip_inert"):
                    reason = rule
                elif samples and samples.limited(sig, quota, features):
                    reason = "pattern"
                elif samples and samples.used[sig] >= quota:
                    render_reason = (
                        "missing_evidence"
                        if features is None
                        else "no_successful_baseline"
                        if sig not in samples.baselines
                        else "new_host_or_script"
                    )
        state = (
            "skipped_browser_" + (reason if reason in ("depth", "pattern") else "inert")
            if reason
            else "started"
        )
        if depth is not None or samples or config.get("browser_skip_inert"):
            store.db.execute(
                "INSERT OR REPLACE INTO browser_policy_pages VALUES(?,?,?,?,?,?,?)",
                (
                    *key,
                    sig,
                    reason or render_reason,
                    stamp,
                    json.dumps(sorted(features)) if features is not None else None,
                ),
            )
        store.db.execute(
            "INSERT INTO browser_fallbacks(run_id,site,url,state) VALUES(?,?,?,?) ON CONFLICT(run_id,site,url) DO UPDATE SET state=excluded.state",
            (*key, state),
        )
        if reason:
            continue
        if samples and row["state"] != "started":
            samples.used[sig] += 1
        event(store, run, "fallback_started", row["url"])
        previous = store.db.execute(
            "SELECT browser_run_id FROM browser_fallbacks WHERE run_id=? AND site=? AND url=?",
            (run, row["site"], row["url"]),
        ).fetchone()[0]
        supplemental = previous or asyncio.run(
            collect_browser(
                store,
                row["url"],
                None,
                config.get("browser_chrome"),
                3,
                normalize_hosts(config["asset_hosts"]),
                parent_run=run,
                parent_site=row["site"],
            )
        )
        result = coverage(store, supplemental)
        current_depth = store.db.execute(
            "SELECT depth FROM queue WHERE run_id=? AND site=? AND url=?",
            (run, row["site"], row["url"]),
        ).fetchone()[0]
        merge_browser(
            store,
            run,
            supplemental,
            row["site"],
            row["depth"] if enabled(config) else current_depth,
            config,
        )
        state = "captured" if result["coverage_clear"] else "partial"
        if samples and state == "captured" and features is not None:
            samples.baselines[sig].update(features)
        store.db.execute(
            "UPDATE browser_fallbacks SET browser_run_id=?,state=? WHERE run_id=? AND site=? AND url=?",
            (supplemental, state, run, row["site"], row["url"]),
        )
        event(
            store,
            run,
            "fallback_" + state,
            json.dumps({"url": row["url"], "browser_run_id": supplemental}),
        )
        if limit and budget_paused(site_budget(store, run, limit)):
            break
    store.db.commit()


def verify(store: Store, run: int, *, report=None, hashes=None) -> dict:
    require_run(store, run)
    hashes = {} if hashes is None else hashes
    issues = []
    checked = 0
    resources = store.db.execute(
        "SELECT r.*,t.path AS text_path FROM resources r LEFT JOIN text_views t ON t.resource_id=r.id WHERE r.run_id=?",
        (run,),
    )
    root = store.directory.resolve()
    for resource in resources:
        checked += 1
        text = None
        for field in ("evidence_path", "text_path"):
            relative = resource[field]
            path = (root / relative).resolve() if relative else None
            if path is None or not path.is_relative_to(root) or not path.is_file():
                issues.append({"resource": resource["id"], "problem": f"missing/unsafe {field}"})
                continue
            expected = path.name.removesuffix(".utf8")
            stat = path.stat()
            key = (path, stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
            data = None
            if key not in hashes:
                data = path.read_bytes()
                hashes[key] = hashlib.sha256(data).hexdigest()
            if hashes[key] != expected:
                issues.append({"resource": resource["id"], "problem": f"hash mismatch: {field}"})
            if field == "text_path":
                try:
                    if data is None:
                        data = path.read_bytes()
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    issues.append({"resource": resource["id"], "problem": "invalid UTF-8 view"})
        findings = store.db.execute(
            "SELECT start,end,line,col FROM findings WHERE resource_id=?", (resource["id"],)
        ).fetchall()
        if text is not None and findings:
            from .text import Positions

            positions = Positions(text)
            legacy_positions = (
                Positions(text, legacy=True)
                if dict(resource).get("collector", "legacy") == "legacy"
                else None
            )
            for finding in findings:
                a, b = finding["start"], finding["end"]
                if (
                    not 0 <= a < b <= len(text)
                    or (
                        finding["line"],
                        finding["col"],
                    )
                    != positions.locate(a)
                    and (
                        legacy_positions is None
                        or (finding["line"], finding["col"]) != legacy_positions.locate(a)
                    )
                ):
                    issues.append(
                        {"resource": resource["id"], "problem": "invalid evidence position"}
                    )
    report = coverage(store, run) if report is None else report
    return {
        "run_id": run,
        "integrity_ok": not issues,
        "checked_resources": checked,
        "issues": issues,
        "coverage_clear": report["coverage_clear"],
        "queue": report["queue"],
        "note": "Integrity validates stored evidence, not extraction recall, authentication or whole-site coverage.",
    }
