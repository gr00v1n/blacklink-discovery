"""Offline shadow replay: python -m blacklink_discovery.browser_shadow COPY RUN [options]."""

import argparse
import hashlib
import json
import sqlite3
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

from .browser_policy import evidence, inert, pattern, raw_body
from .collect import references
from .markup import Markup
from .urls import authorized, canonical_url


def signals(text, url):
    refs = list(references(text, url, "html"))
    m = Markup(text)
    if m.broken:
        raise ValueError("incomplete markup")
    urls = {v[0] for v in refs}
    scripts = {v[0] for v in refs if v[2] == "script.src"}
    scripts.update(
        "inline:" + hashlib.sha256(text[a:b].encode()).hexdigest()
        for kind, a, b in m.scripts
        if kind != "css"
    )
    return {
        "requests": urls | {url},
        "hosts": {urlsplit(v).hostname for v in urls | {url}},
        "scripts": scripts,
        "dom_links": {v[0] for v in refs if v[2] == "a.href"},
    }


def replay(directory, run, depth=None, quota=None):
    from types import SimpleNamespace

    root = Path(directory).resolve()
    reader = SimpleNamespace(directory=root)
    db = sqlite3.connect((root / "discovery.sqlite").as_uri() + "?mode=ro", uri=True)
    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        row = db.execute("SELECT config FROM run_configs WHERE run_id=?", (run,)).fetchone()
        if row is None:
            raise ValueError("shadow replay requires a parent run with saved static configuration")
        config = json.loads(row[0])
        receipts = db.execute(
            "SELECT 1 FROM sqlite_master WHERE name='browser_receipts'"
        ).fetchone()
        states = Counter()
        examples = defaultdict(list)
        dimensions = {k: Counter() for k in ("requests", "hosts", "scripts", "dom_links")}
        used = Counter()
        baselines = defaultdict(set)
        rows = db.execute(
            """SELECT q.site,q.url,q.depth,b.state,b.browser_run_id FROM queue q LEFT JOIN browser_fallbacks b USING(run_id,site,url)
            WHERE q.run_id=? AND q.asset=0 AND q.state IN ('done','failed') AND EXISTS(SELECT 1 FROM resources r WHERE r.run_id=q.run_id AND r.site=q.site AND r.url=q.url AND r.kind='html' AND ((r.status=403 AND q.state='failed') OR (? AND r.status BETWEEN 200 AND 299))) ORDER BY q.depth,q.site,q.url""",
            (run, bool(config.get("browser_crawl"))),
        )
        for site, url, d, state, child in rows:
            path = urlsplit(url).path.lower()
            if (
                canonical_url(site) not in {canonical_url(s) for s in config["sites"]}
                or not authorized(url, site, False, set())
                or path.endswith(("robots.txt", ".xml", ".xml.gz"))
                or "sitemap" in path
            ):
                continue
            states["eligible"] += 1
            sig = pattern(site, url)
            static = {k: set() for k in dimensions}
            rules = set()
            valid = True
            attested = True
            observations = db.execute(
                "SELECT s.id,s.status,s.error,r.collector,r.evidence_path,r.encoding,r.error FROM static_requests s LEFT JOIN resources r ON r.id=s.resource_id AND r.run_id=s.run_id AND r.site=s.site AND r.url=s.url WHERE s.run_id=? AND s.site=? AND s.url=?",
                (run, site, url),
            ).fetchall()
            for rid, status, error, collector, path, enc, warn in observations:
                raw = raw_body(SimpleNamespace(directory=root), path)
                if raw is None or status != 200 or error or warn or collector != "static_received":
                    valid = False
                    continue
                try:
                    text = raw.decode(enc)
                    obs = signals(text, url)
                except (ValueError, TypeError, LookupError):
                    valid = False
                    continue
                rules.add(inert(text))
                attested = bool(
                    attested
                    and receipts
                    and db.execute(
                        "SELECT 1 FROM browser_receipts WHERE request_id=?", (rid,)
                    ).fetchone()
                )
                for k in obs:
                    static[k].update(obs[k])
            valid = valid and bool(observations)
            if (
                valid
                and db.execute(
                    """SELECT 1 FROM resources x WHERE x.run_id=? AND x.site=? AND x.url=? AND x.collector!='katana_url' AND x.collector NOT GLOB 'browser_*' AND (x.status IS NOT 200 OR COALESCE(x.error,'')!='' OR NOT EXISTS(SELECT 1 FROM static_requests s JOIN resources r ON s.resource_id=r.id WHERE s.run_id=x.run_id AND s.site=x.site AND s.url=x.url AND r.evidence_path=x.evidence_path)) LIMIT 1""",
                    (run, site, url),
                ).fetchone()
            ):
                valid = False
            features = None
            rule = None
            candidate = None
            if receipts:
                rule, features, _ = evidence(
                    SimpleNamespace(directory=root, db=db), (run, site, url), before_render=True
                )
            if depth is not None and d > depth:
                candidate = "depth"
            elif rule:
                candidate = "inert"
            elif valid and not attested and len(rules) == 1 and None not in rules:
                candidate = "body_only_unverified"
            elif (
                quota
                and features is not None
                and used[sig] >= quota
                and sig in baselines
                and features <= baselines[sig]
            ):
                candidate = "pattern"
            if not candidate:
                states["retained"] += 1
                if not valid or not attested:
                    states["static_uncertain"] += 1
                if state in ("started", "captured", "partial"):
                    used[sig] += 1
                if state == "captured" and features is not None:
                    baselines[sig].update(features)
                continue
            states[candidate] += 1
            static["requests"] = {
                u
                for u in static["requests"]
                if db.execute(
                    "SELECT 1 FROM static_requests WHERE run_id=? AND site=? AND url=? LIMIT 1",
                    (run, site, u),
                ).fetchone()
            }
            static["hosts"].update(
                v[0]
                for v in db.execute(
                    "SELECT DISTINCT f.host FROM resources r JOIN findings f ON f.resource_id=r.id WHERE r.run_id=? AND r.site=? AND r.url=? AND r.collector='static'",
                    (run, site, url),
                )
            )
            domrows = db.execute(
                "SELECT id,url,evidence_path,status,error FROM resources WHERE run_id=? AND site=? AND collector='browser_dom'",
                (child, url),
            ).fetchall()
            requests = db.execute(
                """SELECT o.url,o.resource_type,o.state,o.error,r.evidence_path,r.id,r.kind,r.encoding FROM request_observations o LEFT JOIN resources r ON r.id=o.resource_id AND r.url=o.url AND r.status=o.status AND COALESCE(r.error,'')='' AND r.collector='browser_response' AND r.run_id=? AND r.site=? AND EXISTS(SELECT 1 FROM edges e WHERE e.run_id=r.run_id AND e.site=r.site AND e.parent=? AND e.child=o.url AND e.relation='browser_response' AND e.parent_resource_id=r.id) WHERE o.run_id=? AND o.page=?""",
                (run, site, url, child, url),
            ).fetchall()
            dynamic = {k: set() for k in dimensions}

            def add_body(target, rid, body_url, path, encoding, kind, *, page=False):
                raw = raw_body(reader, path)
                if raw is None:
                    return False
                try:
                    text = raw.decode(encoding)
                    if kind == "html":
                        parsed = signals(text, body_url)
                        for k in (
                            ("hosts", "scripts", "dom_links") if page else ("hosts", "scripts")
                        ):
                            target[k].update(parsed[k])
                except (ValueError, TypeError, LookupError):
                    return False
                target["hosts"].update(
                    v[0]
                    for v in db.execute("SELECT host FROM findings WHERE resource_id=?", (rid,))
                )
                return True

            dom_ok = bool(domrows)
            for rid, du, path, status, error in domrows:
                if (
                    status != 200
                    or error
                    or not add_body(
                        dynamic, rid, du.removesuffix("#dom"), path, "utf8", "html", page=True
                    )
                ):
                    dom_ok = False
            net_ok = (
                valid
                and state == "captured"
                and bool(requests)
                and all(s in ("captured", "not_text") and not e for _, _, s, e, *_ in requests)
            )
            bodies_known = True
            scripts_known = True
            # A resource saved elsewhere in this run is not evidence this page
            # would have reached it without the browser observation under test.
            for u in static["requests"] | static["scripts"]:
                if not u.startswith(("http://", "https://")):
                    continue
                for sr, sk, se, sp, ss, err in db.execute(
                    "SELECT id,kind,encoding,evidence_path,status,error FROM resources WHERE run_id=? AND site=? AND url=? AND collector='static'",
                    (run, site, u),
                ):
                    if ss != 200 or err or not add_body(static, sr, u, sp, se, sk):
                        bodies_known = False
                    elif sk == "js":
                        static["scripts"].add(u)
            # Response evidence can be shared by several pages. Include every version
            # with a page edge, but never use one to repair a broken observation link.
            for rid, u, path, kind, enc in db.execute(
                """SELECT r.id,r.url,r.evidence_path,r.kind,r.encoding FROM edges e JOIN resources r ON r.id=e.parent_resource_id AND r.run_id=e.run_id AND r.site=e.site AND r.url=e.child AND r.collector='browser_response' WHERE e.run_id=? AND e.site=? AND e.parent=? AND e.relation='browser_response'""",
                (run, site, url),
            ):
                if not add_body(dynamic, rid, u, path, enc, kind):
                    bodies_known = False
                elif kind == "js":
                    dynamic["scripts"].add(u)
                    versions = {
                        p[0]
                        for p in db.execute(
                            "SELECT evidence_path FROM resources WHERE run_id=? AND site=? AND url=? AND collector='static' AND status=200",
                            (run, site, u),
                        )
                    }
                    if versions and path not in versions:
                        dynamic["scripts"].add("version:" + u + ":" + path)
            for u, t, obs_state, _, script_path, rid, kind, encoding in requests:
                dynamic["requests"].add(u)
                dynamic["hosts"].add(urlsplit(u).hostname)
                if obs_state == "captured" and not add_body(
                    dynamic, rid, u, script_path, encoding, kind
                ):
                    bodies_known = False
                if t == "script":
                    dynamic["scripts"].add(u)
                    if u in static["scripts"]:
                        paths = [
                            v[0]
                            for v in db.execute(
                                "SELECT evidence_path FROM resources WHERE run_id=? AND site=? AND url=? AND collector='static' AND status=200 AND COALESCE(error,'')=''",
                                (run, site, u),
                            )
                        ]
                        if not paths or any(
                            raw_body(SimpleNamespace(directory=root), p) is None
                            for p in [script_path, *paths]
                        ):
                            scripts_known = False
                        elif script_path not in paths:
                            dynamic["scripts"].add("version:" + u + ":" + script_path)
            for k, c in dimensions.items():
                ok = (
                    net_ok
                    if k == "requests"
                    else dom_ok
                    if k == "dom_links"
                    else net_ok and dom_ok and bodies_known
                )
                extra = sorted(v for v in dynamic[k] - static[k] if v)
                if valid and extra and state in ("captured", "partial", "started"):
                    if len(examples[k]) < 10:
                        examples[k].append(
                            {
                                "site": site,
                                "url": url,
                                "reason": candidate,
                                "state": state,
                                "values": extra[:10],
                            }
                        )
                    if state != "captured":
                        c["partial_with_dynamic_only"] += 1
                if not valid or state != "captured" or (not ok and not extra):
                    c["missing_pages"] += 1
                    continue
                if k == "scripts" and not scripts_known and not extra:
                    c["missing_pages"] += 1
                    continue
                c["comparable_pages"] += 1
                if extra:
                    c["pages_with_dynamic_only"] += 1
        return {
            "counts": dict(states),
            "examples": dict(examples),
            "partial_with_dynamic_only": {
                k: c["partial_with_dynamic_only"] for k, c in dimensions.items()
            },
            "dimensions": {
                k: {
                    "comparable_pages": c["comparable_pages"],
                    "missing_pages": c["missing_pages"],
                    "pages_with_dynamic_only": c["pages_with_dynamic_only"]
                    if c["comparable_pages"]
                    else None,
                }
                for k, c in dimensions.items()
            },
            "note": "Per-page comparison against saved static references and directly linked static responses. Later browser-fed discoveries and deeper static paths cannot establish whole-site counterfactual coverage. Body-only candidates lack response-header attestation. Partial positive evidence is reported separately and is not a clean comparison.",
        }
    finally:
        db.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory")
    p.add_argument("run", type=int)
    p.add_argument("--max-depth", type=int)
    p.add_argument("--sample-per-pattern", type=int)
    a = p.parse_args()
    print(
        json.dumps(
            replay(a.directory, a.run, a.max_depth, a.sample_per_pattern),
            ensure_ascii=False,
            indent=2,
        )
    )
