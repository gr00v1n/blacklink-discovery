"""Opt-in scheduling and sampling policy; its keys are never request URLs."""

import json
import re
from urllib.parse import urlsplit, urlunsplit

from .urls import canonical_url

SESSION = re.compile(r";jsessionid=[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*(?=[;/]|$)")
STATIC_KEYS = {"ln", "v", "version", "rand"}
VALUE = re.compile(r"(?:[A-Za-z0-9_.~-]|%[0-9A-Fa-f]{2})+")
JSF_POLICY = "jsf-prefix-v1"
KATANA_BUDGET_PIN = "katana_initial_site_queue_limit"
PATH_SEGMENT = re.compile(r"[A-Za-z0-9_.~-]+(?:;[A-Za-z0-9_.~=-]+)*")
JSF_ASSET_FIELDS = {
    "ln": r"[A-Za-z0-9_.~/-]+",
    "v": r"[A-Za-z0-9_.~-]+",
    "version": r"[A-Za-z0-9_.~-]+",
    "rand": r"[0-9]+",
}
JSF_FIELDS = {
    "StudyPage.xhtml": {
        "studyId": r"[0-9]+",
        "vdcId": r"[0-9]+",
        "versionNumber": r"[0-9]+(?:\.[0-9]+)*",
        "globalId": r"hdl:[A-Za-z0-9_.~-]+/[A-Za-z0-9_.~/-]+",
        "studyListingIndex": r"[0-9]+(?:_[A-Za-z0-9_.-]+)?",
        "tab": r"[A-Za-z0-9_-]+",
    },
    "StudyListingPage.xhtml": {
        "mode": r"[12]",
        "collectionId": r"[0-9]+",
        "vdcId": r"[0-9]+",
        "studyListingIndex": r"[0-9]+(?:_[A-Za-z0-9_.-]+)?",
    },
    "SubsettingPage.xhtml": {
        "dtId": r"[0-9]+",
        "vdcId": r"[0-9]+",
        "versionNumber": r"[0-9]+(?:\.[0-9]+)*",
        "studyListingIndex": r"[0-9]+(?:_[A-Za-z0-9_.-]+)?",
    },
    "LoginPage.xhtml": {
        "redirect": r"(?:true|false)",
        "vdcId": r"[0-9]+",
    },
}


def initialize_frontier(db):
    # Use individual statements so the run configuration and schema commit together.
    db.execute("""CREATE TABLE IF NOT EXISTS frontier_aliases(
        run_id INTEGER,site TEXT,url TEXT,schedule_key TEXT,representative TEXT,
        depth INTEGER,asset_depth INTEGER,navigation_depth INTEGER,
        PRIMARY KEY(run_id,site,url,schedule_key))""")
    db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS frontier_representatives
        ON frontier_aliases(run_id,site,schedule_key) WHERE url=representative""")
    db.execute("""CREATE INDEX IF NOT EXISTS frontier_alias_source
        ON frontier_aliases(run_id,site,representative)""")


def static_path(path):
    return (
        path.rsplit("/", 1)[-1].split(";", 1)[0].lower().endswith((".js", ".mjs", ".cjs", ".css"))
    )


def routes(values, *, static=False):
    result = set()
    for value in values:
        route = canonical_url(value)
        path = urlsplit(route).path
        if (
            "?" in value
            or "#" in value
            or any(c.isspace() for c in value)
            or ";jsessionid=" in path
            or (static and not static_path(path))
        ):
            raise ValueError(
                "trap routes must be exact origin+path URLs without a session, query or fragment; rand routes must be JS/CSS"
            )
        result.add(route)
    return sorted(result)


def jsf_prefixes(values, sites):
    origins = {(p.scheme, p.netloc) for p in map(urlsplit, sites)}
    result = set()
    for value in values:
        url = canonical_url(value)
        p = urlsplit(url)
        if (
            any(c in value for c in "?#;")
            or any(c.isspace() for c in value)
            or (p.scheme, p.netloc) not in origins
            or p.path == "/"
            or not p.path.endswith("/")
            or not safe_jsf_path(p.path[:-1])
        ):
            raise ValueError(
                "--jsf-prefix requires an exact seed origin and a non-root directory ending in /"
            )
        result.add(url)
    return sorted(result)


def saved_config(store, run):
    row = store.db.execute("SELECT config FROM run_configs WHERE run_id=?", (run,)).fetchone()
    return json.loads(row[0]) if row else {}


def enabled(config):
    return any(
        config.get(k)
        for k in ("jsessionid_routes", "static_rand_routes", "site_queue_limit", "jsf_prefixes")
    )


def raw_katana_frontier(config):
    return bool(config.get("katana_sha256")) and (
        KATANA_BUDGET_PIN in config or bool(config.get("jsf_prefixes"))
    )


def safe_jsf_path(path):
    return all(
        PATH_SEGMENT.fullmatch(segment) and segment.split(";", 1)[0] not in {".", ".."}
        for segment in path[1:].split("/")
    )


def jsf_target(p, config):
    """Recognize eligible raw paths, before any matrix or query normalization."""
    if not safe_jsf_path(p.path):
        return None
    clean_segments = [segment.split(";", 1)[0] for segment in p.path[1:].split("/")]
    clean_path = "/" + "/".join(clean_segments)
    within_prefix = any(
        (p.scheme, p.netloc) == (prefix.scheme, prefix.netloc)
        and (clean_path.startswith(prefix.path) or clean_path == prefix.path[:-1])
        for prefix in map(urlsplit, config.get("jsf_prefixes", ()))
    )
    if not within_prefix:
        return None
    *directories, leaf = clean_segments
    if "javax.faces.resource" in directories:
        return (leaf, True) if static_path(leaf) else None
    if leaf.endswith(".xhtml"):
        return (leaf, False)
    if not p.query and "." not in leaf:
        return (leaf, False)
    return None


def jsf_normalized(p, target):
    """Return the clean path and ordered literal fields, or decline ambiguous folds."""
    leaf, asset = target
    path = p.path
    session = SESSION.search(path)
    tokens = re.findall(r";jsessionid(?=[=;/]|$)", path, re.IGNORECASE)
    if tokens and (len(tokens) != 1 or session is None):
        return None
    if session:
        path = path[: session.start()] + path[session.end() :]
    rules = JSF_ASSET_FIELDS if asset else JSF_FIELDS.get(leaf)
    if rules is None:
        if asset or p.query:
            return None
        rules = {}
    fields = {}
    for field in p.query.split("&") if p.query else ():
        key, sep, value = field.partition("=")
        if not sep or key in fields or key not in rules or not re.fullmatch(rules[key], value):
            return None
        fields[key] = value
    if "studyId" in fields and "globalId" in fields:
        return None
    index = fields.get("studyListingIndex", "")
    if "_" in index:
        number, token = index.split("_", 1)
        if session:
            if token != session[0].split("=", 1)[1]:
                return None
        elif not re.fullmatch(r"[0-9a-fA-F]{24,64}", token):
            return None
        fields["studyListingIndex"] = number
    if asset:
        fields.pop("rand", None)
    return path, fields


def jsf_identity(p, target, *, sampling=False):
    normalized = jsf_normalized(p, target)
    if normalized is None:
        if sampling and not target[1] and re.fullmatch(r"(?i:id|articleid|typeid)=[0-9]+", p.query):
            # Legacy sampling on this exact path only. Neither the path session
            # nor the actual ID is changed for scheduling.
            key = p.query.partition("=")[0]
            return ["legacy-id", urlunsplit(p._replace(query=f"{key}={{N}}", fragment=""))]
        raw = urlunsplit(p._replace(fragment=""))
        return ["literal", raw] if sampling else raw
    path, fields = normalized
    if sampling:
        for key in ("studyId", "globalId", "collectionId", "dtId"):
            if key in fields:
                fields[key] = "{entity}"
        if "studyListingIndex" in fields:
            fields["studyListingIndex"] = "{N}"
    query = "&".join(f"{key}={value}" for key, value in fields.items())
    key = urlunsplit(p._replace(path=path, query=query, fragment=""))
    return ["normalized", key] if sampling else key


def static_query(query):
    fields, seen = [], set()
    for field in query.split("&") if query else ():
        key, sep, value = field.partition("=")
        if (
            not sep
            or key in seen
            or key not in STATIC_KEYS
            or not VALUE.fullmatch(value)
            or (key == "rand" and not re.fullmatch(r"[0-9]+", value))
        ):
            return None
        seen.add(key)
        if key != "rand":
            fields.append(field)
    return "&".join(fields)


def session_path(parsed, config):
    if parsed.path.count(";jsessionid=") != 1:
        return parsed.path
    path = SESSION.sub("", parsed.path)
    route = urlunsplit(parsed._replace(path=path, query="", fragment=""))
    if route in config.get("jsessionid_routes", ()) and (
        not parsed.query
        or re.fullmatch(r"studyId=[0-9]+", parsed.query)
        or (static_path(path) and static_query(parsed.query) is not None)
    ):
        return path
    return parsed.path


def rand_location(url, config):
    """Return a candidate script/style family, not a claim of equal bytes."""
    p = urlsplit(url)
    if config.get("jsf_prefixes"):
        target = jsf_target(p, config)
        if target is not None and target[1]:
            # Even an unchanged spelling needs exact capture proof before sampling.
            return jsf_identity(p, target)
        return None
    path = session_path(p, config)
    route = urlunsplit(p._replace(path=path, query="", fragment=""))
    if route in config.get("static_rand_routes", ()):
        query = static_query(p.query)
        if query is not None:
            return urlunsplit(p._replace(path=path, query=query, fragment=""))


def schedule_key(url, config):
    p = urlsplit(url)
    if config.get("jsf_prefixes"):
        target = jsf_target(p, config)
        return "frontier-" + JSF_POLICY + ":" + (jsf_identity(p, target) if target else url)
    location = rand_location(url, config)
    return "frontier-v1:" + (location or urlunsplit(p._replace(path=session_path(p, config))))


def unfetched_aliases(store, run, sites):
    return sum(
        store.db.execute(
            """SELECT COUNT(DISTINCT f.url) FROM frontier_aliases f
            WHERE f.run_id=? AND f.site=? AND f.url!=f.representative
            AND NOT EXISTS(SELECT 1 FROM attempts a WHERE a.run_id=f.run_id AND a.site=f.site AND a.url=f.url)""",
            (run, site),
        ).fetchone()[0]
        for site in set(sites)
    )


def site_budget(store, run, limit):
    """Attempts persist first admission; rejoins/retries do not consume slots."""
    return {
        row[0]: {"limit": limit, "used": row[1], "unadmitted_pending": row[2]}
        for row in store.db.execute(
            """WITH admitted AS (SELECT site,COUNT(*) AS used FROM attempts WHERE run_id=? GROUP BY site),
            waiting AS (SELECT q.site,COUNT(*) AS n FROM queue q WHERE q.run_id=? AND q.state='pending'
              AND NOT EXISTS(SELECT 1 FROM attempts a WHERE a.run_id=q.run_id AND a.site=q.site AND a.url=q.url)
              GROUP BY q.site)
            SELECT site,COALESCE(used,0),COALESCE(n,0) FROM
            (SELECT site FROM admitted UNION SELECT site FROM waiting)
            LEFT JOIN admitted USING(site) LEFT JOIN waiting USING(site) ORDER BY site""",
            (run, run),
        )
    }


def budget_paused(budget):
    return any(row["used"] >= row["limit"] and row["unadmitted_pending"] for row in budget.values())


def blocked_site(store, run, site):
    return (
        store.db.execute(
            """SELECT 1 FROM queue q WHERE q.run_id=? AND q.site=? AND q.state='pending'
        AND NOT EXISTS(SELECT 1 FROM attempts a WHERE a.run_id=q.run_id AND a.site=q.site AND a.url=q.url)
        LIMIT 1""",
            (run, site),
        ).fetchone()
        is not None
    )
