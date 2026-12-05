"""Conservative, versioned browser-only decisions. Never modifies static evidence."""

import hashlib
import json
import re
from collections import Counter, defaultdict
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .markup import Markup
from .trap_guard import (
    JSF_POLICY,
    KATANA_BUDGET_PIN,
    jsf_identity,
    jsf_target,
    rand_location,
    session_path,
)


def inert(text):
    text = text.strip(" \t\r\n")
    if re.fullmatch(r"[0-9]+", text):
        return "count-v1"
    # A deliberately small BibTeX grammar: one ordinary record, literal fields only.
    value = r'(?:\{[^{}<>\\"\x00-\x1f]*\}|"[^{}<>\\"\x00-\x1f]*")'
    field = rf"[a-z][a-z0-9_-]*\s*=\s*{value}"
    if re.fullmatch(
        rf"@(?:article|book|inproceedings|misc)\s*\{{\s*[\w:.-]+\s*,\s*{field}(?:\s*,\s*{field})*\s*,?\s*\}}",
        text,
        re.IGNORECASE | re.ASCII,
    ):
        return "bibtex-v1"
    cell = r"(?:<td>\s*</td>|<th>\s*</th>)\s*"
    row = rf"<tr>\s*(?:{cell})*</tr>\s*"
    if re.fullmatch(
        rf"<table>\s*(?:(?:{row})*|<tbody>\s*(?:{row})*</tbody>\s*)</table>",
        text,
        re.IGNORECASE | re.ASCII,
    ):
        return "empty-table-v1"


def receipt(headers, body, text, warning, *, http_version=None):
    # Require explicit completeness evidence: exact length for identity bodies,
    # or verified framing for chunked / HTTP/2+ / transparently decompressed bodies.
    pairs = headers.multi_items() if hasattr(headers, "multi_items") else headers.items()
    vals = defaultdict(list)
    for k, v in pairs:
        vals[k.lower()].append(v.strip())
    if (
        warning
        or any(
            k in vals
            for k in (
                "refresh",
                "link",
                "location",
                "content-range",
                "cf-mitigated",
                "www-authenticate",
                "x-amzn-waf-action",
                "x-datadome",
            )
        )
        or len(vals["content-length"]) > 1
        or len(vals["transfer-encoding"]) > 1
        or len(vals["content-encoding"]) > 1
        or len(vals["content-type"]) != 1
    ):
        return None
    ce = vals["content-encoding"][0].lower() if vals["content-encoding"] else ""
    te = vals["transfer-encoding"][0].lower() if vals["transfer-encoding"] else ""
    cl = vals["content-length"][0] if vals["content-length"] else None
    h2_framed = (
        isinstance(http_version, int) and not isinstance(http_version, bool) and http_version >= 3
    ) or (
        isinstance(http_version, str)
        and http_version.upper() in {"HTTP/2", "HTTP/2.0", "HTTP/3", "HTTP/3.0"}
    )
    if (
        (te and cl is not None)
        or (te and te != "chunked")
        or ce not in {"", "identity", "gzip", "x-gzip", "deflate", "br", "zstd"}
        or (cl is not None and not re.fullmatch(r"[0-9]+", cl))
    ):
        return None
    if ce in {"", "identity"}:
        if cl is not None:
            if cl != str(len(body)):
                return None
        elif te != "chunked" and not h2_framed:
            return None
    else:
        if cl is not None and len(body) > 0 and int(cl) == 0:
            return None
        if not te and cl is None and not h2_framed and not body:
            return None
    if not re.fullmatch(
        r"(?:text/(?:plain|html)|application/x-bibtex)(?:\s*;\s*charset\s*=\s*[\w-]+)?",
        vals["content-type"][0],
        re.IGNORECASE,
    ):
        return None
    if re.search(
        r"captcha|challenge-platform|just a moment|verify (?:that )?you are human|人机验证|安全验证",
        text,
        re.IGNORECASE,
    ):
        return None
    return inert(text) or "ordinary-v1"


def pattern(site, url, config=None):
    p = urlsplit(url)
    if config and KATANA_BUDGET_PIN in config:
        return json.dumps(["katana-literal-v1", site, url])
    if (
        config
        and config.get("jsf_prefixes")
        and (target := jsf_target(p, config))
        and not target[1]
    ):
        return json.dumps(["sample-" + JSF_POLICY, site, jsf_identity(p, target, sampling=True)])
    if config and config.get("jsessionid_routes"):
        route = p._replace(query="", fragment="")
        route = urlunsplit(route._replace(path=session_path(route, config)))
        if route in config["jsessionid_routes"]:
            return json.dumps(
                ["trap-sample-v1", site, p.scheme, p.netloc, session_path(p, config), p.query]
            )
    path = p.path.split("/")
    path[-1] = re.sub(r"^([A-Za-z_-]*)[0-9]+(?=\.|$)", r"\1{N}", path[-1])
    pairs = parse_qsl(p.query, keep_blank_values=True)
    counts = Counter(k for k, _ in pairs)
    query = [
        (
            k,
            "{N}"
            if counts[k] == 1
            and k.lower() in {"id", "articleid", "typeid"}
            and re.fullmatch("[0-9]+", v)
            else v,
        )
        for k, v in pairs
    ]
    return json.dumps(
        ["v2", site, p.scheme, p.netloc, path, sorted(query, key=lambda item: item[0])],
        ensure_ascii=False,
    )


def raw_body(store, path):
    if not path or not re.fullmatch(r"evidence/[a-f0-9]{64}", path):
        return None
    try:
        body = (store.directory / path).read_bytes()
    except OSError:
        return None
    return body if hashlib.sha256(body).hexdigest() == path[9:] else None


def evidence(store, key, *, before_render=False, config=None):
    from .collect import references

    rows = store.db.execute(
        """SELECT s.id,s.status,s.error,r.status,r.error,r.collector,r.evidence_path,r.encoding,r.kind,b.rule
        FROM static_requests s LEFT JOIN resources r ON r.id=s.resource_id AND r.run_id=s.run_id AND r.site=s.site AND r.url=s.url
        LEFT JOIN browser_receipts b ON b.request_id=s.id
        WHERE s.run_id=? AND s.site=? AND s.url=? ORDER BY s.id""",
        key,
    )
    rules, features, known, stamp = set(), set(), True, 0
    versions = set()
    jsf = config and config.get("jsf_prefixes")
    for stamp, status, error, rs, re_, source, path, encoding, kind, rule in rows:
        body = (
            raw_body(store, path)
            if status == rs == 200
            and not (error or re_)
            and source == "static_received"
            and kind == "html"
            else None
        )
        if body is None or not rule:
            known = False
            continue
        try:
            text = body.decode(encoding)
        except (UnicodeError, LookupError, TypeError):
            known = False
            continue
        rules.add(rule if rule and inert(text) == rule else None)
        versions.add(path)
        markup = Markup(text)
        if markup.broken:
            known = False
        for _, a, b in markup.scripts:
            features.add("inline:" + hashlib.sha256(text[a:b].encode()).hexdigest())
        for child, _, relation, _, _ in references(text, key[2], "html"):
            p = urlsplit(child)
            if p.hostname:
                features.add("host:" + p.hostname)
            candidate = (
                rand_location(child, config)
                if config and (relation == "script.src" or (jsf and relation == "link.href"))
                else None
            )
            if relation == "script.src" or candidate is not None:
                if candidate is not None or jsf:
                    # Require bytes for this exact URL. A frontier representative is
                    # not evidence that an unfetched rand variant returned those bytes.
                    versions_at_url = store.db.execute(
                        "SELECT DISTINCT evidence_path,status,error,kind,collector FROM resources WHERE run_id=? AND site=? AND url=? "
                        "AND collector IN ('static','static_received','browser_response','browser_received')",
                        (*key[:2], child),
                    ).fetchall()
                    observed = {v[0] for v in versions_at_url}
                    asset_kind = (
                        "css"
                        if jsf
                        and candidate
                        and p.path.rsplit("/", 1)[-1].split(";", 1)[0].lower().endswith(".css")
                        else "js"
                    )
                    if (
                        len(observed) != 1
                        or not any(v[4] in {"static", "browser_response"} for v in versions_at_url)
                        or any(v[1] != 200 or v[2] or v[3] != asset_kind for v in versions_at_url)
                        or store.db.execute(
                            "SELECT 1 FROM static_requests WHERE run_id=? AND site=? AND url=? "
                            "AND (status IS NOT 200 OR COALESCE(error,'')!='' OR resource_id IS NULL) LIMIT 1",
                            (*key[:2], child),
                        ).fetchone()
                        or raw_body(store, next(iter(observed))) is None
                    ):
                        known = False
                    else:
                        tag = "verified-" + JSF_POLICY if jsf else "verified-rand-v1"
                        features.add(f"{tag}:{candidate or child}:{next(iter(observed))}")
                    continue
                location = urlunsplit(p._replace(fragment=""))
                features.add("script:" + location)
                features.update(
                    "version:" + location + ":" + str(v[0])
                    for v in store.db.execute(
                        "SELECT evidence_path FROM resources WHERE run_id=? AND site=? AND url=? AND collector='static' AND status=200",
                        (*key[:2], child),
                    )
                )
    features.update(
        "host:" + v[0]
        for v in store.db.execute(
            "SELECT f.host FROM resources r JOIN findings f ON f.resource_id=r.id WHERE r.run_id=? AND r.site=? AND r.url=? AND r.collector='static'",
            key,
        )
    )
    for path, error, status in store.db.execute(
        "SELECT evidence_path,error,status FROM resources WHERE run_id=? AND site=? AND url=? AND collector NOT IN ('browser_url','katana_url')"
        + (" AND collector NOT GLOB 'browser_*'" if before_render else ""),
        key,
    ):
        if path not in versions or error or status != 200:
            known = False
    if len(versions) > 1 and None in rules:
        known = False
    return (
        (next(iter(rules)) if known and len(rules) == 1 else None),
        features if known and stamp else None,
        stamp,
    )


class Samples:
    def __init__(self, store, run, config=None):
        self.used = Counter()
        self.baselines = defaultdict(set)
        for site, url, state, snapshot in store.db.execute(
            """SELECT b.site,b.url,b.state,p.features FROM browser_fallbacks b
                LEFT JOIN browser_policy_pages p USING(run_id,site,url) WHERE b.run_id=? AND b.state IN ('captured','started','partial')""",
            (run,),
        ):
            sig = pattern(site, url, config)
            self.used[sig] += 1
            if state == "captured" and snapshot is not None:
                features = set(json.loads(snapshot))
                if config and (config.get("static_rand_routes") or config.get("jsf_prefixes")):
                    _, current, _ = evidence(
                        store, (run, site, url), before_render=True, config=config
                    )
                    if current != features:
                        continue
                self.baselines[sig].update(features)

    def limited(self, sig, quota, features):
        return (
            quota is not None
            and self.used[sig] >= quota
            and sig in self.baselines
            and features is not None
            and not features - self.baselines[sig]
        )
