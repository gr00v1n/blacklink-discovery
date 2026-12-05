import gzip
import io
import json
import re
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import tree_sitter_javascript
from curl_cffi.requests.exceptions import RequestException
from tree_sitter import Language, Parser

from .browser_policy import receipt
from .extract import ESCAPES, escape_value
from .markup import Markup
from .static_http import (
    DEFAULT_FINGERPRINTS,
    FORBIDDEN_ATTEMPTS,
    FingerprintClient,
    validate_fingerprints,
)
from .store import Store
from .text import Positions, decode_body
from .trap_guard import (
    blocked_site,
    budget_paused,
    enabled,
    raw_katana_frontier,
    saved_config,
    schedule_key,
    site_budget,
)
from .urls import authorized, canonical_url, non_text_response, non_text_url

ASSET = re.compile(r"\.(?:m?js|css|json|map)(?:$|\?)", re.IGNORECASE)


def javascript_urls(text: str):
    """Recover whole HTTP(S) literal expressions, without executing JavaScript.

    Dynamic concatenations/templates must not enqueue their literal prefix.
    Percent escapes belong to the URL, not the JavaScript decoding layer.
    """
    data = text.encode("utf-8")
    root = Parser(Language(tree_sitter_javascript.language())).parse(data).root_node
    positions = Positions(text)
    values = {}
    pending = [(root, False)]
    while pending:
        node, visited = pending.pop()
        if not visited:
            pending.append((node, True))
            pending.extend((child, False) for child in node.named_children)
            continue
        value = None
        if not node.has_error:
            if node.type == "string" or (
                node.type == "template_string"
                and not any(c.type == "template_substitution" for c in node.named_children)
            ):
                raw = data[node.start_byte + 1 : node.end_byte - 1].decode("utf-8")
                value = ESCAPES.sub(lambda m: escape_value(m[0]), raw)
            elif node.type == "parenthesized_expression":
                children = [c for c in node.named_children if c.type != "comment"]
                if len(children) == 1:
                    value = values.get(children[0].id)
            elif node.type == "binary_expression":
                operator = node.child_by_field_name("operator")
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if operator and operator.text == b"+" and left and right:
                    a, b = values.get(left.id), values.get(right.id)
                    if a is not None and b is not None:
                        value = a + b
        for child in node.named_children:
            values.pop(child.id, None)
        if value is not None:
            values[node.id] = value
        parent = node.parent
        if parent and parent.type in {
            "binary_expression",
            "parenthesized_expression",
            "template_substitution",
        }:
            continue
        if (
            value
            and re.match(r"^(?:https?:)?//", value, re.IGNORECASE)
            and not re.search(r"[\s<>`{}]", value)
        ):
            yield (
                value,
                positions.character(node.start_byte),
                positions.character(node.end_byte),
            )


def clean_url(base: str, value: str) -> str | None:
    try:
        return canonical_url(value.strip(), base)
    except (ValueError, AttributeError):
        return None


def kind_for(url: str, mime: str, prefix: bytes = b"") -> str:
    if non_text_response(url, mime, prefix):
        return "binary"
    path, mime = urlsplit(url).path.lower(), mime.lower()
    # SPA fallback responses keep their HTML semantics even at asset URLs.
    if "html" in mime:
        return "html"
    if "javascript" in mime or path.endswith((".js", ".mjs", ".cjs")):
        return "js"
    if path.endswith((".html", ".htm")):
        return "html"
    if "css" in mime or path.endswith(".css"):
        return "css"
    if "json" in mime or path.endswith((".json", ".map")):
        return "json"
    if "xml" in mime or path.endswith((".xml", ".rss", ".atom", ".xml.gz")):
        return "xml"
    return "text"


def references(text: str, url: str, kind: str):
    if kind == "html":
        markup = Markup(text)
        base = url
        for tag, attrs, _, _ in markup.tags:
            if tag == "base" and attrs.get("href"):
                candidate = clean_url(url, attrs["href"])
                if candidate:
                    base = candidate
                    break
        for tag, attrs, start, end in markup.tags:
            rel = set((attrs.get("rel") or "").lower().split())
            for key in ("href", "src"):
                if tag not in {"a", "iframe", "script", "link"} or not attrs.get(key):
                    continue
                child = clean_url(base, attrs[key])
                if child:
                    asset = (
                        tag == "script"
                        or bool(rel & {"stylesheet", "modulepreload", "manifest"})
                        or ("preload" in rel and attrs.get("as") in {"script", "style", "fetch"})
                        or bool(ASSET.search(child))
                    )
                    yield child, asset, f"{tag}.{key}", start, end
        for script_kind, a, b in markup.scripts:
            if script_kind == "js":
                for child, asset, relation, start, end in references(text[a:b], base, "js"):
                    yield child, asset, relation, a + start, a + end
    if kind == "js":
        for value, start, end in javascript_urls(text):
            child = clean_url(url, value)
            if child:
                yield child, bool(ASSET.search(child)), "js_url_literal", start, end
    if kind in {"js", "css"}:
        patterns = [
            r"sourceMappingURL\s*=\s*([^\s*]+)",
            r"(?:import\s*(?:[^;\n]*?\sfrom\s*)?|export\s+[^;\n]*?\sfrom\s*|import\s*\(|require\s*\()\s*['\"]([^'\"]+)['\"]",
            r"@import\s+(?:url\()?\s*['\"]?([^'\"\s;)]+)",
            r"['\"]([^'\"]+\.(?:m?js|css|json|map)(?:\?[^'\"]*)?)['\"]",
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                value = match[1]
                # Dependency tokens must be paths/URLs, not prose or build commands.
                if re.search(r"[\s<>`{}|]", value):
                    continue
                child = clean_url(url, value)
                if child:
                    yield child, True, "resource_dependency", match.start(1), match.end(1)
    if kind == "xml":
        try:
            root = ET.fromstring(text)
        except ET.ParseError as error:
            raise ValueError(f"malformed XML: {error}") from error
        for node in root.iter():
            if node.tag.split("}")[-1] == "loc" and node.text:
                child = clean_url(url, node.text)
                if child:
                    nested = root.tag.split("}")[-1] == "sitemapindex"
                    yield child, nested, "sitemap_index" if nested else "sitemap", None, None
    if urlsplit(url).path.lower().endswith("robots.txt"):
        for match in re.finditer(r"^Sitemap:\s*(\S+)", text, re.IGNORECASE | re.MULTILINE):
            child = clean_url(url, match[1])
            if child:
                yield child, True, "robots_sitemap", match.start(1), match.end(1)


def enqueue(
    store: Store,
    run: int,
    site: str,
    url: str,
    depth: int,
    asset: bool,
    state: str = "pending",
    *,
    config=None,
    redirect=False,
):
    config = saved_config(store, run) if config is None else config
    guarded = enabled(config)
    if guarded and state == "pending":
        if site not in config["sites"] or not authorized(
            url, site, asset, set(config["asset_hosts"])
        ):
            state = "skipped_scope"
        elif non_text_url(url):
            state = "skipped_type"
        else:
            key = schedule_key(url, config)
            representative = store.db.execute(
                "SELECT representative FROM frontier_aliases WHERE run_id=? AND site=? AND schedule_key=? AND url=representative",
                (run, site, key),
            ).fetchone()
            representative = representative[0] if representative else url
            if redirect and representative != url:
                # Follow one explicit wire alias per family. Rotating Location values
                # must not bypass the guard indefinitely.
                key = "redirect-v1:" + key
                occupied = store.db.execute(
                    "SELECT representative FROM frontier_aliases WHERE run_id=? AND site=? AND schedule_key=? AND url=representative",
                    (run, site, key),
                ).fetchone()
                if occupied and occupied[0] != url:
                    return False
                representative = url
            store.db.execute(
                """INSERT INTO frontier_aliases VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(run_id,site,url,schedule_key) DO UPDATE SET depth=MIN(depth,excluded.depth),
                asset_depth=COALESCE(MIN(asset_depth,excluded.asset_depth),asset_depth,excluded.asset_depth),
                navigation_depth=COALESCE(MIN(navigation_depth,excluded.navigation_depth),navigation_depth,excluded.navigation_depth)""",
                (
                    run,
                    site,
                    url,
                    key,
                    representative,
                    depth,
                    depth if asset else None,
                    None if asset else depth,
                ),
            )
            url = representative
    existing = store.db.execute(
        "SELECT depth,asset,state,error FROM queue WHERE run_id=? AND site=? AND url=?",
        (run, site, url),
    ).fetchone()
    # Ineligible discoveries must not improve the depth or privileges of valid work.
    if (
        guarded
        and state != "pending"
        and existing is not None
        and existing["state"] in {"pending", "done", "failed"}
    ):
        return True
    if (
        guarded
        and state == "pending"
        and existing is not None
        and existing["state"] == "skipped_type"
    ):
        store.db.commit()
        return True
    if (
        guarded
        and state == "pending"
        and existing is not None
        and existing["state"] in {"skipped_scope", "skipped_depth"}
    ):
        store.db.execute(
            "UPDATE queue SET depth=?,asset=?,state='pending',error=NULL WHERE run_id=? AND site=? AND url=?",
            (depth, int(asset), run, site, url),
        )
        store.db.commit()
        return True
    if existing is None:
        store.db.execute(
            "INSERT INTO queue(run_id,site,url,depth,asset,state,error) VALUES(?,?,?,?,?,?,?)",
            (run, site, url, depth, int(asset), state, None if state == "pending" else state),
        )
    else:
        # Keep minimum discovered depth and asset capability; terminal valid rows are never downgraded.
        next_state = (
            existing["state"] if existing["state"] in {"pending", "done", "failed"} else state
        )
        store.db.execute(
            "UPDATE queue SET depth=?,asset=?,state=?,error=? WHERE run_id=? AND site=? AND url=?",
            (
                min(existing["depth"], depth),
                int(bool(existing["asset"]) or asset),
                next_state,
                None if next_state == "pending" else existing["error"],
                run,
                site,
                url,
            ),
        )
    store.db.commit()
    return True


def redirect_contexts(store, run, site, source, target, depth, asset, external_assets, config):
    if not enabled(config):
        return [(depth, asset)] if authorized(target, site, asset, external_assets) else []
    # An alias can shorten the navigation path, but it cannot grant the raw
    # representative the capability to send an asset request to another host.
    navigation, asset_depth = store.db.execute(
        "SELECT MIN(navigation_depth),MIN(CASE WHEN url=representative THEN asset_depth END) "
        "FROM frontier_aliases WHERE run_id=? AND site=? AND representative=?",
        (run, site, source),
    ).fetchone()
    return [
        (level, as_asset)
        for level, as_asset in ((navigation, False), (asset_depth, True))
        if level is not None and authorized(target, site, as_asset, external_assets)
    ]


def record_expansion(store: Store, resource_id: int, depth: int):
    store.db.execute(
        "INSERT INTO expansions(resource_id,depth) VALUES(?,?) "
        "ON CONFLICT(resource_id) DO UPDATE SET depth=MIN(depth,excluded.depth)",
        (resource_id, depth),
    )
    store.db.commit()


def process(
    store,
    run,
    site,
    url,
    body,
    text,
    kind,
    depth,
    max_depth,
    external_assets,
    status=200,
    expand=True,
    *,
    collector="static",
    encoding="",
    error="",
    mentions=None,
    queue_references=True,
    parent_resource_id=0,
    config=None,
):
    if queue_references and config is None:
        config = saved_config(store, run)
    if non_text_response(url, "", body[:16]) or kind == "binary":
        if queue_references:
            enqueue(store, run, site, url, depth, False, "skipped_type", config=config)
        return None
    resource_id = store.save(
        run,
        site,
        url,
        body,
        text,
        kind,
        status,
        error,
        collector=collector,
        encoding=encoding,
        mentions=mentions,
        parent_resource_id=parent_resource_id,
    )
    if expand:
        try:
            children = list(references(text, url, kind))
        except ValueError:
            if queue_references:
                record_expansion(store, resource_id, depth)
            raise
        for child, asset, relation, start, end in children:
            permitted = authorized(child, site, asset, external_assets)
            if collector != "katana" or not queue_references or not raw_katana_frontier(config):
                store.edge(
                    run,
                    site,
                    url,
                    child,
                    relation,
                    parent_resource_id=resource_id,
                    start=start,
                    end=end,
                )
            state = "pending" if permitted else "skipped_scope"
            if non_text_url(child):
                state = "skipped_type"
            # Boundary pages may load assets, and real assets may load dependencies.
            # HTML received beyond that boundary must not restart asset expansion.
            if permitted and (
                (not asset and depth >= max_depth) or (kind == "html" and depth > max_depth)
            ):
                state = "skipped_depth" if state == "pending" else state
            if queue_references:
                enqueue(
                    store,
                    run,
                    site,
                    child,
                    depth
                    if relation in {"sitemap", "sitemap_index", "robots_sitemap"}
                    else depth + 1,
                    asset,
                    state,
                    config=config,
                )
        if queue_references:
            record_expansion(store, resource_id, depth)
    if kind == "json":
        try:
            mapping = json.loads(text)
        except (ValueError, TypeError):
            return resource_id
        if (
            isinstance(mapping, dict)
            and "sourcesContent" in mapping
            and not isinstance(mapping["sourcesContent"], list)
        ):
            raise ValueError("source map sourcesContent must be an array")
        if isinstance(mapping, dict) and isinstance(mapping.get("sourcesContent"), list):
            sources = mapping["sourcesContent"]
            for index, content in enumerate(sources):
                if not isinstance(content, str):
                    continue
                derived = f"{url}#sourcesContent/{index}"
                try:
                    encoded = content.encode("utf-8")
                except UnicodeEncodeError:
                    encoded = content.encode("utf-8", errors="replace")
                    store.save(
                        run,
                        site,
                        derived,
                        encoded,
                        encoded.decode(),
                        "js",
                        status,
                        "invalid Unicode in source map",
                        parent_resource_id=resource_id,
                        collector="source_map",
                    )
                    enqueue(store, run, site, derived, depth, True, "failed", config=config)
                    continue
                store.save(
                    run,
                    site,
                    derived,
                    encoded,
                    content,
                    "js",
                    status,
                    parent_resource_id=resource_id,
                    collector="source_map",
                )
                if (
                    collector != "katana"
                    or not store.db.execute(
                        "SELECT 1 FROM edges WHERE parent_resource_id=? AND child=? AND relation='source_map_content'",
                        (resource_id, derived),
                    ).fetchone()
                ):
                    store.edge(
                        run,
                        site,
                        url,
                        derived,
                        "source_map_content",
                        parent_resource_id=resource_id,
                    )
    return resource_id


def next_fingerprint(store: Store, run: int, site: str, url: str, fingerprints: list[str]):
    forbidden = dict(
        store.db.execute(
            "SELECT fingerprint,COUNT(*) FROM static_requests WHERE run_id=? AND site=? AND url=? AND status=403 GROUP BY fingerprint",
            (run, site, url),
        )
    )
    return next((p for p in fingerprints if forbidden.get(p, 0) < FORBIDDEN_ATTEMPTS), None)


def crawl(
    store: Store,
    run: int,
    sites: list[str],
    depth: int,
    delay: float,
    external_assets: set[str],
    max_bytes: int,
    max_urls: int = 0,
    user_agent: str | None = None,
    fingerprints=DEFAULT_FINGERPRINTS,
):
    fingerprints = validate_fingerprints(fingerprints)
    authorized_sites = {canonical_url(site) for site in sites}
    config = saved_config(store, run)
    guarded = enabled(config)
    limit = config.get("site_queue_limit")
    # Only configured sites seed work. Existing rows cannot authorize their own site.
    for site in sorted(authorized_sites):
        enqueue(store, run, site, site, 0, False, config=config)
        for path in ("/robots.txt", "/sitemap.xml"):
            enqueue(store, run, site, urljoin(site, path), 0, False, config=config)
    store.db.execute(
        "CREATE INDEX IF NOT EXISTS queue_pending_schedule ON queue(run_id,state,depth)"
    )
    budget = site_budget(store, run, limit) if limit else {}
    if budget_paused(budget):
        return
    used = {site: item["used"] for site, item in budget.items()}
    with FingerprintClient(user_agent=user_agent) as client:
        count = 0
        last_site = None
        while not max_urls or count < max_urls:
            if limit and used.get(last_site, 0) >= limit and blocked_site(store, run, last_site):
                break
            row = store.db.execute(
                "SELECT * FROM queue WHERE run_id=? AND state='pending' ORDER BY depth,rowid LIMIT 1",
                (run,),
            ).fetchone()
            if row is None:
                break
            url, row_site = row["url"], row["site"]
            last_site = row_site
            request_id = None
            try:
                site = canonical_url(row_site)
                if site not in authorized_sites:
                    store.db.execute(
                        "UPDATE queue SET state='skipped_scope',error='site is not in saved authorization' WHERE run_id=? AND site=? AND url=?",
                        (run, row_site, url),
                    )
                    store.db.commit()
                    continue
                url = canonical_url(url)
                if not authorized(url, site, bool(row["asset"]), external_assets):
                    raise ValueError("outside authorized target/asset hosts")
                if non_text_url(url):
                    store.db.execute(
                        "UPDATE queue SET state='skipped_type',error='non-target resource' WHERE run_id=? AND site=? AND url=?",
                        (run, row_site, row["url"]),
                    )
                    store.db.commit()
                    continue
                fingerprint = next_fingerprint(store, run, site, url, fingerprints)
                if fingerprint is None:
                    raise ValueError("HTTP 403: fingerprint attempts exhausted")
                count += 1
                time.sleep(delay)
                if (
                    limit
                    and not store.db.execute(
                        "SELECT 1 FROM attempts WHERE run_id=? AND site=? AND url=?",
                        (run, site, url),
                    ).fetchone()
                ):
                    used[site] = used.get(site, 0) + 1
                store.db.execute(
                    "INSERT INTO attempts(run_id,site,url,count) VALUES(?,?,?,1) ON CONFLICT(run_id,site,url) DO UPDATE SET count=count+1",
                    (run, site, url),
                )
                request_id = store.db.execute(
                    "INSERT INTO static_requests(run_id,site,url,fingerprint) VALUES(?,?,?,?)",
                    (run, site, url, fingerprint),
                ).lastrowid
                store.db.commit()
                with client.stream("GET", url, fingerprint=fingerprint) as response:
                    store.db.execute(
                        "UPDATE static_requests SET status=? WHERE id=?",
                        (response.status_code, request_id),
                    )
                    store.db.commit()
                    is_redirect = response.status_code in {301, 302, 303, 307, 308}
                    location = response.headers.get("location")
                    redirect_error = "redirect outside authorized scope or invalid location"
                    if location:
                        target = clean_url(url, location)
                        if target:
                            header = store.save(
                                run,
                                site,
                                url + "#location",
                                location.encode(),
                                location,
                                "response_header",
                                response.status_code,
                                collector="static_header",
                            )
                            if guarded:
                                store.edge(
                                    run, site, url, target, "redirect", header, 0, len(location)
                                )
                            else:
                                store.edge(run, site, url, target, "redirect")
                            if is_redirect:
                                contexts = redirect_contexts(
                                    store,
                                    run,
                                    site,
                                    url,
                                    target,
                                    row["depth"],
                                    bool(row["asset"]),
                                    external_assets,
                                    config,
                                )
                                if contexts:
                                    if guarded and target == url:
                                        redirect_error = "redirect loop to the same URL"
                                    elif not all(
                                        enqueue(
                                            store,
                                            run,
                                            site,
                                            target,
                                            *context,
                                            config=config,
                                            redirect=True,
                                        )
                                        for context in contexts
                                    ):
                                        redirect_error = "redirect alias limit reached"
                                    else:
                                        redirect_error = None
                                        if guarded:
                                            record_expansion(
                                                store, header, min(level for level, _ in contexts)
                                            )
                    mime = response.headers.get("content-type", "")
                    if non_text_response(url, mime):
                        store.db.execute(
                            "UPDATE queue SET state='skipped_type',error='non-target response type' WHERE run_id=? AND site=? AND url=?",
                            (run, row_site, row["url"]),
                        )
                        store.db.commit()
                        continue
                    chunks, size, binary = [], 0, False
                    prefix = b""
                    for chunk in response.iter_content():
                        prefix = (prefix + chunk[:16])[:16]
                        if non_text_response(url, mime, prefix):
                            binary = True
                            break
                        size += len(chunk)
                        if size > max_bytes:
                            raise ValueError(f"response exceeds {max_bytes} bytes")
                        chunks.append(chunk)
                    if binary:
                        store.db.execute(
                            "UPDATE queue SET state='skipped_type',error='binary response signature' WHERE run_id=? AND site=? AND url=?",
                            (run, row_site, row["url"]),
                        )
                        store.db.commit()
                        continue
                    body = b"".join(chunks)
                    decoded_body = body
                    if body.startswith(b"\x1f\x8b") and urlsplit(url).path.lower().endswith(".gz"):
                        store.save(
                            run,
                            row_site,
                            url,
                            body,
                            body.decode("utf-8", errors="replace"),
                            "compressed",
                            response.status_code,
                            collector="static_received",
                            encoding="binary",
                            mentions=[],
                        )
                        with gzip.GzipFile(fileobj=io.BytesIO(body)) as compressed:
                            decoded_body = compressed.read(max_bytes + 1)
                        if len(decoded_body) > max_bytes:
                            raise ValueError("decompressed sitemap exceeds response limit")
                    text, encoding, decode_warning = decode_body(decoded_body, mime)
                    kind = kind_for(url, mime)
                    if store.db.execute(
                        "SELECT 1 FROM edges WHERE run_id=? AND site=? AND child=? AND relation IN ('robots_sitemap','sitemap_index')",
                        (run, row_site, row["url"]),
                    ).fetchone():
                        kind = "xml"
                    received = store.save(
                        run,
                        row_site,
                        url,
                        body,
                        text,
                        kind,
                        response.status_code,
                        decode_warning,
                        collector="static_received",
                        encoding=encoding,
                        mentions=[],
                    )
                    store.db.execute(
                        "UPDATE static_requests SET resource_id=? WHERE id=?",
                        (received, request_id),
                    )
                    if response.status_code == 200 and kind == "html":
                        rule = receipt(
                            response.headers,
                            body,
                            text,
                            decode_warning,
                            http_version=getattr(response, "http_version", None),
                        )
                        if rule:
                            store.db.execute(
                                "INSERT INTO browser_receipts VALUES(?,?)", (request_id, rule)
                            )
                    store.db.commit()
                    progress(store, run, "response_parse", url)
                    process(
                        store,
                        run,
                        row_site,
                        url,
                        body,
                        text,
                        kind,
                        row["depth"],
                        depth,
                        external_assets,
                        response.status_code,
                        expand=200 <= response.status_code < 300,
                        encoding=encoding,
                        error=decode_warning,
                        config=config,
                    )
                    error = decode_warning or (
                        f"HTTP {response.status_code}" if response.status_code >= 400 else None
                    )
                    if is_redirect and redirect_error:
                        error = redirect_error
                    state = (
                        "failed"
                        if response.status_code >= 400 or decode_warning or error
                        else "done"
                    )
                    store.db.execute(
                        "UPDATE queue SET state=?,error=? WHERE run_id=? AND site=? AND url=?",
                        (state, error, run, row_site, row["url"]),
                    )
            except (RequestException, ValueError, LookupError, OSError, EOFError) as error:
                store.db.rollback()
                store.db.execute(
                    "UPDATE queue SET state='failed',error=? WHERE run_id=? AND site=? AND url=?",
                    (str(error), run, row_site, row["url"]),
                )
                if request_id is not None:
                    store.db.execute(
                        "UPDATE static_requests SET error=? WHERE id=?", (str(error), request_id)
                    )
            if (
                request_id is not None
                and store.db.execute(
                    "SELECT status FROM static_requests WHERE id=?", (request_id,)
                ).fetchone()[0]
                == 403
            ):
                following = next_fingerprint(store, run, site, url, fingerprints)
                store.db.execute(
                    "UPDATE queue SET state=?,error=? WHERE run_id=? AND site=? AND url=?",
                    (
                        "pending" if following else "failed",
                        f"HTTP 403: {fingerprint}; "
                        + ("retry queued" if following else "all fingerprints exhausted"),
                        run,
                        row_site,
                        row["url"],
                    ),
                )
                if following and following != fingerprint:
                    progress(
                        store,
                        run,
                        "fingerprint_rotated",
                        json.dumps({"url": url, "from": fingerprint, "to": following}),
                    )
            store.db.commit()


def progress(store, run, phase, detail=""):
    store.db.execute(
        "INSERT INTO run_events(run_id,event,detail) VALUES(?,?,?)", (run, phase, detail)
    )
    store.db.commit()


def import_katana_frontier(store, stream, site, run, depth, external_assets):
    """Import a single seed's snapshot. Only reachable records authorize more requests."""
    from collections import defaultdict, deque

    records = defaultdict(list)
    children = defaultdict(set)
    body_urls = set()
    config = saved_config(store, run)
    exact = raw_katana_frontier(config)
    expandable = defaultdict(set)
    for number, line in enumerate(stream, 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
            req = item["request"]
            url = canonical_url(req["endpoint"])
            read_only = not exact or req.get("method", "GET") in {"GET", "HEAD"}
            if req.get("source"):
                parent = canonical_url(req["source"])
                if read_only:
                    children[parent].add(url)
                if not store.db.execute(
                    "SELECT 1 FROM edges WHERE run_id=? AND site=? AND parent=? AND child=? AND relation='katana_reference'",
                    (run, site, parent, url),
                ).fetchone():
                    store.edge(run, site, parent, url, "katana_reference")
            resp = item.get("response") or {}
            text = resp.get("body")
            mime = next(
                (
                    v
                    for k, v in resp.get("headers", {}).items()
                    if k.lower().replace("_", "-") == "content-type"
                ),
                "",
            )
            body = text.encode() if isinstance(text, str) else b""
            status = resp.get("status_code", 0)
            if not body.strip() or non_text_response(url, mime, body[:16]):
                store.save(
                    run,
                    site,
                    url + "#observed-url",
                    url.encode(),
                    url,
                    "katana_url",
                    status,
                    collector="katana_url",
                )
                continue
            kind = kind_for(url, mime)
            error = item.get("error") or ("" if 200 <= status < 400 else f"HTTP {status}")
            if not read_only:
                error = error or "non-read-only Katana request"
            rid = process(
                store,
                run,
                site,
                url,
                body,
                text,
                kind,
                0,
                depth,
                external_assets,
                status,
                expand=not error,
                collector="katana",
                encoding="upstream decoded",
                error=error,
                queue_references=False,
            )
            if rid and (not exact or (not error and 200 <= status < 300)):
                body_urls.add(url)
            if not error and rid and (not exact or 200 <= status < 300):
                records[url].extend(
                    (child, asset, relation, kind)
                    for child, asset, relation, _, _ in references(text, url, kind)
                )
                if exact:
                    expandable[url].add(rid)
        except (ValueError, TypeError, KeyError) as exc:
            raise ValueError(f"Katana import stopped at line {number}") from exc
    pending = deque([(site, 0)])
    seen = {}
    enqueue(store, run, site, site, 0, False, config=config)
    while pending:
        url, level = pending.popleft()
        if level >= seen.get(url, float("inf")):
            continue
        seen[url] = level
        # Persist exact raw-body reachability independently of representative membership.
        for resource in expandable[url] if exact else ():
            record_expansion(store, resource, level)
        links = [(child, False, "katana_reference", "") for child in children[url]]
        links.extend(records[url])
        for child, asset, relation, kind in links:
            if not authorized(child, site, asset, external_assets) or non_text_url(child):
                continue
            if (not asset and level >= depth) or (kind == "html" and level > depth):
                continue
            child_level = level + (relation not in {"sitemap", "sitemap_index", "robots_sitemap"})
            enqueue(store, run, site, child, child_level, asset, config=config)
            pending.append((child, child_level))
    if body_urls.isdisjoint(seen):
        raise ValueError("no reachable decoded Katana text body for configured seed")


def import_katana(
    store: Store, path: str, site: str, run: int, depth: int, external_assets: set[str]
):
    site = canonical_url(site)
    with Path(path).open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            try:
                item = json.loads(line)
                request = item["request"]
                url = canonical_url(request["endpoint"])
                if request.get("source"):
                    store.edge(run, site, request["source"], url, "katana_reference")
                response = item.get("response", {})
                status = response.get("status_code", 0)
                error = item.get("error") or (f"HTTP {status}" if not 200 <= status < 400 else "")
                if "body" in response:
                    text = response["body"]
                    mime = next(
                        (
                            v
                            for k, v in response.get("headers", {}).items()
                            if k.lower() == "content-type"
                        ),
                        "",
                    )
                    if non_text_response(url, mime, text.encode("utf-8")[:16]):
                        store.save(
                            run,
                            site,
                            url + "#observed-url",
                            url.encode(),
                            url,
                            "katana_url",
                            collector="katana_url",
                        )
                        enqueue(store, run, site, url, 0, False, "skipped_type")
                        progress(store, run, "import_record", str(number))
                        continue
                    process(
                        store,
                        run,
                        site,
                        url,
                        text.encode("utf-8"),
                        text,
                        kind_for(url, mime),
                        0,
                        depth,
                        external_assets,
                        status,
                        expand=not error,
                        collector="katana",
                        encoding="upstream decoded",
                        error=error,
                    )
                else:
                    error = error or "Katana record has no response body"
                enqueue(
                    store, run, site, url, 0, bool(ASSET.search(url)), "failed" if error else "done"
                )
                store.db.execute(
                    "UPDATE queue SET state=?,error=? WHERE run_id=? AND site=? AND url=?",
                    ("failed" if error else "done", error, run, site, url),
                )
                store.db.commit()
                progress(store, run, "import_record", str(number))
            except (ValueError, KeyError, TypeError) as error:
                store.db.rollback()
                progress(store, run, "import_failed", f"line {number}: {type(error).__name__}")
                raise ValueError(f"Katana import stopped at line {number}") from error
    progress(store, run, "import_finished")
