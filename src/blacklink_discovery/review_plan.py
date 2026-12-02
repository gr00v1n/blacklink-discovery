"""Offline routing and semantic grouping. This module never invokes a model."""

import hashlib
import json
import re
import sqlite3
from collections import Counter
from functools import lru_cache
from html import unescape
from importlib.metadata import version
from pathlib import Path

import tree_sitter_javascript
from tree_sitter import Language, Parser

from .extract import (
    ATTRIBUTE,
    ENTITIES,
    JSON_ESCAPE,
    JSON_STRING,
    MappedSpans,
    OriginalSpans,
    extract,
    json_sources,
    transformed,
)
from .markup import Markup
from .namespace import IANA_SHA256, IANA_VERSION, review_candidate
from .reextract import analyzed_resources
from .review_state import (
    canonical,
    evidence_digest,
    occurrence_evidence,
    request_available,
    requires_evidence,
    review_state,
)
from .store import Store
from .supervise import require_run
from .text import Positions


@lru_cache(maxsize=1)
def policy_version():
    files = (
        "extract.py",
        "classification.py",
        "decisions.py",
        "reextract.py",
        "review_plan.py",
        "namespace.py",
        "jev.py",
        "markup.py",
        "text.py",
        "syntax.py",
        "review_state.py",
    )
    hashes = [
        hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest() for name in files
    ]
    return hashlib.sha256(
        json.dumps(
            [
                hashes,
                IANA_SHA256,
                [
                    version(p)
                    for p in (
                        "tldextract",
                        "idna",
                        "tinycss2",
                        "tree-sitter",
                        "tree-sitter-javascript",
                        "tree-sitter-typescript",
                    )
                ],
            ]
        ).encode()
    ).hexdigest()


@lru_cache(maxsize=2)
def context_units(text, source):
    """Use complete source units, never a truncated window or fuzzy text match."""
    if source in {"HTML", "HTML_FIELD"}:
        return sorted(Markup(text).blocks, key=lambda span: span[1] - span[0])
    if source == "HTML_COMMENT":
        return Markup(text).comments
    if source.startswith("JS_"):
        data = text.encode("utf-8")
        tree = Parser(Language(tree_sitter_javascript.language())).parse(data)
        positions = Positions(text)
        if source == "JS_COMMENT":
            nodes, selected = [tree.root_node], []
            while nodes:
                node = nodes.pop()
                if node.type == "comment":
                    selected.append(node)
                else:
                    nodes.extend(node.named_children)
        else:
            nodes, selected = [tree.root_node], []
            while nodes:
                node = nodes.pop()
                if (
                    node.type
                    in {
                        "expression_statement",
                        "lexical_declaration",
                        "variable_declaration",
                        "return_statement",
                        "switch_statement",
                    }
                    and not node.has_error
                ):
                    selected.append(node)
                nodes.extend(node.named_children)
            selected.sort(key=lambda n: n.end_byte - n.start_byte)
        units = [
            (positions.character(n.start_byte), positions.character(n.end_byte)) for n in selected
        ]
        if source == "JS_COMMENT":
            blocks = []
            for a, b in sorted(units):
                if (
                    blocks
                    and text[a:b].startswith("//")
                    and text[blocks[-1][0] : blocks[-1][1]].startswith("//")
                    and not text[blocks[-1][1] : a].strip()
                ):
                    blocks[-1] = (blocks[-1][0], b)
                else:
                    blocks.append((a, b))
            return blocks
        return units
    return []


@lru_cache(maxsize=1)
def hidden_json_units(text):
    """Decode hidden JSON string fields while keeping original HTML coordinates."""
    units = []
    for tag, attrs, left, right in Markup(text).tags:
        if tag != "input" or (attrs.get("type") or "").lower() != "hidden":
            continue
        for attr in ATTRIBUTE.finditer(text, left, right):
            if attr[1].lower() != "value":
                continue
            decoded, mapping = transformed(
                attr[3], OriginalSpans(attr.start(3), len(attr[3])), ENTITIES, unescape
            )
            try:
                document = json.loads(decoded)
            except ValueError:
                continue
            if not isinstance(document, (dict, list)):
                continue
            previous = None
            for token in JSON_STRING.finditer(decoded):
                label = ""
                if previous and decoded[previous.end() : token.start()].strip() == ":":
                    label = json.loads(previous[0]) + ": "
                previous = token
                if re.compile(r"\s*:").match(decoded, token.end()):
                    continue  # Keys are not article bodies.
                raw_start, raw_end = token.start() + 1, token.end() - 1
                if raw_start == raw_end:
                    continue
                spans = MappedSpans()
                spans.append_slice(mapping, raw_start, raw_end)
                value, spans = transformed(
                    decoded[raw_start:raw_end],
                    spans,
                    JSON_ESCAPE,
                    lambda raw: json.loads('"' + raw + '"'),
                )
                units.append((mapping[raw_start][0], mapping[raw_end - 1][1], value, spans, label))
    return units


def context_parts(row, text):
    """Fall back to the full resource when a complete enclosing unit is unavailable."""
    a, b = row["start"], row["end"]
    if row["source"] == "HTML":
        for left, right, decoded, mapping, label in hidden_json_units(text):
            if left <= a and b <= right:
                start = next((i for i in range(len(mapping)) if mapping[i][0] == a), None)
                end = next((i + 1 for i in range(len(mapping)) if mapping[i][1] == b), None)
                if start is not None and end is not None:
                    before, raw, after = context_parts(
                        {**row, "start": start, "end": end, "source": "HTML_FIELD"}, decoded
                    )
                    return label + before, raw, after
    if row["source"].startswith("JS_") and text.lstrip().startswith("{"):
        for left, right, decoded, mapping in source_units(text):
            if left <= a and b <= right:
                start = next((i for i in range(len(mapping)) if mapping[i][0] == a), None)
                end = next((i + 1 for i in range(len(mapping)) if mapping[i][1] == b), None)
                if start is not None and end is not None:
                    return context_parts({**row, "start": start, "end": end}, decoded)
    if row["source"].startswith("JS_") and text.lstrip().startswith("<"):
        for kind, left, right in Markup(text).scripts:
            if kind == "js" and left <= a and b <= right:
                return context_parts({**row, "start": a - left, "end": b - left}, text[left:right])
    left, right = next(
        ((x, y) for x, y in context_units(text, row["source"]) if x <= a and b <= y),
        (0, len(text)),
    )
    if row["source"] in {"HTML", "HTML_FIELD"}:
        # A bibliography entry is a complete semantic unit. Do not send an
        # entire minified article or cut an arbitrary character window.
        boundaries = [left + m.start() for m in re.finditer(r"\[\d+\]", text[left:right])]
        preceding = [x for x in boundaries if x <= a]
        following = [x for x in boundaries if x >= b]
        if preceding:
            entry_start = preceding[-1]
            entry_end = following[0] if following else right
            closing = text.find("<", b, entry_end)
            if closing >= 0:
                entry_end = closing
            if re.search(r"\[(?:EB/OL|J|R|M)\]", text[entry_start:entry_end]):
                left, right = entry_start, entry_end
    return text[left:a], text[a:b], text[b:right]


@lru_cache(maxsize=1)
def source_units(text):
    return list(json_sources(text))


@lru_cache(maxsize=2)
def structure_tree(text):
    # Parenthesize JSON so its root object is not parsed as a JS block.
    wrapped = text.lstrip().startswith("{")
    data = (("(" + text + ")") if wrapped else text).encode()
    return Parser(Language(tree_sitter_javascript.language())).parse(data), data, wrapped


def structural_context(row, text):
    """Observed syntax only: never a domain verdict or a runtime claim."""
    a, b = row["start"], row["end"]
    if row["source"] == "HTML":
        # JSON can be carried by hidden inputs or custom element attributes.
        for tag, attrs, x, y in Markup(text).tags:
            if not x <= a < b <= y:
                continue
            for attr in ATTRIBUTE.finditer(text, x, y):
                if not attr.start(3) <= a < b <= attr.end(3):
                    continue
                value, spans = transformed(
                    attr[3], OriginalSpans(attr.start(3), len(attr[3])), ENTITIES, unescape
                )
                try:
                    document = json.loads(value)
                except ValueError:
                    continue
                if not isinstance(document, (dict, list)):
                    continue
                start = next((i for i, s in enumerate(spans) if s[0] == a), None)
                end = next((i + 1 for i, s in enumerate(spans) if s[1] == b), None)
                if start is not None and end is not None:
                    return structural_context(
                        {**row, "source": "JSON", "start": start, "end": end}, value
                    )
    if row["source"].startswith("JS_") and text.lstrip().startswith("<"):
        for kind, left, right in Markup(text).scripts:
            if kind == "js" and left <= a and b <= right:
                return structural_context(
                    {**row, "start": a - left, "end": b - left}, text[left:right]
                )
    if row["source"].startswith("JS_") and text.lstrip().startswith("{"):
        for left, right, decoded, mapping in source_units(text):
            if left <= a and b <= right:
                start = next((i for i in range(len(mapping)) if mapping[i][0] == a), None)
                end = next((i + 1 for i in range(len(mapping)) if mapping[i][1] == b), None)
                if start is not None and end is not None:
                    return structural_context({**row, "start": start, "end": end}, decoded)
    if not (row["source"].startswith("JS_") or row["source"] == "JSON"):
        return {}
    tree, data, wrapped = structure_tree(text)
    node = tree.root_node.descendant_for_byte_range(
        len(text[:a].encode()) + wrapped, len(text[:b].encode()) + wrapped
    )
    while node and node.type not in {"string", "comment"}:
        node = node.parent
    if node is None or node.type == "comment" or node.has_error:
        return {}
    parent = node.parent
    if parent and parent.type == "array" and parent.parent.type == "pair":
        pair = parent.parent
        key = pair.child_by_field_name("key")
        try:
            document = json.loads(text)
        except ValueError:
            document = None
        if (
            document
            and isinstance(document, dict)
            and document.get("version") == 3
            and isinstance(document.get("names"), list)
            and data[key.start_byte : key.end_byte] == b'"names"'
            and pair.parent.parent.type == "parenthesized_expression"
        ):
            return {"role": "source_map_names_symbol", "not_a_runtime_use": True}
    if not parent or parent.type != "pair" or parent.child_by_field_name("value") != node:
        return {}
    obj = parent.parent
    pairs = obj.named_children
    if obj.has_error or not pairs or any(p.type != "pair" for p in pairs):
        return {}
    if all(
        p.child_by_field_name("key").type == "number"
        and p.child_by_field_name("value").type == "string"
        for p in pairs
    ):
        return {
            "role": "numeric_key_string_table",
            "entries": len(pairs),
            "runtime_purpose": "not_proven_by_structure",
        }
    key = parent.child_by_field_name("key")
    field = data[key.start_byte : key.end_byte].decode().strip("\"'")
    if field.lower() not in {"path", "url", "host", "hostname", "domain"}:
        return {}
    related = {}
    for pair in pairs:
        key, value = pair.child_by_field_name("key"), pair.child_by_field_name("value")
        name = data[key.start_byte : key.end_byte].decode().strip("\"'")
        if name.lower() in {"path", "url", "host", "hostname", "domain"} and value.type == "string":
            related[name] = data[value.start_byte : value.end_byte].decode()
    return {"role": "object_string_field", "field": field, "same_object_fields": related}


def roles(text, kind):
    return {(m.host, m.start, m.end, m.source): m for m in extract(text, kind)}


def route(row, mentions, text=None):
    mention = mentions.get((row["host"], row["start"], row["end"], row["source"]))
    if mention is None:
        return "manual", "not_extracted_by_current_parser"
    if mention.category == "address":
        return "address", mention.reason
    if mention.category != "ambiguous":
        return "excluded", mention.reason
    if not review_candidate(
        mention.host,
        text if text is not None else mention.evidence,
        mention.start,
        mention.end,
        full_text=text is not None,
    ):
        return "index_only", "bare_nonpublic_name_without_address_cue"
    return "uncertain", mention.reason


def review_context_available(row, text):
    before, raw, after = context_parts(row, text)
    complete = bool(before.strip().strip("/\\*'\"; ") or after.strip().strip("/\\*'\"; "))
    return complete and request_available(
        review_state(row, text, (before, raw, after), occurrence_evidence(row, text))
    )


def semantic_key(row, text):
    value = [
        policy_version(),
        review_state(row, text, context_parts(row, text), occurrence_evidence(row, text)),
    ]
    return hashlib.sha256(json.dumps(value, ensure_ascii=False).encode()).hexdigest()


def plan(store: Store, run: int, destination: str):
    if not store.read_only:
        raise ValueError("planning requires a read-only source")
    require_run(store, run)
    root, target = store.directory.resolve(), Path(destination).resolve()
    if target == root or target.is_relative_to(root) or target.exists():
        raise ValueError("plan requires a new directory outside source results")
    target.mkdir(parents=True)
    db = sqlite3.connect(target / "plan.sqlite")
    db.executescript("""
        CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT);
        CREATE TABLE occurrences(resource_id INTEGER,host TEXT,start INTEGER,end INTEGER,
            source TEXT,route TEXT,reason TEXT,semantic_key TEXT,text_sha256 TEXT,
            PRIMARY KEY(resource_id,host,start,end,source));
        CREATE TABLE groups(semantic_key TEXT PRIMARY KEY,host TEXT,source TEXT,raw TEXT,
            context_before TEXT,context_after TEXT,before_omitted INTEGER,after_omitted INTEGER,
            review_input TEXT);
        CREATE TABLE evidence_packages(resource_id INTEGER,host TEXT,start INTEGER,end INTEGER,
            source TEXT,digest TEXT,payload TEXT,
            PRIMARY KEY(resource_id,host,start,end,source));
    """)
    counts = Counter()
    db.execute("INSERT INTO metadata VALUES('state','\"running\"')")
    db.commit()
    try:
        store.db.execute("BEGIN")
        for resource, text, digest, extracted in analyzed_resources(store, run):
            mentions = {(m.host, m.start, m.end, m.source): m for m in extracted}
            reviewed = {
                (r["host"], r["start"], r["end"], r["source"]): r["decision"]
                for r in store.db.execute(
                    "SELECT host,start,end,source,decision FROM effective_findings "
                    "WHERE resource_id=? AND decision_source!='rule' AND decision!='uncertain'",
                    (resource["id"],),
                )
            }
            pending_reviews = {
                (r["host"], r["start"], r["end"], r["source"]): r["decision_source"]
                for r in store.db.execute(
                    "SELECT host,start,end,source,decision_source FROM effective_findings "
                    "WHERE resource_id=? AND decision_source!='rule' AND decision='uncertain'",
                    (resource["id"],),
                )
            }
            rows = [
                {
                    "host": host,
                    "start": start,
                    "end": end,
                    "source": source,
                    "kind": resource["kind"],
                }
                for host, start, end, source in sorted(
                    mentions.keys() | reviewed.keys() | pending_reviews.keys()
                )
            ]
            for row in rows:
                if not 0 <= row["start"] < row["end"] <= len(text):
                    raise ValueError("invalid occurrence coordinates")
                decision, reason = route(row, mentions, text)
                identity = (row["host"], row["start"], row["end"], row["source"])
                pending = pending_reviews.get(identity)
                if pending:
                    decision = (
                        "manual"
                        if pending == "conflict" or decision != "uncertain"
                        else "uncertain"
                    )
                    reason = (
                        "conflicting_reviews"
                        if pending == "conflict"
                        else "unresolved_prior_review"
                    )
                prior = reviewed.get(identity)
                if prior:
                    decision = "address" if prior == "hostname" else "excluded"
                    reason = "applied_review"
                mention = mentions.get(identity)
                if mention and requires_evidence(mention):
                    package = occurrence_evidence(row, text)
                    db.execute(
                        "INSERT INTO evidence_packages VALUES(?,?,?,?,?,?,?)",
                        (
                            resource["id"],
                            row["host"],
                            row["start"],
                            row["end"],
                            row["source"],
                            evidence_digest(package),
                            canonical(package),
                        ),
                    )
                before, raw, after = (
                    context_parts(row, text) if decision == "uncertain" else ("", "", "")
                )
                if decision == "uncertain" and not review_context_available(row, text):
                    decision, reason = "insufficient_context", "no_complete_review_context"
                key = semantic_key(row, text) if decision == "uncertain" else None
                db.execute(
                    "INSERT INTO occurrences VALUES(?,?,?,?,?,?,?,?,?)",
                    (
                        resource["id"],
                        row["host"],
                        row["start"],
                        row["end"],
                        row["source"],
                        decision,
                        reason,
                        key,
                        digest,
                    ),
                )
                if key:
                    db.execute(
                        "INSERT OR IGNORE INTO groups VALUES(?,?,?,?,?,?,?,?,?)",
                        (
                            key,
                            row["host"],
                            row["source"],
                            raw,
                            before[-2500:],
                            after[:2500],
                            max(0, len(before) - 2500),
                            max(0, len(after) - 2500),
                            canonical(
                                review_state(
                                    row, text, (before, raw, after), occurrence_evidence(row, text)
                                )
                            ),
                        ),
                    )
                counts[decision] += 1
            db.commit()
        report = dict(counts)
        report["uncertain_groups"] = db.execute("SELECT count(*) FROM groups").fetchone()[0]
        report["api_requests"] = 0
        report["source"] = str(root)
        report["run"] = run
        report["iana_version"] = IANA_VERSION
        report["iana_sha256"] = IANA_SHA256
        report["policy_version"] = policy_version()
        db.execute("UPDATE metadata SET value='\"complete\"' WHERE key='state'")
        db.execute("INSERT INTO metadata VALUES('report',?)", (json.dumps(report),))
        db.commit()
        return report
    except BaseException:
        db.rollback()
        db.execute("UPDATE metadata SET value='\"failed\"' WHERE key='state'")
        db.commit()
        raise
    finally:
        store.db.rollback()
        db.close()
