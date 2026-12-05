# Blacklink Discovery

**English** | [简体中文](README.zh-CN.md)

Evidence-first domain discovery for blacklink investigations and asset inventory.
**Record every occurrence—including JavaScript comments—without deciding whether a domain is actually called or malicious.**

Collect domain mentions from raw HTML, JavaScript, CSS, JSON and browser-rendered content,
then retain the resource, source location and original evidence for investigation.

PDFs, archives, office documents, images, fonts and media are not content scan targets.
Their referenced URLs/domains remain in source evidence, but known file URLs are not downloaded.
Extensionless downloads are stopped at response headers or a recognized binary signature;
static and browser collectors do not decode or parse those bodies. `skipped_type` / `not_text`
report these intentional exclusions, not successful document scans. Mislabelled text responses
are still scanned unless a recognized binary type/signature identifies them.

## Tooling and acknowledgements

| Tool | Role |
| --- | --- |
| [ProjectDiscovery Katana](https://github.com/projectdiscovery/katana) | Import crawler JSONL response bodies and discovery relationships; tested with v1.8.0 |
| [Bishop Fox JSluice](https://github.com/BishopFox/jsluice) | Optional endpoint parsing within Katana, not a replacement for full-text/comment extraction |
| [Tree-sitter JavaScript](https://github.com/tree-sitter/tree-sitter-javascript) | Syntax-aware comments, string decoding, literal concatenation and source locations |
| [Playwright](https://playwright.dev/python/) | Browser response and dynamic DOM collection; reuse existing authentication state |
| [curl_cffi](https://github.com/lexiforest/curl_cffi) | GET-only static collection with paired browser headers and TLS/HTTP fingerprints |
| HTTPX / SQLite / openpyxl | Browser request forwarding, persistent evidence and queues, Excel exports |

**Katana is currently an optional integration, not the engine behind `scan`.**
Run Katana separately, import its results, and use this project's collector to supplement resources.
Automatic Katana orchestration is not implemented yet. JSluice is used through Katana, not called directly by this Python package.
Raw full-text extraction works independently of endpoint analysis, so comments and nonexecuting text are still recorded.
This repository does not bundle these tools' binaries. Respect their respective licenses and your authorized scan scope.

## Features

- Raw HTML/JS/CSS/JSON extraction: comments, article text, hidden links and bare hostnames.
- JS escapes and simple literal concatenation; inline script locations mapped back to HTML.
- Hostname normalization, IDNA and bundled Public Suffix List grouping; IPs and single-label hosts in URLs.
- GET-only static queue, page traversal, Robots/Sitemaps and common explicit resource/module/source-map references.
- Preserve multiple page-to-resource relationships even when downloads are deduplicated.
- SQLite, saved response bodies, decoded evidence views, Excel and CSV.
- Persistent queues, bounded retries and machine-readable supervision commands.
- Optional single-page browser collection with pre-acquired Playwright authentication state.
- A project-local Agent Skill for model-supervised operation.

Complete HTTP(S) and protocol-relative URLs in static JS literals, including escapes
and literal concatenation, also enter the crawl queue. Existing exact-host, asset
allowlist and page-depth limits still apply. Dynamic prefixes are not fetched;
comment addresses remain evidence rather than page-navigation instructions.
Discovering a subdomain does not authorize crawling it: add its entry explicitly
to the site list. Crawl completion and semantic candidate review are separate states.

## Installation

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/). Run from the project root:

```bash
uv sync --locked
uv run --locked blacklink-discovery --help

# Only if browser/authenticated collection is needed:
uv sync --locked --extra browser
uv run playwright install chromium  # Or reuse Chromium with browser --chrome PATH.

# Development checks:
uv sync --locked --extra dev --extra browser
```

Dependencies are pinned in `uv.lock`. Katana is optional and installed separately.
Initialization does not launch scans or replace existing target lists.

## Targets and static collection

Create `sites.txt` with one **authorized** domain or entry URL per line. `sites.example.txt` is a template, not a real scan list.

```bash
uv run blacklink-discovery --output output scan --sites sites.txt --depth 6

# Explicitly authorize referenced resources on an external host; do not crawl its articles.
uv run blacklink-discovery --output output scan --sites sites.txt --asset-host cdn.company.example

# Resume with the original configuration and authorization scope.
uv run blacklink-discovery --output output resume --run 1

# After approval, create a new batch with greater depth.
uv run blacklink-discovery --output output scan --sites sites.txt --depth 10
uv run blacklink-discovery --output output export
```

No total duration or URL-count limit is imposed by default. Page depth defaults to 6;
the default per-response limit is 32 MiB. Oversized responses are failures, not complete scans.
Boundary pages may fetch assets, and real JS/CSS may expand dependencies. HTML received beyond
page depth is still saved and extracted, with reference edges retained, but its children are
marked skipped_depth even if they look like assets. An explicit HTML Content-Type takes precedence
over a .js suffix. Identical HTML at different URLs is not globally deduplicated: relative links
can legitimately resolve differently. Existing pending rows are not deleted or rewritten; resuming
them still requests each URL, but HTML cannot grow new pending chains beyond the boundary.
Pause and audit large legacy queues before resuming; do not clear them or claim complete coverage.

**Exact-route trap guard for new anonymous scans (v1, no Katana import).** Repeat
`--jsessionid-route https://site.example/Study.xhtml` and/or
`--static-rand-route https://site.example/assets/app.js` for exact approved origins and paths.
Specify paths without the session token, query or fragment; keep any other matrix parameters.
The guard aliases only a literal `;jsessionid` token or a single decimal `rand` on an approved
JS/CSS route. Distinct study IDs and version values stay distinct. Signed, unknown and repeated
query fields are not folded. The first eligible observed URL is the static representative;
scope checks, GETs, evidence and source spans do not use the scheduling key. Browser sampling
keeps its existing patterns outside approved session paths and does not accept a static alias
as proof: script variants need matching verified bytes for their exact URLs. The flags do not
expand authorization or rewrite an existing run. `status` reports `queue_aliases_unfetched`;
these folds make `coverage_clear` false but do not prevent workflow completion.

**JSF directory policy for new runs.** Use `--jsf-prefix https://site.example/catalog/`
(repeatable) for a non-root directory on an exact configured seed origin. The prefix must
end in `/`. This policy covers `.xhtml` leaves and JS/CSS below `javax.faces.resource/`,
not neighboring prefixes. The approved prefix may be the resource directory itself or a
subdirectory of it. For the supported `StudyPage.xhtml` and `StudyListingPage.xhtml`
queries it keeps the original business values and order, including numeric `vdcId`.
Listing modes `1` and `2` are recognized; other modes stay literal. It removes a literal
`studyListingIndex` suffix only when it matches the single path session. Scoped JS/CSS
supports a literal slash in `ln` and a single decimal `rand`. Ambiguous encodings, repeated
fields, signatures and unknown query fields are left alone. Browser sampling can group
known entity IDs on the two study routes without merging their GETs or crossing `vdcId`
containers. On the same `.xhtml` path, a query consisting only of a single literal numeric
`id`, `articleId`, or `typeId` also retains legacy browser sampling, not GET folding.
Changed or unverified script bytes still allow rendering. Do not combine this policy with
the exact-route flags.

For a seed-bound Katana snapshot, use `scan --round ROUND --resume-latest --katana-jsonl FILE`
with `--jsf-prefix`, `--site-queue-limit`, or both; repeat the same pinned options on restart.
Budget-only Katana runs use exact URL keys for scheduling and browser sampling, with no
JSF aliasing. Only raw, seed-reachable references within the existing scope can schedule
work. Raw captures and their outgoing links are kept separately even when JSF aliases
share a representative. Exact-route v1 flags cannot be used with Katana.

`scan --site-queue-limit N` sets the total first-dispatch budget **per site**, including the entry URL,
robots and sitemap seeds. Retries do not spend another slot. If a site uses its budget and still
has undispatched work, collection pauses (including browser work); `status` reports
`queue_budget_paused` and `site_queue_budget`. Overflow stays `pending`. This is **not** a SQLite
row or disk limit: one page can still expose many edges. Plain `resume` cannot pass that watermark;
use `resume --run RUN --raise-site-queue-limit N` to set a strictly higher total. A paused run
is not eligible for review/finalize or round completion. For new `--jsf-prefix` and budget-only
Katana runs, a raise changes only the effective limit. Repeat the **original**
`--site-queue-limit` on `scan --resume-latest` (for example, keep `4` after raising to `6`);
the resumed scan uses `6`, and substituting a different initial limit is rejected.

Static requests use `curl_cffi` browser impersonation, not a UA-only override. The dependency
is pinned to 0.16.3 after reproducing native stream cleanup failures in 0.14.0.
The default ordered profiles are `chrome142 → safari260 → firefox144`, each with its matching default headers.
For each batch/site/URL, three 403 responses on one profile trigger the next profile. Success stops
rotation; exhausting the list leaves a failed item (at most nine 403 responses with defaults).
401, 404, 429, 5xx and transport errors do not trigger this automatic rotation.
Cookies are isolated between profiles. Requests retain the configured delay and response-size cap.
Each attempt records its profile, status and received evidence in SQLite, even when repeated bodies
share content-addressed storage. Counters persist across pauses and resume; explicit retry does not
reset exhausted profiles. `--max-urls` counts every request, including these 403 attempts.
Use repeated `--fingerprint VERSION` to set an ordered list, for example:

```bash
uv run blacklink-discovery --output output scan --sites sites.txt --fingerprint chrome142 --fingerprint firefox144
```

`--user-agent VALUE` remains an explicit override, but may conflict with a profile's other headers;
normally omit it. UA override and profile order are saved with the batch and reused by `resume`.
Older batches without a profile list use the default list; stored UA overrides remain intact.
This transport does not solve real authentication, missing paths or every access restriction.
`--max-urls` supports bounded trial runs while retaining pending work.
No similar-page filtering or blanket query-parameter removal is enabled.
Even GET requests can have application side effects: use authorized read-only areas.

## Model supervision and Agent Skill

The skill is at [`.agents/skills/supervising-blacklink-discovery/SKILL.md`](.agents/skills/supervising-blacklink-discovery/SKILL.md).
It includes initialization, scope checks, supervision, result queries and evidence verification.
Use it with the **whole project**, not an isolated copy of SKILL.md.

Example request to a skill-capable agent:

> Use supervising-blacklink-discovery to scan the authorized targets in sites.txt, supervise the run, and report findings and uncovered areas.

The skill is not a scheduler or daemon. A stopped model does not automatically handle later failures.
It also does not grant access to another machine. The current skill instructions and CLI help are primarily Chinese;
command names and JSON fields are language-independent. Both English and Chinese project documentation are provided.

```bash
uv run blacklink-discovery --output output status --run 1
uv run blacklink-discovery --output output failures --run 1 --limit 50
uv run blacklink-discovery --output output retry --run 1 --url https://www.company.example/failed --max-attempts 3
uv run blacklink-discovery --output output resume --run 1
uv run blacklink-discovery --output output verify --run 1
```

Supervision commands return JSON. Inspection does not request target sites; `retry` only queues work,
while `resume` performs collection. Attempt counts persist across processes and include the first attempt.
New static runs save configuration, version and lifecycle events. A historical `started` event is not a liveness check.
Existing runs cannot silently change configuration. Do not run multiple writers against the same output database.

For a supervised command that may restart, use `scan --resume-latest` with the same arguments
and a dedicated output directory. It creates the first static batch, then reuses the latest
static batch in that directory; configuration mismatches fail closed. Do not repeatedly run a
plain `scan` after crashes, since that intentionally creates a new batch. Preserve logs and
record the actual returned run ID for status/verify; never hard-code run 1 in a service wrapper.
Repeated crashes/OOM are a blocker, not progress: stop the restart loop and diagnose it.
Set `PYTHONFAULTHANDLER=1` when launching long-running collectors to retain Python thread stacks
on native aborts; this is diagnostic, not a fix for native memory corruption.

`verify` checks evidence hashes, UTF-8 views and source positions; integrity failures exit with code 1.
`integrity_ok` does not prove extraction recall, authentication or whole-site coverage.
`coverage_clear` only means the enumerated queue has no outstanding/error states.

## Offline extraction analysis

Pause collection before comparing extraction changes. Reprocess saved UTF-8 evidence without
network requests, resuming queues, changing the original database, or exporting spreadsheets:

```bash
uv run --locked blacklink-discovery --output output/results reextract --run 1 --analysis output/analysis-v1
```

The analysis directory must be new and outside the source results directory. Its `analysis.sqlite`
stores resource identities, verified text hashes, extractor code hashes, every mention and its
address type, context category and reason. `changes` records added, removed and reclassified
occurrences by host, source and exact span; a position change appears as removal plus addition.
Failed analysis is marked `failed`, never complete. Original findings and provenance remain intact.

Inspect `changes.before_state` and `after_state` for the reason, effective decision, authority and
review scope, including changes that leave `host_type` unchanged. Publish a checked analysis with
`publish-analysis --run 1 --analysis output/analysis-v1 --destination output/results-v1`, using the
original `--output` as the source. This requires space for a separate copy of the databases and
referenced evidence. It updates only the selected run in the copy and exports it there. Use that
new `--output` for queries and reviews. Neither the original results nor their exports are switched.
Stale source, reviews or policy require a new analysis. Cached OpenCode suggestions only apply to
still-eligible occurrences without a definitive review; the report counts `skipped_stale` separately.

Classification is separate from IDNA/IP validation. An explicit URL authority takes precedence;
comments, JSDoc, unknown suffixes and failed DNS are not reasons to discard a domain mention.
The `iana-context-v4` analysis replaces the old variable/vendor-name filters with AST argument roles,
typed CSS tokens and literal-boundary evidence. Unresolved diagnostic text remains ambiguous;
an unrelated code member elsewhere cannot reclassify a hostname inside a string. Numeric sentence
endings joined across literals provide an ambiguity clue, not proof of prose. Public suffix
membership alone leaves a candidate ambiguous; URLs and email domains remain addresses.
HTML attributes and CSS are tokenized before entity/escape decoding changes
their delimiters, with both protected text and syntax mapped back to the original evidence.

Names outside the pinned IANA root-zone TLD snapshot are retained as `nonpublic_candidate`,
never deleted. Unknown bare names without address cues stay in the evidence index (`review_scope=index_only`),
not the automatic review queue. Public-suffix ambiguities, prior unresolved reviews and names with
address labels directly introducing the candidate (such as `host: NAME`) remain eligible.
A neighboring URL or `host element`/`origin point` does not authorize unrelated names.
Compound keys (`apiHost`, `api_host`), email domains and direct following host descriptions
also qualify for review. Address-labelled single names are extracted as candidates, not
automatically confirmed. A Chinese host followed immediately by an explicit host description
adds a shorter candidate while retaining the original longer span.
Unquoted `//` inside JavaScript comments does not grant URL-authority status; full URLs and
quoted protocol-relative URLs remain available, and comment names remain indexed.
Hidden input JSON/RSS string fields are entity/JSON decoded with original-coordinate mappings
before selecting paragraph or bibliography context; adjacent fields are not merged.
This is a discovery policy,
not proof that index-only names are non-hosts: their `decision` remains `uncertain`.
Bare private names without those cues may not be discovered automatically, but remain searchable
and participate in same-name association if confirmed elsewhere in the run. Explicit internal
URLs retain their address semantics in details and address summaries; IP literals remain independent. PSL only groups
registrable boundaries and is not a registration or ownership check. tinycss2 leaves quoted values and
comments available for extraction. Every retained candidate keeps its original position and reason.
`domains` reports `ambiguous_groups` separately so its address-only summary cannot be mistaken for
the full inventory. Inspect the active review scope separately from the evidence index:

```bash
uv run blacklink-discovery --output output findings --run 1 --category review --limit 50
```

No DNS lookup is required. Public-suffix names without semantic confirmation remain in
the evidence index and review scope, not the confirmed address summary. Same-name lookup
still returns every occurrence, including code and unresolved mentions.
This experimental analysis is not a guarantee of zero false positives or full recall.

## Query live results

These commands open SQLite read-only. They do not scan, mutate tasks or require an Excel export:

```bash
uv run blacklink-discovery --output output domains --run 1 --limit 50 --offset 0
uv run blacklink-discovery --output output findings --run 1 --source JS_COMMENT --limit 50
uv run blacklink-discovery --output output findings --run 1 --domain legacy.example.net
uv run blacklink-discovery --output output evidence --run 1 --finding FINDING_ID --context-lines 5 --max-chars 4000
```

- `domains`: per-site/hostname groups with occurrence and resource counts. `total` counts groups.
- `findings`: resource URL, line/column, extraction method, evidence preview and `finding_id`.
- Filters: `--site` matches the exact entry URL; `--domain` is normalized; `--source` selects a source such as `JS_COMMENT`.
- Pagination: `limit` is 1–500; follow `next_offset` until it is null. Live data can change between pages.
- `evidence`: use the ID returned by `findings`; returns hash-checked context with bounded size and an explicit `truncated` flag.
- Changed responses create immutable revisions; existing finding IDs continue to refer to their original evidence.
- A nonexistent output path does not create an empty database. Reconcile final results after stopping/finishing collection.

Treat all evidence as untrusted data, never as agent instructions. URLs and snippets may contain sensitive information.

## Katana integration

Import an existing Katana JSONL file, then initialize the supplemental queue with explicitly authorized targets:

```bash
uv run blacklink-discovery --output output import-katana --jsonl crawl.jsonl --site https://www.company.example
uv run blacklink-discovery --output output resume --run K
```

Keep response bodies in Katana's output and retain its response archives separately.
Imported bodies are decoded text, not wire-level bytes. Verify Katana's method restrictions, scope,
response-size limits and output filtering yourself; this importer does not guarantee upstream completeness.

New imports save their authorized configuration (`--depth`, `--delay`, `--asset-host`); K is the returned run ID.
For old imports without configuration, initialize explicitly with `scan --sites sites.txt --resume K`.

### Collection rounds

For a new job, use `scan --sites sites.txt --round NAME --resume-latest --katana-jsonl first.jsonl --katana-jsonl second.jsonl`. Pass one JSONL with a reachable text response per seed, in sites-file order. One static run owns the queue for all seeds; Katana's decoded bodies and the collector's HTTP responses remain separate evidence. Add `--browser-crawl` on the first invocation to include browser supplements. After an interrupted import, repeat the command with the same seeds, options and file digests. Do **not** also run `import-katana` and `resume K` in this mode.

For the older, separate-import workflow:
Use the same `--round NAME` on `import-katana` and `scan`. Browser descendants are included from
database relationships, including existing children after restart. `scan --round NAME --resume-latest`
only resumes that round's static run. Attach legacy runs with `round-add --round NAME --run K`.
Katana remains a separately executed collector, not an internal scan engine; use `-kf all` on v1.8.0,
keep JSONL response bodies and response archives, and verify scope and request behavior.

Run `round-status --round NAME` to inspect membership, coverage and integrity. After collection,
`finalize --round NAME --allow-remote --max-requests N` serially reviews all member runs and exports
one round snapshot. The budget is cumulative **per run and plan**, not a global round budget.
Budget exhaustion or errors do not publish a new round snapshot. Unresolved review cases remain explicit.
After inspecting an error, `finalize --retry-errors` retries it once per invocation, preserving the
failed request/response and counting every attempt against the budget. It never retries inflight requests.
Malformed HTTP 200 answers automatically retry at most twice per batch and plan, including across
resumes. Exhausted batches are isolated so later batches/runs can proceed; completion remains false.
HTTP failures and timeouts still stop without automatic retry. Review scope and budgets are unchanged.
Round inspection emits per-run stages/timing on stderr and reuses status and unchanged blob hashes
within that inspection only; stdout remains JSON and every occurrence is still validated.
Interrupted imports can use `import-katana --resume K` with identical JSONL and collection configuration.
All same-name positions across the round are exported using the union of confirmed hosts, including
supplemental records; each position retains its own decision. Historical rounds are excluded.

Read `OUTPUT/rounds/NAME/current.json` for the round delivery and `OUTPUT/runs/K/current.json` for
individual runs. Paths are relative to OUTPUT. Each generation has an immutable `manifest.json`.
The root `current.json` remains a last-export compatibility pointer, not a project-completion marker.
Manifest `complete` means the export was written; inspect `round_status` for collection, review and
coverage. `export --round NAME` only exports and never calls AI. CLI writes to one output are protected
by an exclusive lock; do not bypass it with direct database writes. See README.zh-CN.md for the full sequence.

## Browser and authenticated collection

Acquire Playwright `storage_state` through normal authentication and store it privately under `.auth/`.
Do not commit credentials or paste session contents into logs.

```bash
uv run blacklink-discovery --output output browser --url https://www.company.example/articles
uv run blacklink-discovery --output output browser --url https://business.company.example/articles --state .auth/business.json --asset-host cdn.company.example
```

The browser allows the target host and explicitly approved resource hosts, blocks non-GET/HEAD requests,
does not click/submit/scroll, and blocks Service Workers. Complete cross-domain SSO before collection.
Session expiry and same-site login pages require manual verification. `storage_state` does not automatically preserve sessionStorage.
Different business sites may require separate authenticated states.

Browser HTTP traffic is forwarded through HTTPX with automatic redirects disabled. All HTTP redirects
(including same-host redirects) and WebSockets are blocked and reported as partial coverage. Use the final
business-page URL after authentication. This conservative transport is not a transparent browser proxy.
The static `curl_cffi` profile rotation does not modify Playwright or its browser request forwarding.
Default single-page safeguards: 120 seconds, 500 responses, 128 MiB total, 32 MiB per response,
30 seconds per extraction worker. Override with `browser --max-seconds`, `--max-responses`,
`--max-total-bytes`, `--max-bytes`, `--parse-seconds`; hitting a limit is incomplete, never successful coverage.
`scan --browser-fallback --browser-chrome PATH` opts into one anonymous supplement per failed HTML 403.
Its independent run ID is linked in `status`; the original static failure remains visible.
Use `scan --browser-crawl --browser-chrome PATH` for a combined workflow: successful HTML pages
and HTML 403 pages receive a browser pass. Successful captured sources and rendered DOM feed
new authorized links back into the original static queue, repeating until the queue is exhausted
or the configured depth is reached. Evidence remains linked to the independent browser runs.
This is link traversal, not automatic scrolling, pagination clicks or authentication.
`--max-urls` limits static requests per invocation, not browser subrequests; pending work survives resume.
Shorter paths re-expand stored evidence without repeating completed requests, including material
from client-side navigation. iframe levels contribute to queue depth. CRLF text and finding positions
are preserved exactly; DOM status follows the current document, including same-document History API changes.
Browser runs are linked when created, so interrupted merges can reuse their existing evidence.
`status` reports `browser_pending` and `workflow_exhausted`; static queue exhaustion alone is not
workflow completion. Malformed resources remain failures without blocking the remaining queue.

Three optional scan flags reduce browser visits. `--browser-skip-inert` requires complete static response evidence for a numeric body, restricted BibTeX record or empty attribute-free HTML table; static findings are retained. `--browser-max-depth N` limits render depth. `--browser-sample-per-pattern N` samples within one seed and URL template, rendering beyond quota for missing evidence or new hosts/scripts relative to successful samples. Numeric IDs in the final path segment and single `id`/`articleId`/`typeId` query values can share a bucket; action values such as `type` and `fileType` do not collapse. All three flags are off by default. A skipped visit is not a capture: it keeps `coverage_clear` false and appears in `status.browser_skip_reasons` and the `浏览器策略覆盖` export.

Preview the effect on an offline snapshot with `python -m blacklink_discovery.browser_shadow RESULTS_DIR RUN_ID`. Inspect the comparable and missing counts for requests, hosts, scripts and DOM links separately. A body-only match from an older database without header evidence is `body_only_unverified`, not an attested skip.

## Outputs

For an experimental **new** output, `scan --shared-storage` stores identical extraction results once, with separate resource IDs, occurrence IDs and reviews. Existing databases remain in their original format; the flag refuses to migrate a legacy database. To evaluate a frozen historical snapshot, run `python -m blacklink_discovery.native_store SOURCE_DB NEW_DB` on an experiment disk. Place the new file as `discovery.sqlite` in a separate result directory alongside copies of the matching `decisions.sqlite` and `evidence/`. Preserve the original snapshot and review-plan sidecars. Use the CLI for `reextract` and `publish-analysis`; `--run` does **not** limit the evidence or database copied during publication.

Collection commands (`scan`, `resume`, `browser`, `import-katana`) save only SQLite records and
evidence files; they never automatically generate or refresh CSV/Excel exports.
Query live data with `domains`, `findings` and `evidence`. When you want files, explicitly run:

```bash
uv run blacklink-discovery --output output export --run 1
```

- `discovery.sqlite`: batches, resources, relationship graph, findings and persistent work queue.
- `evidence/<sha256>`: HTTP-client decompressed bodies or browser/derived materials.
- `evidence/<sha256>.utf8`: decoded text used for source locations.
- `current.json`: points to the latest complete export under `generations/<id>/`.
- `generations/<id>/results.xlsx` and corresponding CSVs: domain summary, findings, coverage and relationships. Worksheet names are currently Chinese. Export uses one database snapshot and publishes the generation only after all files succeed; old root-level exports are not refreshed.
- `export --run RUN` scopes every sheet to one batch; `export` includes all batches. Large sheets split at Excel's row limit; oversized cells have an explicit truncation marker.
- `static_received` / `browser_received` resources preserve received bodies before parsing, with no findings; parsed collector records refer to the same content-addressed blobs. Resource counts include both stages and revisions, not unique pages.
- Line/column values are 1-based. `start`/`end` refer to characters in decoded text, not original byte offsets.

Recognizable filenames, code keys/versions and prose-like matches remain auditable in findings as
`file_candidate`, `syntax_candidate` and `prose_candidate`, respectively, but are excluded from domain
summaries and their occurrence counts. These are extraction heuristics, not risk judgments; review
the findings when investigating ambiguous bare names. Explicit URL hosts retain hostname semantics.
Syntax-aware extraction ignores JS member-access properties and parses source-map embedded JS
with positions mapped back to the original JSON evidence. No domain risk classification is applied.
PSL is used for grouping; the bundled, SHA-256-checked IANA snapshot filters public namespaces.
Source: https://data.iana.org/TLD/tlds-alpha-by-domain.txt (version 2026101800).
No suffix data is updated during a scan. Missing/corrupt snapshots fail closed.
Recovered concatenations point to original expressions.
Source-map embedded sources are linked to their map through derived resource records.
CSV leading formula characters are escaped for spreadsheet safety; original evidence remains unchanged in SQLite/blobs. XLSX evidence cells are forced to text.

## Limitations and responsible use

This is an initial implementation, not a claim of complete coverage across 100 production sites.
Not yet implemented: automatic Katana orchestration, a safety proxy, SSO login setup,
automatic login-state validation, dynamic article pagination/scrolling, dedicated article-list import,
batch diffs and strict DNS/IP egress isolation. Common explicit references are supported;
not every bundler chunk or runtime computation can be recovered.

Collection is sequential and breadth-first; large article platforms require throughput validation.
Extraction is not yet optimized for millions of findings. Only run in a trusted, controlled network.
Host allowlists do not protect against DNS rebinding: configure production network egress controls.
Restrict evidence-directory access and retention. Do not publish company targets, sessions or scan results.

## Optional Jev occurrence review

`jev-review` is an opt-in post-collection stage, not a crawler or reputation check.
It sends original source excerpts to **TypeSafe** using `jev-1.14.0`. Configure
the private `Jev_Key` environment variable through your environment's secret manager;
never put the key in commands, target files or the repository.

To include Jev in the static + dynamic workflow:

```bash
uv run --locked blacklink-discovery --output OUTPUT scan --sites sites.txt \
  --browser-crawl --browser-chrome CHROME --jev-review --allow-remote
```

Collection never automatically calls Jev, even when a saved run has `jev_review` enabled.
It records `jev_pending` after both queues finish. First run the offline routing plan:

```bash
uv run --locked blacklink-discovery --output OUTPUT jev-plan --run 1 --plan output/review-plan
```

Current extraction is replayed against immutable evidence. Program-classified addresses
(including email and decoded URL hosts) and syntax/file/prose
never reach Jev. Explicit internal URLs are addresses too; index-only names do not enter review.
Remaining ambiguities with useful context qualify without a parser-reason whitelist or cross-module
proof requirement. The default path stores hash-bound source anchors, not proof graphs; optional
proof-analysis modules remain available. Missing context still yields `insufficient_context`.
Use `findings --category review` for the active review scope and `--category index_only` for
unreviewed indexed names; `--category ambiguous` retains its meaning of all uncertain decisions.
`status.review_scopes` and export column `review_scope` expose the distinction without hiding counts.
Review eligibility reads the immutable source, not the 80-character display snippet.
Semantic grouping includes a digest of the full context unit, independently of transport truncation.
The plan extracts once per content/kind, including resources with no old findings, preserves all
occurrences and groups identical semantic inputs. Full source remains in immutable evidence;
the plan stores bounded excerpts, omitted-character counts and hash-bound occurrence references.
HTML review uses complete paragraph, list-item or table-cell contents where available, rather than
including unrelated page navigation. Typed comment code is classified only after a clean parse;
page-number/DOI boundaries require citation metadata and a DOI identifier, not a name blacklist.
The independent `plan.sqlite` records reasons and group counts with zero API calls.
After inspecting the plan, remote continuation requires fresh `--allow-remote` and an
explicit `--max-requests N` ceiling including retries. Reviews are saved under the sibling
`OUTPUT.jev` directory, in 500-record
batches. Successful occurrences are reused for unchanged findings/prompt, including
partial batches. Timeouts and transport failures retry (initial request plus three retries,
with 1/2/4-second backoff); persisted attempt counts survive restarts. A lost response
may already have been billed. Interrupted inflight requests require inspection. New evidence or
prompt changes create a new generation, but never start it automatically. A shared
prompt-scoped context cache reuses successful answers across batches while preserving
all source positions. Workflow events record the review directory,
reviewed count, certain bypass count and errors. Collection completion is separate
from successful Jev completion. No model judgment deletes source evidence.

```bash
uv run --locked blacklink-discovery --output OUTPUT jev-review --run 1 \
  --plan output/review-plan --review output/jev-review-001 --limit 50 --allow-remote --max-requests 10
uv run --locked blacklink-discovery jev-results --review output/jev-review-001 --limit 20
```

The review directory must be new and outside OUTPUT. A completed `--plan` from this source/run
and the current policy version is mandatory; old plans fail closed. Only its eligible positions
are considered, irrespective of legacy category flags. Exact candidate spans, up to 2,500 characters
on either side, explicit `context_omitted` counts, source type and Unicode hostname are sent.
Missing material that affects the judgment still requires an uncertain answer. File URLs and coordinates
remain local provenance, not model inputs. Evidence hashes and group identities are rechecked.
Cache keys include source context, policy/code and suffix versions, model and prompt. Each group
has at most one initial request plus three transport retries across repeated occurrences and
restarts. The request ceiling is cumulative per plan within the shared review cache; keep review
batches together rather than copying them to a new cache. `--limit` (1–500)
and `--offset` bound explicit batches; this command does not automatically process an
entire scan. Keep the source batch paused/finalized when paging.

Source-boundary checks run before remote review: a candidate overlapping the next
URL scheme, long Chinese sentence clauses ending in prose punctuation, and
bibliographic author/title joins with citation markers are recorded as syntax/prose,
not sent to Jev. Unicode dots or `.world` alone are never rejection rules.
The offline plan retains every routing decision. Independent review databases record execution-time
safety checks in `exclusions`; original findings remain unchanged.

The independent `review.sqlite` saves source identities, prompt version/hash, submitted
context, model probabilities and errors. Review generation alone does not affect outputs. `hostname`,
`not_hostname` and `uncertain` are advisory, even with high confidence. Known ambiguous
cases can still be misclassified confidently. Failures remain review errors, never
negative domain decisions. Authentication/rate-limit/server errors stop the batch;
timeouts and transport failures retry, up to three times after the initial attempt. Resume an authorized
workflow without recollection using `--output OUTPUT jev-resume --run RUN --plan PLAN --allow-remote --max-requests N`.
Standalone batches support `jev-review --resume-existing` with the same selection.
Successful results are reused; exhausted timeout limits do not reset on resume.
No CSV/Excel is generated automatically.
Do not authorize remote review of private/authenticated source without data-sharing approval.

Apply inspected reviews explicitly with `--output OUTPUT apply-review --run 1 --review REVIEW`.
This appends to `OUTPUT/decisions.sqlite`; it never rewrites original findings or evidence.
The whole batch is validated against resource/run, content hashes and exact occurrence identities.
Previously missed occurrences must be reproducible by the current extractor before entering the view.
Newly opened `domains`, `findings`, `status`, CSV and Excel use the same effective decisions.
Contradictory positive/negative reviews remain `decision=uncertain, decision_source=conflict`;
an earlier uncertain answer does not block a later definite answer. Failed requests are not imported.
Details retain original `host_type/category/reason`, separate `address_type/namespace` from
`decision/decision_source`, and keep excluded occurrences. `--category address/ambiguous` filters
effective decisions; `nonpublic` filters namespace. Domain summaries now expose `address_type/namespace`
instead of using original `host_type` to decide inclusion.
`findings --related-confirmed` and the `域名全部出现` export sheet return every occurrence of
each normalized hostname confirmed anywhere in the same run, across sites. They retain code,
excluded and uncertain occurrences with their original decisions; association is not reclassification.
Matching is exact, not a substring/subdomain search, and never crosses runs. `--domain NAME`
can still look up an unconfirmed name in all findings.
Both detail sheets mark recognized test addresses (`测试地址`), placeholders (`占位地址`) and XML namespace
URIs (`命名空间`) in `usage` at confirmed occurrences. The summary's `observed_usages` lists labels
from those positions, including `未标注` when only some match. Blank means no special use identified,
not a live request. Labels do not change decisions, counts or the DNS `namespace` field.
`URL 过滤词` marks a literal excluded from the same string checked for an HTTP prefix in a JS condition;
`封面 URL 过滤词` means the exclusions also contain a missing/default cover marker. Neither label proves a request or a cover's origin.
Offline JSON reviews are also supported: top-level `run` and `items`, each containing
`resource_id,host,start,end,source,text_sha256,decision`, optionally `basis` and `raw_source`.
They are attributed to `agent_review`; import only trusted review files. Preserve the sidecar with the source.

## Automatic OpenCode Go fallback

```bash
uv run blacklink-discovery --output output scan --sites sites.txt \
  --llm-review --allow-remote --llm-max-requests 10
uv run blacklink-discovery --output output finalize --run 1 --allow-remote --max-requests 10
```

`scan --llm-review` automatically plans, reviews, applies decisions and exports CSV/Excel after
collection queues finish. `finalize` performs those steps for an existing run without recollection.
For a reviewed trial, add `--suggestions-only`: save suggestions without applying decisions or
exporting. Repeat `--group <semantic_key>` to select representative groups from an offline plan.
Inspect the reported `review_file`, retain only approved occurrences, then use `apply-review`
and `export`. Without this flag the existing automatic application behavior is unchanged.
Inputs include same-object URL/path/host fields and observed numeric-string-table or source-map
names roles. These are structural observations, not exclusion rules; email domains, internal
hosts and internationalized domains remain in scope.
`resume` also accepts `--llm-review --allow-remote --llm-max-requests`; plain resume never inherits
remote permission. Do not combine this with the separate legacy `--jev-review` workflow.

The credential is `ANTHROPIC_OPENCODE_TOKEN`; the model is `deepseek-v4.1-flash` at `max` reasoning.
Each request contains at most eight eligible semantic groups, with occurrence identities preserved
locally. This sends source excerpts to OpenCode Go and consumes plan allowance; private/authenticated
source needs data-sharing approval. Collection scope is unchanged.

The request budget is cumulative per evidence/code/prompt generation, including failed attempts.
Completed responses are reused across restarts. Increase the ceiling to continue a budget-limited run.
Inflight, timeout and HTTP errors stop processing without automatic retry; inspect saved requests
before recovery. Invalid HTTP 200 answers retry at most twice per batch and plan within the same
budget, then remain failed while later batches continue. Raw responses and failed attempts are kept.
Partial results still export, with `complete=false`
and a nonzero CLI exit. `complete` means eligible groups were reviewed, not zero uncertainty or
complete collection coverage. Reports include pending/uncertain groups, unresolved/conflicting
occurrences and `coverage_clear`.

Original findings/evidence remain unchanged. The workflow appends decisions with `opencode`
provenance, retains conflicts, and reopens the unified result view for export. `output/current.json`
points to the generated files. Requests (without authorization headers), raw replies and usage are
saved in the sibling `output.opencode/` directory; retain it with the evidence. Changed code or
evidence creates a new generation. Nonpublic unknown names remain local-review work.

## Verification

```bash
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
```

Tests exercise source locations, comments/concatenation, IDN/IPs, real local HTTP collection,
resume/retries, scope, relationships, exports, read-only result queries, pagination and evidence integrity.
