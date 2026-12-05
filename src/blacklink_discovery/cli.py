import argparse
import asyncio
import fcntl
import hashlib
import json
import shutil
import tempfile
from pathlib import Path

from .collect import import_katana, import_katana_frontier
from .decisions import apply_review
from .jev import review, reviews, workflow_review
from .native_analysis import publish, reextract
from .opencode import workflow as opencode_workflow
from .results import domains, evidence, findings
from .review_plan import plan
from .rounds import attach
from .rounds import finalize as finalize_round
from .rounds import inspect as inspect_round
from .static_http import DEFAULT_FINGERPRINTS, validate_fingerprints
from .store import Store
from .supervise import event, failures, load_config, resume, retry, save_config, status, verify
from .trap_guard import JSF_POLICY, KATANA_BUDGET_PIN, jsf_prefixes, routes
from .urls import canonical_url, normalize_hosts


def main():
    parser = argparse.ArgumentParser(description="黑链排查·域名发现：出现即记录，不做风险判定")
    parser.add_argument("--output", default="output")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="GET-only静态采集，支持续跑")
    scan.add_argument("--sites", required=True)
    scan.add_argument(
        "--shared-storage", action="store_true", help="新库共享提取结果；拒绝原地转换旧库"
    )
    scan.add_argument(
        "--katana-jsonl",
        action="append",
        help="One seed-bound snapshot per site, in sites-file order",
    )
    scan.add_argument("--round", help="持久化本轮归属，自动纳入浏览器子批次")
    scan.add_argument("--depth", type=int, default=6)
    scan.add_argument("--delay", type=float, default=0.5)
    scan.add_argument("--user-agent", help="可选覆盖UA；默认使用指纹配套UA，随批次保存")
    scan.add_argument(
        "--fingerprint", action="append", help="curl_cffi指纹，按传入顺序轮换；可重复指定不同指纹"
    )
    scan.add_argument(
        "--asset-host", action="append", default=[], help="允许获取关联资源的外部主机；可重复"
    )
    scan.add_argument("--max-bytes", type=int, default=32 * 1024 * 1024)
    scan.add_argument(
        "--max-urls", type=int, default=0, help="0表示不设数量上限；停止后pending保留"
    )
    scan.add_argument(
        "--jsessionid-route",
        metavar="URL",
        action="append",
        help="New anonymous scans: approve an exact origin+path for session scheduling aliases; repeatable",
    )
    scan.add_argument(
        "--static-rand-route",
        metavar="URL",
        action="append",
        help="New anonymous scans: approve an exact JS/CSS origin+path for rand scheduling aliases; repeatable",
    )
    scan.add_argument(
        "--jsf-prefix",
        metavar="URL",
        action="append",
        help="New runs: approve a JSF directory on a configured seed origin; non-root and ending in /; repeatable",
    )
    scan.add_argument(
        "--site-queue-limit",
        metavar="N",
        type=int,
        help="Per-site total first dispatches of representatives, including seeds; overflow stays pending, not a database/disk cap",
    )
    recovery = scan.add_mutually_exclusive_group()
    recovery.add_argument("--resume", type=int)
    recovery.add_argument(
        "--resume-latest",
        action="store_true",
        help="复用最新静态批次，首次运行才创建；配置不一致则拒绝，适合服务重启",
    )
    scan.add_argument("--retry-failed", action="store_true")
    scan.add_argument(
        "--browser-fallback", action="store_true", help="静态页面403后单次只读浏览器补采；单独批次"
    )
    scan.add_argument(
        "--browser-crawl",
        action="store_true",
        help="成功页面及403页面动态补采，站内新链接自动回流队列",
    )
    scan.add_argument("--browser-skip-inert", action="store_true", default=None)
    scan.add_argument("--browser-max-depth", type=int)
    scan.add_argument("--browser-sample-per-pattern", type=int)
    scan.add_argument("--browser-chrome", help="403补采使用的Chromium路径")
    scan.add_argument("--jev-review", action="store_true", help="采集完成后自动复核不确定候选")
    scan.add_argument("--allow-remote", action="store_true", help="允许向所选复核服务发送源码片段")
    scan.add_argument(
        "--llm-review", action="store_true", help="采集结束后自动用OpenCode Go复核、应用并导出"
    )
    scan.add_argument("--llm-max-requests", type=int, default=10, help="每代计划累计请求上限")
    imported = commands.add_parser("import-katana")
    imported.add_argument("--jsonl", required=True)
    imported.add_argument("--site", required=True)
    imported.add_argument("--round")
    imported.add_argument("--resume", type=int, help="恢复同一JSONL导入，校验文件和配置不变")
    imported.add_argument("--depth", type=int, default=6)
    imported.add_argument("--delay", type=float, default=1)
    imported.add_argument("--asset-host", action="append", default=[])
    browser = commands.add_parser("browser", help="动态页面补采；可加载Playwright认证状态")
    browser.add_argument("--url", required=True)
    browser.add_argument("--state", help="认证状态文件，禁止提交到Git")
    browser.add_argument("--chrome", help="现有Chromium可执行文件路径")
    browser.add_argument("--wait", type=float, default=3)
    browser.add_argument("--asset-host", action="append", default=[])
    browser.add_argument("--max-seconds", type=float, default=120)
    browser.add_argument("--max-responses", type=int, default=500)
    browser.add_argument("--max-total-bytes", type=int, default=128 * 1024 * 1024)
    browser.add_argument("--max-bytes", type=int, default=32 * 1024 * 1024)
    browser.add_argument("--parse-seconds", type=float, default=30)
    for name in ("status", "failures", "verify", "resume", "retry"):
        command = commands.add_parser(name, help="模型监督接口，输出JSON")
        command.add_argument("--run", type=int, required=True)
        if name == "failures":
            command.add_argument("--limit", type=int, default=50)
            command.add_argument("--offset", type=int, default=0)
        elif name == "resume":
            command.add_argument("--max-urls", type=int, default=0)
            command.add_argument(
                "--raise-site-queue-limit",
                metavar="N",
                type=int,
                help="Explicitly raise the saved per-site total first-dispatch limit (not an increment)",
            )
            command.add_argument("--llm-review", action="store_true")
            command.add_argument("--allow-remote", action="store_true")
            command.add_argument("--llm-max-requests", type=int, default=10)
        elif name == "retry":
            command.add_argument("--max-attempts", type=int, default=3)
            command.add_argument("--url", action="append", default=[])
    for name in ("domains", "findings"):
        command = commands.add_parser(name, help="只读分页查询实时结果，输出JSON")
        command.add_argument("--run", type=int, required=True)
        command.add_argument("--site", help="精确匹配扫描入口URL")
        command.add_argument("--domain", help="精确匹配完整主机名，自动规范化")
        command.add_argument("--source", help="例如JS_COMMENT")
        command.add_argument("--limit", type=int, default=50)
        command.add_argument("--offset", type=int, default=0)
        if name == "findings":
            command.add_argument(
                "--related-confirmed",
                action="store_true",
                help="本批已确认域名的全部同名位置，保留逐处语义",
            )
            command.add_argument(
                "--category",
                choices=[
                    "address",
                    "ambiguous",
                    "review",
                    "index_only",
                    "syntax",
                    "file",
                    "prose",
                    "nonpublic",
                ],
            )
    command = commands.add_parser("evidence", help="按finding_id读取有界原文上下文，输出JSON")
    command.add_argument("--run", type=int, required=True)
    command.add_argument("--finding", required=True)
    command.add_argument("--context-lines", type=int, default=5)
    command.add_argument("--max-chars", type=int, default=4000)
    command = commands.add_parser("reextract", help="离线重提取保存的证据，独立分析库，不联网")
    command.add_argument("--run", type=int, required=True)
    command.add_argument(
        "--analysis", required=True, help="不存在的新分析目录，必须位于原结果目录外"
    )
    command = commands.add_parser(
        "publish-analysis", help="将已检查的离线重算发布到独立的新结果目录"
    )
    command.add_argument("--run", type=int, required=True)
    command.add_argument("--analysis", required=True)
    command.add_argument("--destination", required=True)
    command = commands.add_parser("jev-review", help="可选远程复核；原库只读，结果单独保存")
    command.add_argument("--plan", required=True, help="已离线生成并检查的待审计划目录")
    command.add_argument("--run", type=int, required=True)
    command.add_argument("--review", required=True)
    command.add_argument(
        "--category", choices=["ambiguous", "address", "uncertain", "all"], default="uncertain"
    )
    command.add_argument("--limit", type=int, default=50)
    command.add_argument("--offset", type=int, default=0)
    command.add_argument("--allow-remote", action="store_true", help="允许发送源码片段到TypeSafe")
    command.add_argument("--max-requests", type=int, required=True, help="本次请求上限，包含重试")
    command.add_argument(
        "--resume-existing", action="store_true", help="恢复同一复核目录，复用成功结果"
    )
    command = commands.add_parser("jev-plan", help="离线分流和去重，不调用模型")
    command.add_argument("--run", type=int, required=True)
    command.add_argument("--plan", required=True)
    command = commands.add_parser("jev-resume", help="显式授权续跑Jev，不重新采集")
    command.add_argument("--plan", required=True)
    command.add_argument("--allow-remote", action="store_true")
    command.add_argument("--max-requests", type=int, required=True)
    command.add_argument("--run", type=int, required=True)
    command = commands.add_parser("jev-results", help="只读查询独立Jev复核库")
    command.add_argument("--review", required=True)
    command.add_argument("--limit", type=int, default=50)
    command.add_argument("--offset", type=int, default=0)
    command = commands.add_parser("apply-review", help="校验证据后应用复核；只写独立决策库")
    command.add_argument("--run", type=int, required=True)
    command.add_argument("--review", required=True, help="Jev复核目录或带坐标及哈希的JSON复核文件")
    command = commands.add_parser(
        "finalize", help="离线规划→OpenCode Go复核→应用判定→导出，不重新采集"
    )
    scope = command.add_mutually_exclusive_group(required=True)
    scope.add_argument("--run", type=int)
    scope.add_argument("--round", help="串行复核本轮所有批次并统一导出")
    command.add_argument("--allow-remote", action="store_true")
    command.add_argument("--max-requests", type=int, default=10, help="每批次每代计划累计请求上限")
    command.add_argument(
        "--retry-errors",
        action="store_true",
        help="检查失败记录后显式重试；保留旧响应并计入预算，不重试inflight",
    )
    command.add_argument(
        "--suggestions-only", action="store_true", help="仅保存模型建议，检查后用apply-review应用"
    )
    command.add_argument("--group", action="append", help="只复核指定semantic_key，可重复")
    scope = commands.add_parser("export").add_mutually_exclusive_group()
    scope.add_argument("--run", type=int)
    scope.add_argument("--round")
    command = commands.add_parser("round-status", help="本轮归属、覆盖和证据检查，不联网")
    command.add_argument("--round", required=True)
    command = commands.add_parser("round-add", help="将已有批次归入一轮，自动包含浏览器子批次")
    command.add_argument("--round", required=True)
    command.add_argument("--run", type=int, required=True)
    args = parser.parse_args()
    if getattr(args, "llm_review", False):
        if not args.allow_remote or args.llm_max_requests < 1:
            parser.error("--llm-review requires --allow-remote and positive --llm-max-requests")
        if getattr(args, "jev_review", False):
            parser.error("choose --llm-review or --jev-review, not both")
    if args.command == "jev-results":
        try:
            print(json.dumps(reviews(args.review, args.limit, args.offset), ensure_ascii=False))
        except ValueError as error:
            parser.error(str(error))
        return
    output_lock = None
    if args.command not in {
        "domains",
        "findings",
        "evidence",
        "status",
        "failures",
        "verify",
        "round-status",
    }:
        lock_directory = Path(args.output)
        lock_directory.mkdir(parents=True, exist_ok=True)
        output_lock = (lock_directory / ".writer.lock").open("a")
        try:
            fcntl.flock(output_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            output_lock.close()
            parser.error(
                "another writer is using this output; wait before collecting, reviewing or exporting"
            )
    try:
        if args.command == "scan" and args.shared_storage:
            from .native_store import initialize

            initialize(args.output)
        store = Store(
            args.output,
            read_only=args.command
            in {
                "domains",
                "findings",
                "evidence",
                "status",
                "failures",
                "verify",
                "reextract",
                "publish-analysis",
                "finalize",
                "apply-review",
                "jev-review",
                "jev-plan",
                "round-status",
            },
        )
    except ValueError as error:
        if output_lock:
            output_lock.close()
        parser.error(str(error))
    try:
        if args.command == "round-add":
            if not store.db.execute("SELECT 1 FROM runs WHERE id=?", (args.run,)).fetchone():
                raise ValueError("run does not exist")
            attach(store, args.round, args.run)
            print(json.dumps(inspect_round(store, args.round), ensure_ascii=False))
            return
        if args.command == "round-status":
            print(json.dumps(inspect_round(store, args.round), ensure_ascii=False))
            return
        if args.command == "finalize":
            if args.round and (args.suggestions_only or args.group):
                raise ValueError("suggestions-only/group requires a specific --run")
            report = (
                finalize_round(
                    args.output,
                    args.round,
                    args.allow_remote,
                    args.max_requests,
                    retry_errors=args.retry_errors,
                )
                if args.round
                else opencode_workflow(
                    args.output,
                    args.run,
                    args.allow_remote,
                    args.max_requests,
                    suggestions_only=args.suggestions_only,
                    selected_groups=args.group,
                    retry_errors=args.retry_errors,
                )
            )
            print(json.dumps(report, ensure_ascii=False))
            if not report["complete"]:
                raise SystemExit(1)
            return
        if args.command == "apply-review":
            print(json.dumps(apply_review(store, args.run, args.review), ensure_ascii=False))
            return
        if args.command == "jev-plan":
            print(json.dumps(plan(store, args.run, args.plan), ensure_ascii=False))
            return
        if args.command == "jev-resume":
            if not args.allow_remote:
                raise ValueError("--allow-remote is required for explicit Jev continuation")
            if not load_config(store, args.run).get("jev_review"):
                raise ValueError("run has no saved remote review authorization")
            if not status(store, args.run)["workflow_exhausted"]:
                raise ValueError("finish collection before resuming Jev review")
            event(store, args.run, "jev_started", "review-only continuation; collection unchanged")
            try:
                report = workflow_review(store, args.run, args.max_requests, args.plan)
            except Exception:
                event(store, args.run, "jev_error", "review interrupted; inspect saved attempts")
                raise
            event(
                store,
                args.run,
                "jev_finished" if report["complete"] else "jev_error",
                json.dumps(report),
            )
            print(json.dumps(report, ensure_ascii=False))
            if not report["complete"]:
                raise SystemExit(1)
            return
        if args.command == "jev-review":
            report = review(
                store,
                args.run,
                args.review,
                args.limit,
                args.offset,
                args.category,
                args.allow_remote,
                args.resume_existing,
                args.max_requests,
                args.plan,
            )
            print(json.dumps(report, ensure_ascii=False))
            if report["errors"]:
                raise SystemExit(1)
            return
        if args.command == "reextract":
            print(json.dumps(reextract(store, args.run, args.analysis), ensure_ascii=False))
            return
        if args.command == "publish-analysis":
            print(
                json.dumps(
                    publish(store, args.run, args.analysis, args.destination), ensure_ascii=False
                )
            )
            return
        if args.command in {"domains", "findings", "evidence"}:
            if args.command == "evidence":
                if not 0 <= args.context_lines <= 20 or not 1 <= args.max_chars <= 16000:
                    parser.error("context-lines must be 0..20; max-chars must be 1..16000")
                report = evidence(store, args.run, args.finding, args.context_lines, args.max_chars)
            else:
                if not 1 <= args.limit <= 500 or args.offset < 0:
                    parser.error("limit must be 1..500; offset must be nonnegative")
                query = domains if args.command == "domains" else findings
                report = query(
                    store,
                    args.run,
                    args.site,
                    args.domain,
                    args.source,
                    args.limit,
                    args.offset,
                    **(
                        {"category": args.category, "related_confirmed": args.related_confirmed}
                        if args.command == "findings"
                        else {}
                    ),
                )
            print(json.dumps(report, ensure_ascii=False))
            return
        if args.command in {"status", "failures", "verify", "resume", "retry"}:
            if (
                getattr(args, "limit", 1) < 1
                or getattr(args, "max_attempts", 1) < 1
                or getattr(args, "max_urls", 0) < 0
                or getattr(args, "offset", 0) < 0
            ):
                parser.error("limit/max-attempts must be positive; max-urls must be nonnegative")
            if args.command == "resume":
                if args.raise_site_queue_limit is None:
                    resume(store, args.run, args.max_urls)
                else:
                    resume(
                        store,
                        args.run,
                        args.max_urls,
                        raise_site_queue_limit=args.raise_site_queue_limit,
                    )
                report = status(store, args.run)
                if args.llm_review and report["workflow_exhausted"]:
                    report["llm"] = opencode_workflow(
                        args.output, args.run, args.allow_remote, args.llm_max_requests
                    )
                    report["domains"] = report["llm"]["domains"]
                    report["findings"] = report["llm"]["findings"]
            elif args.command == "retry":
                report = retry(store, args.run, args.max_attempts, args.url)
            elif args.command == "failures":
                report = failures(store, args.run, args.limit, args.offset)
            elif args.command == "verify":
                report = verify(store, args.run)
            else:
                report = status(store, args.run)
            print(json.dumps(report, ensure_ascii=False))
            if "llm" in report and not report["llm"]["complete"]:
                raise SystemExit(1)
            if args.command == "verify" and not report["integrity_ok"]:
                raise SystemExit(1)
            return
        if args.command == "scan":
            if args.jev_review and not args.allow_remote:
                parser.error(
                    "--jev-review requires --allow-remote to send source excerpts to TypeSafe"
                )
            sites = []
            for line in Path(args.sites).read_text(encoding="utf-8-sig").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    site = line if "://" in line else "https://" + line
                    sites.append(canonical_url(site))
            if not sites:
                parser.error("site list is empty")
            if args.depth < 0 or args.delay < 0 or args.max_bytes < 1 or args.max_urls < 0:
                parser.error("depth/delay/max-urls must be nonnegative; max-bytes must be positive")
            if args.browser_max_depth is not None and args.browser_max_depth < 0:
                parser.error("--browser-max-depth must be nonnegative")
            if args.browser_sample_per_pattern is not None and args.browser_sample_per_pattern < 1:
                parser.error("--browser-sample-per-pattern must be positive")
            policy = {
                key: getattr(args, key)
                for key in ("browser_max_depth", "browser_skip_inert", "browser_sample_per_pattern")
            }
            if any(v is not None for v in policy.values()) and not (
                args.browser_crawl or args.browser_fallback
            ):
                parser.error("browser policy requires browser collection")
            snapshots = [Path(p) for p in args.katana_jsonl or []]
            if args.site_queue_limit is not None and args.site_queue_limit < 1:
                parser.error("--site-queue-limit must be positive")
            prefixes = jsf_prefixes(args.jsf_prefix or (), sites)
            if prefixes and (args.jsessionid_route or args.static_rand_route):
                parser.error("--jsf-prefix cannot be mixed with the exact-route v1 flags")
            if snapshots and (args.jsessionid_route or args.static_rand_route):
                parser.error("exact-route v1 flags are not supported with Katana snapshots")
            guard = {
                key: value
                for key, value in {
                    "jsessionid_routes": routes(args.jsessionid_route or ()),
                    "static_rand_routes": routes(args.static_rand_route or (), static=True),
                    "site_queue_limit": args.site_queue_limit,
                    "jsf_prefixes": prefixes,
                    "jsf_policy": JSF_POLICY if prefixes else None,
                    "jsf_initial_site_queue_limit": args.site_queue_limit if prefixes else None,
                    KATANA_BUDGET_PIN: args.site_queue_limit
                    if snapshots and not prefixes
                    else None,
                }.items()
                if value
            }
            if snapshots and (not args.round or len(snapshots) != len(sites) or args.resume):
                parser.error(
                    "Katana scan requires a round and one snapshot per seed; use --resume-latest"
                )
            label = "katana-frontier" if snapshots else "anonymous-static"
            if args.round:
                labels = [
                    r[0]
                    for r in store.db.execute(
                        "SELECT label FROM runs JOIN round_runs ON id=run_id WHERE round_name=?",
                        (args.round,),
                    )
                ]
                if (snapshots and labels and (labels != [label] or not args.resume_latest)) or (
                    not snapshots and "katana-frontier" in labels
                ):
                    parser.error(
                        "frontier round requires the original scan --resume-latest with its snapshots"
                    )
            latest = (
                store.db.execute(
                    "SELECT id FROM runs WHERE label=? "
                    + (
                        "AND id IN (SELECT run_id FROM round_runs WHERE round_name=?) "
                        if args.round
                        else ""
                    )
                    + "ORDER BY id DESC LIMIT 1",
                    (label, args.round) if args.round else (label,),
                ).fetchone()
                if args.resume_latest
                else None
            )
            run = args.resume or (latest[0] if latest else store.new_run(label))
            if not store.db.execute("SELECT 1 FROM runs WHERE id=?", (run,)).fetchone():
                parser.error("resume run does not exist")
            config = {
                "sites": sites,
                "depth": args.depth,
                "delay": args.delay,
                "asset_hosts": sorted(normalize_hosts(args.asset_host)),
                "max_bytes": args.max_bytes,
                "user_agent": args.user_agent,
                "fingerprints": validate_fingerprints(args.fingerprint or DEFAULT_FINGERPRINTS),
                "browser_fallback": args.browser_fallback,
                "browser_crawl": args.browser_crawl,
                "browser_chrome": args.browser_chrome,
                "jev_review": args.jev_review,
                **{key: value for key, value in policy.items() if value is not None},
                **guard,
            }
            if snapshots:
                config["katana_sha256"] = []
                for path in snapshots:
                    with path.open("rb") as stream:
                        config["katana_sha256"].append(
                            hashlib.file_digest(stream, "sha256").hexdigest()
                        )
            if not store.db.execute("SELECT 1 FROM run_configs WHERE run_id=?", (run,)).fetchone():
                if guard and (args.resume is not None or latest):
                    parser.error("trap guard cannot be enabled on an existing run")
                save_config(
                    store,
                    run,
                    config,
                )
            else:
                saved = load_config(store, run)
                if any(
                    saved.get(
                        key,
                        False
                        if key in {"browser_fallback", "browser_crawl", "jev_review"}
                        else None,
                    )
                    != value
                    for key, value in (config | policy).items()
                    if key not in guard
                ) or ("katana_sha256" in saved) != bool(snapshots):
                    parser.error(
                        "resume configuration differs; use resume --run with saved configuration or create a new scan"
                    )
                if any(
                    saved.get(key) != guard.get(key)
                    for key in (
                        "jsessionid_routes",
                        "static_rand_routes",
                        "jsf_prefixes",
                        "jsf_policy",
                    )
                ) or args.site_queue_limit != saved.get(
                    # New JSF and budget-only Katana runs pin the initial limit. Legacy
                    # guards compare the saved effective limit, as before.
                    "jsf_initial_site_queue_limit"
                    if saved.get("jsf_policy") == JSF_POLICY
                    else KATANA_BUDGET_PIN
                    if KATANA_BUDGET_PIN in saved
                    else "site_queue_limit"
                ):
                    parser.error(
                        "trap guard differs; use resume --run for saved settings or to raise the budget"
                    )
            if args.retry_failed:
                retry(store, run, 3, [])
            if args.round:
                attach(store, args.round, run)
            if (
                snapshots
                and not store.db.execute(
                    "SELECT 1 FROM run_events WHERE run_id=? AND event='import_finished'", (run,)
                ).fetchone()
            ):
                for site, path, digest in zip(
                    sites, snapshots, config["katana_sha256"], strict=True
                ):
                    with (
                        path.open("rb") as stream,
                        tempfile.TemporaryFile(dir=store.directory) as snapshot,
                    ):
                        shutil.copyfileobj(stream, snapshot)
                        snapshot.seek(0)
                        if hashlib.file_digest(snapshot, "sha256").hexdigest() != digest:
                            raise ValueError("snapshot changed before import")
                        snapshot.seek(0)
                        import_katana_frontier(
                            store, snapshot, site, run, args.depth, set(config["asset_hosts"])
                        )
                event(store, run, "import_finished", "all seed snapshots imported")
            print(f"run_id={run}; static collection started", flush=True)
            resume(store, run, args.max_urls)
            report = status(store, run) if guard or args.llm_review else {}
            if report.get("queue_budget_paused"):
                print(
                    f"run_id={run}; site queue budget paused; use resume --run {run} --raise-site-queue-limit N"
                )
            else:
                print(f"run_id={run}; pending/failed are reported, not treated as complete")
            if args.llm_review and report["workflow_exhausted"]:
                report = (
                    finalize_round(
                        args.output, args.round, args.allow_remote, args.llm_max_requests
                    )
                    if args.round
                    else opencode_workflow(
                        args.output, run, args.allow_remote, args.llm_max_requests
                    )
                )
                print(json.dumps(report, ensure_ascii=False))
                if not report["complete"]:
                    raise SystemExit(1)
                return
        elif args.command == "browser":
            from .browser import BrowserLimits, collect_browser

            if args.wait < 0:
                parser.error("wait must be nonnegative")
            run = asyncio.run(
                collect_browser(
                    store,
                    args.url,
                    args.state,
                    args.chrome,
                    args.wait,
                    set(args.asset_host),
                    BrowserLimits(
                        args.max_seconds,
                        args.max_responses,
                        args.max_total_bytes,
                        args.max_bytes,
                        args.parse_seconds,
                    ),
                )
            )
            print(f"run_id={run}; check business-page authentication manually")
        elif args.command == "import-katana":
            if args.depth < 0 or args.delay < 0:
                raise ValueError("depth/delay must be nonnegative")
            with Path(args.jsonl).open("rb") as stream:
                source_digest = hashlib.file_digest(stream, "sha256").hexdigest()
            config = {
                "sites": [canonical_url(args.site)],
                "depth": args.depth,
                "delay": args.delay,
                "asset_hosts": sorted(normalize_hosts(args.asset_host)),
                "max_bytes": 32 * 1024 * 1024,
                "user_agent": None,
                "fingerprints": validate_fingerprints(DEFAULT_FINGERPRINTS),
                "browser_fallback": False,
                "browser_crawl": False,
                "browser_chrome": None,
                "jev_review": False,
            }
            if args.resume:
                run = args.resume
                saved = load_config(store, run)
                source = store.db.execute(
                    "SELECT detail FROM run_events WHERE run_id=? AND event='katana_source' LIMIT 1",
                    (run,),
                ).fetchone()
                if (
                    not source
                    or source[0] != source_digest
                    or any(saved.get(k) != v for k, v in config.items())
                ):
                    raise ValueError(
                        "Katana resume requires identical JSONL and collection configuration"
                    )
            else:
                run = store.new_run("katana-import")
                save_config(store, run, config)
                event(store, run, "katana_source", source_digest)
            if args.round:
                attach(store, args.round, run)
            print(f"run_id={run}; import started", flush=True)
            import_katana(
                store, args.jsonl, args.site, run, args.depth, normalize_hosts(args.asset_host)
            )
            print(f"run_id={run}; imported body is Katana decoded text, not wire bytes")
        if args.command == "export":
            target = store.export(args.run, round_name=args.round)
            pointer = (
                store.directory / "rounds" / args.round / "current.json"
                if args.round
                else store.directory / "runs" / str(args.run) / "current.json"
                if args.run is not None
                else store.directory / "project" / "current.json"
            )
            print(f"Results: {target / 'results.xlsx'}; manifest: {pointer}")
        else:
            print("Saved to SQLite and evidence files; run export when CSV/Excel is needed.")
    except ValueError as error:
        parser.error(str(error))
    finally:
        store.close()
        if output_lock:
            output_lock.close()
