import itertools
import os
import subprocess
from pathlib import Path


def test_process_gates_and_recovery(tmp_path):
    script = Path(__file__).resolve().parents[1] / "ops/pipeline-step3.sh"

    # Exercise the unprivileged worker under an isolated filesystem, with fake executables.
    def exe(name, body):
        p = tmp_path / name
        p.write_text("#!/bin/bash\n" + body)
        p.chmod(0o755)
        return str(p)

    pipeline = exe(
        "pipeline",
        script.read_text()
        .replace("/var/lib/blacklink/jobs", str(tmp_path))
        .replace("/etc/blacklink/jobs", str(tmp_path))
        .replace("if (( EUID == 0 )); then", "if [[ ${WORKER:-0} == 0 ]]; then"),
    )
    exe("runuser", 'shift 3; export WORKER=1; exec "$@"')
    exe("chown", "exit 0")
    exe(
        "ln",
        'if [[ $MODE == interrupted_init ]]; then kill -KILL "$PPID"; exit 1; fi; exec /bin/ln "$@"',
    )
    exe("id", "echo blacklink")
    cli = exe(
        "cli",
        """echo "$3" >> "$TRACE"
if [[ $3 == round-status ]]; then
  echo '{"run_ids":[1],"coverage_clear":true,"review_pending_occurrences":0,"collection_complete":true,"integrity_ok":true,"incomplete_imports":[]}'
  [[ $MODE != query_failure ]]
fi""",
    )
    exe(
        "katana",
        """echo katana >> "$TRACE"
while [[ $1 != -o ]]; do shift; done
if [[ $MODE == no_body ]]; then echo '{}' > "$2"; else echo '{"response":{"body":"ok"}}' > "$2"; fi
[[ $MODE != katana_failure ]]""",
    )
    out = tmp_path / "job"
    chooser = exe(
        "choose-cli",
        '''set -eu
dir=$JOBS/$2
if [[ $1 == step && ! -d $dir ]]; then exit 2; fi
if [[ -d $dir/.blacklink-release-old ]]; then echo /old; exit; fi
if [[ $3 == claim ]]; then mkdir -p "$dir/.blacklink-release-candidate"; fi
echo "$STEP3_BIN"''',
    )
    (tmp_path / "job.sites.txt").write_text("http://localhost:1")
    trace = tmp_path / "trace"
    for mode, expected, success in [
        ("old_pin", [], False),
        ("old_job", [], False),
        ("existing_candidate", [], False),
        ("interrupted_init", [], False),
        ("competing_round", [], False),
        ("unexpected_file", [], False),
        ("katana_failure", ["katana"], False),
        ("no_body", ["katana"], False),
        ("query_failure", ["katana", "scan", "round-status"], False),
        ("ok", ["scan", "round-status", "export"], True),
    ]:
        trace.write_text("")
        env = dict(
            os.environ,
            PATH=str(tmp_path) + ":" + os.environ["PATH"],
            TRACE=str(trace),
            MODE=mode,
            STEP3_BIN=cli,
            JOBS=str(tmp_path),
            STEP3_CHOOSER=chooser,
            ROUND="different" if mode == "competing_round" else "job",
            STEP3_COLLECT="1",
        )
        if mode == "old_job":
            out.mkdir()
        if mode in {"old_pin", "existing_candidate"}:
            marker = out / (
                ".blacklink-release-old" if mode == "old_pin" else ".blacklink-release-candidate"
            )
            marker.mkdir(parents=True)
        if mode == "unexpected_file":
            (out / "legacy").touch()
        result = subprocess.run([pipeline, "job"], check=False, env=env)
        if mode == "interrupted_init":
            assert {p.name for p in out.iterdir()} == {".blacklink-release-candidate"}
        if mode == "unexpected_file":
            (out / "legacy").unlink()
        if mode in {"old_pin", "existing_candidate"}:
            marker.rmdir()
            out.rmdir()
        if mode == "old_job":
            out.rmdir()
        assert (result.returncode == 0) == success
        assert trace.read_text().splitlines() == expected

    (tmp_path / "race.sites.txt").write_text("http://localhost:1")
    racers = [
        subprocess.Popen([pipeline, "race"], env=dict(env, ROUND=r)) for r in ("first", "second")
    ]
    codes = [p.wait(timeout=10) for p in racers]
    assert codes.count(0) == 1
    assert (tmp_path / "race/.step3-pin").read_text().splitlines()[1] == ("first", "second")[
        codes.index(0)
    ]


def test_optional_policy_and_shared_storage_flags(tmp_path):
    script = Path(__file__).resolve().parents[1] / "ops/pipeline-step3.sh"

    def exe(name, body):
        p = tmp_path / name
        p.write_text("#!/bin/bash\n" + body)
        p.chmod(0o755)
        return str(p)

    pipeline = exe(
        "pipeline",
        script.read_text()
        .replace("/var/lib/blacklink/jobs", str(tmp_path))
        .replace("/etc/blacklink/jobs", str(tmp_path))
        .replace("if (( EUID == 0 )); then", "if [[ ${WORKER:-0} == 0 ]]; then"),
    )
    exe("runuser", 'shift 3; export WORKER=1; exec "$@"')
    exe("chown", "exit 0")
    exe("id", "echo blacklink")
    cli = exe(
        "cli",
        """echo "$3" >> "$TRACE"
if [[ $3 == scan ]]; then
  printf '%s\n' "$@" > "$SCAN_ARGS"
elif [[ $3 == round-status ]]; then
  echo '{"run_ids":[1],"coverage_clear":'"${COMPLETE:-true}"',"review_pending_occurrences":0,"collection_complete":'"${COMPLETE:-true}"',"integrity_ok":true,"incomplete_imports":[]}'
fi""",
    )
    exe(
        "katana",
        """echo katana >> "$TRACE"
while [[ $1 != -o ]]; do shift; done
echo '{"response":{"body":"ok"}}' > "$2" """,
    )
    chooser = exe(
        "choose-cli",
        """set -eu
dir=$JOBS/$2
if [[ $1 == step && ! -d $dir ]]; then exit 2; fi
if [[ -d $dir/.blacklink-release-old ]]; then echo /old; exit; fi
if [[ $3 == claim ]]; then
  echo claim >> "$CLAIMS"
  mkdir -p "$dir/.blacklink-release-candidate"
fi
echo "$STEP3_BIN" """,
    )

    opt_keys = (
        "SHARED_STORAGE",
        "BROWSER_SKIP_INERT",
        "BROWSER_MAX_DEPTH",
        "BROWSER_SAMPLE_PER_PATTERN",
        "JSF_PREFIXES",
        "SITE_QUEUE_LIMIT",
        "COMPLETE",
    )
    trace = tmp_path / "trace"
    claims = tmp_path / "claims"
    base_env = {k: v for k, v in os.environ.items() if k not in opt_keys}
    base_env.update(
        PATH=str(tmp_path) + ":" + os.environ["PATH"],
        STEP3_BIN=cli,
        JOBS=str(tmp_path),
        STEP3_CHOOSER=chooser,
        STEP3_COLLECT="1",
        TRACE=str(trace),
        CLAIMS=str(claims),
    )

    # 1. Invalid option values exit 2 before claiming/creating the job directory.
    bad_sites = tmp_path / "bad-job.sites.txt"
    bad_sites.write_text("http://localhost:1\n")
    for key, val in (
        ("SHARED_STORAGE", "2"),
        ("BROWSER_SKIP_INERT", "yes"),
        ("BROWSER_MAX_DEPTH", "-1"),
        ("BROWSER_SAMPLE_PER_PATTERN", "0"),
        # The first prefix is valid; every prefix's exact origin must be checked.
        ("JSF_PREFIXES", "http://localhost:1/catalog/\nhttp://localhost:2/archive/"),
    ):
        trace.write_text("")
        claims.write_text("")
        res = subprocess.run(
            [pipeline, "bad-job"],
            check=False,
            env=base_env | {"SCAN_ARGS": str(tmp_path / "bad.args"), key: val},
            timeout=15,
        )
        assert res.returncode == 2
        assert not trace.read_text()
        assert not claims.read_text()
        assert not (tmp_path / "bad-job").exists()
        assert not (tmp_path / ".step3-init/bad-job").exists()

    # 2. Default run (all 4 unset): none of the 4 flags passed, 5-line .step3-pin.
    default_sites = tmp_path / "default-job.sites.txt"
    default_sites.write_text("http://localhost:1\n")
    default_hash = subprocess.check_output(["sha256sum", str(default_sites)], text=True).strip()
    default_args = tmp_path / "default.args"
    res = subprocess.run(
        [pipeline, "default-job"],
        check=False,
        env=base_env | {"SCAN_ARGS": str(default_args)},
    )
    assert res.returncode == 0
    argv_default = default_args.read_text().splitlines()
    for flag in (
        "--shared-storage",
        "--browser-skip-inert",
        "--browser-max-depth",
        "--browser-sample-per-pattern",
        "--jsf-prefix",
        "--site-queue-limit",
    ):
        assert flag not in argv_default
    pin_default = (tmp_path / "default-job/.step3-pin").read_text().splitlines()
    assert len(pin_default) == 5
    assert pin_default[1] == "default-job"
    assert pin_default[-1] == default_hash

    # 3. Opted-in run: all 4 flags forwarded, 6-line .step3-pin, matching resume succeeds,
    #    mismatched resume fails.
    opts_sites = tmp_path / "opts-job.sites.txt"
    opts_sites.write_text("http://localhost:1\n")
    opts_hash = subprocess.check_output(["sha256sum", str(opts_sites)], text=True).strip()
    opts_args = tmp_path / "opts.args"
    opts_env = base_env | {
        "SCAN_ARGS": str(opts_args),
        "SHARED_STORAGE": "1",
        "BROWSER_SKIP_INERT": "1",
        "BROWSER_MAX_DEPTH": "0",
        "BROWSER_SAMPLE_PER_PATTERN": "3",
    }
    res = subprocess.run([pipeline, "opts-job"], check=False, env=opts_env)
    assert res.returncode == 0
    argv_opts = opts_args.read_text().splitlines()
    assert "--shared-storage" in argv_opts
    assert "--browser-skip-inert" in argv_opts
    i_depth = argv_opts.index("--browser-max-depth")
    assert argv_opts[i_depth + 1] == "0"
    i_pat = argv_opts.index("--browser-sample-per-pattern")
    assert argv_opts[i_pat + 1] == "3"
    pin_opts = (tmp_path / "opts-job/.step3-pin").read_text().splitlines()
    assert len(pin_opts) == 6
    assert pin_opts[1] == "opts-job"
    assert pin_opts[4] == "opts:1:1:0:3"
    assert pin_opts[-1] == opts_hash

    # Matching resume succeeds
    opts_args.unlink()
    res_resume = subprocess.run([pipeline, "opts-job"], check=False, env=opts_env)
    assert res_resume.returncode == 0
    assert "--shared-storage" in opts_args.read_text().splitlines()

    # Mismatched resume (changing quota or unsetting options) is refused
    res_changed = subprocess.run(
        [pipeline, "opts-job"],
        check=False,
        env=opts_env | {"BROWSER_SAMPLE_PER_PATTERN": "5"},
    )
    assert res_changed.returncode != 0
    res_unset = subprocess.run(
        [pipeline, "opts-job"],
        check=False,
        env=base_env | {"SCAN_ARGS": str(opts_args)},
    )
    assert res_unset.returncode != 0

    # A pinned legacy job cannot be switched to the new policy or the candidate release.
    prefixes = ["http://localhost:1/catalog/", "http://localhost:1/archive/"]
    jsf_env = opts_env | {"JSF_PREFIXES": "\n".join(prefixes), "SITE_QUEUE_LIMIT": "21"}

    def run(job, env):
        trace.write_text("")
        result = subprocess.run([pipeline, job], check=False, env=env, timeout=15)
        return result.returncode, trace.read_text().splitlines()

    default_pin = tmp_path / "default-job/.step3-pin"
    legacy_pin = default_pin.read_bytes()
    default_env = base_env | {"SCAN_ARGS": str(default_args)}
    assert run("default-job", default_env) == (
        0,
        ["scan", "round-status", "export"],
    )
    for key in ("JSF_PREFIXES", "SITE_QUEUE_LIMIT"):
        code, calls = run("default-job", default_env | {key: jsf_env[key]})
        assert code != 0 and not calls
        assert default_pin.read_bytes() == legacy_pin

    old_job = tmp_path / "old-job"
    old_job.mkdir()
    (old_job / ".blacklink-release-old").mkdir()
    old_sites = tmp_path / "old-job.sites.txt"
    old_sites.write_bytes(default_sites.read_bytes())
    code, calls = run("old-job", jsf_env)
    assert code != 0 and not calls
    assert not (old_job / ".blacklink-release-candidate").exists()

    # A fresh candidate pins both new settings; an incomplete round must not export or finalize.
    (tmp_path / "jsf-job.sites.txt").write_bytes(default_sites.read_bytes())
    jsf_args = tmp_path / "jsf.args"
    jsf_env = jsf_env | {"SCAN_ARGS": str(jsf_args), "COMPLETE": "false"}
    _, calls = run("jsf-job", jsf_env)
    assert calls == ["katana", "scan", "round-status"]
    args = jsf_args.read_text().splitlines()
    assert [value for flag, value in itertools.pairwise(args) if flag == "--jsf-prefix"] == prefixes
    assert [value for flag, value in itertools.pairwise(args) if flag == "--site-queue-limit"] == [
        "21"
    ]
    assert "--shared-storage" in args and "--browser-skip-inert" in args
    pin = tmp_path / "jsf-job/.step3-pin"
    pinned = pin.read_bytes()
    assert (tmp_path / "jsf-job/.blacklink-release-candidate").is_dir()

    _, calls = run("jsf-job", jsf_env)
    assert calls == ["scan", "round-status"]
    assert jsf_args.read_text().splitlines() == args
    for key, changed in (("JSF_PREFIXES", prefixes[0]), ("SITE_QUEUE_LIMIT", "22")):
        for env in (jsf_env | {key: changed}, {k: v for k, v in jsf_env.items() if k != key}):
            code, calls = run("jsf-job", env)
            assert code != 0 and not calls
            assert pin.read_bytes() == pinned
