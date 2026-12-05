#!/bin/bash
# Offline integration candidate. See README.step3.md before considering deployment.
set -euo pipefail
job=${1:?job required}; round=${ROUND:-$job}
[[ $job =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ && $round =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$ ]]
[[ ${STEP3_COLLECT:-0} == 1 ]] || { echo 'Set STEP3_COLLECT=1 for authorized collection' >&2; exit 2; }
out=/var/lib/blacklink/jobs/$job; sites=/etc/blacklink/jobs/$job.sites.txt
pin=${STEP3_BIN:?absolute candidate release CLI required}
delay=${DELAY:-1}
[[ $pin = /* && -x $pin && $pin != *$'\n'* && $delay != *$'\n'* ]]
depth=${DEPTH:-6}; [[ $depth =~ ^[1-9][0-9]{0,8}$ ]] || { echo 'Katana requires positive depth' >&2; exit 2; }
kdepth=$((depth < 5 ? depth : 5))

shared_storage=${SHARED_STORAGE:-}; browser_skip_inert=${BROWSER_SKIP_INERT:-}
browser_max_depth=${BROWSER_MAX_DEPTH:-}; browser_sample_per_pattern=${BROWSER_SAMPLE_PER_PATTERN:-}
policy_args=(); legacy_binding=
if [[ -n $shared_storage$browser_skip_inert$browser_max_depth$browser_sample_per_pattern ]]; then
  [[ $shared_storage =~ ^[01]?$ && $browser_skip_inert =~ ^[01]?$ &&
    $browser_max_depth =~ ^(0|[1-9][0-9]{0,8})?$ && $browser_sample_per_pattern =~ ^([1-9][0-9]{0,8})?$ ]] || {
    echo 'Invalid Step 3 storage or browser policy option' >&2; exit 2;
  }
  legacy_binding=$'\n'"opts:$shared_storage:$browser_skip_inert:$browser_max_depth:$browser_sample_per_pattern"
  [[ $shared_storage != 1 ]] || policy_args+=(--shared-storage)
  [[ $browser_skip_inert != 1 ]] || policy_args+=(--browser-skip-inert)
  [[ -z $browser_max_depth ]] || policy_args+=(--browser-max-depth "$browser_max_depth")
  [[ -z $browser_sample_per_pattern ]] || policy_args+=(--browser-sample-per-pattern "$browser_sample_per_pattern")
fi

jsf_prefixes=${JSF_PREFIXES:-}; site_queue_limit=${SITE_QUEUE_LIMIT:-}
guard_args=(); guard_binding=
if [[ -n $jsf_prefixes ]]; then
  # Use a conservative URL subset before checking the configured seed origins.
  label='[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?'
  prefix_pattern="^https?://$label(\.$label)*(:([1-9][0-9]{0,4}))?(/[a-zA-Z0-9._~-]+)+/$"
  while IFS= read -r prefix || [[ -n $prefix ]]; do
    if ! [[ $prefix =~ $prefix_pattern && $prefix != */./* && $prefix != */../* ]] ||
      (( ${BASH_REMATCH[5]:-0} > 65535 )); then
      echo 'JSF_PREFIXES requires one absolute HTTP(S) directory URL per line' >&2; exit 2
    fi
    guard_args+=(--jsf-prefix "$prefix")
  done < <(printf '%s' "$jsf_prefixes")
fi
if [[ -n $site_queue_limit ]]; then
  [[ $site_queue_limit =~ ^[1-9][0-9]{0,8}$ ]] || {
    echo 'SITE_QUEUE_LIMIT requires a positive integer of up to nine digits' >&2; exit 2;
  }
  guard_args+=(--site-queue-limit "$site_queue_limit")
fi
if (( ${#guard_args[@]} )); then
  guard_hash=$(printf '%s\0' "${guard_args[@]}" | sha256sum)
  guard_binding=$'\n'"guard-v1:${guard_hash%% *}"
fi
chooser=${STEP3_CHOOSER:-/opt/blacklink-ops/rollout-9725f2182c67/choose-cli}
sites_hash=$(sha256sum "$sites")
if [[ -n $jsf_prefixes ]]; then
  # Validate against the exact seed bytes bound to the receipt, before select/claim.
  JSF_PREFIXES="$jsf_prefixes" python3 -I - "$sites" "${sites_hash%% *}" <<'PY'
import hashlib, os, sys
from pathlib import Path
from urllib.parse import urlsplit

def origin(url):
    if any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError
    parsed = urlsplit(url)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname
            or parsed.username is not None or "\\" in parsed.netloc):
        raise ValueError
    host = parsed.hostname.rstrip(".")
    if not host or len(host) > 253 or any(not 0 < len(label) <= 63 for label in host.split(".")):
        raise ValueError
    port = parsed.port
    return parsed.scheme, host, port if port is not None else (443 if parsed.scheme == "https" else 80)

try:
    seeds = Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(seeds).hexdigest() != sys.argv[2]:
        raise ValueError
    origins = {
        origin(line if "://" in line else "https://" + line)
        for line in (row.strip(" \t\r\v\f") for row in seeds.decode("utf-8-sig").split("\n"))
        if line and not line.startswith("#")
    }
    if any(origin(prefix) not in origins
           for prefix in os.environ["JSF_PREFIXES"].removesuffix("\n").split("\n")):
        print("JSF_PREFIXES must match a configured seed origin", file=sys.stderr)
        sys.exit(2)
except (OSError, ValueError):
    print("Could not validate JSF_PREFIXES against the configured seeds", file=sys.stderr)
    sys.exit(2)
PY
fi
binding=$(printf '%s\n' "$pin" "$round" "$depth" "$delay$legacy_binding$guard_binding" "$sites_hash")
if (( EUID == 0 )); then
  # Serialize only initialization, not collection. Keep the receipt outside the
  # job so claim can create its directory and marker under its own rules.
  init=${out%/*}/.step3-init
  mkdir -m 700 -p -- "$init"
  [[ ! -L $init && $(stat -c '%u:%a' -- "$init") = "$EUID:700" ]]
  exec 8<"$init"; flock -x 8
  intent=$init/$job
  [[ ! -L $out && ! -L $out/.step3-pin ]]
  if [[ -e $out/.step3-pin || ( -e $out && ! -f $intent ) ]]; then
    [[ -f $out/.step3-pin && $(cat "$out/.step3-pin") = "$binding" ]] || { echo 'Existing job or different Step 3 pin refused' >&2; exit 1; }
  fi
  if [[ -f $intent ]]; then
    [[ $(cat "$intent") = "$binding" ]] || { echo 'Different initialization intent' >&2; exit 1; }
  fi
  selected=$("$chooser" pipeline "$job" select)
  [[ $selected = "$pin" ]] || { echo 'Old pin or different candidate' >&2; exit 1; }
  if [[ ! -f $intent && ! -e $out ]]; then
    tmp=$(mktemp "$init/.intent.XXXXXXXX")
    printf '%s\n' "$binding" >"$tmp"; chmod 644 "$tmp"; mv -T -- "$tmp" "$intent"
  fi
  bin=$("$chooser" pipeline "$job" claim)
  [[ $bin = "$pin" ]] || { echo 'Selected CLI is not the candidate' >&2; exit 1; }
  if [[ -f $intent ]]; then
    [[ -d $out && ! -L $out ]]
    if [[ ! $intent -ef $out/.step3-pin ]]; then
      shopt -s dotglob nullglob
      entries=("$out"/*)
      [[ ${#entries[@]} = 1 && ${entries[0]##*/} =~ ^\.blacklink-release-[A-Za-z0-9_-]+$ && -d ${entries[0]} && ! -L ${entries[0]} ]] || { echo 'Not a fresh chooser marker' >&2; exit 1; }
      contents=("${entries[0]}"/*); [[ ${#contents[@]} = 0 ]]
      ln -T -- "$intent" "$out/.step3-pin"
    fi
    chown --no-dereference blacklink:blacklink "$out"
    rm -- "$intent"
  fi
  exec 8<&-
  if [[ ${STEP3_REVIEW:-0} == 1 ]]; then
    . /etc/blacklink/opencode.env
    export ANTHROPIC_OPENCODE_TOKEN=${ANTHROPIC_OPENCODE_TOKEN:?missing review credential}
  fi
  exec runuser -u blacklink -- env HOME=/var/lib/blacklink STEP3_BIN="$pin" STEP3_COLLECT=1 ROUND="$round" DEPTH="$depth" DELAY="$delay" STEP3_REVIEW="${STEP3_REVIEW:-0}" LLM_BUDGET="${LLM_BUDGET:-400}" \
    SHARED_STORAGE="$shared_storage" BROWSER_SKIP_INERT="$browser_skip_inert" BROWSER_MAX_DEPTH="$browser_max_depth" BROWSER_SAMPLE_PER_PATTERN="$browser_sample_per_pattern" \
    JSF_PREFIXES="$jsf_prefixes" SITE_QUEUE_LIMIT="$site_queue_limit" "$0" "$job"
fi
[[ $(id -un) = blacklink ]]
exec 9<"$out"; flock -n 9
[[ -f $out/.step3-pin && $(cat "$out/.step3-pin") = "$binding" ]]
exec >>"$out/pipeline-summary.txt" 2>&1
cp "$sites" "$out/seeds.tmp"
cmp -s "$sites" "$out/seeds.tmp" && [[ ${binding##*$'\n'} = "$(sha256sum "$sites")" ]] || exit 1
if [[ -n $jsf_prefixes ]]; then
  copied_hash=$(sha256sum < "$out/seeds.tmp")
  [[ ${copied_hash%% *} = "${sites_hash%% *}" ]] || exit 1
fi
mv "$out/seeds.tmp" "$out/seeds.txt"; sites=$out/seeds.txt
mkdir -p "$out/katana"; args=(); i=0
while IFS= read -r url || [[ -n $url ]]; do
  i=$((i+1)); dest=$out/katana/$i.jsonl
  if [[ ! -f $dest ]]; then
    [[ $url == *://* ]] || url=https://$url
    temp=$(mktemp -d "$out/katana/attempt.XXXXXXXX")
    katana -u "$url" -j -sr -srd "$temp/responses" -d "$kdepth" -c 5 -rl 30 -timeout 15 -fs fqdn -duc -mrs 33554432 -silent -o "$temp/crawl.jsonl" </dev/null
    python3 - "$temp/crawl.jsonl" <<'PY'
import sys,json
with open(sys.argv[1],encoding='utf-8-sig') as f:
    bodies=0
    for line in f:
        if line.strip():
            body=(json.loads(line).get('response') or {}).get('body')
            bodies+=bool(isinstance(body,str) and body.strip())
    if not bodies: raise SystemExit('no Katana body')
PY
    mv "$temp/crawl.jsonl" "$dest"
  fi
  args+=(--katana-jsonl "$dest")
done < <(sed -e '1s/^\xEF\xBB\xBF//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^#/d' -e '/^$/d' "$sites")
(( i > 0 )); cli=("$pin" --output "$out")
"${cli[@]}" scan --sites "$sites" --round "$round" --resume-latest --browser-crawl --depth "$depth" --delay "$delay" "${policy_args[@]}" "${guard_args[@]}" "${args[@]}"
"${cli[@]}" round-status --round "$round" >"$out/round-status.json"
python3 - "$out/round-status.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); print(d['run_ids'],d['coverage_clear'],d['review_pending_occurrences'])
if not(d['run_ids'] and d['collection_complete'] is True and d['integrity_ok'] is True and d['incomplete_imports']==[]): raise SystemExit('incomplete round')
PY
if [[ ${STEP3_REVIEW:-0} == 1 ]]; then
  for attempt in 1 2 3; do
    if "${cli[@]}" finalize --round "$round" --allow-remote --max-requests "${LLM_BUDGET:-400}" --retry-errors >"$out/finalize-round.json" && python3 -c 'import json,sys;sys.exit(json.load(open(sys.argv[1]))["complete"] is not True)' "$out/finalize-round.json"; then exit 0; fi
  done
  exit 1
fi
"${cli[@]}" export --round "$round"
