#!/bin/bash
#
# run-search.sh — one search-side measurement: the search workload, optionally under ingestion,
# with the indexer sampled the whole time.
#
#   1. applies the --setting KEY=VALUE cluster settings (persistent; VALUE null resets one) and
#      records their effective values,
#   2. snapshots the node counters (thread pools, search stats) before the run,
#   3. starts metrics/sampler.py at --interval,
#   4. with --ingest-rate N, starts event-loader.py at N events/s (the fixed event, or the documents
#      of --ingest-corpus FILE) and lets it run --ingest-warmup seconds before the searches,
#   5. runs search-workload.py (per-request took → search-runs.ndjson, p50/p90 → search-summary.*),
#   6. stops the loader and the sampler, snapshots the counters again and writes run-metadata.json.
#
# analyze/search-report.py turns one or more of these run directories into a comparison table.
#
# Example (concurrent segment search off, under 1000 events/s):
#   ./benchmark/run-search.sh --target https://127.0.0.1:9200 --user admin --password <pass> \
#       --setting search.concurrent_segment_search.mode=none --ingest-rate 1000 \
#       --from 2026-12-02T10:00:00Z --to 2026-12-02T11:00:00Z --out runs/search/load-none-r1
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SAMPLER="$SCRIPT_DIR/../metrics/sampler.py"

TARGET="https://localhost:9200"
USER="admin"
PASSWORD="admin"
OUT="./runs/search-$(date +%Y%m%d-%H%M%S)"
LABEL=""
GROUP=""
SETTINGS=()
INTERVAL=5
NO_HOST="--no-host"
NODE_EXPORTER=""
INGEST_RATE=0
INGEST_INDEX="wazuh-events-v5-system-activity"
INGEST_WARMUP=60
INGEST_CORPUS=""
WORKLOAD_ARGS=()

usage() {
    cat <<EOF
Usage: $0 [--target URL] [--user U] [--password P] [--out DIR] [--label L] [--group G]
          [--setting KEY=VALUE]... [--interval S] [--host-metrics | --node-exporter HOST:9100]
          [--ingest-rate EPS] [--ingest-index IDX] [--ingest-warmup S] [--ingest-corpus FILE]
          [search-workload.py options: --workload F --queries Q --param K=V --from T --to T
           --iterations N --warmup N --concurrency C --think S --timeout S --request-cache]
EOF
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)         TARGET="$2"; shift 2 ;;
        --user)           USER="$2"; shift 2 ;;
        --password)       PASSWORD="$2"; shift 2 ;;
        --out)            OUT="$2"; shift 2 ;;
        --label)          LABEL="$2"; shift 2 ;;
        --group)          GROUP="$2"; shift 2 ;;
        --setting)        SETTINGS+=("$2"); shift 2 ;;
        --interval)       INTERVAL="$2"; shift 2 ;;
        --host-metrics)   NO_HOST=""; shift ;;   # sampler reads local psutil: only when run on the indexer host
        --node-exporter)  NODE_EXPORTER="$2"; shift 2 ;;
        --ingest-rate)    INGEST_RATE="$2"; shift 2 ;;
        --ingest-index)   INGEST_INDEX="$2"; shift 2 ;;
        --ingest-warmup)  INGEST_WARMUP="$2"; shift 2 ;;
        --ingest-corpus)  INGEST_CORPUS="$2"; shift 2 ;;
        --workload|--queries|--param|--from|--to|--iterations|--warmup|--concurrency|--think|--timeout)
                          WORKLOAD_ARGS+=("$1" "$2"); shift 2 ;;
        --request-cache)  WORKLOAD_ARGS+=("$1"); shift ;;
        *) usage ;;
    esac
done
LABEL="${LABEL:-$(basename "$OUT")}"
GROUP="${GROUP:-$LABEL}"
mkdir -p "$OUT"

api() {  # api METHOD PATH [BODY]
    curl -ks -u "$USER:$PASSWORD" -X "$1" "$TARGET$2" -H 'Content-Type: application/json' ${3:+-d "$3"}
}
log() { echo "$(date -u +%H:%M:%S) [$LABEL] $*"; }

PRE=$(curl -ks -o /dev/null -w '%{http_code}' -u "$USER:$PASSWORD" "$TARGET/_cluster/health" || echo 000)
if [[ "$PRE" != "200" ]]; then
    echo "[ERROR] Preflight to $TARGET failed (HTTP $PRE) as '$USER'." >&2
    exit 1
fi

# 1. Cluster settings under test.
if [[ ${#SETTINGS[@]} -gt 0 ]]; then
    BODY=$(python3 - "${SETTINGS[@]}" <<'PY'
import json, sys
out = {}
for kv in sys.argv[1:]:
    k, _, v = kv.partition("=")
    out[k] = None if v == "null" else v
print(json.dumps({"persistent": out}))
PY
)
    R=$(api PUT /_cluster/settings "$BODY")
    if ! grep -q '"acknowledged":true' <<<"$R"; then
        echo "[ERROR] Settings refused: $R" >&2
        exit 1
    fi
    log "applied $BODY"
fi
api GET '/_cluster/settings?include_defaults=true&flat_settings=true' > "$OUT/cluster-settings.json"
EFFECTIVE=$(python3 - "$OUT/cluster-settings.json" "${SETTINGS[@]+"${SETTINGS[@]}"}" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
keys = [kv.partition("=")[0] for kv in sys.argv[2:]] + [
    "search.concurrent_segment_search.mode", "search.concurrent.max_slice_count",
    "search.concurrent_segment_search.partition_strategy"]
eff = {}
for k in dict.fromkeys(keys):
    for scope in ("transient", "persistent", "defaults"):
        if k in d.get(scope, {}):
            eff[k] = {"value": d[scope][k], "source": scope}
            break
print(json.dumps(eff))
PY
)
log "effective: $EFFECTIVE"

NODE_STATS='/_nodes/stats/thread_pool,indices,process,os,jvm,breaker'
api GET "$NODE_STATS" > "$OUT/node-stats-before.json"

# 2. Sampler for the whole run (stopped with SIGTERM when the workload ends).
NE_ARG=()
[[ -n "$NODE_EXPORTER" ]] && NE_ARG=(--node-exporter "$NODE_EXPORTER") && NO_HOST=""
python3 "$SAMPLER" --endpoint "$TARGET" --user "$USER" --password "$PASSWORD" --insecure \
    --interval "$INTERVAL" --duration 86400 --out "$OUT" $NO_HOST ${NE_ARG[@]+"${NE_ARG[@]}"} \
    > "$OUT/sampler.log" 2>&1 &
SAMPLER_PID=$!
LOADER_PID=""
cleanup() {
    [[ -n "$LOADER_PID" ]] && kill -TERM "$LOADER_PID" 2>/dev/null || true
    kill -TERM "$SAMPLER_PID" 2>/dev/null || true
}
trap cleanup EXIT

RUN_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
# 3. Optional ingestion load.
if [[ "$INGEST_RATE" -gt 0 ]]; then
    python3 "$SCRIPT_DIR/event-loader.py" --target "$TARGET" --user "$USER" --password "$PASSWORD" --insecure \
        --index "$INGEST_INDEX" --rate "$INGEST_RATE" --duration 0 --out "$OUT/loader.ndjson" \
        ${INGEST_CORPUS:+--corpus "$INGEST_CORPUS"} > "$OUT/loader.log" 2>&1 &
    LOADER_PID=$!
    log "ingesting ${INGEST_CORPUS:-$INGEST_INDEX} at $INGEST_RATE events/s; searches start in ${INGEST_WARMUP}s"
    sleep "$INGEST_WARMUP"
    kill -0 "$LOADER_PID" 2>/dev/null || { echo "[ERROR] event-loader exited early:" >&2; tail -5 "$OUT/loader.log" >&2; exit 1; }
fi

# 4. Search workload.
log "search workload start"
WL_RC=0
python3 "$SCRIPT_DIR/search-workload.py" --target "$TARGET" --user "$USER" --password "$PASSWORD" --insecure \
    --out "$OUT" ${WORKLOAD_ARGS[@]+"${WORKLOAD_ARGS[@]}"} 2>&1 | tee "$OUT/search-workload.log" || WL_RC=$?
log "search workload end (exit $WL_RC)"

# 5. Stop the load and the sampler, final counters.
if [[ -n "$LOADER_PID" ]]; then
    kill -TERM "$LOADER_PID" 2>/dev/null || true
    wait "$LOADER_PID" 2>/dev/null || true
    LOADER_PID=""
fi
api GET "$NODE_STATS" > "$OUT/node-stats-after.json"
kill -TERM "$SAMPLER_PID" 2>/dev/null || true
wait "$SAMPLER_PID" 2>/dev/null || true
trap - EXIT
RUN_END=$(date -u +%Y-%m-%dT%H:%M:%SZ)

python3 - "$OUT" "$LABEL" "$GROUP" "$TARGET" "$RUN_START" "$RUN_END" "$INGEST_RATE" "$INGEST_INDEX" \
    "$INGEST_WARMUP" "$INTERVAL" "$EFFECTIVE" "$INGEST_CORPUS" <<'PY'
import json, os, sys
out, label, group, target, start, end, rate, index, warm, interval, eff, corpus = sys.argv[1:]
meta = {"scenario": "search", "label": label, "group": group, "endpoint": target,
        "start": start, "stop": end, "sampler_interval_s": int(interval),
        "ingest": {"rate": int(rate), "index": index if int(rate) and not corpus else None,
                   "corpus": corpus or None, "warmup_s": int(warm) if int(rate) else 0},
        "settings": json.loads(eff)}
summary = os.path.join(out, "search-summary.json")
if os.path.exists(summary):
    meta["search_window"] = json.load(open(summary)).get("window")
json.dump(meta, open(os.path.join(out, "run-metadata.json"), "w"), indent=2)
PY
log "done → $OUT"
exit "$WL_RC"
