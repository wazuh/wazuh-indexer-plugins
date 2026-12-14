#!/usr/bin/env python3
"""Repeatable search workload with per-request latency capture.

Runs the named queries of a workload file (``workloads/dashboard.json`` by default) a fixed number
of times against the indexer and records the server-side ``took`` of every request, plus the
client-side round trip. The time range is resolved once per run to absolute timestamps, the way
the Dashboard time picker does, so every iteration searches the same data.

One iteration runs every query of the workload once. With ``--concurrency 1`` the queries run
back to back; with a higher value they are sent in parallel, like the panels of a dashboard that
refreshes at once. ``--think`` pauses between iterations. The first ``--warmup`` iterations are
recorded but left out of the summary.

The shard request cache is bypassed (``request_cache=false``) unless ``--request-cache`` is given:
the Dashboard repeats the same aggregation only when the time range moves, so a cached repeat
would measure the cache and not the search.

Outputs, in ``--out``:
  search-runs.ndjson    one line per request (query, iteration, took, client time, shards, error)
  search-summary.json   per query: count, errors, took p50/p90/p99/mean/min/max, client p50/p90,
                        and the start/end of the measured window
  search-summary.csv    the same per-query figures as a table

Usage:
  search-workload.py --target https://host:9200 --user admin --password admin --insecure \
      --from 2026-12-02T10:00:00Z --to 2026-12-02T11:00:00Z --iterations 30 --warmup 3 --out DIR
  search-workload.py ... --from now-24h --to now --concurrency 7 --think 5 \
      --param events_terms_field=agent.name --queries events_terms,findings_terms
"""

import argparse
import copy
import csv
import datetime
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_WORKLOAD = os.path.join(HERE, "workloads", "dashboard.json")

# Fixed intervals the Dashboard picks from for a date histogram; the first one that keeps the
# histogram at or below TARGET_BUCKETS buckets is used for the {{interval}} placeholder.
INTERVALS = [("1s", 1), ("5s", 5), ("10s", 10), ("30s", 30), ("1m", 60), ("5m", 300), ("10m", 600),
             ("30m", 1800), ("1h", 3600), ("3h", 10800), ("12h", 43200), ("1d", 86400), ("7d", 604800)]
TARGET_BUCKETS = 100
PLACEHOLDER = re.compile(r"\{\{(\w+)\}\}")


def utc_iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def resolve_time(value, now):
    """Resolve ``now``, ``now-<N><s|m|h|d>`` or an ISO-8601 timestamp to an aware UTC datetime."""
    if value == "now":
        return now
    m = re.fullmatch(r"now-(\d+)([smhd])", value)
    if m:
        unit = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[m.group(2)]
        return now - datetime.timedelta(**{unit: int(m.group(1))})
    dt = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=datetime.timezone.utc)


def pick_interval(span_s):
    for name, seconds in INTERVALS:
        if span_s / seconds <= TARGET_BUCKETS:
            return name
    return INTERVALS[-1][0]


def substitute(node, params):
    """Replace {{name}} placeholders in every string (keys included) of a JSON tree."""
    if isinstance(node, dict):
        return {substitute(k, params): substitute(v, params) for k, v in node.items()}
    if isinstance(node, list):
        return [substitute(v, params) for v in node]
    if isinstance(node, str):
        def repl(m):
            if m.group(1) not in params:
                raise KeyError(f"no value for placeholder {{{{{m.group(1)}}}}}")
            return str(params[m.group(1)])
        return PLACEHOLDER.sub(repl, node)
    return node


def percentile(values, p):
    """Linear-interpolated percentile (numpy's default) of a non-empty list."""
    s = sorted(values)
    if len(s) == 1:
        return s[0]
    k = (len(s) - 1) * p / 100.0
    lo = int(k)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def summarize(records):
    out = {}
    for name in dict.fromkeys(r["query"] for r in records):
        rows = [r for r in records if r["query"] == name]
        ok = [r for r in rows if not r.get("error")]
        took = [r["took_ms"] for r in ok]
        client = [r["client_ms"] for r in ok]
        entry = {"count": len(rows), "errors": len(rows) - len(ok)}
        if took:
            entry.update({
                "took_p50_ms": round(percentile(took, 50), 1),
                "took_p90_ms": round(percentile(took, 90), 1),
                "took_p99_ms": round(percentile(took, 99), 1),
                "took_mean_ms": round(sum(took) / len(took), 1),
                "took_min_ms": min(took),
                "took_max_ms": max(took),
                "client_p50_ms": round(percentile(client, 50), 1),
                "client_p90_ms": round(percentile(client, 90), 1),
                "hits_total": ok[-1].get("hits_total"),
                "shards_total": ok[-1].get("shards_total"),
            })
        out[name] = entry
    return out


def main():
    p = argparse.ArgumentParser(description="Repeatable search workload with per-request latency capture")
    p.add_argument("--target", default="https://localhost:9200")
    p.add_argument("--user", default="admin")
    p.add_argument("--password", default="admin")
    p.add_argument("--insecure", action="store_true", help="skip TLS verification")
    p.add_argument("--workload", default=DEFAULT_WORKLOAD, help="workload JSON file")
    p.add_argument("--queries", default="", help="comma-separated subset of query names (default: all)")
    p.add_argument("--param", action="append", default=[], metavar="KEY=VALUE",
                   help="override a workload parameter (repeatable)")
    p.add_argument("--from", dest="time_from", default="now-24h", help="range start: ISO-8601, now or now-<N><s|m|h|d>")
    p.add_argument("--to", dest="time_to", default="now", help="range end: ISO-8601, now or now-<N><s|m|h|d>")
    p.add_argument("--iterations", type=int, default=30, help="measured iterations")
    p.add_argument("--warmup", type=int, default=3, help="iterations run first and left out of the summary")
    p.add_argument("--concurrency", type=int, default=1,
                   help="queries of one iteration sent in parallel (1 = back to back)")
    p.add_argument("--think", type=float, default=0.0, help="seconds to pause after each iteration")
    p.add_argument("--timeout", type=float, default=120.0, help="per-request timeout (s)")
    p.add_argument("--request-cache", action="store_true", help="let the shard request cache serve repeats")
    p.add_argument("--out", default="./search-run", help="output directory")
    args = p.parse_args()

    import requests
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    with open(args.workload) as fd:
        workload = json.load(fd)

    now = datetime.datetime.now(datetime.timezone.utc)
    t_from, t_to = resolve_time(args.time_from, now), resolve_time(args.time_to, now)
    if t_to <= t_from:
        p.error(f"--to ({utc_iso(t_to)}) must be after --from ({utc_iso(t_from)})")
    params = dict(workload.get("params", {}))
    for kv in args.param:
        key, sep, value = kv.partition("=")
        if not sep:
            p.error(f"--param expects KEY=VALUE, got {kv!r}")
        params[key] = value
    params.update({"from": utc_iso(t_from), "to": utc_iso(t_to),
                   "interval": pick_interval((t_to - t_from).total_seconds())})

    wanted = [q for q in args.queries.split(",") if q]
    queries = [q for q in workload["queries"] if not wanted or q["name"] in wanted]
    missing = set(wanted) - {q["name"] for q in queries}
    if missing:
        p.error(f"unknown queries: {', '.join(sorted(missing))}")
    resolved = [{"name": q["name"], "index": substitute(q["index"], params),
                 "body": substitute(copy.deepcopy(q["body"]), params)} for q in queries]

    os.makedirs(args.out, exist_ok=True)
    base = args.target.rstrip("/")
    query_string = "" if args.request_cache else "?request_cache=false"
    local = threading.local()

    def session():
        if not hasattr(local, "s"):
            local.s = requests.Session()
            local.s.auth = (args.user, args.password)
            local.s.verify = not args.insecure
        return local.s

    def run_one(q, iteration, warmup):
        started = datetime.datetime.now(datetime.timezone.utc)
        t0 = time.monotonic()
        rec = {"ts": utc_iso(started), "iteration": iteration, "warmup": warmup, "query": q["name"]}
        try:
            r = session().post(f"{base}/{q['index']}/_search{query_string}", json=q["body"], timeout=args.timeout)
            rec["client_ms"] = round((time.monotonic() - t0) * 1000, 1)
            rec["status"] = r.status_code
            body = r.json()
            if r.status_code != 200:
                rec["error"] = (body.get("error", {}) or {}).get("type", f"http {r.status_code}") \
                    if isinstance(body.get("error"), dict) else f"http {r.status_code}"
                return rec
            shards = body.get("_shards", {})
            total = body.get("hits", {}).get("total", {})
            rec.update({
                "took_ms": body.get("took"),
                "timed_out": body.get("timed_out", False),
                "shards_total": shards.get("total"),
                "shards_failed": shards.get("failed", 0),
                "shards_skipped": shards.get("skipped", 0),
                "hits_total": total.get("value") if isinstance(total, dict) else total,
            })
            if rec["timed_out"] or rec["shards_failed"]:
                rec["error"] = "timed_out" if rec["timed_out"] else f"{rec['shards_failed']} shard(s) failed"
        except Exception as exc:  # keep the workload going; the error is part of the result
            rec["client_ms"] = round((time.monotonic() - t0) * 1000, 1)
            rec["error"] = f"{type(exc).__name__}: {exc}"[:200]
        return rec

    print(f"[INFO] {len(resolved)} queries x ({args.warmup} warmup + {args.iterations}) iterations, "
          f"concurrency {args.concurrency}, think {args.think}s, range {params['from']} .. {params['to']} "
          f"(interval {params['interval']}), request cache {'on' if args.request_cache else 'off'}", flush=True)
    with open(os.path.join(args.out, "search-workload.resolved.json"), "w") as fd:
        json.dump({"params": params, "queries": resolved}, fd, indent=2)

    records = []
    window = {}
    total_iter = args.warmup + args.iterations
    with open(os.path.join(args.out, "search-runs.ndjson"), "w") as nd, \
            ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
        for i in range(total_iter):
            warm = i < args.warmup
            if i == args.warmup:
                window["start"] = utc_iso(datetime.datetime.now(datetime.timezone.utc))
            if args.concurrency > 1:
                batch = list(pool.map(lambda q: run_one(q, i, warm), resolved))
            else:
                batch = [run_one(q, i, warm) for q in resolved]
            for rec in batch:
                nd.write(json.dumps(rec) + "\n")
                if not warm:
                    records.append(rec)
            nd.flush()
            line = " ".join(f"{r['query']}={r.get('took_ms', 'ERR')}" + ("!" if r.get("error") else "") for r in batch)
            print(f"[INFO] iter {i + 1}/{total_iter}{' warmup' if warm else ''} took_ms: {line}", flush=True)
            if args.think > 0 and i < total_iter - 1:
                time.sleep(args.think)
        window["end"] = utc_iso(datetime.datetime.now(datetime.timezone.utc))

    summary = {"window": window, "params": params, "iterations": args.iterations, "warmup": args.warmup,
               "concurrency": args.concurrency, "think_s": args.think, "request_cache": args.request_cache,
               "queries": summarize(records)}
    with open(os.path.join(args.out, "search-summary.json"), "w") as fd:
        json.dump(summary, fd, indent=2)
    cols = ["query", "count", "errors", "took_p50_ms", "took_p90_ms", "took_p99_ms", "took_mean_ms",
            "took_min_ms", "took_max_ms", "client_p50_ms", "client_p90_ms", "hits_total", "shards_total"]
    with open(os.path.join(args.out, "search-summary.csv"), "w", newline="") as fd:
        w = csv.DictWriter(fd, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for name, entry in summary["queries"].items():
            w.writerow({"query": name, **entry})

    errors = sum(e["errors"] for e in summary["queries"].values())
    for name, e in summary["queries"].items():
        print(f"[INFO] {name:<26} p50={e.get('took_p50_ms', '-')}ms p90={e.get('took_p90_ms', '-')}ms "
              f"errors={e['errors']}/{e['count']}", flush=True)
    print(f"[INFO] Done: {len(records)} measured requests, {errors} error(s) → {args.out}", flush=True)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
