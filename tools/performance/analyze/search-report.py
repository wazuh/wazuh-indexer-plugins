#!/usr/bin/env python3
"""Comparison report for search runs (benchmark/run-search.sh).

Reads one or more run directories and writes a markdown report with:

  - search latency per query and group: p50/p90 of ``took`` pooled over the group's runs, the
    spread of the per-run p50 (run-to-run noise), and for each ``--pair A,B`` the change from A to B,
    marked "noise" when it is not larger than the spread of either group,
  - the cost while the searches ran, per run: ingestion throughput and drop rate (event-loader),
    node and indexer-process CPU, heap, search / index_searcher queue peaks and rejections, and how
    many shard queries ran concurrently (proof of what the mode under test did),
  - the per-run p50 of every query, for the noise check.

Runs are grouped by the ``group`` of their run-metadata.json (``--group`` of run-search.sh).

Usage:
  search-report.py runs/search/* --pair idle-none,idle-auto --pair load-none,load-auto --out report.md
"""

import argparse
import datetime
import json
import os
import sys
from collections import OrderedDict


# `took` has millisecond resolution: a p50 change this small is noise whatever the spread says.
NOISE_FLOOR_MS = 2


def parse_ts(value):
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def percentile(values, p):
    s = sorted(values)
    if not s:
        return None
    if len(s) == 1:
        return s[0]
    k = (len(s) - 1) * p / 100.0
    lo = int(k)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def read_ndjson(path):
    if not os.path.exists(path):
        return []
    with open(path) as fd:
        return [json.loads(line) for line in fd if line.strip()]


def node_sum(stats, *path):
    total = 0
    for node in stats.get("nodes", {}).values():
        cur = node
        for key in path:
            cur = cur.get(key, {}) if isinstance(cur, dict) else {}
        total += cur if isinstance(cur, (int, float)) else 0
    return total


def fmt(value, digits=0, suffix=""):
    if value is None:
        return "-"
    return f"{value:,.{digits}f}{suffix}"


def load_run(path):
    meta = json.load(open(os.path.join(path, "run-metadata.json")))
    window = meta.get("search_window") or {}
    w0, w1 = parse_ts(window["start"]), parse_ts(window["end"])
    span = max((w1 - w0).total_seconds(), 1e-9)
    requests = [r for r in read_ndjson(os.path.join(path, "search-runs.ndjson")) if not r.get("warmup")]
    run = {"path": path, "label": meta["label"], "group": meta.get("group", meta["label"]), "meta": meta,
           "window_s": span, "requests": requests,
           "mode": (meta.get("settings", {}).get("search.concurrent_segment_search.mode") or {}).get("value"),
           "ingest_rate": meta.get("ingest", {}).get("rate", 0)}

    # Ingestion while the searches ran.
    bulks = [b for b in read_ndjson(os.path.join(path, "loader.ndjson")) if w0 <= parse_ts(b["ts"]) <= w1]
    if bulks:
        sent = sum(b["sent"] for b in bulks)
        errors = sum(b["errors"] for b in bulks)
        run["ingest"] = {"sent": sent, "errors": errors, "stored_eps": (sent - errors) / span,
                         "drop_pct": 100.0 * errors / sent if sent else 0.0,
                         "bulk_p90_ms": percentile([b["bulk_ms"] for b in bulks], 90),
                         "bulk_max_ms": max(b["bulk_ms"] for b in bulks)}

    # Sampler rows inside the window.
    rows = [r for r in read_ndjson(os.path.join(path, "metrics.ndjson")) if w0 <= parse_ts(r["@timestamp"]) <= w1]
    if rows:
        def col(name):
            return [r[name] for r in rows if r.get(name) is not None]
        run["samples"] = len(rows)
        run["cpu_mean"] = sum(col("cpu_percent")) / len(rows)
        run["cpu_p90"] = percentile(col("cpu_percent"), 90)
        # Indexer CPU in cores from the cumulative counter when the sampler recorded it (exact),
        # otherwise from the instantaneous process percent (noisy).
        cores = [v / 1000.0 for v in col("process_cpu_total_ms_per_s")]
        run["proc_cores_mean"] = sum(cores) / len(cores) if cores else None
        run["proc_cores_p90"] = percentile(cores, 90) if cores else None
        run["load1_mean"] = sum(col("os_load1")) / len(col("os_load1")) if col("os_load1") else None
        run["heap_mean"] = sum(col("heap_used_percent")) / len(rows)
        run["heap_max"] = max(col("heap_used_percent"))
        run["search_queue_max"] = max(col("search_queue")) if col("search_queue") else None
        run["searcher_queue_max"] = max(col("index_searcher_queue")) if col("index_searcher_queue") else None
        run["searcher_active_max"] = max(col("index_searcher_active")) if col("index_searcher_active") else None
        run["gc_young_ms_per_s"] = sum(col("gc_young_time_ms_per_s")) / len(rows) if col("gc_young_time_ms_per_s") else None

    # Exact counter deltas over the whole run (before/after snapshots).
    before_p, after_p = os.path.join(path, "node-stats-before.json"), os.path.join(path, "node-stats-after.json")
    if os.path.exists(before_p) and os.path.exists(after_p):
        b, a = json.load(open(before_p)), json.load(open(after_p))
        delta = lambda *p: node_sum(a, *p) - node_sum(b, *p)  # noqa: E731
        run["search_rejected"] = delta("thread_pool", "search", "rejected")
        run["searcher_rejected"] = delta("thread_pool", "index_searcher", "rejected")
        run["searcher_completed"] = delta("thread_pool", "index_searcher", "completed")
        run["query_total"] = delta("indices", "search", "query_total")
        run["concurrent_query_total"] = delta("indices", "search", "concurrent_query_total")
        if any("breakers" in n for n in a.get("nodes", {}).values()):
            run["breaker_trips"] = sum(delta("breakers", name, "tripped")
                                       for node in a["nodes"].values() for name in node.get("breakers", {}))
        run_s = (parse_ts(meta["stop"]) - parse_ts(meta["start"])).total_seconds()
        if run_s > 0:  # whole run, ingestion warm-up included
            run["proc_cores_run"] = delta("process", "cpu", "total_in_millis") / 1000.0 / run_s
    return run


def iteration_times(run):
    """Wall time of every measured iteration: first request sent to last response received (ms).

    With --concurrency > 1 this is the time a dashboard needs to render all its panels."""
    by_iter = {}
    for r in run["requests"]:
        start = parse_ts(r["ts"]).timestamp() * 1000
        lo, hi = by_iter.get(r["iteration"], (start, start))
        by_iter[r["iteration"]] = (min(lo, start), max(hi, start + r.get("client_ms", 0)))
    return [hi - lo for lo, hi in by_iter.values()]


def pooled(runs, query):
    took = [r["took_ms"] for run in runs for r in run["requests"]
            if r["query"] == query and not r.get("error") and r.get("took_ms") is not None]
    per_run, per_run90 = [], []
    for run in runs:
        vals = [r["took_ms"] for r in run["requests"] if r["query"] == query and not r.get("error")]
        if vals:
            per_run.append(percentile(vals, 50))
            per_run90.append(percentile(vals, 90))
    errors = sum(1 for run in runs for r in run["requests"] if r["query"] == query and r.get("error"))
    return {"p50": percentile(took, 50), "p90": percentile(took, 90), "n": len(took), "errors": errors,
            "run_p50": per_run, "spread": (max(per_run) - min(per_run)) if len(per_run) > 1 else None,
            "spread90": (max(per_run90) - min(per_run90)) if len(per_run90) > 1 else None}


def change(a50, a90, b50, b90, spreads50, spreads90):
    """'-41% / +5%' with a noise tag for each percentile whose move is within the run-to-run spread."""
    d50 = 100.0 * (b50 - a50) / a50 if a50 else 0.0
    d90 = 100.0 * (b90 - a90) / a90 if a90 else 0.0
    n50 = abs(b50 - a50) <= max([x or 0 for x in spreads50] + [NOISE_FLOOR_MS])
    n90 = abs(b90 - a90) <= max([x or 0 for x in spreads90] + [NOISE_FLOOR_MS])
    tag = " (noise)" if n50 and n90 else " (p50 noise)" if n50 else " (p90 noise)" if n90 else ""
    return f"{d50:+.0f}% / {d90:+.0f}%{tag}"


def main():
    p = argparse.ArgumentParser(description="Comparison report for search runs")
    p.add_argument("runs", nargs="+", help="run directories written by benchmark/run-search.sh")
    p.add_argument("--pair", action="append", default=[], metavar="A,B",
                   help="compare group B against group A (repeatable)")
    p.add_argument("--title", default="Search workload comparison")
    p.add_argument("--out", default="", help="write the markdown here (default: stdout only)")
    args = p.parse_args()

    runs = [load_run(d) for d in args.runs if os.path.exists(os.path.join(d, "run-metadata.json"))]
    if not runs:
        print("[ERROR] no run directory with run-metadata.json", file=sys.stderr)
        return 1
    groups = OrderedDict()
    for run in sorted(runs, key=lambda r: r["meta"]["start"]):
        groups.setdefault(run["group"], []).append(run)
    queries = list(OrderedDict.fromkeys(r["query"] for run in runs for r in run["requests"]))
    stats = {g: {q: pooled(rs, q) for q in queries} for g, rs in groups.items()}

    lines = [f"# {args.title}", ""]
    lines.append("Groups: " + ", ".join(
        f"`{g}` ({len(rs)} run{'s' if len(rs) > 1 else ''}: {', '.join(r['label'] for r in rs)})"
        for g, rs in groups.items()))
    lines.append("")
    lines.append("## Search latency (`took`, ms)")
    lines.append("")
    lines.append("p50 / p90 pooled over the group's runs; ± is the spread (max − min) of the per-run p50 and p90. A "
                 "change is marked noise when the percentile moves by no more than the larger spread of the two groups "
                 f"(or {NOISE_FLOOR_MS} ms).")
    lines.append("")
    head = ["Query"] + [f"{g} p50 / p90" for g in groups]
    pairs = [tuple(x.split(",", 1)) for x in args.pair]
    for a, b in pairs:
        head.append(f"{b} vs {a} (p50 / p90)")
    lines.append("| " + " | ".join(head) + " |")
    lines.append("|" + "---|" * len(head))
    for q in queries:
        cells = [f"`{q}`"]
        for g in groups:
            s = stats[g][q]
            spread = f" ±{s['spread']:.0f}" if s["spread"] is not None else ""
            spread90 = f" ±{s['spread90']:.0f}" if s["spread90"] is not None else ""
            err = f" ({s['errors']} err)" if s["errors"] else ""
            cells.append(f"{fmt(s['p50'])}{spread} / {fmt(s['p90'])}{spread90}{err}")
        for a, b in pairs:
            if a not in stats or b not in stats:
                cells.append("-")
                continue
            sa, sb = stats[a][q], stats[b][q]
            if not sa["p50"] or sb["p50"] is None:
                cells.append("-")
                continue
            cells.append(change(sa["p50"], sa["p90"], sb["p50"], sb["p90"],
                                (sa["spread"], sb["spread"]), (sa["spread90"], sb["spread90"])))
        lines.append("| " + " | ".join(cells) + " |")
    # Whole iteration (all queries of one round): the dashboard render time when they run in parallel.
    cells = ["**iteration (wall, client side)**"]
    it = {g: [t for r in rs for t in iteration_times(r)] for g, rs in groups.items()}
    it_spread = {}
    for g, rs in groups.items():
        per50 = [percentile(iteration_times(r), 50) for r in rs]
        per90 = [percentile(iteration_times(r), 90) for r in rs]
        it_spread[g] = ((max(per50) - min(per50)) if len(per50) > 1 else None,
                        (max(per90) - min(per90)) if len(per90) > 1 else None)
        s50 = f" ±{it_spread[g][0]:.0f}" if it_spread[g][0] is not None else ""
        s90 = f" ±{it_spread[g][1]:.0f}" if it_spread[g][1] is not None else ""
        cells.append(f"{fmt(percentile(it[g], 50))}{s50} / {fmt(percentile(it[g], 90))}{s90}")
    for a, b in pairs:
        if a in it and b in it and it[a] and it[b]:
            cells.append(change(percentile(it[a], 50), percentile(it[a], 90), percentile(it[b], 50),
                                percentile(it[b], 90), (it_spread[a][0], it_spread[b][0]),
                                (it_spread[a][1], it_spread[b][1])))
        else:
            cells.append("-")
    lines.append("| " + " | ".join(cells) + " |")
    lines.append("")

    lines.append("## Cost while the searches ran (per run)")
    lines.append("")
    head = ["Run", "Mode", "Search errors", "Ingest target (eps)", "Stored (eps)", "Drop %", "Bulk p90 / max (ms)",
            "Node CPU mean / p90 %", "Indexer CPU cores mean / p90", "Indexer CPU cores (whole run)",
            "Load 1m mean", "Heap mean / max %",
            "search queue max", "index_searcher active / queue max", "Rejections search / index_searcher", "Breaker trips",
            "Concurrent shard queries / all"]
    lines.append("| " + " | ".join(head) + " |")
    lines.append("|" + "---|" * len(head))
    for g, rs in groups.items():
        for r in rs:
            ing = r.get("ingest")
            lines.append("| " + " | ".join([
                f"`{r['label']}`", str(r["mode"]),
                str(sum(1 for x in r["requests"] if x.get("error"))), str(r["ingest_rate"]),
                fmt(ing["stored_eps"]) if ing else "-",
                fmt(ing["drop_pct"], 2) if ing else "-",
                f"{fmt(ing['bulk_p90_ms'])} / {fmt(ing['bulk_max_ms'])}" if ing else "-",
                f"{fmt(r.get('cpu_mean'), 1)} / {fmt(r.get('cpu_p90'), 1)}",
                f"{fmt(r.get('proc_cores_mean'), 2)} / {fmt(r.get('proc_cores_p90'), 2)}",
                fmt(r.get("proc_cores_run"), 2),
                fmt(r.get("load1_mean"), 1),
                f"{fmt(r.get('heap_mean'), 1)} / {fmt(r.get('heap_max'), 1)}",
                fmt(r.get("search_queue_max")),
                f"{fmt(r.get('searcher_active_max'))} / {fmt(r.get('searcher_queue_max'))}",
                f"{fmt(r.get('search_rejected'))} / {fmt(r.get('searcher_rejected'))}",
                fmt(r.get("breaker_trips")),
                f"{fmt(r.get('concurrent_query_total'))} / {fmt(r.get('query_total'))}",
            ]) + " |")
    lines.append("")

    lines.append("## Per-run p50 (`took`, ms)")
    lines.append("")
    all_runs = [r for rs in groups.values() for r in rs]
    lines.append("| Query | " + " | ".join(f"`{r['label']}`" for r in all_runs) + " |")
    lines.append("|---|" + "---|" * len(all_runs))
    for q in queries:
        cells = [f"`{q}`"]
        for r in all_runs:
            vals = [x["took_ms"] for x in r["requests"] if x["query"] == q and not x.get("error")]
            cells.append(fmt(percentile(vals, 50)) if vals else "-")
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("")

    text = "\n".join(lines)
    print(text)
    if args.out:
        with open(args.out, "w") as fd:
            fd.write(text + "\n")
        print(f"[INFO] wrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
