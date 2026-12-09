#!/usr/bin/env python3
"""Steady-rate event loader for the isolated performance scenario.

Indexes copies of a fixed system-activity event into the
``wazuh-events-v5-system-activity`` data stream at a target rate (events/sec) for a
fixed duration. The indexer's own detection pipeline (content-manager CTI-synced
detectors) turns each matching event into a finding. The data stream is append-only,
so ``_bulk`` uses the ``create`` action.

Each second it submits one ``_bulk`` of ``--rate`` events (each with a fresh
``@timestamp``) and sleeps off the remainder of the second, logging achieved vs target
rate. This produces a sustained, real-world-like load rather than a one-shot burst.

With ``--corpus FILE`` it replays real events instead of the fixed one: an NDJSON file whose lines are
either a bare document (indexed into ``--index``) or ``{"doc": {...}, "category": "<c>"}`` (indexed into
``wazuh-events-v5-<c>``) or ``{"doc": {...}, "index": "<data stream>"}``. The lines are sent in file
order, cycling, each with a fresh ``@timestamp``, so the mix of the file is the mix of the load.

With ``--out FILE`` it also writes one NDJSON line per bulk (timestamp, events sent, failed items,
bulk round trip), so the throughput and the drop rate of any time window can be computed later, for
example while a search workload runs. ``--duration 0`` keeps the load running until SIGTERM/SIGINT.

Usage:
  event-loader.py --target https://host:9200 --user admin --password admin \
      --rate 1000 --duration 600 [--index wazuh-events-v5-system-activity] [--insecure] [--out FILE]
      [--corpus events.ndjson]
"""

import argparse
import signal
import sys
import time
from concurrent.futures import ThreadPoolExecutor

# The canonical perf event. event.action="modified" + category "system-activity" is what
# the CTI-synced system-activity detector matches. @timestamp is overwritten per document.
TEST_EVENT_TEMPLATE = {
    "event.action": "modified",
    "wazuh": {"integration": {"category": "system-activity", "name": "wazuh-fim"}},
}


def iso_now(epoch):
    """RFC3339 UTC timestamp (ms precision) for a given epoch seconds float."""
    ms = int((epoch - int(epoch)) * 1000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(epoch)) + f".{ms:03d}Z"


def main():
    p = argparse.ArgumentParser(description="Steady-rate Wazuh event loader")
    p.add_argument("--target", default="https://localhost:9200")
    p.add_argument("--user", default="admin")
    p.add_argument("--password", default="admin")
    p.add_argument("--index", default="wazuh-events-v5-system-activity")
    p.add_argument("--rate", type=int, default=1000, help="events per second")
    p.add_argument("--duration", type=int, default=600,
                   help="seconds to sustain the load (0 = until SIGTERM/SIGINT)")
    p.add_argument("--clients", type=int, default=4, help="concurrent bulk clients")
    p.add_argument("--insecure", action="store_true", help="skip TLS verification")
    p.add_argument("--out", default="", help="write one NDJSON line per bulk to this file")
    p.add_argument("--corpus", default="", help="replay the documents of this NDJSON file instead of the fixed event")
    args = p.parse_args()

    import json

    import requests
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    session = requests.Session()
    session.auth = (args.user, args.password)
    session.verify = not args.insecure
    base = args.target.rstrip("/")
    # Data streams are append-only → bulk with the "create" action.
    corpus = []
    if args.corpus:
        # Pre-serialize every document once, with a placeholder where the fresh @timestamp goes.
        with open(args.corpus) as fd:
            for raw in fd:
                if not raw.strip():
                    continue
                rec = json.loads(raw)
                doc = rec["doc"] if "doc" in rec else rec
                if "index" in rec and "doc" in rec:
                    index = rec["index"]
                elif "category" in rec and "doc" in rec:
                    index = f"wazuh-events-v5-{rec['category']}"
                else:
                    index = args.index
                doc["@timestamp"] = "__TS__"
                corpus.append(json.dumps({"create": {"_index": index}}) + "\n"
                              + json.dumps(doc, separators=(",", ":")) + "\n")
        if not corpus:
            p.error(f"--corpus {args.corpus} holds no document")
        bulk_url = f"{base}/_bulk"
    else:
        bulk_url = f"{base}/{args.index}/_bulk"
    action = json.dumps({"create": {}}) + "\n"
    cursor = [0]

    def build_payload(n, now):
        ts = iso_now(now)
        if corpus:
            start = cursor[0]
            lines = [corpus[(start + k) % len(corpus)] for k in range(n)]
            cursor[0] = (start + n) % len(corpus)
            return "".join(lines).replace("__TS__", ts)
        doc = dict(TEST_EVENT_TEMPLATE)
        doc["@timestamp"] = ts
        line = json.dumps(doc, separators=(",", ":")) + "\n"
        return "".join(action + line for _ in range(n))

    def send(payload):
        r = session.post(
            bulk_url, data=payload, headers={"Content-Type": "application/x-ndjson"}, timeout=120
        )
        r.raise_for_status()
        body = r.json()
        errs = (
            sum(1 for it in body.get("items", []) if it.get("create", {}).get("status", 200) >= 300)
            if body.get("errors")
            else 0
        )
        return errs

    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(True))
    out_fd = open(args.out, "a") if args.out else None

    print(
        f"[INFO] Loading {'corpus ' + args.corpus + f' ({len(corpus)} documents)' if corpus else repr(args.index)} "
        f"at {args.rate} events/s for "
        f"{str(args.duration) + 's' if args.duration else 'until stopped'} ({args.clients} clients)",
        flush=True,
    )
    total = total_errs = 0
    t0 = time.monotonic()
    sec = 0
    with ThreadPoolExecutor(max_workers=args.clients) as pool:
        while not stop and (args.duration == 0 or sec < args.duration):
            tick = time.monotonic()
            now = time.time()
            payload = build_payload(args.rate, now)
            try:
                errs = pool.submit(send, payload).result()
            except KeyboardInterrupt:
                break
            except Exception as exc:  # keep the load running; surface at the end
                errs = args.rate
                print(f"[WARN] bulk at t={sec}s failed: {exc}", file=sys.stderr)
            total_errs += errs
            total += args.rate
            if out_fd:
                out_fd.write(
                    f'{{"ts":"{iso_now(now)}","t":{sec},"sent":{args.rate},"errors":{errs},'
                    f'"bulk_ms":{round((time.monotonic() - tick) * 1000, 1)}}}\n'
                )
                out_fd.flush()
            if sec % 30 == 0:
                elapsed = max(time.monotonic() - t0, 1e-9)
                print(f"[INFO] t={sec}s sent={total} achieved={total/elapsed:,.0f}/s errors={total_errs}", flush=True)
            sec += 1
            # Pace to one batch per wall-clock second.
            slept = time.monotonic() - tick
            if slept < 1.0 and not stop:
                try:
                    time.sleep(1.0 - slept)
                except KeyboardInterrupt:
                    break
    if out_fd:
        out_fd.close()

    elapsed = max(time.monotonic() - t0, 1e-9)
    session.post(f"{base}/{args.index}/_refresh", timeout=120)
    print(
        f"[INFO] Done: sent {total} events in {elapsed:.1f}s "
        f"({total/elapsed:,.0f}/s), {total_errs} error(s)"
    )
    return 1 if total_errs else 0


if __name__ == "__main__":
    sys.exit(main())
