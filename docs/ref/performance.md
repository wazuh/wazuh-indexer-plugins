# Performance

The Wazuh Indexer stores the events the Wazuh Manager sends and runs threat detection on them. Under a sustained load, its capacity depends on how many events per second (EPS) it receives, and on how many of those events match a detection rule. This page explains where the CPU goes, describes what an overloaded Wazuh Indexer does and how to recognize it, and how to size a deployment.

## Where the CPU goes

Each event goes through three stages on the Wazuh Indexer:

1. **Indexing**: the event is written to its `wazuh-events-v5-<category>` data stream.
2. **Detection**: every enabled detector that reads the event's category matches the new events against its rules, every one or two minutes.
3. **Enrichment**: each match is a finding. The Wazuh Indexer reads the event again, adds the rule's metadata and writes the result to `wazuh-findings-v5-<category>`.

The cost therefore grows with the EPS, with the number of detectors that read each category, and with the number of findings per event. That last ratio depends on your data and your rules.

Detection runs in bursts: at each detector run the node can use all its CPU for several seconds. The average CPU of a node over several minutes, not its peaks, shows how loaded it is.

## When the load exceeds capacity

```mermaid
flowchart LR
    M[Wazuh Manager queue] -->|events| E[(wazuh-events-v5-*)]
    E --> D[Detectors]
    D -->|findings| C[Correlation backlog]
    D -->|findings| Q[Enrichment queue]
    Q --> F[(wazuh-findings-v5-*)]
    C -. full: write block .-> E
```

When events arrive faster than the Wazuh Indexer processes them, the work waits in the bounded queues above. Which queue fills first depends on the slowest stage, so the signs below usually appear in this order, but not all of them every time:

1. **Detection falls behind.** Findings appear later and later after their events. Nothing is lost yet.
2. **The correlation backlog fills.** Past `plugins.security_analytics.correlation.max_pending_findings` (10,000), new findings skip correlation: they are still stored, but never correlated. The Wazuh Indexer logs `Correlation queue capacity reached ... Total correlations skipped so far: <n>` at `WARN`, at the first skip and then every 10,000. If it keeps repeating, a large share of the findings isn't correlated: about half of them in sustained overload tests. The Wazuh Indexer also write-blocks `wazuh-events-v5-*` until the backlog drains to 60%, and logs `Events ingestion backpressure: Applying write block on 'wazuh-events-v5-*'` at `WARN`. The Wazuh Manager keeps the events the block rejects and sends them again.
3. **Detectors take smaller batches.** When the node refuses a detector's search for lack of memory, the detector halves the events it reads per search and logs `this node refused its ... for want of memory` at `WARN`.
4. **The enrichment queue fills and findings are lost.** Past `plugins.security_analytics.enriched_findings_max_pending` (100,000), new findings are refused: they never reach `wazuh-findings-v5-*`. The Wazuh Indexer logs `Enrichment queue capacity reached ... Total findings lost so far: <n>` at `ERROR`, once per flush interval, and only while findings are being refused. `Findings refused since the last report` is the increment; `Total findings lost so far` is the node's total since it started, and it goes back to zero when the node restarts. A quiet log now doesn't mean that nothing was lost earlier: search the whole log. A finding whose write is still rejected after its retries is lost too: the `Bulk indexing of enriched findings` lines that say `dropped`, at `ERROR`. The `Bulk indexing of enriched findings failed, will retry` line, at `WARN`, loses nothing: those findings are written again.
5. **The Wazuh Manager discards events.** When its queue to the Wazuh Indexer is full, it logs `Queue is full (bytes: <n>, max: <n>). Starting to discard events.` at `WARN` in `/var/wazuh-manager/logs/wazuh-manager.log`, then `Queue overflow continues: <n> events discarded ...` every 30 seconds while the queue stays full. When it accepts events again, it logs `Queue size normalized. Resuming event acceptance after <n> discarded events.` at `INFO`. Count the discarded events from that last line: a full queue that clears within 30 seconds logs no `Queue overflow continues` line. Those events are neither stored nor analyzed.

A full enrichment queue keeps refusing findings after the load drops, while the node works through its detection backlog, even with its CPU below 60%. Finding loss doesn't follow the CPU either: it can concentrate on the less loaded node. Check the log of every node, not only the busiest one.

The Wazuh Indexer logs are in `/var/log/wazuh-indexer/wazuh-cluster.log`. If the load stays above capacity, data is lost whatever the configuration: raising a queue limit only delays the loss and holds more heap (about 1.7 KB per waiting finding), and blocking ingestion earlier moves the loss to the Wazuh Manager. The only fix is more capacity or less work.

## Sizing a deployment

> **Note:** This guidance gives a starting size. Test the deployment with its real agents and load before going to production, check that it keeps up as described below, and check again as agents, integrations and rules are added.

- **Start from about 50 EPS per vCPU** for agent events with about one finding per event: 200 EPS for a 4 vCPU node, 400 EPS for 8 vCPU. Events that match fewer rules allow more.
- **Keep the average CPU below about 60%**, so that the node absorbs the detection bursts and the peaks of the load. Check it after a few days of normal load, together with the signs in [When the load exceeds capacity](#when-the-load-exceeds-capacity). Lost findings, discarded events, or write blocks that take a growing share of the time at the same load mean that the deployment is undersized. Short write blocks whose share stays steady lose nothing: the Wazuh Manager sends the rejected events again. A CPU below 60% doesn't rule out loss on its own: check the logs of every node too.
- **Run load tests for hours, not minutes.** Under a sustained overload, findings can start to be lost only after several hours, while the Wazuh Manager can discard events within the first hour. In a short test, look for two early signs:
  - The Wazuh Manager's `Queue is full` and `Queue size normalized` lines, which show that events are already being discarded.
  - The share of the time that `wazuh-events-v5-*` is write-blocked: from each `Events ingestion backpressure: Applying write block` line to the next `Lifting write block` line. Each node logs only the blocks it applies, and the nodes block at different times, so count the time when any node holds a block. The log of a single node can understate it several times over.
- **A second node doesn't double the capacity.** The events and findings data streams have one primary shard and, on two nodes, one replica, so both nodes index every event; only detection and enrichment are shared. With three nodes or more, indexing is spread only when no node holds every shard: give the events and findings streams more primary shards and keep the default `auto_expand_replicas` of `"0-1"`. With three primary shards on three nodes, each node then holds two of the six copies and indexes about two thirds of the events and of the findings, and losing a node loses no events and no findings. The [Three-node cluster](modules/setup/customization.md#three-node-cluster) example keeps two replicas instead: every node holds every shard and indexes every event.
- **Reduce the work** when you can't add capacity: [disable the detectors](modules/ruleset-management/index.md#enabling-and-disabling-detectors) you don't need, and stop sending the events nobody uses.
