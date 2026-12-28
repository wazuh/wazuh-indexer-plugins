# Architecture

The Content Manager plugin operates within the Wazuh Indexer environment. It is composed of several components that handle REST API requests, background job scheduling, content synchronization, user-generated content management, and Engine communication.

## Components

### REST layer

Exposes HTTP endpoints under `/_plugins/_content_manager/` for:
- Subscription management (store CTI access token)
- Manual content sync trigger
- Version check
- CUD operations on rules, decoders, integrations, filters, and KVDBs
- Policy management
- Promotion preview and execution
- Logtest execution (combined, normalization-only, and detection-only)
- Space reset

### Credentials store

Manages the CTI access token used for all CTI API requests. The token is submitted via `POST /subscription`, persisted in the `.wazuh-internal-state` hidden index, and cached in memory. On node startup, the token is loaded from the index into memory. Without a registered token, sync and update operations download the public content instead of the subscription plan's.

All HTTP clients that communicate with CTI services send a custom `User-Agent` header in the format `Wazuh Indexer <version>` (e.g., `Wazuh Indexer 5.0.0`), and an `Accept-Encoding: gzip` header so responses are transferred compressed. This applies to the Catalog API client, Snapshot client, and Telemetry client.

### Job scheduler

Runs content synchronization on a schedule, at a configurable interval (default: 60 minutes). The job is defined by the `wazuh-catalog-sync-job` document in `.wazuh-content-manager-jobs`; the OpenSearch Job Scheduler reads that document to decide whether the job is active and how often it runs.

Two settings control it, and both are dynamic:

- `plugins.content_manager.catalog.update_on_schedule` — whether the job is active.
- `plugins.content_manager.catalog.sync_interval` — how often it runs.

Because the job document is what the Job Scheduler acts on, the plugin keeps it in step with those settings rather than writing it once. On every node start, and whenever either setting changes, the plugin compares the document against the current values and rewrites it if they diverge. A document that already matches is left untouched, so a restart with unchanged settings does not disturb the next scheduled run.

```mermaid
flowchart TD
    A[Node starts, or a setting changes] --> B{Job document exists?}
    B -->|No| C[Create it from the current settings]
    B -->|Yes| D{Matches the current settings?}
    D -->|Yes| E[Leave it untouched<br/>next run keeps its schedule]
    D -->|No| F[Rewrite it and log the change]
    C --> G[Job Scheduler applies the document]
    F --> G
    G --> H{Scheduled run fires}
    H --> I{update_on_schedule enabled?}
    I -->|Yes| J[Synchronize ruleset, IoCs and CVEs]
    I -->|No| K[Refuse the run<br/>no Wazuh CTI request]
```

The check at the moment a run fires is deliberate: it means that even if the job document is out of step — restored from a snapshot, or edited by hand — a deployment with scheduled synchronization disabled still never contacts Wazuh CTI on a schedule. On-demand updates go through a separate path and are unaffected; they are controlled by `plugins.content_manager.catalog.update_on_demand`.

Each reconciliation is logged, naming the previous and new values, so the applied configuration can be confirmed from the indexer log.

### Update check service

Runs a daily heartbeat job that calls the CTI Update check API endpoint (`/ping`).

- Enabled by default through `plugins.content_manager.telemetry.enabled`.
- Can be toggled at runtime because it is a dynamic setting.
- Sends deployment metadata required for update checks (cluster UUID, deployed Wazuh version, and user-agent).
- Job metadata is stored in `.wazuh-content-manager-jobs`.
- The first ping is dispatched immediately after the job is registered in the scheduler; subsequent runs follow the 1-day interval.

### Consumer service

Orchestrates synchronization for each catalog consumer type (ruleset, IoCs, vulnerabilities). Compares local offsets (from `.wazuh-cti-consumers`) with remote offsets from the CTI API, then delegates to either the snapshot service or the update service. Tracks the sync lifecycle through the `status` field in `.wazuh-cti-consumers` — see [Index structure](#index-structure) below for the status values.

### Snapshot service

Handles initial content loading. Initializes from the remote CTI snapshot, falling back to the last stable snapshot and then to the local packaged snapshot, then extracts and bulk-indexes content into the appropriate system indices. Performs data enrichment (e.g., converting JSON payloads to YAML for decoders).

### Update service

Handles incremental updates. Fetches change batches from the CTI API based on offset differences and applies create, update, and delete operations to content indices.

### Ruleset Management service

Interfaces with the Ruleset Management plugin. Creates, updates, and deletes Ruleset Management rules, integrations, and detectors to keep them in sync with CTI content.

**Dynamic configuration**: instead of using hardcoded defaults, the service extracts the enabled state, interval, and source index patterns directly from the CTI integration payload. This allows CTI to control detector behavior dynamically.

**Document ID model**: Ruleset Management documents for the draft, test and custom spaces use their own auto-generated UUIDs as primary IDs, independent of the CTI document UUIDs; standard-space documents keep the CTI document UUID. Each Ruleset Management document stores the UUID of the original CTI document and the space it belongs to (draft, test, custom, or standard), so the same CTI resource can exist across multiple spaces without ID collisions.

> **Note:** Ruleset Management enforces a configurable maximum number of rules per user-created detector (`plugins.security_analytics.max_rules_per_detector`, default `50`), counting its custom and pre-packaged rules together. The standard detectors the Content Manager creates are not limited: each one holds every enabled rule of its integration. See [Ruleset Management — Detector constraints](../ruleset-management/index.md#detector-constraints) for details.

### Space service

Manages the four content spaces (standard, draft, test, custom). Routes CUD operations to the correct space partitions within system indices. Handles promotion by computing diffs between spaces in the promotion chain (draft → test → custom).

### Resource creation lock

Serializes the "count existing resources, then create if under the configured maximum" sequence so
concurrent create requests cannot all observe a stale count and overshoot the limit. The mutex is a
short-lived document with a deterministic ID per (resource type, space) in the hidden
`.wazuh-content-manager-resource-locks` index, written with `op_type=create` so only one request can
hold it at a time. It is released when the creation chain finishes, and a lock older than
`plugins.content_manager.resource_lock.stale_threshold_millis` (default 30 s) is stolen by the
next caller so a crashed node cannot block creations permanently. That threshold must be set
identically on every node — see [Configuration](configuration.md).

The lock index is plugin-internal bookkeeping and is never addressed by API consumers:

- It is created once per node at plugin startup, not on the request path.
- Every operation on it (existence check, create, index, get, delete) runs with the caller's security
  context stashed, so it is evaluated as the plugin rather than as the REST user. **No role needs
  index-level privileges on `.wazuh-content-manager-resource-locks`** — see
  [Access control — Plugin-internal indices](../../security/access-control.md#plugin-internal-indices).
- The stash covers the lock index only. The resource creation that follows runs with the caller's
  context restored, so the user's own index-level privileges on the content indices still apply.

### Engine client

Communicates with the Wazuh Engine via Unix domain socket at `/usr/share/wazuh-indexer/engine/sockets/engine-api-http.sock`. Used for logtest execution, content validation, and configuration reload.

## Data flows

### CTI sync (snapshot)

```
Job scheduler triggers
  → Consumer service checks .wazuh-cti-consumers (offset = 0)
  → Resolve the catalog URL: setting → plan → previous sync → packaged manifest
  → Try the remote snapshot first
  → If remote init fails: fallback to the stable snapshot, then to the local packaged snapshot
  → Extracts and bulk-indexes into wazuh-threatintel-rules, wazuh-threatintel-decoders, etc.
  → Updates .wazuh-cti-consumers with new offset
  → Ruleset Management service creates detectors using dynamic CTI configuration (standard detectors are not limited by the maximum rules per detector)
```

### Offline update

```
POST /update?offline=true
  → Rejected with 400 if this node has no ruleset.zip, iocs.zip or vulnerabilities.zip in its snapshots directory
  → The pass does not contact Wazuh CTI: no plan lookup, no remote consumer, no incremental changes
  → For each consumer with a snapshot file and content already loaded:
      → Reject the file, keeping the content, unless every line is a content document of this consumer with an offset
      → Load the file into staging indices, copy user content over, switch the aliases (blue/green swap)
      → Record the highest offset of the file as local_offset and remote_offset
      → Promote the file to <name>.stable.zip on every node
  → A consumer with a file but no content yet loads it as a first-time snapshot
  → Consumers without a file are left as they are
```

See [Offline content updates](offline-update.md) for the procedure.

### CTI sync (incremental)

```
Job scheduler triggers
  → Consumer service checks .wazuh-cti-consumers (local_offset < remote_offset)
  → Update service fetches change batches from CTI API
  → Applies create/update/delete operations to content indices
  → Updates .wazuh-cti-consumers offset
  → Ruleset Management service syncs changes
```

### Update check heartbeat

```
Registration (on node start or dynamic enable)
  → Heartbeat job document indexed in .wazuh-content-manager-jobs
  → Immediate first ping fired once the document is written

Job scheduler triggers (every 24h thereafter)
  → Checks plugins.content_manager.telemetry.enabled
  → Reads cluster UUID and current Wazuh version
  → Sends GET /ping to CTI Update check API
  → Wazuh Dashboard can surface update availability to users
```

### User-generated content (CUD)

```
REST request (POST/PUT/DELETE)
  → (create only) Acquires the per-(resource type, space) resource creation lock
  → (create only) Checks the configured resource limit for the space
  → Space service routes to draft space
  → Writes to wazuh-threatintel-rules / wazuh-threatintel-decoders / wazuh-threatintel-integrations / wazuh-threatintel-kvdbs
  → (create only) Releases the lock
  → Returns created/updated/deleted resource
```

### Standard policy Engine loading

The local Wazuh Engine must always reflect the latest version of the standard space policy. Whenever the standard space policy hash changes, the full policy — including all referenced integrations, decoders, KVDBs, filters, and rules — is built and sent to the Engine for loading.

The policy hash is an aggregate SHA-256 computed from the individual hashes of the policy and every resource it references. Any change to the policy will trigger a reload. These changes include:

- New or updated integrations, decoders, rules, KVDBs, or filters (via CTI sync)
- Changes to policy settings (`enabled`, `index_unclassified_events`, `index_discarded_events`)
- Changes to the enrichment types list
- Reordering of the filters list

The engine load is best-effort: if the Engine is unreachable or refuses the policy, the error is logged but the operation (sync or REST update) still succeeds. The node retries the load on its own, after 5 seconds and then with a delay that doubles up to 5 minutes, until the Engine accepts it. Until then, the ruleset consumer document in `.wazuh-cti-consumers` lists `engine_load` in `pending_sync_phases`, with the reason in `engine_load_error` (see [Index structure](#index-structure)).

Each node loads a space into its Engine one load at a time. A change to the standard space, whether by CTI sync or a REST update, is broadcast to every node, and each node reloads the spaces whose hash changed. A change that arrives while a reload is running makes that reload check the spaces once more when it ends, so it is never left out. All the policies a node sends to its Engine, including the validations of a promotion, are sent one after the other, because the Engine fails two loads of the same space that overlap.

### Promotion

```
GET /promote?space=draft
  → Space service computes diff (draft vs test, or test vs custom)
  → Returns changes preview (adds, updates, deletes per content type)

POST /promote
  → Check every change against the spaces, before anything is written:
      → 400 naming every id missing from the space it must be in
      → 409 for an add of an id the target space already holds
  → Capture pre-promotion snapshots of target-space resources
  → Engine validates configuration (both draft → test and test → custom, when
    the changeset includes decoders, kvdbs, or filters, and also when it does
    not but the target space already holds engine resources)
  → Consolidate changes to Content Manager indices (tracked for rollback)
      → Apply adds/updates: policy, integrations, kvdbs, decoders, filters, rules
      → Apply deletes: integrations, kvdbs, decoders, filters, rules
  → Sync integrations and rules to Ruleset Management:
      → Adds use POST (new document)
      → Updates use PUT (existing document)
  → Delete removed integrations/rules from Ruleset Management
```

A space can be promoted regardless of its policy's `enabled` value. Promoting a space whose policy has `enabled: false` is expected behavior, not an error condition.

### Rollback on failure

If any Content Manager index mutation fails during the consolidation phase, the promotion endpoint automatically performs a last-in-first-out (LIFO) rollback to restore the system to its pre-promotion state.

#### Pre-promotion snapshots

Before any writes, the system captures:
- **Old versions**: for each resource being added or updated, the current target-space version is fetched and stored. If the resource does not exist in the target space, no version is stored.
- **Delete snapshots**: for each resource being deleted, the full document is fetched from the source space and stored.

#### Content Manager index rollback

Each successful index mutation is recorded as a rollback step. On failure, steps are replayed in strict reverse (LIFO) order:

| Forward operation | Old version | Rollback action                   |
| ----------------- | ----------- | --------------------------------- |
| Add (apply)       | none        | Delete the newly created document |
| Update (apply)    | exists      | Restore the previous version      |
| Delete            | snapshot    | Re-index the snapshotted document |

Individual rollback step failures are logged and skipped so remaining steps can proceed.

#### Ruleset Management reconciliation

After the Content Manager rollback completes, a best-effort Ruleset Management reconciliation runs in dependency order:

1. **Revert applied rules** — adds are deleted from Ruleset Management; updates are restored to the old version.
2. **Revert applied integrations** — same as above.
3. **Restore deleted integrations** — re-created from pre-deletion snapshots via POST.
4. **Restore deleted rules** — same as above.

Ruleset Management reconciliation failures are logged as warnings but do not cause the overall rollback to fail, since the sync is considered best-effort.

```
Consolidation fails at step N
  → LIFO rollback: undo step N-1, N-2, ..., 1
      → Add + no old version → delete from target index
      → Add/update + old version → restore old version to target index
      → Delete → re-index snapshot to target index
  → Ruleset Management reconciliation (best-effort):
      → Delete rules that were added
      → Restore rules that were updated
      → Restore integrations that were added/updated
      → Re-create integrations/rules that were deleted
  → Return 500 with error message
```

## Plan change handling (blue/green swap)

When a subscription plan changes (e.g., from the public plan to a paid one, or vice versa), all downloaded content must be replaced with the content matching the new plan. The Content Manager uses a **blue/green index swap** to perform this replacement without any user-visible downtime.

### How it works

1. **Detection.** Each sync cycle looks the subscription plan up once and, for each consumer, compares the plan-provided catalog URL against the one stored locally. Every consumer whose URL differs changes data source. Besides the scheduled and on-demand cycles, registering a CTI access token (`POST /subscription`) starts one right away.
2. **Shadow download.** The new content of every changing consumer is downloaded into hidden staging indices, one consumer after another. These shadow indices are invisible to users, dashboards, and REST queries during the rebuild.
3. **User content preservation.** Any user-created content (draft rules, test decoders, custom integrations, etc.) is copied from the live indices into the shadow indices.
4. **Atomic switch.** Once the shadow indices of every changing consumer are ready and refreshed, so that all their content is searchable, the aliases of all of them are swapped in a single atomic operation. Users see either the entire old content or the entire new content — never a mix of two plans or an empty state.
5. **Cleanup.** The old indices are deleted, freeing the temporary disk space.

The change is all or nothing: if one changing consumer cannot be prepared, for example because its new data source offers no snapshot, or if whether a consumer changes cannot be determined, for example because its record cannot be read, no consumer switches and the change is retried.

### Consumer status during a swap

From the moment the shadow download starts, every changing consumer reports `running` in `.wazuh-cti-consumers`, already under its new data source (`name`, `context`, `resource` and `is_public`). All of them change in the same write, so they are never shown on different plans. Their offsets show how much of the new content is live: `local_offset` is `0` until the switch and the snapshot offset after it, and `remote_offset` is the latest offset of the new data source. After the switch, each consumer applies the changes published after its snapshot, runs its post-sync work and reports `ready` with `local_offset` equal to `remote_offset`.

| Moment            | Each changing consumer                 |
| ----------------- | -------------------------------------- |
| Before the change | previous data source · `ready` · `L/L` |
| Shadow download   | new data source · `running` · `0/H`    |
| After the switch  | new data source · `running` · `S/H`    |
| Done              | new data source · `ready` · `H/H`      |

`L` is the previous local offset, `H` the latest offset of the new data source and `S` its snapshot offset. Components that wait for `ready` before reading the content, such as the Engine and the vulnerability detector, keep the content they already loaded while a consumer is `running`; the live content does not change until the switch.

### Failure behavior

If the new content cannot be downloaded or processed (network error, source unavailable, etc.), the swap is abandoned cleanly: the staging indices are discarded, every consumer record returns to its previous data source, users continue to see the old content, and the sync is retried once right away and then on each scheduled sync. A failed swap is invisible to the end user.

If the node stops in the middle of a swap, the next sync recognizes the interrupted swap — a consumer that is `running` with `local_offset` `0` while its staging indices exist — and redoes it.

### Disk usage

The staging indices of every changing consumer exist next to the live ones until the switch, so a full plan change temporarily needs room for a second copy of all the downloaded content, vulnerabilities and IoCs included. The space is freed as soon as the swap completes.

## Index structure

Each content index (e.g., `wazuh-threatintel-rules`) is backed by an **alias**. The public alias name is the stable identifier used by all queries, dashboards, and REST APIs. The actual data lives in a physical index suffixed with `-a` or `-b`:

| Public alias (stable name) | Physical index (actual storage)                            |
| -------------------------- | ---------------------------------------------------------- |
| `wazuh-threatintel-rules`  | `wazuh-threatintel-rules-a` or `wazuh-threatintel-rules-b` |

Only one physical index is live at a time. The other is reserved as the staging slot for the next plan-change swap. Administrators and users should always address indices by their alias name — the physical suffix is an internal implementation detail.

Each content index stores documents from all spaces. The resource itself is held under `document`; `space.name` records the space the document belongs to and `hash.sha256` the SHA-256 of `document`. Content synchronized from Wazuh CTI also carries the catalog `offset` it was last changed at. The document `_id` is a UUID assigned at creation time.

Example document structure in `wazuh-threatintel-rules` (the rule body under `document` is abbreviated):

```json
{
  "_index": "wazuh-threatintel-rules-a",
  "_id": "a1b2c3d4-e5f6-4890-abcd-ef1234567890",
  "_source": {
    "document": {
      "id": "a1b2c3d4-e5f6-4890-abcd-ef1234567890",
      "metadata": {
        "title": "SSH brute force attempt",
        "author": "Security Team"
      },
      "logsource": {
        "product": "ssh-brute-force"
      },
      "level": "medium",
      "status": "experimental",
      "enabled": true
    },
    "hash": {
      "sha256": "fca6ddd52f26c96955c1f7d28ebe0d0b220f74153e9ed07f19439f52590018c7"
    },
    "space": {
      "name": "draft"
    }
  }
}
```

The `.wazuh-cti-consumers` index stores one document per consumer type, and one document, `cti:catalog:global`, for the catalog as a whole:

```json
{
  "_index": ".wazuh-cti-consumers",
  "_id": "cti:catalog:consumer:ruleset",
  "_score": 1,
  "_source": {
    "name": "public-ruleset-5",
    "context": "t1-ruleset-5",
    "type": "cti:catalog:consumer:ruleset",
    "resource": "https://api.cloud.wazuh.com/api/v1/catalog/contexts/t1-ruleset-5/consumers/public-ruleset-5",
    "is_public": true,
    "status": "ready",
    "local_offset": 2238,
    "remote_offset": 2238,
    "pending_sync_phases": [],
    "updated_at": "2026-11-30T14:36:24.380Z"
  }
}
```

```json
{
  "_index": ".wazuh-cti-consumers",
  "_id": "cti:catalog:global",
  "_source": {
    "last_checked_at": "2026-11-30T14:40:30.748Z"
  }
}
```

The hidden `.wazuh-content-manager-resource-locks` index holds the short-lived mutex documents
described in [Resource creation lock](#resource-creation-lock). It is created at node startup, is not
alias-backed, and is not part of the blue/green swap. Each document is keyed by a UUID derived from
the resource type and space, and only records when the lock was taken:

```json
{
  "_index": ".wazuh-content-manager-resource-locks",
  "_id": "0f3c9a1e-6f0e-3a4c-9a5a-1b8d4f7c2e11",
  "_source": {
    "acquired_at": 1773078119040
  }
}
```

Documents are deleted as soon as the creation that took the lock finishes, so the index is normally
empty. Being hidden and unaliased, it shows up in neither `_cat/aliases` nor a plain `_cat/indices`;
list it with `GET _cat/indices/.wazuh-content-manager-resource-locks?expand_wildcards=all&v`.

The `status` field reflects the consumer's synchronization lifecycle:

| Value     | Meaning                                                                |
| --------- | ---------------------------------------------------------------------- |
| `ready`   | Sync is complete; content indices are up-to-date and safe to read.     |
| `running` | Sync is in progress; content may be partially written or inconsistent. |
| `failed`  | The previous sync cycle was interrupted by an unexpected exception.    |

The status is set to `running` at the start of a sync cycle, before any content is applied, and transitions to `ready` after all post-sync work finishes — including hash recalculation, Ruleset Management synchronization, and Engine IoC notification — or to `failed` if an unexpected exception interrupts the cycle. The job scheduler logs the failure and retries on the next scheduled run regardless of the consumer's status.

The offsets tell how far the content is synced. `local_offset` is the offset of the content that is live. While a sync cycle is `running`, `remote_offset` is the offset the cycle syncs to, recorded by the same write that marks the consumer `running`, so `local_offset` lower than `remote_offset` shows the changes still to be applied. A `running` consumer with equal offsets has no changes left to apply: it is checking for new ones or finishing its post-sync work, such as the Ruleset Management synchronization of the ruleset. The cycle ends `ready` with both equal. During a plan change, the offsets belong to the new data source, see [Consumer status during a swap](#consumer-status-during-a-swap).

For the ruleset consumer, `pending_sync_phases` lists which of `integrations`, `rules`, and `detectors` still have to be synced to Ruleset Management. A sync records all of them before it changes the content, by a snapshot, incremental changes or a swap, and removes the ones that succeeded when it ends. A phase that fails stays listed, and a sync cut by a restart or an exception keeps all of them; they are retried on the next scheduled sync, even without new CTI content. A sync that resumes them after a cut also re-applies the user's overrides and reloads the `standard` space into the engines, which the cut sync may not have reached. A sync with nothing pending also checks that each integration with enabled rules has its detector, and syncs all three phases again when any is missing.

For the IoC consumer, `pending_sync_phases` holds `ioc_load`, the storing of the IoC type hashes and the export of the IoCs to the engine. It is recorded before the content changes and removed once both finish, so a sync cut before them, by a restart or a failure, has the next sync run them even without new CTI content. The engine's answer does not keep it listed: the node running the sync may have no engine.

For the IoC and vulnerabilities consumers, a CTI change that updates a document their content does not have is skipped rather than failing the sync: their documents do not reference each other, so one missing document does not make the rest unusable. The sync logs a warning with the change's offset and resource, applies the remaining changes and ends `ready`, and the IoCs are loaded into the engine as usual. `skipped_changes` records what was skipped:

```json
"skipped_changes": {
  "count": 1,
  "offsets": [1616756]
}
```

- `count`: how many changes were skipped since the content was last loaded from a snapshot.
- `offsets`: the offsets of the newest 100 of them, in ascending order.

The field is absent until a change is skipped, and a snapshot load, which replaces the content, removes it. The ruleset consumer never skips a change: its resources reference each other, and a partial update could leave a ruleset the engine rejects. A change that does not fit an existing document is not skipped either, on any consumer; see [Troubleshooting](troubleshooting.md#a-consumer-lists-skipped_changes).

For the ruleset consumer, `pending_sync_phases` also lists `engine_load` while some node failed to load the `standard` space into its engine and has not loaded it since. It is not a sync phase: each node records the answer of its own engine, and the sync keeps the entry as it is. `engine_load_error` then tells why:

```json
"pending_sync_phases": ["engine_load"],
"engine_load_error": {
  "failed_at": "2026-11-24T07:57:05.132Z",
  "reason": "refused",
  "message": "Failed to create the testing environment: Error building decoder decoder/syslog/0 from integration 'wazuh-core': In stage 'normalize' builder for block 'map' failed with error: Operation builder 'kvdb_get' not found",
  "node": "node-1",
  "nodes": {
    "Gf3oK2V-TICClAf1Mqpfgg": {
      "failed_at": "2026-11-24T07:57:05.132Z",
      "reason": "refused",
      "message": "Failed to create the testing environment: Error building decoder decoder/syslog/0 from integration 'wazuh-core': In stage 'normalize' builder for block 'map' failed with error: Operation builder 'kvdb_get' not found",
      "node": "node-1"
    }
  }
}
```

- `reason`: `refused` when the engine read the policy and rejected it (a 4xx answer), `unreachable` when it could not be reached or failed (a 5xx answer, or a missing or unusable socket).
- `message`: the engine's error, cut to 1024 characters.
- `node`: the name of the node that failed. With several failing nodes, the top-level fields show the most recent failure.
- `failed_at`: when that node started failing this way. Retries that fail the same way leave it as it is.
- `nodes`: the failure of each failing node, by node ID. It is stored but not indexed.

A node's failure is removed when its engine accepts the space, including a space whose content went back to the version the engine already holds, which the node sends again. It is also removed when the node leaves the cluster: the elected cluster manager drops the failures of departed nodes, and a node that rejoins and fails again is listed again. The document is written only when a node starts failing, fails in another way or loads the space again. The load itself is retried by the node, as described in [Standard policy Engine loading](#standard-policy-engine-loading), not by the next sync.

Two timestamps, in UTC with millisecond precision, tell when the content last changed and when Wazuh CTI was last asked for changes:

- `updated_at`, on each consumer document, is the time a sync cycle that changed the consumer's content ended `ready`: a snapshot load, incremental changes, a plan change or an offline update, scheduled or requested through the API. A cycle that finds nothing new, or that ends `failed`, keeps the time of the previous change. The field is absent until the first such cycle.
- `last_checked_at`, on the `cti:catalog:global` document, is the last time the CTI catalog answered a request for a consumer's state, whether or not there was anything new. It does not change while Wazuh CTI cannot be reached, nor on an offline update, which does not contact it. The document is absent until the first answer.
