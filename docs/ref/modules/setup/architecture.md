# Architecture

## Design

The plugin hooks into the node's startup lifecycle and creates every required index template, index, and data stream before the node is considered ready to serve Wazuh data. By design, the plugin overwrites any existing index template under the same name, so template changes shipped in a new version take effect automatically on restart.

Before it creates them, the plugin reads its configuration file, `setup.yml`, which can override some index settings of the templates and replace the ISM policies. The file is read at every initialization, so the templates always hold the bundled definitions plus the overrides the file has at that moment. See [Customization](customization.md).

### Retry mechanism

The plugin features a retry mechanism to handle transient faults. In case of a temporal failure (timeouts or similar) during the initialization of the indices, the task is retried after a given amount of time (back-off). If the fault persists after the last retry, the initialization stops, and the log names the index, template or policy that failed. The node keeps running. What follows depends on the fault:

- **A temporary condition of the cluster:** an index with no active shard, a request that timed out, a node that cannot be reached, or a cluster without an elected cluster manager. The whole initialization runs again after the back-off time, with no limit, while the node is the elected cluster manager. The [setup status](#readiness-marker) is not set to `failed`, and no restart is needed.
- **Any other error**, such as an invalid configuration file or a value the cluster refuses: the setup status is set to `failed`, and nothing is retried until a node is elected cluster manager again.

The usual temporary condition is a rolling restart. An index has no active shard while the only node with a valid copy of it is down, and it recovers when that node is back. The shard of `.wazuh-setup-status`, the index of the plugin itself, has no retry: the initialization starts by waiting for it, for as long as the node is the elected cluster manager, and continues as soon as it is active. It logs this warning every `plugins.setup.timeout` meanwhile:

```
[WARN ][c.w.s.i.SetupStatusIndex] [node-1] The setup initialization is waiting for the shard of [.wazuh-setup-status] to be active. It continues when a node with a valid copy of it is in the cluster.
```

An initialization interrupted later logs the cause and when it runs again:

```
[WARN ][c.w.s.SetupPlugin] [node-1] Setup initialization interrupted by a temporary condition of the cluster: <cause>
[INFO ][c.w.s.SetupPlugin] [node-1] The setup initialization will run again in 15s.
```

The back-off time is configurable. Head to [Configuration](./configuration.md) for more information.

### Readiness marker

The plugin persists its initialization state in the hidden `.wazuh-setup-status` index, in the document with id `setup-status`. Other plugins (currently Content Manager) read this marker to defer their own startup work until Setup has finished creating its indices and every index is at the shipped schema version, avoiding races where a dependent index template doesn't exist yet or an index is still being upgraded.

The marker transitions once per initialization. The node elected cluster manager runs it when it starts, and a node elected later runs it again only when the previous one did not complete it, that is, when the marker does not say `ready`:

| Value     | Meaning                                                                                                                                                                          |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `running` | Index initialization is in progress (set at the start of index initialization, overwriting any marker left over from a previous boot), a temporary condition of the cluster interrupted it and it is waiting to run again (see [Retry mechanism](#retry-mechanism)), or at least one index the Content Manager uses still needs a schema upgrade (see [Schema versions](#schema-versions)). The stateful indices do not hold the marker: the Content Manager does not read them. |
| `ready`   | All index templates, indices and data streams have been created successfully, and every index the marker gates is at the shipped schema version.                                 |
| `failed`  | Index initialization could not complete because of an error that does not clear on its own: the configuration file is invalid, or an unhandled exception was thrown while initializing one of the indices or while detecting the schema version of one of them. The log names the key, the file or the index. |

An initialization that cannot write the marker for a temporary reason runs again, so the marker of an earlier initialization does not stay in place of its result. Until the shard of `.wazuh-setup-status` is active the marker cannot be read either, and the Content Manager takes that as `running`. A failure to write it never interrupts node startup.

### Alias-backed indices

The stateful indices and the threat intel content indices are not addressed by their own name. For each of them the plugin creates a concrete index named `<name>-a` and a write alias named `<name>` pointing at it. The Wazuh server, the dashboard and the API read and write through `<name>` and never address the concrete index. The alias makes a rebuild a plain operation: the data is rebuilt into the spare `<name>-b` slot while `<name>-a` keeps serving, and the alias is switched in one atomic step. The slots alternate on each rebuild, so the plugin leaves an existing alias alone whichever slot it points at. The plugin addresses the alias too: the schema version is read from, and an upgrade in place applied to, whichever slot is live (see [Schema versions](#schema-versions)).

A concrete index at the alias name cannot coexist with the alias. For the content indices it can only come from a write that reached the name before the alias existed, which OpenSearch auto-created with dynamic mappings; it is deleted and its content downloaded again. For the stateful indices it is not expected at all: the plugin creates the alias before any writer can reach the name, and the user the Wazuh server writes with cannot create indices. An empty one is deleted so the alias can take the name. One that holds documents is kept, since it is the state of every agent and nothing re-sends it, and the initialization fails naming it; the marker is set to `failed` until the index is deleted or reindexed by hand.

### Schema versions

Every index template carries two release numbers in its `mappings._meta`: `schema_version`, the release that last changed the template, and `compat_version`, the oldest `schema_version` whose indices can still be upgraded in place. A release number is the release version with one digit for the major and two for each of the minor and the patch, so 5.0.0 is `50000` and 5.2.1 is `50201`. An index inherits the `_meta` of the template it is created from, so its own `schema_version` says which template it was built with.

A stored template only applies to indices created afterwards. After a package upgrade the existing indices keep the mappings and settings of the previous version, so at every initialization, after the templates are written and the indices created, the plugin compares the `schema_version` of every index it manages against the shipped template and classifies it:

| Status             | Condition                                                   | Meaning                                                               |
| ------------------ | ----------------------------------------------------------- | --------------------------------------------------------------------- |
| `up_to_date`       | installed version equals the shipped `schema_version`       | Nothing to do. An index newer than the shipped template (a downgrade, which is not supported) is reported the same way and left alone. |
| `upgrade_in_place` | installed version is at least the shipped `compat_version`  | The shipped mappings and dynamic settings can be applied to the index. |
| `rebuild_required` | installed version is below the shipped `compat_version`, or the index carries no version (`0`) | The index must be rebuilt from the shipped template.                  |

The installed version is read from the live index: the index itself, the write index of a data stream, or the write index behind the alias of a stateful or content index. Detection reads version metadata only; it never compares the live mappings or settings against the shipped files.

The result is stored in `.wazuh-setup-status`, one document per managed index, with the index name as document id:

```json
{
  "index": "wazuh-states-sca",
  "installed": 50000,
  "shipped": 50300,
  "compat": 50200,
  "status": "upgrade_in_place",
  "step": "mappings_updated",
  "updated_at": "2026-11-17T10:00:00Z"
}
```

`step` is the last step an upgrade in progress completed; it is absent when no upgrade is in progress. Detection keeps the step of an index that is still pending, so an upgrade interrupted by a restart resumes where it stopped, and drops it once the index is up to date — except a rebuild step: an index reaches the shipped version the moment its alias is flipped, while the previous index may still be owed its deletion, so the step survives until that cleanup completes (see [Schema upgrades](#schema-upgrades)). Each index that is not up to date is also reported in the log, with its installed and shipped versions and its status.

The marker is set to `ready` only when every record of an index that gates it is `up_to_date`; while one of those is pending it stays `running`. The stateful indices do not gate it: the Content Manager, which waits for the marker, does not read them, so a pending or failed rebuild of a state index is reported in its record and in the log, retried on the next boot, and does not hold the marker. The ISM configuration index (`.opendistro-ism-config`) has no record: the ISM plugin versions that mapping itself. The `.wazuh-setup-status` index is the one exception to "a stored template only applies to indices created afterwards": it holds the records of the running version, so the plugin pushes the shipped mappings to it on every boot before writing them.

### Schema upgrades

Right after the detection, in the same initialization, the plugin upgrades the pending indices as far as it can without copying data. The marker is written only afterwards, so the plugins that wait for it see the upgraded indices.

An index in `upgrade_in_place` receives three requests, in this order, addressed to its public name: the index itself, the concrete index behind the alias of a stateful or content index (whichever slot is live), or every backing index of a data stream.

1. The dynamic settings of the stored template: the shipped ones with the overrides of `setup.yml` on top, as a new index would get them (see [Customization](./customization.md)). A setting the node knows as static (`index.number_of_shards`, `index.codec`, ...) cannot be changed on an existing index and is left out; a change to one of them is breaking by definition. Every other setting of the template is applied, which also resets a dynamic setting changed by hand through the API to the stored value; an override meant to last belongs in `setup.yml`. The settings go first because the mappings may depend on them: a release that adds fields also raises the field limit, and the mapping update would be rejected against the old one.
2. The shipped mappings, without their `_meta`. OpenSearch merges them into the live mapping, which only accepts additive changes. A field whose type differs is a conflict the versioning missed: the request is rejected and the index is recorded as `rebuild_required`. The settings already applied are compatible by definition, so nothing harmful is left behind. The index is then rebuilt in the same initialization, as below, and the record keeps saying `rebuild_required` on later boots as long as the index and the shipped template are at the same versions, instead of being classified in place again from the versions and hitting the same rejection every boot. A new template is classified afresh.
3. The shipped `schema_version` and `compat_version`, written into the `_meta` of the live mapping. This is what the detection reads, so it goes last: an upgrade interrupted before it is still detected as pending on the next boot.

The first two steps are recorded in the index's record as `settings_updated` and `mappings_updated`, and an interrupted upgrade resumes after the last one recorded. The record ends `up_to_date` with the shipped version as the installed one.

A data stream in `rebuild_required` is rolled over once instead. The new write index is created from the stored template, so it carries the shipped mappings, settings and versions, and ISM attaches the stream's policy to it as it does to every backing index a rollover creates. The previous backing indices keep their definition until the policy deletes them: a data stream is never reindexed. ISM finds the previous write index already rolled over and moves it towards deletion on the policy's usual schedule, as after a rollover it performed itself (see [Retention](./retention.md)).

A stateful index in `rebuild_required` is rebuilt blue/green behind its write alias (see [Alias-backed indices](#alias-backed-indices)), one index at a time, so the cluster never pays the disk and shards of more than one extra copy:

1. The spare slot (`<name>-b` when the alias points at `<name>-a`, and the other way around) is created from the stored template, so it carries the shipped mappings, settings and versions. It is created hidden, so the copy in progress does not show up in wildcard searches (`wazuh-states-*`) next to the live index. A spare left by an interrupted rebuild is reused when it already carries the shipped version, along with everything already copied into it, and replaced when it does not.
2. The documents are copied into the spare with the reindex API, with writes still flowing to the live index. Each document keeps its version, so a later pass over the same pair copies only what changed in between. The reindex stops at the first batch the shipped mappings reject, and the rejection names what they cannot hold, which the next pass answers: a field the mappings no longer declare is stripped from every document copied, since the schema dropped it; a field whose new type some stored values do not fit is made lenient on the spare for the rest of the copy, so those documents are copied with the value kept in their source and not indexed, and the shipped mapping is put back before the flip. The passes are bounded by the number of fields the schema changed, not by the number of documents. A document rejected for a reason neither answers is excluded from the copy and logged with its id; only when every document is rejected that way does the rebuild fail.
3. Writes to the index are blocked, with the add-block API, which returns only once every copy of every shard has finished the writes it had already admitted. The index is refreshed so the writes acknowledged in the last refresh interval are visible, and a second, incremental copy picks up the documents written during the first one: only those, selected by the sequence numbers the index assigned since the first copy started, so the window does not grow with the size of the index. That floor is one past the global checkpoint, below which every write is on every copy of the shard, replicas included, and it is read before the live index is refreshed for the first copy: whichever copy the first copy reads, an update it cannot see yet is above the floor, and the catch-up copies it. The spare is then purged of the documents deleted from the live index during the first copy, which a copy by version cannot notice: the ids of the spare are read page by page, looked up in the live index, and the absent ones deleted. Measured on a 3-node cluster, the window lasted 5.4 s for 500,000 documents and 4.0 s for 1,000,000. This is the only window in which the Wazuh server cannot write to the index: it covers the catch-up copy, the purge and the alias flip, not the whole rebuild, and the block is always removed, also when the rebuild fails. Reads are unaffected throughout.
4. The copy is verified — the spare must hold at least the documents of the live index minus the rejected ones — and the spare's visibility is restored. Then the alias is flipped in one atomic request: at no point does it lack a write index or have two.
5. The previous index is deleted, and the record ends `up_to_date`. When documents were excluded from the copy, the previous index is kept instead, read-only and hidden, named in the log with their ids: it is the only copy of those documents. Hidden, its documents do not show next to the live ones in wildcard searches such as `wazuh-states-*`, and writes by wildcard, such as the deletion of an agent's documents across `wazuh-states-*`, do not hit its write block. It stays until the next rebuild of the index replaces it, which names it in the log when it deletes it.

The steps are recorded in the index's record as `spare_created`, `spare_copied` and `alias_flipped`, so an interrupted rebuild resumes on the next boot: before the flip by copying again into the kept spare, after it by deleting the previous index, which is all that is left. A copy that excluded documents records `previous_kept` instead of `alias_flipped`, before the flip, so the node that completes the rebuild hides the previous index instead of deleting it. A rebuild that fails before the flip deletes the spare and leaves the live index exactly as it was, writes unblocked and the status still `rebuild_required`; the next boot retries it from the start.

While a rebuild runs the cluster holds two copies of the index (each with its replicas), until the previous index is deleted, so it temporarily needs that much free disk.

The initialization runs on the elected cluster manager. If another node is elected while a rebuild runs, the new one runs the initialization from the records and resumes the rebuild, also when it already ran its own initialization since it started, since the marker still says `running`. The node that lost the election stops at its next step, without blocking, unhiding, purging, flipping or deleting anything, and without touching the records or the marker, which the new cluster manager owns from then on: the marker is written at the end of an initialization only while its node is still the elected cluster manager. Independently of that, the index the alias points at is never deleted, whatever a rebuild believes about the slots: the alias is resolved again right before every deletion. A spare that cannot be deleted safely after a failure is kept, and the next rebuild reuses or replaces it.

The content indices are not rebuilt by the Setup plugin: their data belongs to the Content Manager, which rebuilds them from CTI into the spare slot and swaps the alias itself. Any other index in `rebuild_required` (an internal index without an alias) stays pending and is reported in the log; the marker stays `running` for those, since the Content Manager uses them, and not for a stateful index.

A step that fails for another reason, such as a timeout, is logged with the index name. Its record keeps the last step completed, the upgrade of the other indices goes on, and the failed one is retried on the next boot.

### Replica configuration

During the node initialization, the plugin checks for the presence of the `cluster.default_number_of_replicas` setting in the node configuration. If this setting is defined, the plugin automatically updates the cluster's persistent settings with this value. This ensures that the default number of replicas is consistently applied across the cluster as defined in the configuration file.

The packaged configuration sets `cluster.default_number_of_replicas` to `0`, so that a single node stays green. The Wazuh indices set `index.auto_expand_replicas: 0-1` instead: no replica on a single node, and one replica as soon as a second node joins, so the cluster can lose a node without losing a primary. To use another range or a fixed number of replicas, override it in `setup.yml`, as described in [Customization](customization.md#index-template-settings).

Two plugins create internal indices with a fixed replica count and no auto-expand option: Index State Management, for its history indices (`.opendistro-ism-managed-index-history-*`), and the security plugin, for the backing indices of the `security-auditlogs` data stream (`.ds-security-auditlogs-*`). The setup plugin creates these indices with `index.auto_expand_replicas: 0-1` too.

### Write durability of the stream indices

By default, an index syncs every write to disk before it acknowledges it. Three stream families set `index.translog.durability: async` instead:

- `wazuh-events-v5-<category>`
- `wazuh-events-raw-v5`
- `wazuh-findings-v5-<category>`

These streams acknowledge a write once every copy of the shard has it, and sync it to disk in the background every 5 seconds, the default of `index.translog.sync_interval`. The active responses, metrics and AI assistant sessions streams, and every stateful index, keep the default, `request`. Active responses keep it because a lost request would never be executed.

The sync on every request limits how fast these streams accept data. With the large batches the Wazuh Manager sends, the indexer accepts about as many events per second either way, but with `async` it keeps up with a sustained load that otherwise makes it fall behind. Small batches gain the most, and the findings are written in small batches.

#### What a stop can lose

- **A normal stop or restart loses nothing.** When the service is stopped or restarted, including during an upgrade, the indexer writes every index to disk before it exits.
- **An abrupt stop can lose up to the last 5 seconds of acknowledged writes** to these streams on that node. An abrupt stop is a killed process, a power cut, or a host that crashes or freezes.
- **A replica on another node covers the loss of one node.** The copy on the node that keeps running still has the writes, so they are lost only if every copy stops abruptly within the same 5 seconds. A single-node deployment has no second copy, so it is the most exposed.
- **A stop that is cut short is an abrupt stop.** The packages let the service take as long as it needs to stop. Container platforms kill the process when their stop timeout expires, 10 seconds by default in Docker and 30 seconds in Kubernetes. On a node with many indices, raise it (`stop_grace_period` in Docker Compose, `terminationGracePeriodSeconds` in Kubernetes).

A lost write is not sent again, because its sender received the acknowledgement. Besides the missing events and findings, an abrupt stop has one more effect: **detection skips new events.** After the node starts again, the detection rules skip as many new events of each affected stream as the stream lost. Findings created from the lost events can remain, pointing to events that no longer exist.

#### Changing the durability

To make a stream sync every write before acknowledging it again, override the setting in the plugin's configuration file, `setup.yml`:

```yaml
# The three stream families that default to async
templates.streams.events.settings.index.translog.durability: request
templates.streams.raw.settings.index.translog.durability: request
templates.streams.findings.settings.index.translog.durability: request
```

`templates.streams.*.settings.index.translog.durability: request` does the same for every stream at once. The same key with `async` turns it on for a stream that defaults to `request`. See [Customization](customization.md) for the file and for when a change takes effect.

The file changes the index templates, so the backing indices created from then on. `index.translog.durability` is a dynamic index setting, so the backing indices that exist are changed with the settings API:

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT "https://127.0.0.1:9200/wazuh-events-v5-*,wazuh-events-raw-v5,wazuh-findings-v5-*/_settings" \
  -H 'Content-Type: application/json' \
  -d '{"index.translog.durability": "request"}'
```

Do both. The request alone does not last: a backing index created by a later rollover takes the value of its index template again. Editing the index template does not keep it either, because the plugin writes its templates again at every restart.

To check the value of each backing index:

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET "https://127.0.0.1:9200/wazuh-events-v5-*,wazuh-events-raw-v5,wazuh-findings-v5-*/_settings/index.translog.durability?flat_settings=true&pretty"
```

## Wazuh Common Schema

Refer to the [docs](https://github.com/wazuh/wazuh-indexer-plugins/tree/main/wcs) for complete definitions of the indices. The indices inherit the settings and mappings defined in the index templates.

### Event stream templates

All event categories share a single base template. One index template per category is generated dynamically at deployment time from this shared base. Specialized streams (raw, active-responses) use their own dedicated template files.

The WCS field definitions are organized under `wcs/stateless/events/`:

```
wcs/stateless/events/
├── findings/   # Fields for findings events
├── main/       # Shared fields for all event categories
└── raw/        # Fields for raw (unprocessed) events
```

For the underlying class structure and implementation details, see the [development guide](../../../dev/plugins/setup.md).
