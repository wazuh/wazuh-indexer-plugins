# Wazuh Indexer Setup plugin — development guide

This document describes how to extend the Wazuh Indexer setup plugin to create new index templates and index management policies (ISM) for OpenSearch. See [Architecture](../../ref/modules/setup/architecture.md) for the conceptual overview.

---

## Class diagram

```mermaid
---
title: Wazuh Indexer setup plugin
---
classDiagram
    %% Classes
    class IndexInitializer
    <<interface>> IndexInitializer
    class Index
    <<abstract>> Index
    class IndexStateManagement
    class WazuhIndex
    <<abstract>> WazuhIndex
    class AliasedIndex
    <<abstract>> AliasedIndex
    class StateIndex
    class StreamIndex
    class ContentIndex
    class SetupConfig
    class SchemaDriftDetector
    class SchemaUpgrader

    %% Relations
    Index --> SetupConfig : template overrides
    IndexStateManagement --> SetupConfig : replaced policies
    SchemaDriftDetector ..> Index : reads
    SchemaUpgrader ..> Index : upgrades
    IndexInitializer <|-- Index : implements
    Index <|-- IndexStateManagement
    Index <|-- WazuhIndex
    WazuhIndex <|-- AliasedIndex
    WazuhIndex <|-- StreamIndex
    AliasedIndex <|-- StateIndex
    AliasedIndex <|-- ContentIndex

    %% Schemas
    class IndexInitializer {
        +createIndex(String index) void
        +createTemplate(String template) void
    }
    class Index {
        Client client
        ClusterService clusterService
        IndexUtils utils
        SetupConfig config
        String index
        String template
        +Index(String index, String template)
        +setConfig(SetupConfig config) void
        templateSettings(String template, String templateName, IndexTemplate indexTemplate) Settings
        +setClient(Client client) IndexInitializer
        +setClusterService(ClusterService clusterService) IndexInitializer
        +setIndexUtils(IndexUtils utils) IndexInitializer
        +indexExists(String indexName) bool
        +initialize() void
        +createIndex(String index) void
        +createTemplate(String template) void
        +isVersioned() bool
        +getInstalledSchemaVersion() long
        +applyShippedMappings() void
        +applyShippedSettings() void
        +stampShippedVersion() void
    }
    class SchemaDriftDetector {
        +SchemaDriftDetector(List~Index~ indices, SetupStatusIndex statusIndex)
        +detect() List~IndexRecord~
    }
    class SchemaUpgrader {
        +SchemaUpgrader(List~Index~ indices, SetupStatusIndex statusIndex)
        +upgrade(List~IndexRecord~ records) List~IndexRecord~
    }
    class IndexStateManagement {
        -List~String~ policies
        +initialize() void
        -createPolicies() void
        -indexPolicy(String policy) void
    }
    class WazuhIndex {
    }
    class SetupConfig {
        +load(Path directory, Collection~String~ templates, Collection~String~ policies) SetupConfig$
        +templateOverrides(String template) Settings
        +customPolicy(String policy) Map
        +log(Logger log) void
    }
    class StreamIndex {
        -String alias
        +StreamIndex(String index, String template, String alias)
        +createIndex(String index)
        +rollover() void
    }
    class AliasedIndex {
        +String SUFFIX_A
        +getPhysicalName() String
        +createIndex(String index)
        #customizeTemplate(IndexTemplate template) void
        #onConcreteIndexAtAliasName(String alias)* void
        #aliasExists(String alias) bool
    }
    class StateIndex {
        +StateIndex(String index, String template)
        #onConcreteIndexAtAliasName(String alias) void
    }
    class ContentIndex {
        +ContentIndex(String index, String template)
        #templateName(String templatePath) String
        #onConcreteIndexAtAliasName(String alias) void
    }
```

The `SetupPlugin` class holds the list of indices to create. The logic for the creation of the index templates and the indices is encapsulated in the `Index` abstract class. Each subclass can override this logic if necessary. The `SetupPlugin::onNodeStarted()` method invokes the `Index::initialize()` method, effectively creating every index in the list. The plugin implements the [ClusterPlugin](https://github.com/opensearch-project/OpenSearch/blob/3.6.0/server/src/main/java/org/opensearch/plugins/ClusterPlugin.java) interface to hook into this method.

## Sequence diagram

> **Note** Calls to `Client` are asynchronous.

```mermaid
sequenceDiagram
    actor Node
    participant SetupPlugin
    participant SetupConfig
    participant Index
    participant Client
    Node->>SetupPlugin: plugin.onNodeStarted()
    activate SetupPlugin
    Note over Node,SetupPlugin: Invoked on Node::start()

    Note over SetupPlugin,Index: The setup status index is initialized first
    SetupPlugin->>SetupConfig: load(configDirectory)
    SetupConfig--)SetupPlugin: overrides and replaced policies
    Note over SetupPlugin,SetupConfig: An invalid file stops here: status failed
    Note over SetupPlugin,Client: A temporary failure at any step stops the run, and it starts again after the back-off

    activate Index
    loop i..n indices
        SetupPlugin->>Index: i.setConfig(config)
        SetupPlugin->>Index: i.initialize()


        Index-)Client: createTemplate(i)
        Client--)Index: response

        Index-)Client: indexExists(i)
        Client--)Index: response
        alt index i does not exist
            Index-)Client: createIndex(i)
            Client--)Index: response
        end
    end

    deactivate Index

    participant SchemaDriftDetector
    SetupPlugin->>SchemaDriftDetector: detect()
    activate SchemaDriftDetector
    loop i..n versioned indices
        SchemaDriftDetector->>Index: loadTemplate(), getInstalledSchemaVersion()
        SchemaDriftDetector-)Client: get / index the record of i in .wazuh-setup-status
        Client--)SchemaDriftDetector: response
    end
    SchemaDriftDetector-->>SetupPlugin: records
    deactivate SchemaDriftDetector

    participant SchemaUpgrader
    SetupPlugin->>SchemaUpgrader: upgrade(records)
    activate SchemaUpgrader
    loop i..n pending records
        alt upgrade_in_place
            SchemaUpgrader->>Index: applyShippedMappings(), applyShippedSettings(), stampShippedVersion()
            Note over Index,Client: addressed to the public name: the alias of a state or content index, or the data stream
        else rebuild_required on a data stream
            SchemaUpgrader->>StreamIndex: rollover()
        end
        Index-)Client: put mapping / update settings / rollover
        Client--)Index: response
        SchemaUpgrader-)Client: index the record of i in .wazuh-setup-status
    end
    SchemaUpgrader-->>SetupPlugin: records
    deactivate SchemaUpgrader
    alt every record is up_to_date
        SetupPlugin-)Client: marker = ready
    else
        Note over SetupPlugin: marker stays running
    end
    deactivate SetupPlugin
```

## Interrupted initialization

`InitializationTrigger` decides when the initialization runs, and `SetupPlugin.runInitialization()` tells it whether it is over. When a step throws, `SetupPlugin.concludeFailure()` classifies the exception with `TransientFailures.isTransient()`:

- **Temporary:** the marker is left as it is and `runInitialization()` returns false. The trigger schedules it again after `plugins.setup.backoff`, one retry at a time, for as long as the node is the elected cluster manager. The run does not count as the one of this node, so if it loses the election before the retry, its next election runs the initialization whatever the marker says: the interrupted run may not have been able to replace a `ready` of an earlier one.
- **Permanent:** the marker is set to `failed` and nothing is scheduled. If that write fails for a temporary reason, the initialization runs again as well.

`isTransient()` goes through the cause chain and accepts the statuses `503` and `429`, plus the timeouts, the unreachable nodes and the changes of cluster manager, which OpenSearch reports with a generic `500` and are listed by type. An exception wrapped to name an index must keep its cause, or it is taken as permanent.

`SetupStatusIndex.initialize()` waits for the primary of `.wazuh-setup-status` before it writes `running`. A read of the index would fail at once instead of waiting: that is what left the setup in `failed` after a rolling restart (issue #1958). The wait is not a scheduled retry because the shard comes back holding the marker of an earlier initialization, usually `ready`, and the Content Manager would act on it until the next attempt. It ends when the shard is active, or with a `ClusterManagerChangedException` when the node loses the election, which also counts as an interrupted run. Every write to the index sets its own request timeout to `plugins.setup.timeout`, so a write abandoned by a run does not land during the next one.

An upgrade step that `SchemaUpgrader` catches per index is not covered: its record stays pending and is retried on the next initialization, as described in [Schema upgrade](#schema-upgrade).

## Schema drift detection

Every template carries its `schema_version` and `compat_version` under `mappings._meta` (see the [schema versions](../../../wcs/generator/README.md#schema-versions) of the WCS generator), and every index inherits them when it is created. After the indices are initialized, `SchemaDriftDetector` reads the version the live index of each managed `Index` carries (`Index::getInstalledSchemaVersion()`, which resolves a data stream or a content alias to its write index), classifies it against the shipped template with `SchemaStatus::classify()`, and stores an `IndexRecord` per index in `.wazuh-setup-status` through `SetupStatusIndex`. The readiness marker is written as `ready` only when no record is pending.

- An `Index` whose `isVersioned()` returns false is skipped. `IndexStateManagement` does, because the ISM plugin versions the mapping of `.opendistro-ism-config` itself through its own `_meta.schema_version`.
- The `step` of a pending record survives the detection, so an upgrade interrupted by a restart resumes from the last step it recorded. The upgrade itself follows: see [Schema upgrade](#schema-upgrade).
- `SetupStatusIndex` pushes the shipped mappings to its own index on every boot, before any record is written: its mapping is strict, and the index outlives upgrades, so a record field added by a newer version would otherwise be rejected.

See [Architecture](../../ref/modules/setup/architecture.md#schema-versions) for the record layout and the statuses.

## Schema upgrade

`SchemaUpgrader` takes the records the detection wrote and upgrades every pending index it can without copying data, writing the records as it goes. `SetupPlugin` runs it right after the detection and computes the readiness marker from the records it returns, counting only the indices whose `gatesReadiness()` is true: `StateIndex` answers false, since the Content Manager, which waits for the marker, does not read the state indices, so a state rebuild still pending is logged and retried on the next boot without holding the marker.

An `upgrade_in_place` record drives three `Index` methods, in this order, each addressed to the index's public name so OpenSearch resolves the alias of a state or content index to the concrete index behind it, whichever slot is live, and a data stream to every backing index:

1. `applyShippedSettings()` sends the dynamic settings of the template in an `UpdateSettingsRequest`. The settings are the stored ones, the bundled settings with `SetupConfig.templateOverrides()` on top, as `createTemplate()` stores them. `Index.dynamicSettings()` normalizes their `index.` prefix and drops every key that `IndexScopedSettings.DEFAULT_SCOPED_SETTINGS` knows as static; a key the node does not know, such as the ISM `policy_id`, is kept and validated by OpenSearch. They go first because a mapping update can depend on them (`index.mapping.total_fields.limit`), and they are compatible by definition.
2. `applyShippedMappings()` sends the template's mappings without their `_meta` in a `PutMappingRequest`. OpenSearch merges them, and rejects a field whose type changed with an `IllegalArgumentException` (or a `MapperException`): the upgrader records the index as `rebuild_required` and hands it to the rebuild of its family at once, in the same boot (`rebuildRequired()`: rollover for a stream, blue/green rebuild for a state index, pending for anything else). `SchemaDriftDetector` keeps that `rebuild_required` on later boots as long as the index and the shipped template are at the versions the record names (`IndexRecord.needsRebuildOf()`), since the versions alone would classify the index in place again and the same rejection would follow every boot.
3. `stampShippedVersion()` sends only the template's `_meta`, so the index reads as up to date from then on. The steps 1 and 2 are recorded as `Index.STEP_SETTINGS_UPDATED` and `Index.STEP_MAPPINGS_UPDATED` and skipped on resume.

A `rebuild_required` record on a `StreamIndex` calls `rollover()`: a `RolloverRequest` on the stream and a check that it was performed. ISM attaches the policy to the new write index as it is created, through the policy's template, as after a rollover the policy performs; `registerWithISM()` is only needed for the first backing index, created right after the policy is indexed. The record is then rewritten from the version the new write index carries.

A `rebuild_required` record on an `AliasedIndex` whose `isRebuiltBySetup()` is true (`StateIndex`) drives the blue/green `rebuild()`, built from the primitives of `AliasedIndex`: `prepareSpare()`, `copyDocuments()` (reindex by external version; a `CopyPlan` carries across the passes the paths a Painless script strips, the fields made lenient with `ignore_malformed` on the spare, and the ids excluded, learned from the rejection messages), `setWriteBlock()` (the add-block API, `AddIndexBlockAction`, which waits for the writes in flight on every shard copy; removing the block is a settings update), `refresh()` of the live index so the writes acknowledged in the last refresh interval are visible to the catch-up copy, `copyDocuments()` again from the sequence number `refreshForFirstCopy()` returned right before the first copy (one past the global checkpoint, so a write the first copy cannot see on a replica is above it, read before it refreshes the live index for that copy), so the catch-up reads only what was written since (a copy resumed from a recorded step has no floor and reads everything), `purgeDeletedDocuments()` (a scroll over the ids of the spare, looked up in the live index page by page, the absent ones deleted in one bulk per page), `countDocuments()`, `restoreStrictness()`, `restoreVisibility()`, `flipAlias()` and `deleteIndexIfExists()`. When ids were excluded the previous index is kept instead: the `previous_kept` step is recorded before the flip, and `retirePrevious()`, which both the flip and a cleanup completed by a later boot (`finishRebuild()`) go through, hides it with `hidePrevious()` instead of deleting it, keeping its write block, so it keeps the documents without showing them to wildcard readers or failing wildcard writers. Two guards hold whatever the rebuild believes: `ensureClusterManager()` throws `ClusterManagerChangedException` when the node is no longer the elected cluster manager, which stops the upgrade without marking the setup failed, also from the cleanup of a flipped rebuild (`completeRebuild()` rethrows it), `SchemaDriftDetector` writes no record and `SetupPlugin.writeMarker()` skips the marker on a demoted node (the node elected next runs it from the records: `InitializationTrigger` runs the initialization on the first election of a node, and again on a later one when the marker does not say `ready`), and `deleteIndexIfExists()` resolves the alias again and refuses to delete the index it points at. The delete, settings and alias requests are forwarded to the current cluster manager and execute there, so a demoted node that went on would otherwise act on what the new one is rebuilding. On any other index class the record is left pending with a warning.

Any other exception from a step is caught per index: it is logged, the record keeps the last step written, and the loop goes on with the next index. The next boot's detection classifies the index again from its live version, so a rollover already performed is never repeated. A record that cannot be written is the one failure that propagates, as in `SchemaDriftDetector`: the initialization stops, naming the index and how far its upgrade got, and ends `failed` or runs again as described in [Interrupted initialization](#interrupted-initialization).

### Testing

`SchemaRebuildTests` covers the rebuild: its sequence and order, the stripped field, the lenient field put back before the flip, the excluded document keeping the previous index, the count verification, the failure points, both resume points, the purge of the documents deleted during the copy, the refresh under the block, a demoted node stopping before it touches the cluster, also under the write block without unhiding the spare, the refusal to delete the index the alias points at, the catch-up floor read before the refresh, and the previous index kept hidden, also when another node completes the rebuild. `InitializationTriggerTests` covers when an election runs the initialization: always the first one, a later one only when the marker shows an unfinished initialization, an election that arrives while one runs, and the retries of an interrupted one. `TransientFailuresTests` covers which failures are temporary. `SchemaUpgraderTests` covers the sequence and its records, the mapping conflict on a content index and on a stream, the two resume points, a failed settings update, the rollover of a stream and the untouched cases, with a mocked client and a cluster state built from `IndexMetadata`, against the `templates/states/upgradable.json` test resource (50300, compatible from 50200, static and dynamic settings). `SchemaUpgradeIT` exercises on the gradle cluster the OpenSearch operations the upgrade relies on: a mapping update addressed to a data stream reaches every backing index without rolling it over, a dynamic settings update through a state alias lands on its `-a` index while a static one is rejected, a mapping update that needs more fields than the live index allows is rejected until the limit is raised (the reason the settings go first), a mapping update through a content alias reaches the physical index, and a rollover creates a write index at the shipped version that ISM manages like the previous one. The upgrade itself only runs at boot on an index created from an older template, which the gradle cluster cannot produce.

## JavaDoc

The plugin is documented using JavaDoc. You can compile the documentation using the Gradle task for that purpose. The generated JavaDoc is in the **build/docs** folder.

```bash
./gradlew javadoc
```

---

## Creating a new index

### 1. Add a new index template

Create a new JSON file in the directory: `/plugins/setup/src/main/resources`

Follow the existing structure and naming convention. Example:

```json
{
  "index_patterns": ["<pattern>"],
  "mappings": {
    "date_detection": false,
    "dynamic": "strict",
    "properties": {
      <custom mappings and fields>
    }
  },
  "order": 1,
  "settings": {
    "index": {
      "number_of_shards": 1,
      "number_of_replicas": 0
    }
  }
}
```

### 2. Register the index in the code

Edit the constructor of the `SetupPlugin` class located at: `/plugins/setup/src/main/java/com/wazuh/setup/SetupPlugin.java`

Add the template and index entry to the `indices` map. There are three kinds of indices:

- **Stream index**. Stream indices contain time-based events of any kind (alerts, statistics, logs...). These are created as Data Streams.
- **Stateful index**. Stateful indices represent the most recent information of a subject (active vulnerabilities, installed packages, open ports, ...). These indices are different from Stream indices as they do not contain timestamps. The information is not based on time, as they always represent the most recent state. They are alias-backed: see [State indices](#state-indices) below.
- **Content index**. Content indices hold the CTI catalog content the Content Manager downloads. They are not addressed by their own name: see [Threat intel content indices](#threat-intel-content-indices) below.

```java
/**
* Main class of the Indexer Setup plugin. This plugin is responsible for the creation of the index
* templates and indices required by Wazuh to work properly.
*/
public class SetupPlugin extends Plugin implements ClusterPlugin {

  // ...

  // Stream indices
  this.indices.add(new StreamIndex("my-stream-index", "templates/streams/my-index-template-1"));
  // State indices
  this.indices.add(new StateIndex("my-state-index", "templates/states/my-index-template-2"));
  // Content indices
  this.indices.add(new ContentIndex("my-content-index", "templates/content/my-index-template-3"));

  //...
}
```

> **Verifying template and index creation**
> After building the plugin and deploying the Wazuh Indexer with it, you can verify the index templates and indices using the following commands:
> ```bash
> curl -X GET <indexer-IP>:9200/_index_template/
> curl -X GET <indexer-IP>:9200/_cat/indices?v
> ```
Alternatively, use the Developer Tools console from the Wazuh Dashboard, or your browser.

## Creating a new ISM (Index State Management) policy

### 1. Add rollover alias and policy ID to the index template

Edit the existing index template JSON file and add the following settings:
```json
"plugins.index_state_management.rollover_alias": "<index-name>",
"plugins.index_state_management.policy_id": "<index-name>-policy"
```

### 2. Define the ISM policy

Refer to the [OpenSearch ISM Policies documentation](https://docs.opensearch.org/3.6/im-plugin/ism/policies/) for more details.

Here is an example ISM policy:
```json
{
  "policy": {
    "policy_id": "<index-name>-policy",
    "description": "<policy-description>",
    "last_updated_time": <unix-timestamp-in-milliseconds>,
    "schema_version": 1,
    "default_state": "hot",
    "states": [
      {
        "name": "hot",
        "actions": [
          {
            "retry": {
              "count": 3,
              "backoff": "exponential",
              "delay": "1m"
            },
            "rollover": {
              "min_doc_count": 200000000,
              "min_primary_shard_size": "20gb"
            }
          }
        ],
        "transitions": [
          {
            "state_name": "delete",
            "conditions": {
              "min_rollover_age": "<retention-time>"
            }
          }
        ]
      },
      {
        "name": "delete",
        "actions": [
          {
            "retry": {
              "count": 3,
              "backoff": "exponential",
              "delay": "1m"
            },
            "delete": {}
          }
        ],
        "transitions": []
      }
    ],
    "ism_template": [
      {
        "index_patterns": [
          "wazuh-<pattern>-*"
        ],
        "priority": <priority-int>
      }
    ]
  }
}
```

The deletion condition decides how long the previous index is kept, so choose it by how the stream rolls over:

- For a stream that rolls over by volume (20 GB per primary shard), use `min_rollover_age`, which counts from the rollover. `min_index_age` counts from the creation of the index, and an index that took longer than that age to fill is already past it, so it would be deleted as soon as it rolls over and the history would drop to almost nothing at every rollover.
- For a stream whose `rollover` action also has a `min_index_age` (AI assistant sessions, audit logs), `min_index_age` on the transition is correct: every index is created at the previous rollover, so it is the retention.

Keep a single condition in each transition.

### 3. Register the ISM policy in the plugin code

Edit the `IndexStateManagement` class located at: `/plugins/setup/src/main/java/com/wazuh/setup/index/IndexStateManagement.java`

Register the new policy constant and add it to `POLICIES`:
```java
// ISM policy name constant (filename without .json extension)
static final String MY_POLICY = "my-policy-filename";

...

/** Ids of the default ISM policies, in the order they are created. */
public static final List<String> POLICIES =
        List.of(
                EVENTS_POLICY,
                ...
                MY_POLICY);
```

End the `description` of the policy with the sentence the other default policies end with, starting at `This is a Wazuh default policy:`. The build replaces it in the editable copy of the policy it generates for the configuration directory (see [Configuration file](#configuration-file-setupyml)), and fails if it is missing.

## Additional notes
Always follow existing naming conventions to maintain consistency.

Use epoch timestamps (in milliseconds) for `last_updated_time` fields. Update the policy's one whenever you change the policy, and keep it in the past: `IndexStateManagement.indexPolicy()` copies it into every `ism_template` entry before indexing the policy, and ISM applies a template only to indices created after that timestamp. A template without it is stamped with the current time on every read, so it matches no index at all.

ISM policies and templates must be properly deployed before the indices are created.

`IndexStateManagement.initialize()` runs when a node that has just started is elected cluster manager (and again on a later election when the previous cluster manager left the initialization unfinished; each run resets the retry budget of every index, `Index.resetCreationAttempts()`), and `indexPolicy()` writes each policy with a plain `IndexRequest` keyed by policy id, so **the seven shipped policies are overwritten on every restart**. This is intended: they are Wazuh's default policies, and the overwrite is how a release delivers a new version of them. Any edit an operator makes to one of them through the ISM API is reverted on the next boot, which is why [Retention](../../ref/modules/setup/retention.md#changing-a-policy) tells operators to edit the policy file of the configuration directory and turn on its switch instead. With the switch on, `indexPolicy()` writes the content of that file under the same policy id, so the overwrite then restores the operator's version. Each policy's description says the same and links to the customization page, so keep that sentence when you change a description.

A new version of a policy reaches only the backing indices created after it. The existing ones keep the copy they were attached with until someone runs `change_policy` on them (see [Retention](../../ref/modules/setup/retention.md#existing-indices-keep-the-policy-version-they-started-with)).

---

## Event stream templates

### Overview

Event and findings data streams are both category-based: 8 event categories share a single base template (`templates/streams/events.json`), and the 8 corresponding findings categories share their own base template (`templates/streams/findings.json`). At deployment time, `StreamIndex.createTemplate()` generates one index template per category from the applicable base, overriding exactly two fields:

- `index_patterns` — always set to `<category-index-name>*`.
- `settings["plugins.index_state_management.rollover_alias"]` — set to the category's index name, but only if that key already exists in the base template's settings.

Every other part of the generated template — most importantly `mappings` — is copied through unchanged. This means all category templates within a stream family (all 8 event categories, or all 8 findings categories) have identical mappings; only the index pattern and rollover alias differ.

- **Source of truth**: Only `events.json` and `findings.json` exist in the repository; no per-category template files exist.
- **At runtime**: One index template is created for each category (e.g., `wazuh-events-v5-cloud-services-template`, `wazuh-events-v5-security-template`, etc.), and likewise for each findings category.

The `StreamIndex` class handles this: when constructed with only an index name (no explicit template path), it defaults to `templates/streams/events` and rewrites `index_patterns` and (conditionally) `rollover_alias` to match the specific index. Findings categories are registered the same way but with the two-arg constructor pointing at `templates/streams/findings`.

#### How it works

```java
// Single-arg constructor defaults to the shared events template
new StreamIndex("wazuh-events-v5-cloud-services");
// Equivalent to:
new StreamIndex("wazuh-events-v5-cloud-services", "templates/streams/events")
```

During `createTemplate()`, the plugin:
1. Reads `events.json` from the classpath
2. Overrides `index_patterns` to `["wazuh-events-v5-cloud-services*"]`
3. If `rollover_alias` is present in the base template's settings, overrides it to `"wazuh-events-v5-cloud-services"`
4. Creates the composable index template in OpenSearch, with `mappings` copied through unchanged

#### Verifying deployed templates

To list all event templates in a running cluster:

```bash
GET /_index_template/wazuh-events-*
```

Likewise, to list all findings templates:

```bash
GET /_index_template/wazuh-findings-*
```

### Specialized stream templates

Some data streams use their own dedicated templates instead of the shared `events.json`:

| Data Stream                    | Template                                  | Notes                                         |
| ------------------------------ | ----------------------------------------- | --------------------------------------------- |
| `wazuh-events-raw-v5`          | `templates/streams/raw.json`              | Stores original unprocessed events            |
| `wazuh-active-responses`       | `templates/streams/active-responses.json` | Active Response execution requests            |
| `wazuh-ai-assistant-sessions`  | `templates/streams/ai-assistant-sessions.json` | AI assistant conversation history        |

These are registered with the two-arg constructor:

```java
new StreamIndex("wazuh-events-raw-v5", "templates/streams/raw");
new StreamIndex("wazuh-active-responses", "templates/streams/active-responses");
new StreamIndex("wazuh-ai-assistant-sessions", "templates/streams/ai-assistant-sessions");
```

---

## Configuration file (`setup.yml`)

Operators change some index settings of the templates, and replace the ISM policies, through the files of the plugin configuration directory, `<path.conf>/wazuh-indexer-setup`. The reference manual describes them for an operator: see [Customization](../../ref/modules/setup/customization.md). This section describes the code.

### How it works

The `config` package holds three classes:

- **`SetupConfig`:** reads and validates `setup.yml` and the policy files it selects. An instance is the result of one read.
- **`SupportedSetting`:** the six index settings a key can override, each with the check of its value.
- **`SetupConfigException`:** thrown for an invalid configuration. The message names the key or the file.

- `SetupPlugin.initialize()` runs the initialization. It initializes the setup status index first, reads the configuration, hands it to every other index with `setConfig()`, and initializes them. An invalid configuration throws before any other index is touched, and the caller marks the status as `failed`.
- The file is parsed with `Settings.Builder.loadFromStream()`, the loader OpenSearch uses for `opensearch.yml`, so flat and nested keys are both accepted and no YAML dependency is added.
- A key is valid if its template is one the plugin registers under `templates/streams`, `templates/states` or `templates/content`, and its setting is a `SupportedSetting`. The registered templates come from the indices of `SetupPlugin`, so a new template needs nothing else. The internal templates sit outside those folders and cannot be overridden.
- A policy file is checked before anything is stored: a `policy` object and nothing else, `policy_id` equal to the default id, a `last_updated_time` that is not in the future (nor in any `ism_template` entry), at least one `ism_template` entry, because ISM attaches the policy to the backing indices a rollover creates through it, and only the fields of `policy` in the mapping of `templates/ism-config.json`. That mapping is strict, so a field it does not list would fail the write. The list is read from the mapping, so a field added there is accepted with no other change.
- A policy file is then parsed with `Policy.parse()` of the Index Management plugin, the parser ISM reads a stored policy with. `indexPolicy()` stores a policy with a plain `IndexRequest`, so ISM validates nothing at that point, and one stored policy that ISM cannot parse makes it attach no policy to any new index: it reads every policy with an `ism_template` in one go, and the read fails as a whole. The parser gets the `NamedXContentRegistry` of the node, as in ISM.
- If an index cannot be initialized while the file overrides settings of its template, `SetupPlugin.initialize()` adds the file and those overrides to the error (`SetupConfig.describeOverrides()`). The cluster can refuse a value the file accepts, such as a number of shards over the shard limit, and its error names no key.
- `Index.templateSettings()` builds the settings of a template: the bundled ones, then `SetupConfig.templateOverrides()` on top. The three `createTemplate()` implementations (`Index`, `StreamIndex`, `ContentIndex`) call it. Precedence is the order the three levels are put in: all templates, then the group, then the template.
- `IndexStateManagement.indexPolicy()` indexes `SetupConfig.customPolicy()` when there is one, and the bundled policy otherwise, under the same id.

### Generated files

`gradle/setup-config.gradle` adds the task `generateSetupConfig`, which writes the configuration directory to `build/generated/setup-config/wazuh-indexer-setup`:

- `setup.yml`. It has one commented key per template and setting, with the value the bundled template has, or the Wazuh default when the template does not set it, followed by the valid values of the setting. It also has a section of examples and, for each policy switch, the streams of the policy and its deletion age, read from the policy.
- One `<policy-id>.json` per bundled policy: the policy with another description.
- `README.md`.

`bundlePlugin` puts them in the `config/` folder of the plugin zip. The plugin installer copies that folder to `<path.conf>/wazuh-indexer-setup` and keeps the files that already exist there. Nothing generated is committed.

The same folder is a test resource folder. `SetupConfigFilesTests` loads the generated files with `SetupConfig` and fails if a commented default differs from its bundled template, if a registered template or a bundled policy has no key, if a key names something the plugin does not register, or if an example stops working once its keys are uncommented. The test finds the examples and the list of keys by their headings, which the task defines.

### Adding a supported setting

1. Add it to `SupportedSetting`, with the definition of the setting when its error message is usable, or with a list of the accepted values. The value goes to the index template as it is written in the file, so the check must not accept a spelling that the indexer reads as something else
2. Add it to `setupConfigSettings` in `gradle/setup-config.gradle`, with its default and its valid values, and describe it in the header the task writes.
3. Add it to the table of [Customization](../../ref/modules/setup/customization.md#supported-settings).

`SetupConfigFilesTests` fails until the first two agree, and for a setting checked against a list, until the valid values written in the second are the values of that list, in the same order.

---

## Translog durability of the stream templates

Three stream templates set `index.translog.durability: async`. The translog of their backing indices is synced every `index.translog.sync_interval` (5 seconds, the OpenSearch default, which no template overrides) instead of before each write is acknowledged. The active responses, metrics, AI assistant sessions, stateful and content templates do not set it, so they keep the default, `request`.

| WCS module | Generated template | Data streams |
| --- | --- | --- |
| `wcs/stateless/events/main` | `templates/streams/events.json` | `wazuh-events-v5-<category>` |
| `wcs/stateless/events/raw` | `templates/streams/raw.json` | `wazuh-events-raw-v5` |
| `wcs/stateless/events/findings` | `templates/streams/findings.json` | `wazuh-findings-v5-<category>` |

`StreamIndex.createTemplate()` copies the settings of the base template through, so the 8 category templates of the events and of the findings carry the setting too. Only a key of the [configuration file](#configuration-file-setupyml) changes it.

The reference manual describes what this means for an operator: see [Write durability of the stream indices](../../ref/modules/setup/architecture.md#write-durability-of-the-stream-indices).

### A normal stop loses nothing

On `SIGTERM`, the node closes every index before it exits. `IndicesService.doStop()` removes each index with the reason `shutdown`, `IndexService.closeShard()` closes its shards with `flushEngine` set, because the index is closed and not deleted, and `IndexShard.close()` then calls `Engine.flushAndClose()`, which commits the index and syncs the translog.

A killed process skips all of this. On the next start, the shard recovers from the last commit and replays the translog only up to the last checkpoint a sync wrote. Everything acknowledged after that sync is gone. This takes only a `kill -9` or an out-of-memory kill, not a crash of the operating system.

The packages give the node the time it needs. The systemd unit sets `TimeoutStopSec=0` and `SendSIGKILL=no`, so systemd never kills it. A container is killed when its stop timeout expires, 10 seconds by default in Docker and 30 seconds in Kubernetes.

### Effect of an abrupt stop on detection

Alerting stores, for each shard of a monitored index, the highest sequence number its document-level monitors have read, and each run reads only the documents above it (`TransportDocLevelMonitorFanOutAction`). A shard that loses its last N operations hands the same N sequence numbers to the next N documents it indexes. They are at or below the stored number, which never moves back, so those documents are never evaluated. The findings created from the lost documents are not removed either.

### Testing

`DataStreamsIT.testStreamsSyncTheTranslogAsynchronously` reads the settings of the backing indices of the 8 events streams, the 8 findings streams and `wazuh-events-raw-v5`, and asserts `index.translog.durability: async` on each one. It also asserts that the backing indices of `wazuh-active-responses` do not set it, because a lost active response request is never executed. It checks the backing indices and not the templates, because that is where the setting has to arrive.

---

## Events data stream ISM policy (`stream-events-policy`)

### Overview

The **stream-events-policy** manages all `wazuh-events-v5-*` data streams. It combines rollover (based on shard size or document count) with deletion of rolled-over indices a fixed time after they rolled over. See [Retention](../../ref/modules/setup/retention.md) for the effective retention this yields.

### Policy details
- **Policy Name**: `stream-events-policy`
- **Location**: `plugins/setup/src/main/resources/policies/stream-events-policy.json`
- **Index Pattern**: `wazuh-events-v5-*`
- **Deletion age (floor)**: 1 hour after the rollover
- **Rollover Conditions**: 20 GB primary shard size or 200,000,000 documents
- **ISM template priority**: 0

### Policy states

1. **Hot State**
   - Actions: Rollover when primary shard reaches 20 GB or 200M documents
   - Transition Condition: Transitions to `delete` once 1 hour has passed since the index rolled over (`min_rollover_age`)

2. **Delete State**
   - Actions: Deletes the index
   - Retry Policy: 3 attempts with exponential backoff (1-minute initial delay)

---

## Findings data stream ISM policy (`stream-findings-policy`)

### Overview

The **stream-findings-policy** manages all `wazuh-findings-v5-*` data streams. It combines rollover with deletion of rolled-over indices 90 days after they rolled over, to maintain detection findings for compliance and investigation purposes. See [Retention](../../ref/modules/setup/retention.md).

### Policy details
- **Policy Name**: `stream-findings-policy`
- **Location**: `plugins/setup/src/main/resources/policies/stream-findings-policy.json`
- **Index Pattern**: `wazuh-findings-v5-*`
- **Deletion age (floor)**: 90 days after the rollover
- **Rollover Conditions**: 20 GB primary shard size or 200,000,000 documents
- **ISM template priority**: 0

### Policy states

1. **Hot State**
   - Actions: Rollover when primary shard reaches 20 GB or 200M documents
   - Transition Condition: Transitions to `delete` once 90 days have passed since the index rolled over (`min_rollover_age`)

2. **Delete State**
   - Actions: Deletes the index
   - Retry Policy: 3 attempts with exponential backoff (1-minute initial delay)

---

## Raw events data stream ISM policy (`stream-raw-events-policy`)

### Overview

The **stream-raw-events-policy** manages the `wazuh-events-raw-v5` data stream. Rolled-over indices are deleted 4 hours after they rolled over. Note that the write index only rolls over on volume, so raw events are not bounded in time — see [Retention](../../ref/modules/setup/retention.md).

### Policy details
- **Policy Name**: `stream-raw-events-policy`
- **Location**: `plugins/setup/src/main/resources/policies/stream-raw-events-policy.json`
- **Index Pattern**: `wazuh-events-raw-v5*`
- **Deletion age (floor)**: 4 hours after the rollover
- **Rollover Conditions**: 20 GB primary shard size or 200,000,000 documents
- **ISM template priority**: 0

### Policy states

1. **Hot State**
   - Actions: Rollover when primary shard reaches 20 GB or 200M documents
   - Transition Condition: Transitions to `delete` once 4 hours have passed since the index rolled over (`min_rollover_age`)

2. **Delete State**
   - Actions: Deletes the index
   - Retry Policy: 3 attempts with exponential backoff (1-minute initial delay)

---

## Active responses data stream (`wazuh-active-responses`)

### Overview

The **wazuh-active-responses** data stream stores Active Response execution requests generated when monitor triggers match their conditions. This is part of the Active Response 5.0 integration with Wazuh XDR, using the Indexer Alerting and Notifications plugins as the foundation.

### Purpose

- **Active Response Pipeline**: Structured and auditable execution pipeline for Active Response actions
- **Manager Retrieval**: The Wazuh manager retrieves documents from this index to distribute and execute Active Responses on agents
- **Event Correlation**: Each document references the source event (document ID and index) that triggered the response

### Data stream configuration

#### Index template
- **Location**: `plugins/setup/src/main/resources/templates/streams/active-responses.json`
- **Index Pattern**: `wazuh-active-responses*`
- **Rollover Alias**: `wazuh-active-responses`
- **Priority**: 1

#### Fields included (WCS-compatible)

- **@timestamp**: When the document was inserted into the wazuh-active-responses index (indexing time)
- **event.doc_id**: Document ID of the matched alert that triggered the active response
- **event.index**: Source index of the matched alert
- **wazuh.active_response.name**: Name of the active response configured in the channel
- **wazuh.active_response.executable**: Executable configured in the active response channel
- **wazuh.active_response.extra_arguments**: Arguments configured in the channel
- **wazuh.active_response.location**: Where to execute (local, defined-agent, all)
- **wazuh.active_response.agent_id**: Agent configured in the channel
- **wazuh.active_response.type**: Response type (stateless, stateful)
- **wazuh.active_response.stateful_timeout**: Seconds configured in the channel (for stateful)
- **wazuh.agent.***: Agent metadata
- **wazuh.cluster.***: Cluster information
- **wazuh.space.name**: Wazuh space/tenant information

### ISM policy

#### Policy details
- **Policy Name**: `stream-active-responses-policy`
- **Location**: `plugins/setup/src/main/resources/policies/stream-active-responses-policy.json`
- **Deletion age (floor)**: 3 days after the rollover
- **Rollover Conditions**: 20 GB primary shard size or 200,000,000 documents
- **ISM template priority**: 0

### Configuration

The data stream is created automatically during plugin initialization. Ensure:

1. The template file `active-responses.json` exists in `templates/streams/`
2. The ISM policy file `stream-active-responses-policy.json` exists in `policies/`
3. Both are registered in `SetupPlugin.java` and `IndexStateManagement.java`

### Testing

The ISM policy of the active responses data stream is covered by
`plugins/setup/src/test/java/com/wazuh/setup/index/IndexStateManagementTests.java`, which checks
its registration through the `ism_template` and its retention, the deletion three days after the
rollover. The rollover conditions themselves, and the data stream, have no test of their own.

---

## Metrics data stream ISM policy (`stream-metrics-policy`)

### Overview

The **stream-metrics-policy** manages all `wazuh-metrics-*` data streams (`wazuh-metrics-agents`, `wazuh-metrics-comms-v4`, `wazuh-metrics-normalization`). Rolled-over indices are deleted 30 days after they rolled over. See [Retention](../../ref/modules/setup/retention.md).

### Policy details
- **Policy Name**: `stream-metrics-policy`
- **Location**: `plugins/setup/src/main/resources/policies/stream-metrics-policy.json`
- **Index Pattern**: `wazuh-metrics-*`
- **Deletion age (floor)**: 30 days after the rollover
- **Rollover Conditions**: 20 GB primary shard size or 200,000,000 documents
- **ISM template priority**: 0

### Policy states

1. **Hot State**
   - Actions: Rollover when primary shard reaches 20 GB or 200M documents
   - Transition Condition: Transitions to `delete` once 30 days have passed since the index rolled over (`min_rollover_age`)

2. **Delete State**
   - Actions: Deletes the index
   - Retry Policy: 3 attempts with exponential backoff (1-minute initial delay)

---

## Security audit log ISM policy (`security-auditlogs-policy`)

### Overview

The **security-auditlogs-policy** manages the `security-auditlogs` data stream, where the security plugin writes audit events: the packaged `opensearch.yml` sets `plugins.security.audit.type` to `internal_opensearch_data_stream` and `plugins.security.audit.config.data_stream.name` to `security-auditlogs`. Rolled-over indices are deleted once they reach 90 days of age. See [Retention](../../ref/modules/setup/retention.md).

Unlike the other streams, the setup plugin creates neither this data stream nor an index template for it. The security plugin creates the data stream on the first audit event, from its own index template `opensearch-security-auditlog` (one shard, no replicas, no field mappings), and the policy's `ism_template` attaches it to each backing index. The setup plugin adds `index.auto_expand_replicas: 0-1` to each backing index when it is created (see [Replica configuration](../../ref/modules/setup/architecture.md#replica-configuration)). If the first audit event arrives before the setup plugin has indexed the policy, the ISM background sweep attaches it later.

The name stays outside `wazuh-*` on purpose: the `dashboard_server` role reads `wazuh-*` on behalf of every dashboard user.

### Policy details
- **Policy Name**: `security-auditlogs-policy`
- **Location**: `plugins/setup/src/main/resources/policies/security-auditlogs-policy.json`
- **Index Pattern**: `.ds-security-auditlogs-*`, `security-auditlogs*`
- **Deletion age**: 90 days
- **Rollover Conditions**: 30 days of age, 20 GB primary shard size or 200,000,000 documents
- **ISM template priority**: 0

### Policy states

1. **Hot State**
   - Actions: Rollover after 30 days, or earlier when the primary shard reaches 20 GB or 200M documents
   - Transition Condition: Transitions to `delete` once the index reaches an age of 90 days

2. **Delete State**
   - Actions: Deletes the index
   - Retry Policy: 3 attempts with exponential backoff (1-minute initial delay)

---

## State indices

### Why the alias

A state index is never addressed by its own name either. `StateIndex` extends `AliasedIndex`, the class that holds the alias topology shared with the content indices: the concrete index is `<name>-a`, a write alias `<name>` points at it, and `customizeTemplate()` rewrites the template's `index_patterns` to `<name>*` so the template covers both slots and the alias name. A breaking schema change can then be applied by rebuilding the data into the spare `<name>-b` slot and swapping the alias in one atomic action, instead of deleting the only copy of the data and reindexing it while writes are blocked. `AliasedIndex.createIndex()` does nothing once the alias exists, whichever slot it points at.

The state templates are stored under the default name derived from their path (`states-sca`, `states-inventory-packages`, ...); only the content indices override `templateName()` to `<name>-template`.

### A concrete index at the alias name

The two classes differ in what they do with a concrete index found at the alias name, through `onConcreteIndexAtAliasName()`. `ContentIndex` deletes it, because it can only be a squatter auto-created by an early write of the Content Manager itself and its content is downloaded again. `StateIndex` does not expect one: the alias is created before any writer can reach the name, and the user the Wazuh server writes with has no permission to create indices, so a state write that arrives before the alias exists is rejected rather than auto-creating anything. It counts the documents of the index. An empty one is deleted and `<name>-a` is created with the alias as on a fresh cluster. One that holds documents is the state of every agent, which nothing re-sends, so it is kept and an `AliasedIndex.ConcreteIndexAtAliasName` exception names it; `AliasedIndex.createIndex()` does not retry that one, unlike any other failure, and `SetupPlugin` sets the marker to `failed`. The operator deletes the index, or reindexes it into `<name>-a` by hand, and restarts.

### Testing

`StateIndexTests` covers the fresh creation, the alias on the alternate slot, the template name and patterns, the deletion of an empty concrete index and the refusal of a populated one, with mocked clients. `StateIndicesIT` checks the topology on the gradle cluster: the `-a` indices, the aliases with `is_write_index`, the template patterns, and a write through the alias landing in the concrete index.

## Threat intel content indices

### Overview

The `wazuh-threatintel-*` indices hold the CTI catalog content the Content Manager downloads:
IoCs, CVEs and the Engine ruleset. The setup plugin provisions all of them.

| Alias | Concrete index | Template |
| --- | --- | --- |
| `wazuh-threatintel-enrichments` | `wazuh-threatintel-enrichments-a` | `templates/content/ioc.json` |
| `wazuh-threatintel-filters` | `wazuh-threatintel-filters-a` | `templates/content/filters.json` |
| `wazuh-threatintel-decoders` | `wazuh-threatintel-decoders-a` | `templates/content/decoders.json` |
| `wazuh-threatintel-rules` | `wazuh-threatintel-rules-a` | `templates/content/rules.json` |
| `wazuh-threatintel-kvdbs` | `wazuh-threatintel-kvdbs-a` | `templates/content/kvdbs.json` |
| `wazuh-threatintel-integrations` | `wazuh-threatintel-integrations-a` | `templates/content/integrations.json` |
| `wazuh-threatintel-policies` | `wazuh-threatintel-policies-a` | `templates/content/policies.json` |
| `.wazuh-threatintel-vulnerabilities` | `.wazuh-threatintel-vulnerabilities-a` | `templates/content/vulnerabilities.json` |

### The vulnerabilities mapping

`document` holds the whole CVE record and is deliberately not mapped as a whole: the feed also delivers global maps with arbitrary keys under `document`, and inferring a mapping from them conflicts with the types already mapped or exceeds the total field limit. The mapping therefore lists only the fields to search. `document` is `dynamic: false_allow_templates`, which every object below it inherits: a field that is not mapped and that no dynamic template matches is skipped, with everything inside it, so the rest of the record stays in `_source` and is not indexed. See the [field list](../../ref/modules/content-manager/index.md#searching-the-cve-feed).

The CVSS versions are the only dynamic part. A dynamic template (`cvss_version_objects`, `path_match: document.containers.cna.metrics.cvss*`, `match_mapping_type: object`) maps each CVSS version object, whatever its name, with `baseScore` as `float` and `baseSeverity` as `keyword`, and `dynamic: false` for the rest of its fields. The template matches by path and sets the type of both fields itself, so an integer score (`10`) that arrives before any decimal one is indexed too. `match_mapping_type: object` is needed because `*` in a path also matches the values inside each version object. Dates and scores are `ignore_malformed`, so a bad value is not indexed instead of rejecting the document.

`index.query.default_field` lists `cveId`, `state` and `assignerShortName`. The mapping is open, so `generate_default_query_fields.py` does not derive the list; it is set by hand in both `template-settings` files and the script only checks that each entry resolves to a searchable field.

The module is `wcs/content/vulnerabilities`. `ignore_malformed` and `dynamic` are not ECS field attributes, so the custom fields declare them under `parameters`. `generate_schema.sh` regenerates the template and derives the Content Manager's `cti-cve-mappings.json` from it; `verifyContentTemplates` fails the build when the two differ.

### Why the alias

A content index is never addressed by its own name. `ContentIndex` extends `AliasedIndex`, which
creates the concrete index as `<name>-a` and points a write alias named `<name>` at it. The Content Manager needs that
indirection: when the content source changes (a plan upgrade or downgrade), it rebuilds the whole
catalog into a hidden `<name>-b` shadow index and swaps the alias in a single atomic action, so
readers never see a partially populated index. The two slots alternate on each swap.

`AliasedIndex.customizeTemplate()` therefore rewrites the template's `index_patterns` to `<name>*`,
whatever the shipped JSON declares. That covers the live slot, the shadow slot and — as a last line
of defence — the alias name itself.

### Who creates them

This plugin does, and only this plugin. The Content Manager no longer provisions these indices: it
waits for the `.wazuh-setup-status` readiness marker, and if setup has not marked itself ready it
aborts its own initialization instead of creating anything. On a deployment without this plugin the
threat-intel indices are therefore never created and the custom-ruleset endpoints do not work.
Previously the Content Manager created them from its own copies, and without that wait it won the
race by a wide margin — it created six of the eight about 16 seconds before this plugin reached its
threat-intel block, so they were created before their index templates were installed and did not
pick them up. That race is the bug this change removes.

Downloading CTI content requires two things to be true, and the Content Manager checks both before
any write reaches these indices:

1. `.wazuh-setup-status` reports `status: ready`, which this plugin writes only after every index it
   owns exists.
2. The target indices of that consumer exist.

If either check fails the consumer skips its pass and logs at ERROR; it creates nothing. That is
what keeps a mis-provisioned index from becoming a squatted one: a write through the alias name
would otherwise auto-create a concrete index there with dynamic mappings. See issues #1476 and
#1481, where the second of those took out vulnerability detection and package inventory because the
global-map documents could not be indexed into an inferred mapping.

To confirm on a running cluster, read the `templates` field of the creation entries in the log:

```bash
grep 'creating index' /var/log/wazuh-indexer/wazuh-cluster.log | grep threatintel
```

Every `wazuh-threatintel-*-a` line must name its own `<name>-template`. An empty `templates []`
means something created the index before the template existed.

### Recovering an index that squats the alias name

If a write reaches the alias name before anything creates the alias, OpenSearch auto-creates a
concrete index called `<name>` with dynamic mappings. Every keyword the schema declares becomes a
`text` field, which has no doc_values and so cannot be aggregated or sorted on, and the index
occupies the name the alias needs. `ContentIndex.onConcreteIndexAtAliasName()` deletes such an
index before `<name>-a` is created. The Content Manager then finds the index empty with a non-zero local offset and
resets the offset, so the content is downloaded again on the same synchronization pass.

### Where the mappings live

The mappings exist in two places on purpose. This plugin ships them as index templates under
`plugins/setup/src/main/resources/templates/content/`, and the Content Manager keeps its own copies
under `plugins/content-manager/src/main/resources/mappings/cti-*-mappings.json`, which it needs to
create the `<name>-b` shadow indices during a blue/green content swap, without setup intervention.
The `verifyContentTemplates` Gradle task, wired into `check`, fails the build if the two sets diverge.

All eight `templates/content/*.json` are generated by the WCS generator from the modules under
`wcs/content/`, and the Content Manager copies are derived from them by `sync_content_mappings.py`;
editing either set by hand is overwritten on the next generator run.
`templates/cve.json` is **not** the CVE content template: it is a WCS artifact for the unrelated
`wazuh-cve*` pattern and is intentionally not registered.

### Testing

```bash
./gradlew :wazuh-indexer-setup:integTest --tests '*ThreatIntelIndicesIT*'
```

Against a deployed cluster, the alias must resolve to the `-a` index and its fields must be
aggregatable:

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD 'https://localhost:9200/_alias/wazuh-threatintel-*'
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD \
  'https://localhost:9200/wazuh-threatintel-enrichments/_field_caps?fields=document.type'
```

The `indices` array in the `_field_caps` response names what the alias resolved to. It must read
`["wazuh-threatintel-enrichments-a"]` with `"aggregatable": true`.

---

## AI assistant indices

### Overview

The AI assistant stores its conversation history in the **`wazuh-ai-assistant-sessions`** data stream (a `StreamIndex`). Its providers configuration, assistant-wide settings and field policy live in the hidden **`.wazuh-internal-state`** index reached only through the setup plugin's administrative AI assistant API, described below. Both indices use strict mappings.

### Sessions data stream (`wazuh-ai-assistant-sessions`)

#### Index template
- **Location**: `plugins/setup/src/main/resources/templates/streams/ai-assistant-sessions.json`
- **Index Pattern**: `wazuh-ai-assistant-sessions*`
- **Rollover Alias**: `wazuh-ai-assistant-sessions`
- **Priority**: 1

#### Fields

- **@timestamp**: Indexing time of the document (data stream timestamp field, required)
- **user**: Username the conversation belongs to. Used as the Document Level Security discriminator
- **title**: Conversation title, usually the first user message
- **created_at** / **updated_at**: Conversation creation and last update times
- **messages**: The conversation turns (e.g. `created_at`, `role`, `content`, plus whatever else a given AI provider returns). Mapped as `{"type": "object", "enabled": false}`: stored in `_source` and returned as-is on `_search`/`_get`, but not parsed into the mapping at all — no sub-fields, no indexing, no strict-mapping enforcement inside it. This is deliberate: the shape of a message varies by provider, so there is no fixed schema to declare, and the assistant never queries into `messages` — it only reads whole documents back to reconstruct a conversation in the UI.

#### Access control

Access is granted by the `wazuh_ai_assistant` role, defined in the `wazuh-indexer` repository and mapped to every authenticated user. Reads are filtered with DLS parameter substitution (`{"term": {"user": "${user.name}"}}`), so a user only retrieves their own conversations. The restriction also applies to users holding a role that grants `read` on the `*` index pattern.

**Reads and writes are scoped differently on purpose.** DLS is a read-path filter and cannot scope a write: no role syntax can express "this document's `user` must equal your name". An index-level `write` grant on this data stream would therefore be unscoped, and every authenticated user holds this role.

So the role grants **no index-level `write`**. Sessions are still *read* directly against the data stream, under the per-owner DLS, but every write goes through the session API below, gated by the `plugin:wazuh/ai_assistant/session/write` cluster permission, which derives `user` from the authenticated principal. That is also what the read filter depends on: `user` is only meaningful to filter on because the server, not the client, decides it.

#### Session write API

| Endpoint | Method | Cluster permission | Backed by |
| --- | --- | --- | --- |
| `/_plugins/_setup/ai_assistant/sessions` | `POST` | `plugin:wazuh/ai_assistant/session/write` | `PutAiAssistantSessionAction` / `TransportPutAiAssistantSessionAction`, `Operation.CREATE` |
| `/_plugins/_setup/ai_assistant/sessions/{id}` | `PUT` | same | same action, `Operation.UPDATE` |
| `/_plugins/_setup/ai_assistant/sessions/{id}` | `PATCH` | same | same action, `Operation.RENAME` |
| `/_plugins/_setup/ai_assistant/sessions/{id}` | `DELETE` | same | same action, `Operation.DELETE` |

There is deliberately **no read endpoint and no `session/read` permission**. Listing sessions and reading a transcript are plain DLS-scoped searches, and OpenSearch already provides search, sorting, pagination, `track_total_hits` and source filtering; putting an endpoint in front of that would be reimplementing the search API for nothing. The consequence to accept is that the index mapping stays part of the Dashboard's contract.

`TransportPutAiAssistantSessionAction` resolves the caller from the `_opendistro_security_user_info` thread-context transient (`com.wazuh.setup.utils.AuthenticatedUser`) **before** stashing the context, stamps it onto `user`, and only then calls `AiAssistantSessionsIndex` with the plugin's own privileges. Every lookup behind `PUT`/`PATCH`/`DELETE` filters on that same resolved owner, so a session belonging to somebody else simply is not found — reported as `404`, never `403`, since a `403` would confirm that another user's session id exists. There is no impersonation and no administrative override, not even for `all_access`, which preserves the DLS behaviour that already applied to `admin`.

Three data-stream mechanics shape the implementation, all of them platform constraints rather than choices:

- **A get-by-id is unusable.** The backing index rolls over daily and the get API targets exactly one concrete index. `findHit` searches the stream instead, which fans out across every backing index and reports the one holding the document (`hit.getIndex()`), together with the `seq_no`/`primary_term` pair the following write needs — one round trip for all three facts.
- **Update and delete must target the backing index**, never the stream name, which accepts appends only. And they must be a full `index` replace: the partial `_update` API is refused outright wherever DLS applies to the role (`security_exception: Update is not supported when FLS or DLS or Fieldmasking is activated`).
- **Optimistic concurrency is mandatory.** A backing index rejects an unconditional write (`illegal_argument_exception: index request with op_type=index and no if_primary_term and if_seq_no set targeting backing indices is disallowed`), so every write carries a pair — the caller's `expected_version` when it sent a decodable one, otherwise the pair the request just read. The `version` the API returns is that pair encoded as `"<seq_no>:<primary_term>"`, opaque to clients. A genuine mismatch is a `409`, never retried: retrying with a freshly read pair is exactly the silent overwrite `expected_version` exists to prevent.

Request bodies are capped at **5 MiB** on every write route, checked against the raw payload before
parsing so an oversized body never becomes a map in heap. `MAX_MESSAGES` (1000) bounds the number of
turns but not their size, and the fallback ceiling would otherwise be `http.max_content_length`
(100MB), which would leave the 500-session per-owner cap meaningless as a storage bound.

Two smaller rules worth knowing: `PATCH` deliberately does **not** re-stamp `updated_at` (a rename is not session activity, and bumping it would reorder a list sorted by last activity), and `PUT`'s `title` is optional (a chat client auto-saves every turn, and resending a recomputed title would silently revert a rename the user had just made). Every write uses `RefreshPolicy.WAIT_UNTIL`, because every read here is a search and a search only sees a write after the shard refreshes.

With the security plugin absent — the `integTest` cluster — there is no transient and the owner resolves to the `_shared` sentinel, treated as a real owner rather than as a bypass, so the tests exercise the whole stamp-and-scope path. See `AiAssistantSessionsIT` and `TransportPutAiAssistantSessionActionTests`.

### Settings, field policy and providers (`.wazuh-internal-state`)

`.wazuh-internal-state` is created and owned by the **Content Manager** plugin (`CredentialsIndex`), not by setup — setup only reads and writes it through the administrative AI assistant API described below. Its mapping is generated by the `wcs/internal-state` WCS module and lands at `plugins/content-manager/src/main/resources/mappings/internal-state-mapping.json`; it is `dynamic: strict`.

The index holds several kinds of documents under one mapping, avoiding a separate index for what would otherwise be a handful of settings fields.

- One document per configured AI provider, id an arbitrary UUID: `name`, `type`, `base_url`, `model`, `api_key`, `is_default`, `updated_at`. `listProviders()` caps the result at `AiAssistantSettingsAdminIndex.MAX_PROVIDERS` = 500.
- A single reserved-id document (id `"wazuh-ai-assistant-settings"`) holding the assistant-wide settings and the field anonymization policy, under `field_policy`. Its `privacy_default_per_provider` is keyed by provider document id, so it is mapped as `flat_object`: the keys are UUIDs minted at runtime and a plain `object` would reject every one of them under this index's `dynamic: strict` mapping.
- A single reserved-id document (`"credentials"`), owned entirely by Content Manager. The administrative AI assistant API never reads or returns this document.

Example documents:

```json
// Provider document
{ "name": "test-ai", "type": "anthropic", "base_url": "https://api.anthropic.com", "model": "claude-opus-4-6", "api_key": "enc:v1:SC/RyOIBkdm+kGl", "is_default": true, "updated_at": "2026-08-03T09:54:52.193Z" }

// Settings + field policy document (reserved id "wazuh-ai-assistant-settings")
{
  "privacy_default_on": false,
  "privacy_default_per_provider": { "3f6b5f7e-6f2d-4a4f-9c1e-2f6d0a1b2c3d": true },
  "user_can_override": true,
  "field_policy": [
    { "field": "wazuh.agent.name", "action": "anonymize", "kind": "HOST" },
    { "field": "wazuh.agent.host.ip", "action": "anonymize", "kind": "IP" },
    { "field": "wazuh.agent.id", "action": "allow" }
  ]
}
```

#### Administrative AI assistant API

`.wazuh-internal-state` is registered as an OpenSearch Security system index, so no role's index permissions can reach its documents. Every query to this index goes through the administrative API below:

| Endpoint | Method | Cluster permission | Backed by |
| Endpoint | Method | Cluster permission | Backed by |
| --- | --- | --- | --- |
| `/_plugins/_setup/ai_assistant/settings` | `GET` | `plugin:wazuh/ai_assistant/settings/read` | `GetAiAssistantSettingsAction` / `TransportGetAiAssistantSettingsAction`, `Operation.SETTINGS` |
| `/_plugins/_setup/ai_assistant/settings` | `PUT` | `plugin:wazuh/ai_assistant/settings/write` | `PutAiAssistantSettingsAction` / `TransportPutAiAssistantSettingsAction`, `Operation.SETTINGS` |
| `/_plugins/_setup/ai_assistant/providers` | `GET` | `plugin:wazuh/ai_assistant/settings/read` | same `Get*` action, `Operation.LIST_PROVIDERS` — `AiAssistantSettingsAdminIndex.listProviders()` |
| `/_plugins/_setup/ai_assistant/providers` | `POST` | `plugin:wazuh/ai_assistant/settings/write` | same `Put*` action, `Operation.PUT_PROVIDER`; body must carry the UUID `id` to create with |
| `/_plugins/_setup/ai_assistant/providers/{id}` | `PUT`, `DELETE` | `plugin:wazuh/ai_assistant/settings/write` | same, `Operation.PUT_PROVIDER` / `Operation.DELETE_PROVIDER` |

`GET /ai_assistant/settings` returns the settings document's source as-is, with its fields flat at the root. Providers are a separate resource, listed via `GET /ai_assistant/providers`, which excludes the two reserved document ids (`"wazuh-ai-assistant-settings"` and `"credentials"`).

`PUT /ai_assistant/settings` always replaces the whole document: the caller sends the complete set of settings fields and the complete `field_policy` array on every write, not a partial diff 

`POST /ai_assistant/providers`'s body must include an `id` field, since other integrations depend on the document ending up with the exact id they sent: it must be a UUID, rejected with `400` when missing or malformed

`DELETE /ai_assistant/providers/{id}` returns `404` when no provider exists with that id, including on a repeated delete.

`PUT`/`DELETE /ai_assistant/providers/{id}` both reject the reserved document ids (`wazuh-ai-assistant-settings`, `credentials`) with `400`, checked in `TransportPutAiAssistantSettingsAction` before either operation reaches the index.

`GET /ai_assistant/providers` returns `{"providers": [{..., "_id": "..."}]}`, each entry the provider document's source flattened with its `_id`, assembled by `AiAssistantSettingsAdminIndex.listProviders()`.

### ISM policy (`ai-assistant-sessions-policy`)

#### Policy details
- **Policy Name**: `ai-assistant-sessions-policy`
- **Location**: `plugins/setup/src/main/resources/policies/ai-assistant-sessions-policy.json`
- **Index Patterns**: `.ds-wazuh-ai-assistant-sessions-*`, `wazuh-ai-assistant-sessions*`
- **Deletion age (floor)**: 7 days
- **Rollover Conditions**: index age of 1 day (daily rotation), or 20 GB primary shard size / 200,000,000 documents, whichever comes first
- **ISM template priority**: 0

#### Policy states

1. **Hot State**
   - Actions: Rollover when the index is 1 day old, or reaches 20 GB / 200M documents
   - Transition Condition: Transitions to `delete` once the index reaches an age of 7 days

2. **Delete State**
   - Actions: Deletes the index
   - Retry Policy: 3 attempts with exponential backoff (1-minute initial delay)

### Testing

Integration tests for the AI assistant indices are located at:
`plugins/setup/src/test/java/com/wazuh/setup/AIAssistantIndicesIT.java`

Integration tests for the administrative AI assistant API are located at:
`plugins/setup/src/test/java/com/wazuh/setup/AiAssistantSettingsAdminIT.java`
