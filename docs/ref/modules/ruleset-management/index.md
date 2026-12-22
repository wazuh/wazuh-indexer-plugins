# Ruleset Management

The Ruleset Management plugin is a fork of the [OpenSearch Security Analytics plugin](https://opensearch.org/docs/3.6/security-analytics/) adapted for Wazuh. It evaluates incoming events against Sigma detection rules and creates a finding for every event that matches.

The Ruleset Management plugin runs inside the Wazuh Indexer and operates as an OpenSearch plugin, using the standard OpenSearch transport layer for all internal communication.

> **A note on naming:** Ruleset Management is the user-facing name of the plugin. Internally the plugin is still called Security Analytics, and that name remains visible in the identifiers it exposes — the `plugins.security_analytics.*` settings prefix, the `/_plugins/_security_analytics/` API base path, the `.opensearch-sap-*` index patterns, and the `cluster:admin/*/securityanalytics/*` action namespaces. The [Development Guide](../../../dev/plugins/security-analytics.md) also refers to it as Security Analytics throughout. Both names describe the same plugin.

## Concepts

- **Integration**: a data source and the content that detects on it, delivered by the Wazuh CTI catalog: `aws`, `windows`, `suricata`, and so on. Each integration has a category, which names the data streams its events and findings are written to. Integrations are what the upstream OpenSearch plugin calls log types.
- **Detector**: evaluates the events of one integration against a set of Sigma rules on a schedule, and records a finding for every event that matches. Wazuh provides one **standard detector** per integration, provisioned from the CTI catalog; users can also create their own.
- **Rule**: a Sigma detection rule. Standard rules come from the CTI catalog, custom rules are user-created. See [Sigma rules](rules.md).
- **Space**: the origin of a piece of content, either **Standard** (CTI-provided) or **Custom** (user-created). A standard detector references the rules of one space only; a detector a user creates can combine both, see [Combining Standard and Custom rules](#combining-standard-and-custom-rules).
- **Finding**: the record that an event matched a rule, carrying the triggering event in full together with the relevant fields of the rule. One is written to `wazuh-findings-v5-{category}*` for every match, and that document is what the Wazuh Dashboard reads and [case management](case-management.md) triages, through status, severity, priority and comments held on it. See [Wazuh enriched findings](#wazuh-enriched-findings) for how it is assembled.
- **Trigger**: a condition on a detector that decides which findings are escalated, together with the actions that deliver a notification through the [Notifications](../notifications/index.md) plugin.
- **Alert**: the record created when a trigger condition is met, stored in `.opensearch-sap-{integration}-alerts*`.
- **Correlation**: an upstream mechanism for linking findings from different integrations through correlation rules. It is not used in 5.0.0: no correlation rules are shipped, and `plugins.security_analytics.auto_correlations_enabled` is `false` by default.

> **Note:** the standard threat detectors Wazuh provides do not include alerting triggers. They record detections as findings; no alert is raised, and no notification channel is called. Triggers and alerts are available to detectors that users create.

## Combining Standard and Custom rules

A detector a user creates can hold **Standard** rules in `pre_packaged_rules` and **Custom** rules (rules promoted to the Custom space) in `custom_rules` at the same time. Both lists are compiled into the detector's single monitor, so one detector runs them all on the same schedule.

This is how one Standard rule is replaced while the rest of the integration keeps receiving CTI updates: [stop the standard detector](#enabling-and-disabling-detectors) of the integration, promote a fixed copy of the rule to the Custom space, and create one detector with every Standard rule of the integration except the replaced one, plus the fixed copy.

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_security_analytics/detectors" \
  -H 'Content-Type: application/json' -d '{
    "name": "apache-http-tuned",
    "detector_type": "apache-http",
    "type": "detector",
    "enabled": true,
    "schedule": { "period": { "interval": 1, "unit": "MINUTES" } },
    "triggers": [],
    "inputs": [{
      "detector_input": {
        "description": "Standard apache-http rules, one of them replaced",
        "indices": ["wazuh-events-v5-applications"],
        "pre_packaged_rules": [{ "id": "<standard_rule_id_1>" }, { "id": "<standard_rule_id_2>" }],
        "custom_rules": [{ "id": "<custom_rule_id_1>" }]
      }
    }]
  }'
```

- **Which rules go where.**
  - `pre_packaged_rules` takes Standard rules of the detector's integration (`detector_type`), by their id. The standard detector of an integration has the integration's id and already lists every Standard rule of it, so its `pre_packaged_rules` is the list to start from: `GET /_plugins/_security_analytics/detectors/<integration_id>`.
  - `custom_rules` takes rules promoted to the Custom space, by their Content Manager id. Only their Custom copy runs: a rule that is only in the Draft or Test space does not run. A request where none of the listed Custom rules is in the Custom space is rejected with `400 Bad Request`.
- **Ids that match no rule.** A listed id that matches no rule (a Standard rule of another integration, a rule not yet promoted to Custom, or an id that does not exist) is saved but never runs, and the request is not rejected while the detector holds at least one rule that runs. Such an entry is stored with its `id` only, without `integration` and `space`. Check the stored detector after saving it.
- **Where each rule comes from.** Each rule found when the detector is saved carries the `integration` it belongs to and its `space` (`standard` or `custom`). Ruleset Management fills them in every time the detector is saved and ignores any value sent in the request. A detector saved before 5.1.0 gets them on its next update.

  ```json
  "pre_packaged_rules": [{ "id": "<standard_rule_id_1>", "integration": "apache-http", "space": "standard" }],
  "custom_rules": [{ "id": "<custom_rule_id_1>", "integration": "apache-http-custom", "space": "custom" }]
  ```

- **When a Custom rule changes.** A promotion that disables a Custom rule leaves it in `custom_rules`, where it stops matching until a later promotion enables it again. A promotion that deletes it removes it from `custom_rules`, also when the rule was already disabled and the detector has no enabled rule left. In both cases the detector keeps running its other rules. A promotion is not refused when it disables or deletes the last enabled rule of a running detector: the detector stays enabled and produces no findings until one of its rules is enabled again, and then resumes without being updated. Meanwhile the detector can still be updated, stopped, started (see [Enabling and disabling detectors](#enabling-and-disabling-detectors)) or deleted, and starting it produces no findings either. A stopped detector gets its monitor back as soon as one of its rules is enabled again, and starts producing findings once it is enabled. Creating a detector does need an enabled rule: without one, the request is rejected with `400 Bad Request` and `Detector must have at least one enabled rule matching its type. If all of its rules are disabled, enable one before saving.`
- **Telling the rules apart in a finding.** The `wazuh.rule.id` of a finding from a Standard rule is the rule's id. For a Custom rule it is the id of the rule's copy in Ruleset Management, not its Content Manager id. `wazuh.space` in a finding comes from the event, not from the rule, so it does not tell them apart either. The copy holds the Content Manager id in `rule.document.id`:

  ```bash
  curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
    "https://127.0.0.1:9200/_plugins/_security_analytics/rules/_search?pre_packaged=false" \
    -H 'Content-Type: application/json' \
    -d '{ "_source": ["rule.document.id", "rule.space"], "query": { "ids": { "values": ["<finding_rule_id>"] } } }'
  ```

- **Where findings go.** As for any detector: `detector_type` names the `.opensearch-sap-<type>-*` findings and alerts indices, and [Wazuh enriched findings](#wazuh-enriched-findings) are written to the data stream of the event's `wazuh.integration.category`.
- **Rule limit.** `plugins.security_analytics.max_rules_per_detector` counts the rules of both lists together, see [Detector constraints](#detector-constraints).
- **Standard detectors are not affected.** The standard detectors the Content Manager provisions keep the rules of one space, and still accept only [enabling and disabling](#enabling-and-disabling-detectors). Adding a Custom rule to one is rejected with `400 Bad Request`.

> **Note:** a CTI update rebuilds the standard detectors only. A user detector that holds Standard rules keeps running the version of each rule it had when it was last saved, until it is updated. Updating it with the same body, `PUT /_plugins/_security_analytics/detectors/{detector_id}`, rebuilds it with the current version of its rules.

## Detector constraints

- **Max rules per detector** — each detector input can reference at most `plugins.security_analytics.max_rules_per_detector` rules, default `50`, counting its custom and pre-packaged rules together. Requests that exceed this limit are rejected with HTTP 400. Detectors created by the Content Manager plugin are not limited. A user detector that copies the rules of a larger integration, for example to [replace one of them](#combining-standard-and-custom-rules), needs the setting raised first.
- **Max detectors** — at most `plugins.security_analytics.max_detectors` user-created detectors are allowed, default `10`. Detectors created by the Content Manager plugin do not count towards this limit.

Both limits are dynamic and enforced at the transport layer, on every detector creation and update path. Neither applies to the standard detectors the Content Manager creates from CTI content, which reaches every deployment with the default values. Both accept any value from `0` upwards; there is no hard-coded ceiling. See [Configuration](configuration.md) for details.

## Enabling and disabling detectors

A standard detector accepts one user change and one only: switching `enabled` on or off. Every other field is owned by the CTI catalog and is rejected with `400 Bad Request` and `Standard detectors cannot be modified by users. Only enabling or disabling is allowed.` A standard detector also cannot be deleted; the API answers `400 Bad Request` with `Standard detectors cannot be deleted by users.`

The request body is the detector as `GET` returns it, under `detector`, with `enabled` changed and without `last_update_time` and `enabled_time`:

```bash
# Disable a detector (as an administrator)
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD \
  "https://127.0.0.1:9200/_plugins/_security_analytics/detectors/<detector_id>" \
  | jq '.detector | del(.last_update_time, .enabled_time) | .enabled = false' \
  > detector-with-enabled-false.json

curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT \
  "https://127.0.0.1:9200/_plugins/_security_analytics/detectors/<detector_id>" \
  -H 'Content-Type: application/json' \
  --data-binary @detector-with-enabled-false.json
```

Set `.enabled = true` to enable it again.

> **Note:** the detector API returns `last_update_time` and `enabled_time` as ISO-8601 strings but expects epoch milliseconds on write. Sending back an unmodified response body fails with `illegal_argument_exception: For input string: "..."`, which is a parse error, not a permission one.

### Who can switch a detector off

Switching a detector on or off requires `cluster:admin/opensearch/securityanalytics/detector/write`, which no [default role](../../security/access-control.md) holds — out of the box only `all_access` does.

### The detection gap

**A disabled detector produces no findings, and the events missed while it was off are never recovered.** A detector analyses the events of each scheduled run, and a disabled detector is not run at all. Events indexed while it was off therefore fall outside every run, before and after, so re-enabling it resumes detection from that moment forward — it does not go back over the interval that was skipped.

The consequences are worth stating plainly:

- The events themselves are not lost; they are indexed as usual and remain searchable in `wazuh-events-v5-*`.
- No finding exists for them and none will be created later, so anything that reads findings — the Dashboard, [case management](case-management.md), triggers and alerts on user-created detectors, correlations — behaves as if nothing matched.
- There is no re-scan or backfill API. The only way to evaluate an event against rules after the fact is [logtest](../content-manager/rule-testing.md), one event at a time.

Plan a maintenance window that disables a detector accordingly, and re-ingest the source data if the interval matters.

### Auditing state changes

Every transition is recorded in the Wazuh Indexer log at `INFO`, together with the account that requested it:

```
[2026-09-10T13:54:15,906][INFO ][o.o.s.t.TransportIndexDetectorAction] [indexer] Detector [h1BSbaABJb1ilIZ5JvzP] (windows, standard) was disabled by [admin]. No findings will be generated for its integration until it is enabled again.
[2026-09-10T13:54:20,282][INFO ][o.o.s.t.TransportIndexDetectorAction] [indexer] Detector [h1BSbaABJb1ilIZ5JvzP] (windows, standard) was enabled by [admin]. Events indexed while it was disabled are not re-evaluated.
```

A change carried with no authenticated user attached to the request — the Content Manager switching a detector off because its integration was disabled in the CTI catalog, or any cluster running without the security plugin — is logged the same way, with `internal` in place of the account name. Nothing is written when a request leaves the state unchanged, and nothing is written until the change is persisted.

## Wazuh enriched findings

### What is a finding?

A **finding** is a record that a monitored event matched a Sigma detection rule. The detector's monitor creates one raw finding per matching event and hands it to Ruleset Management for enrichment. Each raw finding contains:

- **`id`** — unique finding identifier.
- **`monitor_id`** — the monitor of the detector that produced the finding.
- **`related_doc_ids`** — IDs of the source documents that triggered the match.
- **`queries`** — the Sigma rule(s) that matched.
- **`index`** — the source index where the triggering event lives.
- **`timestamp`** — when the finding was created.

Raw findings contain only identifiers — they do not embed the triggering event payload or rule metadata.

Raw findings are not stored by default. They are written to `.opensearch-sap-{integration}-findings-*` only when the Alerting plugin's `plugins.alerting.alert_finding_enabled` setting is `true` (default `false`). Enriched findings, described below, do not depend on this setting. For the same reason, the findings endpoint inherited from upstream (`GET /_plugins/_security_analytics/findings/_search`), which only searches the raw findings indices, returns no results with the default settings: query `wazuh-findings-v5-*` instead.

### What is an enriched finding?

An **enriched finding** is an augmented version of a raw Ruleset Management finding. Because the Wazuh Dashboard needs the full event payload and rule context to render alert details, each finding is enriched with:

- The **full triggering event source** (fetched from the source index by document ID), including its `@timestamp` and `wazuh.event.id`
- A **reference to the event**: its `_id` in `event.doc_id` and its backing index in `event.index`
- The **matching rule** under `wazuh.rule`: its ID, title, severity level, status, tags, compliance and MITRE ATT&CK fields

Rule metadata is merged into the event's existing `wazuh` object, so `wazuh.integration.*` from the triggering event sits alongside `wazuh.rule.*` in the enriched document.

Enriched findings are written to `wazuh-findings-v5-{category}*`, where `{category}` is derived from the `wazuh.integration.category` field in the triggering event. See [Findings](../setup/schema.md#findings) in the Wazuh Common Schema for the field layout of a finding.

### How findings are generated (high level)

The following steps happen for every event that matches a detection rule:

1. A Wazuh Manager sends an event to the Wazuh Indexer. The event is indexed in the monitored data stream.
2. The Ruleset Management plugin's Alerting monitor evaluates the event against all active Sigma rules for the configured log category.
3. On a match, the monitor creates a raw finding and hands it to Ruleset Management, which queues it for enrichment. The raw finding itself is not stored unless `plugins.alerting.alert_finding_enabled` is `true`.
4. The enrichment step asynchronously fetches the triggering event source and the matching rule's metadata, assembles the enriched document, and bulk-indexes it into `wazuh-findings-v5-{category}*`.

Enrichment is **fire-and-forget**: it never blocks the Ruleset Management write path and failures are logged without propagating to the caller.

See [Architecture](architecture.md) for the data flow, and the development guide for implementation details.

## API

Most endpoints (detectors, alerts, findings, correlations, and integrations — `logtype` in the upstream API) are inherited from the upstream OpenSearch Security Analytics plugin — see the [OpenSearch API reference](https://opensearch.org/docs/3.6/security-analytics/api-tools/) for those. Wazuh-specific additions and modifications:

- **Case management update** (`PUT /_plugins/_security_analytics/findings/_update`) — see [Case management](case-management.md).
- **Standard and Custom rules in one detector** and the **per-detector rule and detector-count limits** — see [Combining Standard and Custom rules](#combining-standard-and-custom-rules) and [Detector constraints](#detector-constraints) above.
- **Detector updates** (`PUT /_plugins/_security_analytics/detectors/{detector_id}`) — a detector provisioned from the CTI catalog accepts a change to `enabled` and nothing else, since each content update rebuilds it from the catalog. See [Enabling and disabling detectors](#enabling-and-disabling-detectors) for who may do it and what a disabled detector costs.
