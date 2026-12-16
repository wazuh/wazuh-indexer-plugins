# Troubleshooting

Common issues and diagnostic procedures for the Content Manager plugin.

## Common errors

### "Cannot reach the Wazuh Engine: its API socket is not available"

The Wazuh Engine is not running or the Unix socket is not accessible.

Resolution:
1. Check the socket file exists:
   ```bash
   ls -la /usr/share/wazuh-indexer/engine/sockets/engine-api-http.sock
   ```

2. Ensure the Wazuh Indexer process has permission to access the socket file.

### Subscription content is not synchronized

No CTI access token has been registered, so the instance synchronizes only the public content. `GET /_plugins/_content_manager/subscription` reports `"is_registered": false` in this state.

#### Resolution

Register credentials by posting the CTI access token:
```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/subscription" \
  -H 'Content-Type: application/json' \
  -d '{
    "access_token": "<your-cti-access-token>"
  }'
```

A successful registration returns `{"message":"Access token received successfully.","status":201}`. The token is persisted in `.wazuh-internal-state` and loaded into memory immediately, and a content update starts to apply the subscription plan. The node log shows `Access token registered; content update started to apply the environment's plan.`, or, if an update was already running, that a new one starts once it ends. With `plugins.content_manager.catalog.update_on_schedule` set to `false`, no update starts on its own: run `POST /_plugins/_content_manager/update`.

### "Unable to retrieve the subscription plan from the CTI Console"

`GET /_plugins/_content_manager/subscription` answers `502` with this message when the plan can't be fetched from the CTI Console: the Console is unreachable, the request timed out, or the Console answered `429` or `5xx`. A registered instance keeps its stored token, so it stays registered and keeps its current content. The node log shows the cause in a `Could not retrieve the subscription plan from the CTI Console` warning. For an unregistered instance the log shows `Couldn't obtain catalog plans from CTI` instead; an installation without Internet access always gets this answer, and keeps the content loaded from the snapshots. The same kind of outage during a synchronization logs `Token exchange failed for resource [...] (...). The access token is kept.` (that pass is retried) or `Keeping the current data source.` (the pass carries on with the current content).

#### Resolution

Check that the node can reach the URL in `plugins.content_manager.cti.api`, then repeat the request. You don't need to register again. The credentials are only deleted when the CTI Console rejects the token with `401`; `GET /subscription` then reports `"is_registered": false`.

### Every consumer shows `running` after a plan change

This is expected while the content of the new plan is prepared. After a subscription plan change, every consumer whose data source changes reports `running` under its new data source, with `local_offset` `0`, until the content of all of them is ready and switched in one operation. The previous content stays live meanwhile. A full plan change usually takes several minutes, mostly to download the vulnerabilities and IoCs, and temporarily needs disk space for a second copy of the content. See [Plan change handling](architecture.md#plan-change-handling-bluegreen-swap).

If the new content cannot be prepared, the consumers return to their previous data source and content, and the change is retried on every sync. The node log shows why, in a `could not be prepared` or `could not be determined` warning, or a `Failed to prepare the new content of consumers` error. Consumers that stay `running` with `local_offset` `0` across several syncs belong to a swap that was interrupted, for example by a restart, and could not be redone yet; the log shows the same messages, and a `waiting for a swap to complete` warning for each of them. The next sync redoes an interrupted swap; to redo it without waiting for the scheduled sync, trigger a sync on demand as shown in [Sync not running](#sync-not-running).

### No detectors while the ruleset consumer is in sync

`GET _plugins/_security_analytics/detectors/_search` returns fewer detectors than the integrations that have rules, while the ruleset consumer is `ready` with equal offsets and an empty `pending_sync_phases`. No findings are produced for the integrations without a detector.

Every sync checks that each integration with enabled rules has its detector. When some are missing, it syncs the integrations, rules and detectors to Ruleset Management again, and the node log shows a `detector(s) missing from the Security Analytics plugin although nothing is pending` warning that lists them. If the detectors can't be created, `detectors` stays in `pending_sync_phases` and the sync retries it, as for any other failed phase.

#### Resolution

Wait for the next scheduled sync, or trigger one on demand as shown in [Sync not running](#sync-not-running). If the warning repeats with the same integrations, look in the log for the error that keeps their detectors from being created, for example missing `wazuh-events-v5-*` source indices. The check is skipped while `plugins.content_manager.catalog.create_detectors` is `false`.

### The ruleset consumer lists `engine_load`

The ruleset consumer is `ready` with equal offsets, but `pending_sync_phases` lists `engine_load`: the content is synced, and the engine of at least one node is not running it. The dashboard shows the ruleset feed as **Retry pending**. `engine_load_error` tells which node failed and why:

```bash
curl -sk -u admin:<password> "https://localhost:9200/.wazuh-cti-consumers/_doc/cti:catalog:consumer:ruleset?filter_path=_source.pending_sync_phases,_source.engine_load_error"
```

The node keeps retrying the load on its own, after 5 seconds and then with a delay that doubles up to 5 minutes, and the entry is removed as soon as its engine accepts the space. On that node, the log shows each failed attempt as `Engine load for standard space returned status [...]`.

#### Resolution

- `reason` `refused`: the engine rejected the policy built from the content, and `message` names the asset it could not build. An engine older or newer than the content is a usual cause, for example `Operation builder 'kvdb_get' not found` when the content still uses a helper the engine renamed. Update the content, with a scheduled sync or one triggered as shown in [Sync not running](#sync-not-running), or align the engine and Indexer versions on that node.
- `reason` `unreachable`: the engine of that node is not running or its socket cannot be used. See ["Cannot reach the Wazuh Engine: its API socket is not available"](#cannot-reach-the-wazuh-engine-its-api-socket-is-not-available) and [Socket file not found](#socket-file-not-found).

A node that leaves the cluster is no longer listed. If it rejoins and its engine still fails, it is listed again.

### A consumer lists `skipped_changes`

The IoC or vulnerabilities consumer is `ready` with equal offsets, and its document has a `skipped_changes` field. Wazuh CTI published changes to documents that the content loaded from its snapshot does not have, usually because the snapshot and the change stream disagree. The sync skipped those changes and applied the rest, so the content is usable and, for IoCs, loaded into the engine; only the skipped documents are missing or out of date. Each skipped change is logged:

```
[WARN ][c.w.c.c.c.s.UpdateServiceImpl] [node-1] Skipping offset [1616756] of consumer [cti:catalog:consumer:iocs] (type=UPDATE, resource=15f46015-dde3-5171-ba9d-415e9e2675ba): the document was not found.
```

```bash
curl -sk -u admin:<password> "https://localhost:9200/.wazuh-cti-consumers/_doc/cti:catalog:consumer:iocs?filter_path=_source.status,_source.local_offset,_source.skipped_changes"
```

#### Resolution

Nothing is needed for the sync to continue. A skipped document stays missing until Wazuh CTI publishes it again or the content is next loaded from a snapshot, which also removes `skipped_changes`. If the count keeps growing on every sync, report the offsets to Wazuh: the CTI content itself is inconsistent.

The ruleset consumer does not skip changes: a ruleset change whose document is missing still makes the consumer `failed`.

### Sync not running

Content is not being updated despite having a valid subscription.

#### Diagnosis

1. Check consumer state and offsets:
   ```bash
   curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET \
     "https://127.0.0.1:9200/.wazuh-cti-consumers/_search?pretty"
   ```

   If `local_offset` equals `remote_offset`, the content is already up-to-date.

2. Check the sync job is registered and enabled:
   ```bash
   curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET \
     "https://127.0.0.1:9200/.wazuh-content-manager-jobs/_search?pretty"
   ```

   Verify the `wazuh-catalog-sync-job` document has `"enabled": true` and that its schedule interval matches your configuration. The plugin keeps this document in step with the settings automatically, so a mismatch means reconciliation has not run — check the log for a `Catalog Sync Job reconciled` entry rather than editing the document by hand.

3. Check the effective value of the scheduled sync setting. It can be set in `opensearch.yml`:
   ```yaml
   plugins.content_manager.catalog.update_on_schedule: true
   ```

   It is also dynamic, and a value set through the Cluster Settings API overrides `opensearch.yml`, so check there too:
   ```bash
   curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET \
     "https://127.0.0.1:9200/_cluster/settings?pretty"
   ```

   When the setting is disabled, every scheduled run is refused and logged:
   ```
   INFO   ... Scheduled catalog synchronization (ID: wazuh-catalog-sync-job) skipped: plugins.content_manager.catalog.update_on_schedule is false.
   ```

4. Trigger a manual sync to test:
   ```bash
   curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
     "https://127.0.0.1:9200/_plugins/_content_manager/update"
   ```

### Engine validation rejects a temporary field

**Symptoms:** Creating or updating a decoder (or any resource with a `check`/`detection` expression) fails with an Engine validation error naming a field that looks correct, for example:

```
{"message":"Engine validation failed. Failed to validate resource of type 'decoder': Validation failed for 'decoder': Failed to build operation 'tmp_json.event.action: string_eq(\"netflow_flow\")': Field 'tmp_json.event.action' is not defined in WCS schema and is not a temporary field (root must start with '_')","status":400}
```

**Cause:** The Engine validates every field referenced in a `check` or `detection` expression against the Wazuh Common Schema (WCS). A field that is intentionally temporary — used only during decoding and not part of the final normalized event — is not in WCS by definition, so the Engine only accepts it if it's prefixed with an underscore.

#### Resolution

Prefix temporary fields with `_` in both the check expression and anywhere else the field is referenced within the same resource:

```json
{
  "check": [
    {
      "_tmp_json.event.action": "string_eq(\"netflow_flow\")"
    }
  ]
}
```

Fields that are part of WCS (e.g., `event.action`, `source.ip`) never need the underscore prefix — only add it for genuinely temporary, decoder-internal fields.

### Socket file not found

The Unix socket used for Engine communication does not exist.

**Expected path:** `/usr/share/wazuh-indexer/engine/sockets/engine-api-http.sock`

#### Resolution

1. Verify the Wazuh Engine is installed and running.
2. Check the Engine configuration for the socket path.
3. Ensure the `engine/sockets/` directory exists under the Wazuh Indexer installation path.

### Sync fails with a request timeout or a closed connection

A synchronization pass fails and the log shows a timeout or a closed connection on a CTI request, e.g.:

```
Error during content update: Timeout deadline: 10000 MILLISECONDS, actual: 10000 MILLISECONDS
```

This means every attempt at the request failed: the response took longer than `plugins.content_manager.client.timeout`, or the connection was closed or reset before it arrived. The client retries these errors, and HTTP 429 responses, with backoff (see [CTI request retries](configuration.md#cti-request-retries)), so a transient failure recovers within the pass.

#### Resolution

1. If the failure is transient, no action is needed — the request is retried and the next scheduled sync resumes from the last checkpoint (no data is lost or duplicated).
2. If the failure persists across passes, the CTI API stays slow or rate-limited, or keeps dropping the connection, for longer than the retry budget. Increase `plugins.content_manager.client.max_retries` and/or `plugins.content_manager.client.retry_backoff_base_seconds`, or `plugins.content_manager.client.timeout` for a slow link.
3. Look for the warnings `CTI API request [...] failed (...); retrying in {}s` and `CTI API rate-limited request [...] (HTTP 429); retrying in {}s` in the logs to confirm the retry path is engaging.

### Sync fails behind an HTTP proxy

The node reaches the internet only through an HTTP proxy, and every synchronization pass fails with `did not fully synchronize this pass (unreachable feed, ...)` warnings. The line logged before them tells the cause:

- `Couldn't obtain consumer from CTI: Timeout deadline: 10000 MILLISECONDS, ...`, after `retrying in 30s` warnings, while the proxy logs no request from the node: the node connects directly instead of through the proxy.
- `Couldn't obtain consumer from CTI: ... Connect to http://<PROXY_HOST>:<PROXY_PORT> ... failed: Connection refused`: nothing listens on the proxy address that the node has. The node never falls back to a direct connection.
- `Couldn't obtain consumer from CTI: HTTP 407`: the proxy asks for credentials, or rejects the ones in `https.proxyUser` and `https.proxyPassword`.
- `Couldn't obtain consumer from CTI: HTTP 403`: the proxy refuses the connection to the CTI host. A `502` or `503` usually means that the proxy could not reach it.
- `PKIX path building failed`: the proxy intercepts TLS, and its CA is not trusted.

Behind a proxy, these statuses are the proxy's answer to the `CONNECT` request, not CTI's.

#### Resolution

1. Check that the running Wazuh Indexer has the proxy properties. If the command prints nothing, add them as described in [Outbound HTTP proxy](configuration.md#outbound-http-proxy) and restart the node. `-Dhttp.proxyHost` and `-Dhttp.proxyPort` alone are not enough, because CTI uses HTTPS:

   ```bash
   ps -o args= -u wazuh-indexer | tr ' ' '\n' | grep -E '^-Dhttps\.proxy(Host|Port|User)='
   ```

2. For a `407`, set `https.proxyUser` and `https.proxyPassword`. For a `403`, allow `CONNECT` to port 443 of the CTI hosts on the proxy. For `PKIX path building failed`, add the CA of the proxy to a truststore.
3. Trigger a sync on demand, as shown in [Sync not running](#sync-not-running), and check that the proxy logs a `CONNECT` to the CTI host with the `Wazuh Indexer <version tag>` User-Agent.

If `/var/log/wazuh-indexer/wazuh-engine.log` shows `Cannot download manifest from '.../maxmind_geoip/manifest.json'`, the Wazuh Engine is not using the proxy for its GeoIP databases: set `https_proxy` and `no_proxy` in the environment file of the service. If the warning ends in `SSL peer certificate or SSH remote key was not OK`, the proxy intercepts TLS: add its CA to the trust store of the operating system.

### Resource creation fails with a missing `indices:admin/create` permission

A `POST` to `/rules`, `/decoders`, `/integrations`, `/kvdbs` or `/filters` returns HTTP 429 with
`Too many concurrent requests creating this resource. Please retry.` even though there is no
concurrency, and the indexer log shows the security plugin denying `indices:admin/create` on the lock
index for the requesting user:

```
[INFO ][o.o.s.p.PrivilegesEvaluatorImpl] No index-level perm match for User [name=<caller>, ...]
  Resolved [... allIndices=[.wazuh-content-manager-resource-locks] ...]:
  Insufficient permissions for the referenced index [Action [indices:admin/create]]
[WARN ][c.w.c.t.AbstractTransportCreateAction] Failed to acquire resource-creation lock for [integration]:
  no permissions for [indices:admin/create] and User [name=<caller>, ...]
```

The `.wazuh-content-manager-resource-locks` index is created at node startup and every operation on
it runs as the plugin, so this can only happen on a node that never completed that startup step
(check the log for `Failed to create .wazuh-content-manager-resource-locks index, due to: ...`).

Note that the index is hidden and has no alias, so its absence cannot be confirmed with
`_cat/aliases` or a plain `_cat/indices`.

#### Resolution

1. Confirm whether the index exists:

   ```bash
   curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET "https://127.0.0.1:9200/_cat/indices/.wazuh-content-manager-resource-locks?expand_wildcards=all&v"
   ```

2. If it is missing, restart the node — the plugin recreates it during initialization — and check the
   startup log for the reason it failed the first time (a red cluster or a node still joining are the
   usual causes).
3. If a restart is not an option, create it manually with an account that holds
   `indices:admin/create` (for example `admin`, as below). Only the `acquired_at` field is
   needed:

   ```bash
   curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT "https://127.0.0.1:9200/.wazuh-content-manager-resource-locks" \
     -H 'Content-Type: application/json' -d '{
       "settings": { "index": { "number_of_replicas": 0, "auto_expand_replicas": "0-1", "hidden": true, "refresh_interval": "-1" } },
       "mappings": { "dynamic": "strict", "properties": { "acquired_at": { "type": "long" } } }
     }'
   ```

4. Do **not** add `indices:admin/create` to the user's role to work around this. No role needs
   index-level privileges on the lock index — see
   [Access control — Plugin-internal indices](../../security/access-control.md#plugin-internal-indices).

## Diagnostic commands

### Check consumer state

View synchronization state for all content contexts:

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET \
  "https://127.0.0.1:9200/.wazuh-cti-consumers/_search?pretty"
```

Example output:

```json
{
  "hits": {
    "hits": [
      {
        "_id": "cti:catalog:consumer:ruleset",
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
      },
      {
        "_id": "cti:catalog:global",
        "_source": {
          "last_checked_at": "2026-11-30T14:40:30.748Z"
        }
      }
    ]
  }
}
```

- `status == ready`: Sync is complete; content is safe to read.
- `status == running`: Sync is in progress. If this persists after a sync should have finished, the node process may have been interrupted (e.g. killed) mid-cycle without a chance to record `failed`.
- `status == failed`: The previous sync cycle was interrupted by an unexpected exception. Check the Content Manager logs around the time this consumer was last synced; the job retries automatically on its next scheduled run.
- `local_offset == remote_offset`: Content is up-to-date. While the consumer is `running`, the sync has no changes left to apply: it is checking for new ones or finishing its post-sync work.
- `local_offset < remote_offset`: Content needs updating. While the consumer is `running`, `remote_offset` is the offset the sync in progress updates to.
- `updated_at`: when a sync last changed the consumer's content. A sync that finds nothing new leaves it as it is.
- `last_checked_at` (on the `cti:catalog:global` document): when Wazuh CTI last answered a request for changes. If it is much older than the sync interval (`plugins.content_manager.catalog.sync_interval`), either the sync job is not running (see [Sync not running](#sync-not-running)) or the Indexer cannot reach Wazuh CTI: look for the CTI API entries in the [logs](#log-monitoring).
- `local_offset == 0`: Content has never been synced (snapshot required). With status `running` during a plan change, none of the new plan's content is live yet: it is being prepared (see [Every consumer shows `running` after a plan change](#every-consumer-shows-running-after-a-plan-change)).
- `pending_sync_phases`: for the ruleset consumer, lists which of `integrations`, `rules`, and `detectors` still have to be synced to Ruleset Management and are retried on the next scheduled sync. They are recorded before the content changes and the ones that succeeded are removed when the sync ends, so a sync cut by a restart leaves them all listed. Empty means nothing is owed; a sync with nothing pending still recreates the detectors if any are missing (see [No detectors while the ruleset consumer is in sync](#no-detectors-while-the-ruleset-consumer-is-in-sync)). For the IoC consumer, it lists `ioc_load` while the IoC type hashes and the load of the IoCs into the engine are still owed: a sync cut by a restart or a failure leaves it listed, and the next sync runs it even without new CTI content. For the ruleset consumer, it also lists `engine_load` while the engine of some node refuses the `standard` space or cannot be reached (see [The ruleset consumer lists `engine_load`](#the-ruleset-consumer-lists-engine_load)).
- `skipped_changes`: for the IoC and vulnerabilities consumers, the changes skipped because the document they update was not in the content: how many since the last snapshot load (`count`) and the newest 100 `offsets`. Absent when none were skipped (see [A consumer lists `skipped_changes`](#a-consumer-lists-skipped_changes)).
- `engine_load_error`: present only while `engine_load` is listed. It tells why the last load failed: `reason` (`refused` or `unreachable`), the engine's `message`, the `node` that failed and `failed_at`; `nodes` holds the failure of each failing node.

### Check sync job

View the periodic sync job configuration:

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET \
  "https://127.0.0.1:9200/.wazuh-content-manager-jobs/_search?pretty"
```

### Count content documents

Check how many rules, decoders, etc. have been indexed:

```bash
# Rules
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET "https://127.0.0.1:9200/wazuh-threatintel-rules/_count?pretty"

# Decoders
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET "https://127.0.0.1:9200/wazuh-threatintel-decoders/_count?pretty"

# Integrations
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET "https://127.0.0.1:9200/wazuh-threatintel-integrations/_count?pretty"

# KVDBs
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET "https://127.0.0.1:9200/wazuh-threatintel-kvdbs/_count?pretty"

# IoCs
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET "https://127.0.0.1:9200/wazuh-threatintel-enrichments/_count?pretty"
```

## Job scheduling on startup

During node startup, the catalog sync job and the update check job both require the `.wazuh-content-manager-jobs` index to reach yellow status with at least one active shard before they can register their job documents. On a freshly initialized or resource-constrained cluster this can time out, producing entries like:

```
INFO   ... Failed to schedule Telemetry Ping Job: Index .wazuh-content-manager-jobs not ready
INFO   ... Retrying Telemetry Ping Job (attempt 1/3) in 15s.
```

The plugin automatically retries each registration up to `plugins.content_manager.job_schedule.max_retries` times (default 3) with a linear backoff of `plugins.content_manager.job_schedule.retry_backoff_seconds` × attempt (default 15 s, so 15 s, 30 s, 45 s). Each attempt logs the failure reason and the scheduled retry delay at `INFO` — these are expected during startup and do not require action.

If all retries fail, the plugin logs `ERROR ... Giving up scheduling <job> after N attempts.` and the job will only be retried on the next node start. Raising `plugins.content_manager.job_schedule.max_retries` gives a slow-starting cluster more room. A persistent failure usually indicates the cluster cannot allocate shards — check cluster health with `GET _cluster/health` and verify index allocation settings.

## Log monitoring

Content Manager logs are part of the Wazuh Indexer logs. Use the following patterns to filter relevant entries:

```bash
# General Content Manager activity
grep -i "content.manager\|ContentManager\|CatalogSync" \
  /var/log/wazuh-indexer/wazuh-cluster.log

# Sync job execution
grep -i "CatalogSyncJob\|consumer-sync" \
  /var/log/wazuh-indexer/wazuh-cluster.log

# CTI API communication
grep -i "cti\|CTIClient" \
  /var/log/wazuh-indexer/wazuh-cluster.log

# Engine socket communication
grep -i "engine.*socket\|EngineClient" \
  /var/log/wazuh-indexer/wazuh-cluster.log

# Errors only
grep -i "ERROR.*content.manager" \
  /var/log/wazuh-indexer/wazuh-cluster.log
```

## Resetting content

To force a full re-sync from snapshot, delete the consumer state documents and restart the indexer:

```bash
# Delete consumer state (forces snapshot on next sync)
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/.wazuh-cti-consumers/_delete_by_query?refresh=true" \
  -H 'Content-Type: application/json' \
  -d '{"query": {"match_all": {}}}'

# Restart indexer to trigger sync
systemctl restart wazuh-indexer
```

> **Warning**: This will re-download and re-index all content from scratch. Use only when troubleshooting persistent sync issues.
