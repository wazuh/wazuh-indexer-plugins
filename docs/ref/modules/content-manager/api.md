# API reference

The Content Manager plugin exposes a REST API under `/_plugins/_content_manager/`. All endpoints require authentication. The full machine-readable specification is available in [`openapi.yml`](https://github.com/wazuh/wazuh-indexer-plugins/blob/main/plugins/content-manager/openapi.yml).

## Sections

- [Timestamps on create and update](#timestamps-on-create-and-update)
- [YAML content-type support](#yaml-content-type-support)
- [Subscription management](#subscription-management)
- [Content updates](#content-updates)
- [Logtest](#logtest)
- [Policy](#policy)
- [Rules](#rules)
- [Decoders](#decoders)
- [Filters](#filters)
- [Sigma filters](#sigma-filters)
- [Integrations](#integrations)
- [KVDBs](#kvdbs)
- [Promotion](#promotion)
- [Spaces](#spaces)
- [Version check](#version-check)

---

## Timestamps on create and update

Rules, decoders, filters, integrations, KVDBs, and the policy all accept optional `date` and `modified` fields inside their metadata object, but the two fields behave differently depending on whether the request is a create or an update:

- **On create** — both `date` and `modified` are optional. If provided, the value is used as-is; if omitted, the server generates it from the current time.
- **On update** — `date` is always read-only: any caller-supplied value is ignored, and the resource's original creation date is preserved from the existing document. `modified` still accepts a caller-supplied value; if omitted, the server generates it from the current time.

If provided, either value is stored as-is — the plugin does not validate or reformat it beyond what the underlying index mapping requires (`strict_date_optional_time||epoch_millis`). A malformed value fails the request with `400 Bad Request`.

---

## YAML content-type support

The **Decoders**, **KVDBs**, and **Filters** endpoints accept requests with `Content-Type: application/yaml` in addition to the standard `Content-Type: application/json`. The other endpoints, **Sigma filters** included, take JSON only. When using YAML, the request body uses the same envelope structure as JSON — the only difference is the serialization format.

### Envelope structure

Both JSON and YAML requests use the same envelope:

#### JSON example

```json
{
  "integration": "<uuid>",
  "resource": {
    "metadata": { "title": "My Decoder", "author": "Wazuh" },
    "name": "decoder/my-decoder/0",
    "enabled": true
  }
}
```

#### Equivalent YAML example

```yaml
---
integration: <uuid>
resource:
  metadata:
    title: "My Decoder"
    author: "Wazuh"
  name: decoder/my-decoder/0
  enabled: true
```

For resource types that do not require an `integration` field (e.g., Filters, which use `space` instead), the corresponding field appears at the top level of the envelope in both formats.

### YAML field in responses

When a Decoder, KVDB, or Filter is created or updated, a `yaml` field is stored alongside the `document` in the indexed record. This field contains a YAML representation of the resource content:

- **YAML requests**: the `yaml` field is generated from the `resource` subtree of the parsed envelope.
- **JSON requests**: the `yaml` field is auto-generated from the resource content.

### Type fidelity

YAML parsing preserves numeric type fidelity. Floating-point values like `5.0` are stored as `5.0` in both the `yaml` field and the `document` field — they are not coerced to integers.

### Supported endpoints

- **`/_plugins/_content_manager/decoders`** (POST, PUT) — YAML supported.
- **`/_plugins/_content_manager/kvdbs`** (POST, PUT) — YAML supported.
- **`/_plugins/_content_manager/filters`** (POST, PUT) — YAML supported.
- **`/_plugins/_content_manager/integrations`** (POST, PUT) — JSON only.
- **`/_plugins/_content_manager/rules`** (POST, PUT) — JSON only.
- **`/_plugins/_content_manager/policy/{space}`** (PUT) — JSON only.

---

## Subscription management

### Store CTI credentials

Stores the provided CTI access token in the `.wazuh-internal-state` hidden index and loads it into memory. If the index does not exist it is recreated automatically before writing.

Once the token is stored, the node starts a content update in the background to apply the environment's plan, without waiting for the next scheduled synchronization. Each consumer whose plan provides a different data source is moved to it through a [blue/green swap](architecture.md#plan-change-handling-bluegreen-swap); the rest are updated as usual. If an update is already running, it may have looked the plan up before the token was stored, so a new one starts once it ends. The response does not wait for the update. No update is started when `plugins.content_manager.catalog.update_on_schedule` is `false`; run [`POST /update`](#trigger-manual-sync) to apply the plan.

> To find out whether the current user is allowed to register, without registering, see [Check registration permission](#check-registration-permission).

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/subscription`

#### Request body

- **`access_token`** (String, required) — the CTI access token used to authenticate against the CTI API.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/subscription" \
  -H 'Content-Type: application/json' \
  -d '{
    "access_token": "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS"
  }'
```

#### Example response

```json
{
  "message": "Access token received successfully.",
  "status": 201
}
```

#### Status codes

- **201** — credentials stored successfully.
- **400** — missing or empty `access_token` field.
- **412** — a required precondition is not met (for example, the credentials index is not declared as a system index — see `plugins.security.system_indices.indices` in `opensearch.yml`).
- **500** — internal error.

---

### Check registration permission

Answers whether the current user is allowed to register a CTI subscription, without registering one. Intended for callers that need to decide before starting the CTI OAuth device flow, since approving that flow creates the environment on the CTI side and an authorization failure afterwards leaves it orphaned.

The check is performed with the `perform_permission_check` query parameter, which is provided natively by the OpenSearch security plugin for any REST endpoint. The permission evaluated is the same one a real registration requires: `plugin:content_manager/subscription/post`, mapped to the `cluster:admin/content_manager/subscription/create` action. No default role holds it — out of the box only `all_access` does.

> The request has **no side effects**: the security plugin answers before the action executes, so no CTI API call is made and no credentials are written. It is idempotent and safe to call repeatedly.

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/subscription`

#### Query parameters

- **`perform_permission_check`** (Boolean, optional, default `false`) — when `true`, return the authorization decision instead of registering a subscription. An empty value is treated as `true`.

#### Request body

None. The body is not read in this mode, and `access_token` is not required.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/subscription?perform_permission_check=true"
```

#### Example response (allowed)

```json
{
  "accessAllowed": true,
  "missingPrivileges": []
}
```

#### Example response (denied)

```json
{
  "accessAllowed": false,
  "missingPrivileges": ["cluster:admin/content_manager/subscription/create"]
}
```

#### Status codes

- **200** — decision returned. Both the allowed and the denied case use this status.
- **401** — missing or invalid credentials.

> **Note**: This mode always responds with `200`; the outcome is carried by the `accessAllowed` field. Branch on that field, not on the status code. The `missingPrivileges` array contains raw action names intended for logs and support, not for display to end users.

The response fields are produced by the security plugin and are therefore camelCase, identical on every endpoint that supports this parameter.

---

### Get CTI subscription status

Returns the current subscription status and active plan. For registered instances the plan comes from the authenticated CTI endpoint; for unregistered instances, the public plan is returned.

If the public plan of an unregistered instance can't be fetched from the CTI Console, the response is a `502`, as for a registered instance. This is the answer of an installation without Internet access. The plan lookup waits at most `plugins.content_manager.cti.console.timeout` seconds to connect to each address of the CTI host, so a network that drops the packets gets this answer within that time per address.

For registered instances, `message.environment` holds the whole answer of the CTI Console to `GET /api/v1/platform/environments/me`, such as the environment name, its registration date (`registered_at`), its plans and its subscriptions. It is passed through as received: fields are not renamed, filtered or reordered, `null` values are kept, and fields the CTI Console adds later appear without a plugin change. Values are kept as parsed JSON: strings, booleans, integers and `null` are returned exactly as received, while a decimal number is re-emitted from its parsed value, so `1.50` is returned as `1.5`. It comes from the same CTI Console request as the plan, is not stored, and is omitted for unregistered instances.

> If the CTI Console rejects the stored token with `401` (expired or revoked), the credentials document is deleted automatically, the in-memory token is cleared, and the response falls back to the public plan as if the instance were unregistered.
>
> Any other failure to fetch the plan, such as a network error, a timeout, a `429` or a `5xx` from the CTI Console, keeps the token: the instance stays registered and the response is a `502`. Content synchronization follows the same rule: only a rejected token (`401`, or `400 unauthorized_client` from the token exchange) makes a registered instance fall back to the public content. If the plan lookup fails, the synchronization keeps the current content source and carries on with it. If the token exchange that signs the content URLs fails, the token is kept, and that synchronization pass fails as if the feed were unreachable and is retried. In neither case is the instance switched back to the public content.

#### Request

- Method: `GET`
- Path: `/_plugins/_content_manager/subscription`

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET \
  "https://127.0.0.1:9200/_plugins/_content_manager/subscription"
```

#### Example response (registered)

```json
{
  "message": {
    "plan": {
      "name": "Pro",
      "is_public": false
    },
    "is_registered": true,
    "environment": {
      "name": "environment-01",
      "registered_at": "2026-02-14T09:30:00Z",
      "organization": { "name": "Acme Corp" },
      "plans": [
        {
          "name": "Pro",
          "is_public": false,
          "features": [
            {
              "name": "Vulnerability CVE Stream",
              "description": "Delta updates for vulnerability entries in the Wazuh CTI catalog.",
              "resource": "https://cti.dev.cloud.wazuh.com/api/v1/catalog/contexts/vulnerabilities_vdp/consumers/vdp_v1",
              "type": "cti:catalog:consumer:vulnerabilities"
            }
          ]
        }
      ],
      "subscriptions": [
        {
          "plan": "Pro",
          "interval": "year",
          "started_at": "2026-03-01T10:00:00Z",
          "renews_at": "2027-03-01T10:00:00Z",
          "expires_at": null,
          "past_due_ends_at": null
        }
      ]
    }
  },
  "status": 200
}
```

#### Example response (unregistered)

```json
{
  "message": {
    "plan": {
      "name": "Open",
      "is_public": true
    },
    "is_registered": false
  },
  "status": 200
}
```

#### Example response (plan unavailable)

```json
{
  "message": "Unable to retrieve the subscription plan from the CTI Console. The registration is unchanged; try again later.",
  "status": 502
}
```

#### Status codes

- **200** — subscription status returned successfully.
- **500** — internal error.
- **502** — the plan could not be fetched from the CTI Console. A registered instance keeps its stored token; retry later.

---

### Delete CTI credentials

Clears the stored CTI access token document from the credentials index and clears the in-memory token. The credentials index is preserved. After this operation the instance is unregistered. If the credentials index does not exist the operation succeeds without error.

> To find out whether the current user is allowed to delete the credentials, without deleting them, see [Check deletion permission](#check-deletion-permission).

#### Request

- Method: `DELETE`
- Path: `/_plugins/_content_manager/subscription`

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X DELETE \
  "https://127.0.0.1:9200/_plugins/_content_manager/subscription"
```

#### Example response

```json
{
  "message": "Credentials removed",
  "status": 200
}
```

If no credentials are stored, for example because the environment was never registered, the deletion also answers `200`, with the message `No credentials to remove`.

#### Status codes

- **200** — credentials removed successfully, or there were none to remove.
- **500** — internal error.

---

### Check deletion permission

Answers whether the current user is allowed to delete the CTI credentials, without deleting them. Intended for callers that decide whether to offer the deletion at all, such as a button that removes the stored token.

The check uses the same `perform_permission_check` query parameter as [Check registration permission](#check-registration-permission). The permission evaluated is the same one a real deletion requires: `plugin:content_manager/subscription/delete`, mapped to the `cluster:admin/content_manager/subscription/delete` action. No default role holds it — out of the box only `all_access` does.

> The request has **no side effects**: the stored token is never removed in this mode. With the security plugin disabled the answer is `accessAllowed: true`, and the token is kept as well. It is idempotent and safe to call repeatedly.

#### Request

- Method: `DELETE`
- Path: `/_plugins/_content_manager/subscription`

#### Query parameters

- **`perform_permission_check`** (Boolean, optional, default `false`) — when `true`, return the authorization decision instead of deleting the credentials. An empty value is treated as `true`.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X DELETE \
  "https://127.0.0.1:9200/_plugins/_content_manager/subscription?perform_permission_check=true"
```

#### Example response (allowed)

```json
{
  "accessAllowed": true,
  "missingPrivileges": []
}
```

#### Example response (denied)

```json
{
  "accessAllowed": false,
  "missingPrivileges": ["cluster:admin/content_manager/subscription/delete"]
}
```

#### Status codes

- **200** — decision returned. Both the allowed and the denied case use this status.
- **401** — missing or invalid credentials.

> **Note**: This mode always responds with `200`; the outcome is carried by the `accessAllowed` field. Branch on that field, not on the status code. The `missingPrivileges` array contains raw action names intended for logs and support, not for display to end users.

---

## Content updates

### Trigger manual sync

Triggers an immediate content synchronization with the CTI API. A registered instance synchronizes the content of its subscription plan; an unregistered one synchronizes the public content.

With `offline=true`, the update does not contact the CTI API. Instead, every consumer that has a snapshot file (`ruleset.zip`, `iocs.zip` or `vulnerabilities.zip`) in the `plugins/wazuh-indexer-content-manager/snapshots` directory of the node that receives the request is reloaded from that file, whatever its current offset. Consumers without a file are left as they are. This is how air-gapped deployments are kept up to date; see [Offline content updates](offline-update.md).

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/update`

#### Parameters

| Name | In | Type | Required | Description |
|---|---|---|---|---|
| `offline` | query | boolean | No | Load the snapshot files placed in the snapshots directory of the node instead of synchronizing with the CTI API. Defaults to `false`. |

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/update"
```

#### Example response (accepted)

```json
{
  "message": "The update request has been accepted for processing.",
  "status": 202
}
```

#### Example response (update in progress)

```json
{
  "message": "A content update is already in progress.",
  "status": 409
}
```

#### Example request (offline update)

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/update?offline=true"
```

#### Example response (offline update without snapshot files on the node)

```json
{
  "message": "No snapshot file to load in [plugins/wazuh-indexer-content-manager/snapshots] on node [node-1]. Place the new snapshot files in that directory, on every node, before requesting an offline update.",
  "status": 400
}
```

#### Status codes

- **202** — update request accepted for processing.
- **400** — `offline=true` was requested but the node has no snapshot file to load, or the `offline` value is not a boolean.
- **403** — on-demand updates are disabled (`plugins.content_manager.catalog.update_on_demand: false`); returned for every caller, regardless of role.
- **409** — a content update is already in progress.
- **500** — internal error during sync.

---

## Logtest

### Execute logtest

Sends a log event to the Wazuh Engine for analysis. If an `integration` ID is provided, the integration's Sigma rules are also evaluated against the normalized event via the Ruleset Management plugin. If `integration` is omitted, only the normalization step is performed and the `detection` section is returned with `status: "skipped"`.

> **Note**: A testing policy must be loaded in the Engine for logtest to execute successfully. Load a policy via the policy promotion endpoint. When an integration is specified, it must exist in the specified space.

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/logtest`

#### Request body

- **`integration`** (String, optional) — ID of the integration to test against. If omitted, only normalization is performed.
- **`space`** (String, required) — `"test"`, `"standard"`, or `"custom"`.
- **`queue`** (Integer, required) — queue number for logtest execution.
- **`location`** (String, required) — log file path or logical source location.
- **`event`** (String, required) — raw log event to test.
- **`metadata`** (Object, optional) — optional metadata passed to the Engine.
- **`trace_level`** (String, optional) — trace verbosity: `NONE`, `ASSET_ONLY`, or `ALL`. Defaults to `NONE`.
- **`sigma_filters`** (String, optional) — whose [Sigma filters](../ruleset-management/sigma-filters.md) apply to the evaluated rules: `test`, `custom` or `none`. When omitted, a `test` run applies the Test filters and a `standard` or `custom` run the Custom ones, as the detectors do. Any other value is rejected with a 400. The field is not forwarded to the Engine.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/logtest" \
  -H 'Content-Type: application/json' \
  -d '{
    "integration": "a0b448c8-3d3c-47d4-b7b9-cbc3c175f509",
    "space": "test",
    "queue": 1,
    "location": "/var/log/cassandra/system.log",
    "event": "INFO  [main] 2026-03-31 10:00:00 StorageService.java:123 - Node is ready to serve",
    "trace_level": "NONE"
  }'
```

#### Example response (success with rule match)

```json
{
  "status": 200,
  "message": {
    "normalization": {
      "output": {
        "event": {
          "category": ["database"],
          "kind": "event",
          "original": "INFO  [main] 2026-03-31 10:00:00 StorageService.java:123 - Node is ready to serve"
        },
        "wazuh": {
          "integration": {
            "name": "test-integ",
            "category": "other",
            "decoders": ["decoder/cassandra-default/0"]
          }
        },
        "message": "Node is ready to serve"
      },
      "asset_traces": [],
      "validation": {
        "valid": true,
        "errors": []
      }
    },
    "detection": {
      "status": "success",
      "rules_evaluated": 2,
      "rules_matched": 1,
      "matches": [
        {
          "rule": {
            "id": "85bba177-a2e9-4468-9d59-26f4798906c9",
            "title": "Cassandra Database Event Detected",
            "level": "low",
            "tags": []
          },
          "matched_conditions": [
            "event.category matched 'database'",
            "event.kind matched 'event'"
          ]
        }
      ]
    }
  }
}
```

#### Example response (Engine error, detection skipped)

```json
{
  "status": 200,
  "message": {
    "normalization": {
      "status": "error",
      "error": {
        "message": "Failed to parse protobuff json request: invalid value",
        "code": "ENGINE_ERROR"
      }
    },
    "detection": {
      "status": "skipped",
      "reason": "Engine processing failed"
    }
  }
}
```

#### Example response (no rules in integration)

```json
{
  "status": 200,
  "message": {
    "normalization": {
      "output": { "..." : "..." },
      "asset_traces": [],
      "validation": { "valid": true, "errors": [] }
    },
    "detection": {
      "status": "success",
      "rules_evaluated": 0,
      "rules_matched": 0,
      "matches": []
    }
  }
}
```

#### Example request (normalization only, no integration)

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/logtest" \
  -H 'Content-Type: application/json' \
  -d '{
    "space": "test",
    "queue": 1,
    "location": "/var/log/syslog",
    "event": "Mar 31 10:00:00 myhost sshd[1234]: Accepted publickey for user from 192.168.1.1 port 22 ssh2",
    "trace_level": "NONE"
  }'
```

#### Example response (normalization only)

```json
{
  "status": 200,
  "message": {
    "normalization": {
      "output": {
        "event": {
          "original": "Mar 31 10:00:00 myhost sshd[1234]: Accepted publickey for user from 192.168.1.1 port 22 ssh2"
        }
      },
      "asset_traces": [],
      "validation": { "valid": true, "errors": [] }
    },
    "detection": {
      "status": "skipped",
      "reason": "'integration' field not provided"
    }
  }
}
```

#### Response fields

- **`normalization.output`** (Object) — Engine normalized event output.
- **`normalization.asset_traces`** (Array) — list of decoders that processed the event.
- **`normalization.validation`** (Object) — validation result (`valid`, `errors`).
- **`normalization.status`** (String) — present on error: `"error"`.
- **`normalization.error`** (Object) — present on error: `message` and `code`.
- **`detection.status`** (String) — `"success"`, `"error"`, or `"skipped"`.
- **`detection.reason`** (String) — present when status is `"skipped"`.
- **`detection.rules_evaluated`** (Integer) — number of Sigma rules evaluated.
- **`detection.rules_matched`** (Integer) — number of rules that matched.
- **`detection.matches`** (Array) — list of matched rules with details.
- **`detection.matches[].rule`** (Object) — rule metadata: `id`, `title`, `level`, `tags`.
- **`detection.matches[].matched_conditions`** (Array) — human-readable descriptions of the rule's
  conditions **that this event satisfies**. A condition offering several values contributes only the
  ones present in the event, so two events caught by the same rule describe their own match.

#### Status codes

- **200** — logtest executed (check inner status fields).
- **400** — missing/invalid fields, an invalid `sigma_filters` value, or integration not found.
- **413** — request body exceeds `plugins.content_manager.logtest.max_body_bytes` (default 1 MiB); rejected before processing.
- **429** — the logtest thread pool is saturated; too many concurrent requests. Retry later. The pool is
  sized by `plugins.content_manager.thread_pool.logtest.size` (default: half the allocated processors, at
  least one) with a queue of `plugins.content_manager.thread_pool.logtest.queue_size` (default 100).
- **500** — Engine socket communication error or internal error.

---

### Normalization only

Sends a log event to the Wazuh Engine for decoding and normalization without performing Sigma rule detection. Use this to validate that decoders correctly parse events before testing detection rules.

> **Note**: A testing policy must be loaded in the Engine for normalization to execute successfully.

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/logtest/normalization`

#### Request body

- **`space`** (String, required) — `"test"`, `"standard"`, or `"custom"`.
- **`queue`** (Integer, optional) — queue number for logtest execution.
- **`location`** (String, optional) — log file path or logical source location.
- **`event`** (String, optional) — raw log event to normalize.
- **`metadata`** (Object, optional) — optional metadata passed to the Engine.
- **`trace_level`** (String, optional) — trace verbosity: `NONE`, `ASSET_ONLY`, or `ALL`. Defaults to `NONE`.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/logtest/normalization" \
  -H 'Content-Type: application/json' \
  -d '{
    "space": "test",
    "queue": 1,
    "location": "/var/log/cassandra/system.log",
    "metadata": {},
    "trace_level": "NONE",
    "event": "INFO  [CompactionExecutor-3] 2025-11-30 14:23:45 CassandraDaemon.java:250 - Some message - 7500 - 4"
  }'
```

#### Example response

```json
{
  "status": 200,
  "message": {
    "output": {
      "log": {
        "level": "INFO",
        "origin": {
          "file": {
            "name": "CassandraDaemon.java",
            "line": 250
          }
        }
      },
      "wazuh": {
        "space": { "name": "test" },
        "protocol": { "location": "/var/log/cassandra/system.log", "queue": 1 },
        "integration": {
          "decoders": ["decoder/cassandra-default/0"],
          "name": "my-integration",
          "category": "other"
        }
      },
      "message": "Some message",
      "event": {
        "duration": 7500,
        "category": ["database"],
        "kind": "event",
        "severity": 4
      },
      "source": { "ip": "10.42.3.15" },
      "process": {
        "thread": { "name": "CompactionExecutor-3" }
      }
    },
    "asset_traces": [],
    "validation": {
      "valid": true,
      "errors": []
    }
  }
}
```

#### Response fields

- **`message.output`** (Object) — Engine normalized event output.
- **`message.asset_traces`** (Array) — list of decoders that processed the event.
- **`message.validation`** (Object) — validation result (`valid`, `errors`).

#### Status codes

- **200** — normalization executed successfully.
- **400** — missing/invalid fields.
- **413** — request body exceeds `plugins.content_manager.logtest.max_body_bytes` (default 1 MiB); rejected before processing.
- **429** — the logtest thread pool is saturated; too many concurrent requests. Retry later. The pool is
  sized by `plugins.content_manager.thread_pool.logtest.size` (default: half the allocated processors, at
  least one) with a queue of `plugins.content_manager.thread_pool.logtest.queue_size` (default 100).
- **500** — Engine socket communication error or internal error.

---

### Detection only

Evaluates an already-normalized event against the Sigma rules of a given integration via the Ruleset Management plugin. This endpoint does **not** call the Wazuh Engine — the normalized event must be provided directly in the `input` field.

Use this after obtaining a normalized event from the `/logtest/normalization` endpoint, or when you already have a normalized event and want to test different integrations' rules against it.

> **Note**: The integration must exist in the specified space. The `input` field must be a JSON object (the normalized event), not a raw log string.

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/logtest/detection`

#### Request body

- **`space`** (String, required) — `"test"`, `"standard"`, or `"custom"`.
- **`integration`** (String, required) — UUID of the integration whose rules to evaluate.
- **`input`** (Object, required) — normalized event object to evaluate rules against.
- **`sigma_filters`** (String, optional) — whose [Sigma filters](../ruleset-management/sigma-filters.md) apply to the evaluated rules: `test`, `custom` or `none`. When omitted, a `test` run applies the Test filters and a `standard` or `custom` run the Custom ones, as the detectors do. Any other value is rejected with a 400. The field is not forwarded to the Engine.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/logtest/detection" \
  -H 'Content-Type: application/json' \
  -d '{
    "space": "test",
    "integration": "d3f3b0b8-4e25-4273-83ef-56a62003bcf7",
    "input": {
      "event": {
        "duration": 7500,
        "category": ["database"],
        "kind": "event",
        "severity": 4,
        "type": ["info"]
      },
      "source": { "ip": "10.42.3.15" },
      "process": {
        "thread": { "name": "CompactionExecutor-3" },
        "command_line": "/query tables"
      },
      "log": {
        "origin": {
          "file": { "name": "CassandraDaemon.java", "line": 250 }
        }
      }
    }
  }'
```

#### Example response (matches found)

```json
{
  "status": 200,
  "message": {
    "status": "success",
    "rules_evaluated": 12,
    "rules_matched": 6,
    "matches": [
      {
        "rule": {
          "id": "4e52f215-bccc-4c0f-a37c-70606022be8e",
          "title": "TEST: Numeric gte+lt only",
          "level": "high",
          "tags": ["attack.execution", "attack.t1059"]
        },
        "matched_conditions": [
          "event.duration matched '>= 5000'",
          "event.severity matched '< 10'"
        ]
      },
      {
        "rule": {
          "id": "1d489ded-7523-4329-8cd0-ebb21865a318",
          "title": "TEST: Exact match event.kind=event",
          "level": "low",
          "tags": ["attack.execution", "attack.t1059"]
        },
        "matched_conditions": [
          "event.kind matched 'event'"
        ]
      }
    ]
  }
}
```

#### Example response (no rules in integration)

```json
{
  "status": 200,
  "message": {
    "status": "success",
    "rules_evaluated": 0,
    "rules_matched": 0,
    "matches": []
  }
}
```

#### Response fields

- **`message.status`** (String) — `"success"` or `"error"`.
- **`message.rules_evaluated`** (Integer) — number of Sigma rules evaluated.
- **`message.rules_matched`** (Integer) — number of rules that matched.
- **`message.matches`** (Array) — list of matched rules with details.
- **`message.matches[].rule`** (Object) — rule metadata: `id`, `title`, `level`, `tags`.
- **`message.matches[].matched_conditions`** (Array) — human-readable descriptions of the rule's
  conditions **that this event satisfies**. A condition offering several values contributes only the
  ones present in the event, so two events caught by the same rule describe their own match.

#### Status codes

- **200** — detection executed (check `message.status`).
- **400** — missing/invalid fields, an invalid `sigma_filters` value, or integration not found.
- **413** — request body exceeds `plugins.content_manager.logtest.max_body_bytes` (default 1 MiB); rejected before processing.
- **429** — the logtest thread pool is saturated; too many concurrent requests. Retry later. The pool is
  sized by `plugins.content_manager.thread_pool.logtest.size` (default: half the allocated processors, at
  least one) with a queue of `plugins.content_manager.thread_pool.logtest.queue_size` (default 100).
- **500** — internal error.

---

## Policy

### Update policy

Updates the routing policy in the specified space. The policy defines which integrations are active, the root decoder, enrichment types, and how events are routed through the Engine.

> **Note**: The `integrations` and `filters` arrays allow reordering but do not allow adding or removing entries — membership is managed via their respective CRUD endpoints. The same holds for the `sigma_filters` array, managed through the [Sigma filters](#sigma-filters) endpoints: it can be omitted, which keeps it, or sent back with the same ids.

#### Space-specific behavior

- **Draft space** (`/policy/draft`): all policy fields are accepted. The metadata fields `author`, `description`, `documentation`, and `references` are required in addition to the boolean fields.
- **Standard space** (`/policy/standard`): only `enrichments`, `filters`, `enabled`, `index_unclassified_events`, and `index_discarded_events` can be modified. All other fields are preserved from the existing standard policy document. If the update changes the space hash, the full standard policy is automatically loaded to the local Engine.

#### Request

- Method: `PUT`
- Path: `/_plugins/_content_manager/policy/{space}`

#### Path parameters

- **`space`** (String, required) — target space (`draft` or `standard`).

#### Request body

- **`resource`** (Object, required) — the policy resource object.

Fields within `resource`:

- **`metadata`** (Object, required in draft) — policy metadata (see below).
- **`root_decoder`** (String, optional) — identifier of the root decoder for event processing.
- **`integrations`** (Array, optional) — list of integration IDs (reorder only, no add/remove).
- **`filters`** (Array, optional) — list of filter UUIDs (reorder only, no add/remove).
- **`enrichments`** (Array, optional) — enrichment types (no duplicates; values depend on engine capabilities). An empty array removes every enrichment.
- **`enabled`** (Boolean, required) — whether the policy is active and synchronized by the Engine.
- **`index_unclassified_events`** (Boolean, required) — whether uncategorized events are indexed.
- **`index_discarded_events`** (Boolean, required) — whether discarded events are indexed.

An array left out of the request (`integrations`, `filters` or `enrichments`), or sent as `null`, keeps its current value. In the standard space, the `enrichments` of a request are also kept across content updates, while a request without the field leaves the list to follow the published content, or the selection saved earlier.

In the standard space, `enrichments` is still the list of enrichments that are on, but the indexer records the choice as the types the request turned off: the published types that the request leaves out. After every content update, the policy has every enrichment the published content carries except those. As a result:

- A type that the published content adds after the save is on, until a request turns it off.
- A type turned off stays off across content updates, also when the published content drops it and adds it back later. Sending it again turns it back on.
- `"enrichments": []` turns off every type published at that moment. A type published later is on.

Fields within `resource.metadata`:

- **`title`** (String, optional) — human-readable policy name.
- **`author`** (String, required in draft) — author of the policy.
- **`description`** (String, required in draft) — brief description.
- **`documentation`** (String, required in draft) — documentation text or URL.
- **`references`** (Array, required in draft) — external reference URLs.
- **`modified`** (String, optional) — see [Timestamps on create and update](#timestamps-on-create-and-update). `date` cannot be modified here either; any caller-supplied value is ignored, and the policy's original creation date is preserved.

#### Example request (draft space)

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT \
  "https://127.0.0.1:9200/_plugins/_content_manager/policy/draft" \
  -H 'Content-Type: application/json' \
  -d '{
    "resource": {
      "metadata": {
        "title": "Draft policy",
        "author": "Wazuh Inc.",
        "description": "Custom policy",
        "documentation": "",
        "references": [
          "https://wazuh.com"
        ]
      },
      "root_decoder": "",
      "integrations": [
        "f16f33ec-a5ea-4dc4-bf33-616b1562323a"
      ],
      "filters": [],
      "enrichments": [],
      "enabled": true,
      "index_unclassified_events": false,
      "index_discarded_events": false
    }
  }'
```

#### Example request (standard space)

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT \
  "https://127.0.0.1:9200/_plugins/_content_manager/policy/standard" \
  -H 'Content-Type: application/json' \
  -d '{
    "resource": {
      "enrichments": ["connection"],
      "filters": [],
      "enabled": true,
      "index_unclassified_events": false,
      "index_discarded_events": false
    }
  }'
```

#### Example response

```json
{
  "message": "kQPmV5wBi_TgruUn97RT",
  "status": 200
}
```

The `message` field contains the OpenSearch document ID of the updated policy.

#### Status codes

- **200** — policy updated.
- **400** — invalid space, missing `resource` field, missing required fields, invalid enrichments, or disallowed modification of `integrations`/`filters`.
- **403** — policy updates are disabled on this deployment (`plugins.content_manager.catalog.policy_update.enabled` is `false`), returned for every caller, regardless of role.
- **500** — internal error.

### List space resources

Lists the resources of a space grouped by pipeline phase. `normalization` holds the ids of the space's decoders, filters and kvdbs — the resources that make the Engine require a root decoder — and `detection` holds its rules and its [Sigma filters](#sigma-filters). A resource type with no documents in the space returns an empty array.

Use it to find what a space still holds when a promotion fails with `Missing root decoder`: the decoders, kvdbs or filters left in the space must be deleted (or a new root decoder set) before the space can be promoted.

#### Request

- Method: `GET`
- Path: `/_plugins/_content_manager/policy/resources`

#### Query parameters

- **`space`** (String, required) — the space to list (`draft`, `test`, or `custom`). The `standard` space is not supported.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD \
  "https://127.0.0.1:9200/_plugins/_content_manager/policy/resources?space=test"
```

#### Example response

```json
{
  "normalization": {
    "decoders": ["5d1f34c6-7b8d-466f-9027-820ed0ead71d"],
    "filters": ["6e2a45d7-8c9e-4a1b-9138-931fe1fbe82e"],
    "kvdbs": ["7f3b56e8-9daf-4b2c-a249-a42af2fcf93f"]
  },
  "detection": {
    "rules": [],
    "sigma_filters": []
  },
  "status": 200
}
```

#### Permissions

The caller needs the `read` index privilege on the resource indices (`wazuh-threatintel-*`). A caller that cannot read them gets a `403` instead of an empty list, so an authorization error is never mistaken for an empty space.

#### Status codes

- **200** — resources returned.
- **400** — missing, unknown, or unsupported `space` (the `standard` space is not supported).
- **403** — the caller lacks the `read` privilege on the resource indices.
- **500** — internal error.

---

## Rules

Rules follow the Sigma format with Wazuh extensions. See [Sigma Rules](../ruleset-management/rules.md) for the full format reference, including the `mitre`, `compliance`, and `metadata` blocks.

> **Validation notes**:
> - The `logsource.product` field must exactly match the `metadata.title` of the parent integration. The examples below use `system`, so they apply as written to an integration titled `system`; replace it with your own integration's title.
> - Detection fields are validated against the Wazuh Common Schema (WCS); rules referencing unknown fields are rejected. A field used in a check or detection expression that is *not* part of WCS must be prefixed with an underscore to mark it as temporary (see [Troubleshooting](troubleshooting.md#engine-validation-rejects-a-temporary-field)) — otherwise the Engine rejects the resource.
> - IPv6 addresses are supported in detection conditions (standard, compressed, and CIDR notation).

### Create rule

Creates a new detection rule in the draft space. The rule is linked to the specified parent integration and validated by the Ruleset Management plugin.

The rule is also synchronized to Ruleset Management, where a separate document is created with its own auto-generated UUID. That document stores the CTI document UUID in a `document.id` field and the space in a `space` field (e.g., `draft`) for cross-reference.

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/rules`

#### Request body

- **`integration`** (String, required) — UUID of the parent integration (must be in draft space).
- **`resource`** (Object, required) — the rule definition.

Fields within `resource`:

- **`metadata`** (Object, required) — rule metadata (see below).
- **`status`** (String, required) — rule status: `stable`, `experimental`, `test`, `deprecated` or `unsupported`. A rule with no `status`, or with a value outside that list, is rejected.
- **`level`** (String, required) — alert level: `informational`, `low`, `medium`, `high` or `critical`. A rule with no `level`, or with a value outside that list, is rejected.
- **`logsource`** (Object, required) — log source definition. Only **`product`** is required within it, and it must exactly match the parent integration's `metadata.title`; `category`, `service` and `definition` are optional.
- **`detection`** (Object, required) — Sigma detection logic: a `condition` plus the selection blocks it names.
- **`sigma_id`** (String, optional) — Sigma rule ID.
- **`enabled`** (Boolean, optional) — whether the rule is enabled. Defaults to `true`.
- **`tags`** (Array, optional) — Sigma tags, each a dotted `namespace.name` pair (e.g., `attack.credential-access`).
- **`mitre`** (Object, optional) — MITRE ATT&CK mapping. Each of `tactic`, `technique` and `subtechnique` is an object holding parallel `id` and `name` arrays (see [Sigma Rules](../ruleset-management/rules.md#mitre-attck)).
- **`compliance`** (Object, optional) — compliance framework mapping (see [Sigma Rules](../ruleset-management/rules.md#compliance)).

Fields within `resource.metadata`:

- **`title`** (String, required) — rule title (must be unique within the draft space).
- **`author`** (String, optional) — rule author.
- **`description`** (String, optional) — rule description.
- **`references`** (Array, optional) — reference URLs.
- **`documentation`** (String, optional) — documentation text or URL.
- **`date`**, **`modified`** (String, optional) — see [Timestamps on create and update](#timestamps-on-create-and-update).

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/rules" \
  -H 'Content-Type: application/json' \
  -d '{
    "integration": "6b7b7645-00da-44d0-a74b-cffa7911e89c",
    "resource": {
      "metadata": {
        "title": "Test Rule",
        "description": "A Test rule",
        "author": "Tester",
        "references": [
          "https://wazuh.com"
        ]
      },
      "sigma_id": "19aefed0-ffd4-47dc-a7fc-f8b1425e84f9",
      "enabled": true,
      "status": "experimental",
      "logsource": {
        "product": "system",
        "category": "system"
      },
      "detection": {
        "condition": "selection",
        "selection": {
          "event.action": [
            "hash_test_event"
          ]
        }
      },
      "level": "low",
      "mitre": {
        "tactic": {
          "id": ["TA0001"],
          "name": ["Initial Access"]
        },
        "technique": {
          "id": ["T1190"],
          "name": ["Exploit Public-Facing Application"]
        }
      },
      "compliance": {
        "pci_dss": ["6.5.1"]
      }
    }
  }'
```

#### Example response

```json
{
  "message": "6e1c43f1-f09b-4cec-bb59-00e3a52b7930",
  "status": 201
}
```

The `message` field contains the UUID of the created rule.

#### Status codes

- **201** — rule created.
- **400** — missing fields, integration not in draft space, validation failure, or `max_rules` limit reached (default: 200).
- **409** — a rule with the same title already exists in the space.
- **429** — the resource-creation lock could not be acquired within `plugins.content_manager.resource_lock.max_retries` attempts. Retry.
- **500** — internal error or Ruleset Management unavailable.

---

### Update rule

Updates an existing rule in the draft space. Unlike on create, `detection` and `logsource` are required on update, in addition to `metadata`.

#### Request

- Method: `PUT`
- Path: `/_plugins/_content_manager/rules/{id}`

#### Parameters

- **`id`** (Path, String/UUID, required) — rule document ID.

#### Request body

- **`resource`** (Object, required) — updated rule definition (same fields as create, except `metadata.date`, which is read-only on update; see [Timestamps on create and update](#timestamps-on-create-and-update)).

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT \
  "https://127.0.0.1:9200/_plugins/_content_manager/rules/6e1c43f1-f09b-4cec-bb59-00e3a52b7930" \
  -H 'Content-Type: application/json' \
  -d '{
    "resource": {
      "metadata": {
        "title": "Test Hash Generation Rule",
        "description": "A rule to verify that SHA-256 hashes are calculated correctly upon creation.",
        "author": "Tester"
      },
      "enabled": true,
      "status": "experimental",
      "logsource": {
        "product": "system",
        "category": "system"
      },
      "detection": {
        "condition": "selection",
        "selection": {
          "event.action": [
            "hash_test_event"
          ]
        }
      },
      "level": "low"
    }
  }'
```

#### Example response

```json
{
  "message": "6e1c43f1-f09b-4cec-bb59-00e3a52b7930",
  "status": 200
}
```

#### Status codes

- **200** — rule updated.
- **400** — invalid request, not in draft space, or validation failure. Also when a draft [Sigma filter](#sigma-filters) targets the rule and would no longer apply to it, for example after a change to its `logsource`; the response names the filter. Change or delete the filter first.
- **404** — rule not found.
- **409** — the new title is already used by another rule in the space.
- **500** — internal error.

---

### Delete rule

Deletes a rule from the draft space. The rule is also removed from any integrations that reference it.

#### Request

- Method: `DELETE`
- Path: `/_plugins/_content_manager/rules/{id}`

#### Parameters

- **`id`** (Path, String/UUID, required) — rule document ID.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X DELETE \
  "https://127.0.0.1:9200/_plugins/_content_manager/rules/6e1c43f1-f09b-4cec-bb59-00e3a52b7930"
```

#### Example response

```json
{
  "message": "6e1c43f1-f09b-4cec-bb59-00e3a52b7930",
  "status": 200
}
```

#### Status codes

- **200** — rule deleted.
- **400** — draft [Sigma filters](#sigma-filters) target the rule; the response names them. Remove the rule from those filters, or delete them, first.
- **404** — rule not found.
- **500** — internal error.

### Get effective rule

Returns a rule as it runs when seen from a space: with the [Sigma filters](../ruleset-management/sigma-filters.md) that apply to it there, composed into its detection the way the CTI synchronization, the promotion and the log test compose them (see [The filter inside the rule](../ruleset-management/sigma-filters.md#the-filter-inside-the-rule)). Nothing is stored: the view is built on every request, and the rule itself is never changed.

Which filters apply depends on the space:

| `space` | Rule read from | Filters applied |
|---|---|---|
| `standard` | Standard | Custom: the ones the detectors run |
| `custom` | Custom, or Standard when Custom has no rule with that id | Custom |
| `test` | Test, or Standard | Test: the ones the log test applies by default for `test` |
| `draft` | Draft, or Standard | Draft |

- A Standard rule seen from `standard` or `custom` is also checked as Security Analytics stores it. When it does not fit with its Custom filters, the CTI synchronization sends it without them, so the view shows the rule alone and lists every filter with `applied: false` and the reason. `draft` and `test` are composed without this check.
- A disabled filter is listed with `applied: false` and `reason: "The Sigma filter is disabled."`.
- `enabled` is the rule's own `enabled` value in the space it was read from.

#### Request

- Method: `GET`
- Path: `/_plugins/_content_manager/rules/{id}/effective`

#### Parameters

- **`id`** (Path, String/UUID, required) — rule document ID.
- **`space`** (Query, String, required) — `standard`, `custom`, `test` or `draft`.
- **`include_query`** (Query, Boolean, optional, default `false`) — adds a `query` object:
  - **`compiled`** — the effective rule compiled. A Custom rule seen from `custom` is compiled as Security Analytics compiles custom rules; any other rule, and every rule seen from `test` or `draft`, as it compiles Standard rules and the log test. `null`, with a `reason`, when the rule does not compile.
  - **`deployed`** — for `standard` and `custom` only: the query Security Analytics stores for the rule, which is what the detectors run. `null` when it does not hold the rule.
  - **`in_sync`** — for `standard` and `custom` only: whether `compiled` and `deployed` are equivalent. The same operands of an `AND` or an `OR` in another order count as equal: the CTI synchronization and the promotion may write a rule's selections in a different order. `false` means the detectors do not run what the view shows yet, for example until the next synchronization re-sends a rule.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD \
  "https://127.0.0.1:9200/_plugins/_content_manager/rules/26a8d32e-0838-5589-948c-501b5a301cf5/effective?space=standard&include_query=true"
```

#### Example response

A Standard rule with one Custom filter (rule fields not related to detection omitted):

```json
{
  "id": "26a8d32e-0838-5589-948c-501b5a301cf5",
  "space": "standard",
  "enabled": true,
  "rule": {
    "id": "26a8d32e-0838-5589-948c-501b5a301cf5",
    "logsource": { "category": "webserver", "product": "apache-http" },
    "detection": {
      "condition": "(selection) and (not _filt_7b9b369e61_selection)",
      "selection": { "url.original|contains": [".git/"] },
      "_filt_7b9b369e61_selection": { "user_agent.original|startswith": "internal-scanner" }
    },
    "enabled": true
  },
  "yaml": "---\n...\ndetection:\n  condition: \"(selection) and (not _filt_7b9b369e61_selection)\"\n...",
  "sigma_filters": [
    {
      "id": "7b9b369e-6170-468d-b49d-7dec06a0e15e",
      "title": "Ignore the internal scanner",
      "space": "custom",
      "applied": true
    }
  ],
  "query": {
    "compiled": "(url.original: *.git\\/*) AND ((NOT user_agent.original: internal\\-scanner*))",
    "deployed": "(url.original: *.git\\/*) AND ((NOT user_agent.original: internal\\-scanner*))",
    "in_sync": true
  },
  "status": 200
}
```

A filter that is not applied carries the reason:

```json
{
  "id": "7b9b369e-6170-468d-b49d-7dec06a0e15e",
  "title": "Ignore the internal scanner",
  "space": "custom",
  "applied": false,
  "reason": "Security Analytics cannot store the rule with its Sigma filters applied, so the detectors run it without them: The rule compiles to a query of about 39332 characters once a detector stores it, more than the 32000 of search.query.max_query_string_length, so it would never match. ..."
}
```

#### Permissions

The `plugin:content_manager/effective_rule/get` action group grants the view (`cluster:monitor/content_manager/effective_rule/get`) and the two Security Analytics actions the view runs as the caller: `cluster:admin/wazuh/securityanalytics/rule/validate`, which compiles the rule for `include_query` and also checks that a Standard rule fits with its Custom filters, and `cluster:admin/wazuh/securityanalytics/rule/get`, which reads the stored query for `include_query`. Grant the action group rather than the view action alone: with only the view action, the caller gets `403` with `include_query=true`, and also without it for a Standard rule that has Custom filters. The caller also needs the `read` index privilege on `wazuh-threatintel-*`. See [Permissions](../../security/permissions.md).

#### Status codes

- **200** — the effective rule.
- **400** — `space` missing or not one of `standard`, `custom`, `test` or `draft`.
- **403** — the caller lacks the view action, the `read` privilege on the resource indices, or the Security Analytics actions the request runs (see [Permissions](#permissions-1)).
- **404** — no rule with that id in the space, nor in Standard. A Custom, Test or Draft rule seen from `standard` is not found.
- **500** — internal error.

---

## Decoders

### Create decoder

Creates a new log decoder in the draft space. The decoder is validated against the Wazuh Engine before being stored, and automatically linked to the specified integration.

> **Note**: A testing policy must be loaded in the Engine for decoder validation to succeed.

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/decoders`

#### Request body

- **`integration`** (String, required) — UUID of the parent integration (must be in draft space).
- **`resource`** (Object, required) — the decoder definition.

Fields within `resource`:

- **`name`** (String, required) — decoder name, given as the three-part Engine asset name `decoder/<name>/<version>` (e.g., `decoder/core-wazuh-message/0`). The first part must be `decoder`; any other shape is rejected by the Engine.
- **`enabled`** (Boolean, optional) — whether the decoder is enabled. Defaults to `true`.
- **`check`** (Array, optional) — decoder check logic — array of condition objects. Fields referenced here that aren't part of WCS must be prefixed with an underscore (see the validation note under [Rules](#rules)).
- **`normalize`** (Array, optional) — normalization rules — array of mapping objects.
- **`metadata`** (Object, optional) — decoder metadata (see below).

Fields within `metadata`:

- **`title`** (String) — human-readable decoder title.
- **`description`** (String) — decoder description.
- **`module`** (String) — module name.
- **`compatibility`** (String) — compatibility description.
- **`author`** (String) — author name, stored as a keyword.
- **`references`** (Array) — reference URLs.
- **`versions`** (Array) — supported versions.
- **`date`**, **`modified`** (String, optional) — see [Timestamps on create and update](#timestamps-on-create-and-update).

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/decoders" \
  -H 'Content-Type: application/json' \
  -d '{
    "integration": "0aa4fc6f-1cfd-4a7c-b30b-643f32950f1f",
    "resource": {
      "enabled": true,
      "metadata": {
        "author": "Wazuh, Inc.",
        "compatibility": "All wazuh events.",
        "description": "Base decoder to process Wazuh message format.",
        "module": "wazuh",
        "references": [
          "https://documentation.wazuh.com/"
        ],
        "title": "Wazuh message decoder",
        "versions": [
          "Wazuh 5.*"
        ]
      },
      "name": "decoder/core-wazuh-message/0",
      "check": [
        {
          "_tmp_json.event.action": "string_eq(\"netflow_flow\")"
        }
      ],
      "normalize": [
        {
          "map": [
            {
              "@timestamp": "now()"
            }
          ]
        }
      ]
    }
  }'
```

#### Example response

```json
{
  "message": "0a6aaebe-dd0b-44cc-a787-ffefd4aac175",
  "status": 201
}
```

The `message` field contains the UUID of the created decoder.

#### Example request (YAML)

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/decoders" \
  -H 'Content-Type: application/yaml' \
  --data-binary '---
integration: 0aa4fc6f-1cfd-4a7c-b30b-643f32950f1f
resource:
  enabled: true
  metadata:
    author: "Wazuh, Inc."
    compatibility: "All wazuh events."
    description: "Base decoder to process Wazuh message format."
    module: wazuh
    references:
      - "https://documentation.wazuh.com/"
    title: "Wazuh message decoder"
    versions:
      - "Wazuh 5.*"
  name: decoder/core-wazuh-message/0
  check:
    - _tmp_json.event.action: "string_eq(\"netflow_flow\")"
  normalize:
    - map:
        - "@timestamp": "now()"
'
```

> **Note**: See [YAML content-type support](#yaml-content-type-support) for details on the YAML envelope format and type fidelity.

#### Status codes

- **201** — decoder created.
- **400** — missing `integration` field, integration not in draft space, Engine validation failure, or `max_decoders` limit reached (default: 200). See [Troubleshooting](troubleshooting.md#engine-validation-rejects-a-temporary-field) if the failure mentions an unrecognized WCS field.
- **429** — the resource-creation lock could not be acquired within `plugins.content_manager.resource_lock.max_retries` attempts. Retry.
- **500** — Engine unavailable or internal error.

---

### Update decoder

Updates an existing decoder in the draft space. The decoder is re-validated against the Wazuh Engine.

#### Request

- Method: `PUT`
- Path: `/_plugins/_content_manager/decoders/{id}`

#### Parameters

- **`id`** (Path, String, required) — decoder document ID.

#### Request body

- **`resource`** (Object, required) — updated decoder definition (same fields as create, except `metadata.date`, which is read-only on update; see [Timestamps on create and update](#timestamps-on-create-and-update)).

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT \
  "https://127.0.0.1:9200/_plugins/_content_manager/decoders/bb6d0245-8c1d-42d1-8edb-4e0907cf45e0" \
  -H 'Content-Type: application/json' \
  -d '{
    "resource": {
      "name": "decoder/test-decoder/0",
      "enabled": false,
      "metadata": {
        "title": "Test Decoder UPDATED",
        "description": "Updated description",
        "author": "Wazuh, Inc."
      },
      "check": [
        {
          "event.action": "string_eq(\"netflow_flow\")"
        }
      ],
      "normalize": [
        {
          "map": [
            {
              "@timestamp": "now()"
            }
          ]
        }
      ]
    }
  }'
```

#### Example response

```json
{
  "message": "bb6d0245-8c1d-42d1-8edb-4e0907cf45e0",
  "status": 200
}
```

#### Status codes

- **200** — decoder updated.
- **400** — invalid request, not in draft space, or Engine validation failure.
- **404** — decoder not found.
- **500** — Engine unavailable or internal error.

---

### Delete decoder

Deletes a decoder from the draft space. The decoder is also removed from any integrations that reference it. A decoder cannot be deleted if it is currently set as the root decoder in the draft policy.

#### Request

- Method: `DELETE`
- Path: `/_plugins/_content_manager/decoders/{id}`

#### Parameters

- **`id`** (Path, String/UUID, required) — decoder document ID.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X DELETE \
  "https://127.0.0.1:9200/_plugins/_content_manager/decoders/acbdba85-09c4-45a0-a487-61c8eeec58e6"
```

#### Example response

```json
{
  "message": "acbdba85-09c4-45a0-a487-61c8eeec58e6",
  "status": 200
}
```

#### Example response (set as root decoder)

```json
{
  "message": "Cannot remove decoder [acbdba85-09c4-45a0-a487-61c8eeec58e6] as it is set as root decoder.",
  "status": 400
}
```

#### Status codes

- **200** — decoder deleted.
- **400** — decoder is set as root decoder.
- **404** — decoder not found.
- **500** — internal error.

---

## Filters

### Create filter

Creates a new filter in the draft or standard space. The filter is validated against the Wazuh Engine before being stored and automatically linked to the specified space's policy.

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/filters`

#### Request body

- **`space`** (String, required) — target space: `draft` or `standard`.
- **`resource`** (Object, required) — the filter definition.

Fields within `resource`:

- **`name`** (String, required) — filter name, given as the three-part Engine asset name `filter/<name>/<version>` (e.g., `filter/prefilter/0`). The first part must be `filter`; any other shape is rejected by the Engine.
- **`type`** (String, required) — stage at which the filter is evaluated: `pre-filter` (before decoding) or `post-filter` (before output). No other value is accepted, and a filter with no `type` is rejected by the Engine.
- **`metadata`** (Object, required) — filter metadata (see below).
- **`enabled`** (Boolean, optional) — whether the filter is enabled. Defaults to `true`.
- **`check`** (String, optional) — filter check expression.

Fields within `metadata`:

- **`title`** (String, required) — human-readable filter title.
- **`author`** (String, required) — author name, stored as a keyword.
- **`description`** (String, optional) — filter description.
- **`date`**, **`modified`** (String, optional) — see [Timestamps on create and update](#timestamps-on-create-and-update).

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/filters" \
  -H 'Content-Type: application/json' \
  -d '{
    "space": "draft",
    "resource": {
      "name": "filter/prefilter/0",
      "enabled": true,
      "metadata": {
        "title": "Default Prefilter",
        "description": "Default filter to allow all events (for default ruleset)",
        "author": "Wazuh, Inc."
      },
      "check": "$host.os.platform == '\''ubuntu'\''",
      "type": "pre-filter"
    }
  }'
```

#### Example response

```json
{
  "message": "a1b2c3d4-e5f6-47a8-b9c0-d1e2f3a4b5c6",
  "status": 201
}
```

The `message` field contains the UUID of the created filter.

#### Example request (YAML)

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/filters" \
  -H 'Content-Type: application/yaml' \
  --data-binary '---
space: draft
resource:
  name: filter/prefilter/0
  enabled: true
  metadata:
    title: "Default Prefilter"
    description: "Default filter to allow all events (for default ruleset)"
    author: "Wazuh, Inc."
  check: "$host.os.platform == '\''ubuntu'\''"
  type: pre-filter
'
```

> **Note**: See [YAML content-type support](#yaml-content-type-support) for details on the YAML envelope format and type fidelity.

#### Status codes

- **201** — filter created.
- **400** — missing `space` field, invalid space, Engine validation failure, or `max_filters` limit reached (default: 100).
- **429** — the resource-creation lock could not be acquired within `plugins.content_manager.resource_lock.max_retries` attempts. Retry.
- **500** — Engine unavailable or internal error.

---

### Update filter

Updates an existing filter in the draft or standard space. The filter is re-validated against the Wazuh Engine.

#### Request

- Method: `PUT`
- Path: `/_plugins/_content_manager/filters/{id}`

#### Parameters

- **`id`** (Path, String/UUID, required) — filter document ID.

#### Request body

- **`space`** (String, required) — target space: `draft` or `standard`.
- **`resource`** (Object, required) — updated filter definition (same fields as create, except `metadata.date`, which is read-only on update; see [Timestamps on create and update](#timestamps-on-create-and-update)). `enabled` is required here: unlike on create it is not defaulted.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT \
  "https://127.0.0.1:9200/_plugins/_content_manager/filters/a1b2c3d4-e5f6-47a8-b9c0-d1e2f3a4b5c6" \
  -H 'Content-Type: application/json' \
  -d '{
    "space": "draft",
    "resource": {
      "name": "filter/prefilter/0",
      "enabled": true,
      "metadata": {
        "title": "Default Prefilter",
        "description": "Updated filter description",
        "author": "Wazuh, Inc."
      },
      "check": "$host.os.platform == '\''ubuntu'\''",
      "type": "pre-filter"
    }
  }'
```

#### Example response

```json
{
  "message": "a1b2c3d4-e5f6-47a8-b9c0-d1e2f3a4b5c6",
  "status": 200
}
```

#### Status codes

- **200** — filter updated.
- **400** — invalid request, invalid space, or Engine validation failure.
- **404** — filter not found.
- **500** — Engine unavailable or internal error.

---

### Delete filter

Deletes a filter from the draft or standard space. The filter is also removed from the associated policy.

#### Request

- Method: `DELETE`
- Path: `/_plugins/_content_manager/filters/{id}`

#### Parameters

- **`id`** (Path, String/UUID, required) — filter document ID.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X DELETE \
  "https://127.0.0.1:9200/_plugins/_content_manager/filters/a1b2c3d4-e5f6-47a8-b9c0-d1e2f3a4b5c6"
```

#### Example response

```json
{
  "message": "a1b2c3d4-e5f6-47a8-b9c0-d1e2f3a4b5c6",
  "status": 200
}
```

#### Status codes

- **200** — filter deleted.
- **404** — filter not found.
- **500** — internal error.

---

## Sigma filters

[Sigma filters](../ruleset-management/sigma-filters.md) exclude events from rules without changing the rules. A Sigma filter is created, updated and deleted in the `draft` space, and promoted like any other resource (Draft → Test → Custom, see [Promotion](#promotion)). It is linked to the space policy's `sigma_filters` list.

These endpoints take JSON only (see [YAML content-type support](#yaml-content-type-support)); the YAML in the [Sigma filters](../ruleset-management/sigma-filters.md) page shows the same fields in Sigma's notation. There is no endpoint to read a filter: [List space resources](#list-space-resources) lists the ids of a space's filters under `detection.sigma_filters`, and the filters themselves are in the `wazuh-threatintel-sigma-filters` index (`GET wazuh-threatintel-sigma-filters/_search`), with the filter under `document` and its space under `space.name`.

### Create Sigma filter

Creates a Sigma filter in the draft space. The filter is checked against every rule it targets: each rule must exist in the standard or draft space, and Security Analytics must accept the rule with the filter applied.

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/sigma_filters`

#### Request body

- **`space`** (String, required) — target space: `draft`.
- **`resource`** (Object, required) — the Sigma filter.

Fields within `resource`:

- **`metadata`** (Object, required) — filter metadata: **`title`** (String, required), **`author`** and **`description`** (String, optional), and **`date`**, **`modified`** (see [Timestamps on create and update](#timestamps-on-create-and-update)).
- **`logsource`** (Object, required) — `product`, `category` and `service`; each key set must match the target rules.
- **`filter`** (Object, required) — `rules` (list of target rule ids, each listed once), one or more named selections and `condition`, a condition over those selections, applied as written (`not selection` excludes the events that match, `selection` keeps only those). See [Filter format](../ruleset-management/sigma-filters.md#filter-format).
- **`enabled`** (Boolean, optional) — whether the filter applies. Defaults to `true`.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/sigma_filters" \
  -H 'Content-Type: application/json' \
  -d '{
    "space": "draft",
    "resource": {
      "metadata": {
        "title": "Ignore the internal audit scanner",
        "author": "Wazuh, Inc."
      },
      "logsource": {
        "product": "apache-http"
      },
      "filter": {
        "rules": ["26a8d32e-0838-5589-948c-501b5a301cf5"],
        "selection": {
          "user_agent.original|startswith": "internal-scanner"
        },
        "condition": "not selection"
      }
    }
  }'
```

#### Example response

```json
{
  "message": "7b9b369e-6170-468d-b49d-7dec06a0e15e",
  "status": 201
}
```

The `message` field contains the UUID of the created Sigma filter.

#### Example response (rejected filter)

```json
{
  "message": "Filter condition [not selection and] is not a valid Sigma condition.",
  "status": 400
}
```

#### Status codes

- **201** — Sigma filter created.
- **400** — invalid request, a space other than `draft`, a filter that does not apply to one of its target rules (see [Validation](../ruleset-management/sigma-filters.md#validation)), or `plugins.content_manager.max_sigma_filters` limit reached (default: 100).
- **429** — the resource-creation lock could not be acquired within `plugins.content_manager.resource_lock.max_retries` attempts. Retry.
- **500** — Security Analytics unavailable or internal error.

---

### Update Sigma filter

Updates a Sigma filter in the draft space. The filter is checked against its target rules again, as on create.

#### Request

- Method: `PUT`
- Path: `/_plugins/_content_manager/sigma_filters/{id}`

#### Parameters

- **`id`** (Path, String/UUID, required) — Sigma filter document ID.

#### Request body

- **`space`** (String, required) — target space: `draft`.
- **`resource`** (Object, required) — the updated Sigma filter (same fields as create, except `metadata.date`, which is read-only on update).

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT \
  "https://127.0.0.1:9200/_plugins/_content_manager/sigma_filters/7b9b369e-6170-468d-b49d-7dec06a0e15e" \
  -H 'Content-Type: application/json' \
  -d '{
    "space": "draft",
    "resource": {
      "metadata": {
        "title": "Ignore the internal audit scanners",
        "author": "Wazuh, Inc."
      },
      "logsource": {
        "product": "apache-http"
      },
      "filter": {
        "rules": ["26a8d32e-0838-5589-948c-501b5a301cf5"],
        "scanner": {
          "user_agent.original|startswith": ["internal-scanner", "audit-bot"]
        },
        "condition": "not scanner"
      }
    }
  }'
```

#### Example response

```json
{
  "message": "7b9b369e-6170-468d-b49d-7dec06a0e15e",
  "status": 200
}
```

#### Status codes

- **200** — Sigma filter updated.
- **400** — invalid request, a space other than `draft`, or a filter that does not apply to one of its target rules.
- **404** — Sigma filter not found.
- **500** — Security Analytics unavailable or internal error.

---

### Delete Sigma filter

Deletes a Sigma filter from the draft space and removes it from the draft policy. Promote the removal to take the filter out of the test and custom spaces.

#### Request

- Method: `DELETE`
- Path: `/_plugins/_content_manager/sigma_filters/{id}`

#### Parameters

- **`id`** (Path, String/UUID, required) — Sigma filter document ID.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X DELETE \
  "https://127.0.0.1:9200/_plugins/_content_manager/sigma_filters/7b9b369e-6170-468d-b49d-7dec06a0e15e"
```

#### Example response

```json
{
  "message": "7b9b369e-6170-468d-b49d-7dec06a0e15e",
  "status": 200
}
```

#### Status codes

- **200** — Sigma filter deleted.
- **400** — the id is the internal document id of a test or custom copy of a filter. Delete the filter by its own id in the draft space, then promote the removal.
- **404** — no Sigma filter with that id in the draft space, including a filter already deleted from draft whose removal is not promoted yet.
- **500** — internal error.

---

## Integrations

### Create integration

Creates a new integration in the draft space. An integration is a logical grouping of related rules, decoders, and KVDBs. The integration is validated against the Engine and registered with the Ruleset Management plugin.

The integration is also synchronized to Ruleset Management, where a separate document is created with its own auto-generated UUID. That document stores the CTI document UUID in a `document.id` field and the space in a `space` field (e.g., `draft`) for cross-reference.

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/integrations`

#### Request body

- **`resource`** (Object, required) — the integration definition.

Fields within `resource`:

- **`metadata`** (Object, required) — integration metadata (see below).
- **`category`** (String, required) — integration category. The Engine accepts only `access-management`, `applications`, `cloud-services`, `network-activity`, `other`, `security`, `system-activity` and `unclassified`. The match is case-sensitive, so `Security` is rejected while `security` is accepted; any other value fails with `Integration category is not valid: <value>`.
- **`enabled`** (Boolean, optional) — whether the integration is enabled.

Fields within `resource.metadata`:

- **`title`** (String, required) — integration title. Must be unique in the draft space. It is also the name the Engine gives the integration, so it cannot contain a space or any of `\ / : * ? " < > |` (e.g., `azure-functions`, not `Azure Functions (test)`), and every rule in this integration must repeat it in `logsource.product`.
- **`author`** (String, required) — author of the integration.
- **`description`** (String, optional) — description.
- **`documentation`** (String, optional) — documentation text or URL.
- **`references`** (Array, optional) — reference URLs.
- **`date`**, **`modified`** (String, optional) — see [Timestamps on create and update](#timestamps-on-create-and-update).

> **Note**: Do not include the `id` field — it is auto-generated by the Indexer.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/integrations" \
  -H 'Content-Type: application/json' \
  -d '{
    "resource": {
      "metadata": {
        "title": "azure-functions",
        "author": "Wazuh Inc.",
        "description": "This integration supports Azure Functions app logs.",
        "documentation": "https://docs.wazuh.com/integrations/azure-functions",
        "references": [
          "https://wazuh.com"
        ]
      },
      "category": "cloud-services",
      "enabled": true
    }
  }'
```

#### Example response

```json
{
  "message": "94e5a2af-505e-4164-ab62-576a71873308",
  "status": 201
}
```

The `message` field contains the UUID of the created integration.

#### Status codes

- **201** — integration created.
- **400** — missing required fields (`title`, `author`, `category`), validation failure, or `max_integrations` limit reached (default: 100).
- **409** — an integration with the same title already exists in the space.
- **429** — the resource-creation lock could not be acquired within `plugins.content_manager.resource_lock.max_retries` attempts. Retry.
- **500** — internal error or Ruleset Management/Engine unavailable.

---

### Update integration

Updates an existing integration in the draft space. Only integrations in the draft space can be updated. All fields within `resource` are required on update, including `rules`, `decoders`, and `kvdbs`, to allow reordering — pass empty arrays `[]` if the integration has none.

#### Request

- Method: `PUT`
- Path: `/_plugins/_content_manager/integrations/{id}`

#### Parameters

- **`id`** (Path, String/UUID, required) — integration document ID.

#### Request body

- **`resource`** (Object, required) — updated integration definition.

Fields within `resource` (all required for update):

- **`metadata`** (Object) — integration metadata (see below).
- **`category`** (String) — category.
- **`enabled`** (Boolean) — whether the integration is enabled.
- **`rules`** (Array) — ordered list of rule IDs.
- **`decoders`** (Array) — ordered list of decoder IDs.
- **`kvdbs`** (Array) — ordered list of KVDB IDs.

Fields within `resource.metadata`:

- **`title`** (String, required) — integration title (see [Create integration](#create-integration) for the constraints on its value).
- **`author`** (String, required) — author.
- **`description`** (String, optional) — description.
- **`documentation`** (String, optional) — documentation text or URL.
- **`references`** (Array, optional) — reference URLs.
- **`modified`** (String, optional) — see [Timestamps on create and update](#timestamps-on-create-and-update). `date` cannot be modified on update; any caller-supplied value is ignored.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT \
  "https://127.0.0.1:9200/_plugins/_content_manager/integrations/94e5a2af-505e-4164-ab62-576a71873308" \
  -H 'Content-Type: application/json' \
  -d '{
    "resource": {
      "metadata": {
        "title": "azure-functions-update",
        "author": "Wazuh Inc.",
        "description": "This integration supports Azure Functions app logs.",
        "documentation": "updated documentation",
        "references": []
      },
      "category": "cloud-services",
      "enabled": true,
      "rules": [],
      "decoders": [],
      "kvdbs": []
    }
  }'
```

#### Example response

```json
{
  "message": "94e5a2af-505e-4164-ab62-576a71873308",
  "status": 200
}
```

#### Status codes

- **200** — integration updated.
- **400** — invalid request, missing required fields, or not in draft space.
- **404** — integration not found.
- **409** — the new title is already used by another integration in the space.
- **500** — internal error or Ruleset Management/Engine unavailable.

---

### Delete integration

Deletes an integration from the draft space. The integration must have no attached decoders, rules, or KVDBs — delete those first.

#### Request

- Method: `DELETE`
- Path: `/_plugins/_content_manager/integrations/{id}`

#### Parameters

- **`id`** (Path, String/UUID, required) — integration document ID.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X DELETE \
  "https://127.0.0.1:9200/_plugins/_content_manager/integrations/94e5a2af-505e-4164-ab62-576a71873308"
```

#### Example response

```json
{
  "message": "94e5a2af-505e-4164-ab62-576a71873308",
  "status": 200
}
```

#### Example response (has dependencies)

```json
{
  "message": "Cannot delete integration because it has decoders attached",
  "status": 400
}
```

#### Status codes

- **200** — integration deleted.
- **400** — integration has dependent resources (decoders/rules/kvdbs).
- **404** — integration not found.
- **500** — internal error.

---

## KVDBs

### Create KVDB

Creates a new key-value database in the draft space, linked to the specified integration.

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/kvdbs`

#### Request body

- **`integration`** (String, required) — UUID of the parent integration (must be in draft space).
- **`resource`** (Object, required) — the KVDB definition.

Fields within `resource`:

- **`metadata`** (Object, required) — KVDB metadata (see below).
- **`content`** (Object, required) — key-value data (at least one entry required).
- **`enabled`** (Boolean, optional) — whether the KVDB is enabled. Defaults to `true`.

Fields within `resource.metadata`:

- **`title`** (String, required) — KVDB title. This is also the name the Engine gives the KVDB, so a request without it fails with `Failed to validate resource of type 'kvdb': KVDB JSON must have a valid name` — that message refers to this field, and a KVDB resource has no top-level `name`. It cannot contain a space or any of `\ / : * ? " < > |` (e.g., `non_standard_timezones`, not `Non standard timezones (test)`).
- **`author`** (String, required) — author.
- **`description`** (String, optional) — description.
- **`documentation`** (String, optional) — documentation.
- **`references`** (Array, optional) — reference URLs.
- **`date`**, **`modified`** (String, optional) — see [Timestamps on create and update](#timestamps-on-create-and-update).

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/kvdbs" \
  -H 'Content-Type: application/json' \
  -d '{
    "integration": "f16f33ec-a5ea-4dc4-bf33-616b1562323a",
    "resource": {
      "metadata": {
        "title": "non_standard_timezones",
        "author": "Wazuh Inc.",
        "description": "",
        "documentation": "",
        "references": [
          "https://wazuh.com"
        ]
      },
      "enabled": true,
      "content": {
        "non_standard_timezones": {
          "AEST": "Australia/Sydney",
          "CEST": "Europe/Berlin",
          "CST": "America/Chicago",
          "EDT": "America/New_York",
          "EST": "America/New_York",
          "IST": "Asia/Kolkata",
          "MST": "America/Denver",
          "PKT": "Asia/Karachi",
          "SST": "Asia/Singapore",
          "WEST": "Europe/London"
        }
      }
    }
  }'
```

#### Example response

```json
{
  "message": "9d4ec6d5-8e30-4ea3-be05-957968c02dae",
  "status": 201
}
```

The `message` field contains the UUID of the created KVDB.

#### Example request (YAML)

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/kvdbs" \
  -H 'Content-Type: application/yaml' \
  --data-binary '---
integration: f16f33ec-a5ea-4dc4-bf33-616b1562323a
resource:
  metadata:
    title: non_standard_timezones
    author: "Wazuh Inc."
    description: ""
    documentation: ""
    references:
      - "https://wazuh.com"
  enabled: true
  content:
    non_standard_timezones:
      AEST: Australia/Sydney
      CEST: Europe/Berlin
      CST: America/Chicago
      EDT: America/New_York
      EST: America/New_York
      IST: Asia/Kolkata
      MST: America/Denver
      PKT: Asia/Karachi
      SST: Asia/Singapore
      WEST: Europe/London
'
```

> **Note**: See [YAML content-type support](#yaml-content-type-support) for details on the YAML envelope format and type fidelity.

#### Status codes

- **201** — KVDB created.
- **400** — missing `integration` or required resource fields, integration not in draft space, or `max_kvdbs` limit reached (default: 100).
- **429** — the resource-creation lock could not be acquired within `plugins.content_manager.resource_lock.max_retries` attempts. Retry.
- **500** — Engine unavailable or internal error.

---

### Update KVDB

Updates an existing KVDB in the draft space. `content`, `enabled`, `metadata.title` and `metadata.author` are all required on update; the rest of `metadata` is optional.

#### Request

- Method: `PUT`
- Path: `/_plugins/_content_manager/kvdbs/{id}`

#### Parameters

- **`id`** (Path, String/UUID, required) — KVDB document ID.

#### Request body

- **`resource`** (Object, required) — updated KVDB definition.

Fields within `resource`:

- **`metadata`** (Object, required) — KVDB metadata (see below).
- **`content`** (Object, required) — key-value data.
- **`enabled`** (Boolean, required) — whether the KVDB is enabled. Unlike on create it is not defaulted.

Fields within `resource.metadata`:

- **`title`** (String, required) — KVDB title, and the name the Engine gives the KVDB (see [Create KVDB](#create-kvdb)).
- **`author`** (String, required) — author.
- **`description`** (String, optional) — description.
- **`documentation`** (String, optional) — documentation.
- **`references`** (Array, optional) — reference URLs.
- **`modified`** (String, optional) — see [Timestamps on create and update](#timestamps-on-create-and-update). `date` cannot be modified on update; any caller-supplied value is ignored.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT \
  "https://127.0.0.1:9200/_plugins/_content_manager/kvdbs/9d4ec6d5-8e30-4ea3-be05-957968c02dae" \
  -H 'Content-Type: application/json' \
  -d '{
    "resource": {
      "metadata": {
        "title": "non_standard_timezones-2",
        "author": "Wazuh.",
        "description": "UPDATE",
        "documentation": "UPDATE.doc",
        "references": [
          "https://wazuh.com"
        ]
      },
      "enabled": true,
      "content": {
        "non_standard_timezones": {
          "AEST": "Australia/Sydney",
          "CEST": "Europe/Berlin",
          "CST": "America/Chicago",
          "EDT": "America/New_York",
          "EST": "America/New_York",
          "IST": "Asia/Kolkata",
          "MST": "America/Denver",
          "PKT": "Asia/Karachi",
          "SST": "Asia/Singapore",
          "WEST": "Europe/London"
        }
      }
    }
  }'
```

#### Example response

```json
{
  "message": "9d4ec6d5-8e30-4ea3-be05-957968c02dae",
  "status": 200
}
```

#### Status codes

- **200** — KVDB updated.
- **400** — invalid request, missing required fields, or not in draft space.
- **404** — KVDB not found.
- **500** — Engine unavailable or internal error.

---

### Delete KVDB

Deletes a KVDB from the draft space. The KVDB is also removed from any integrations that reference it.

#### Request

- Method: `DELETE`
- Path: `/_plugins/_content_manager/kvdbs/{id}`

#### Parameters

- **`id`** (Path, String/UUID, required) — KVDB document ID.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X DELETE \
  "https://127.0.0.1:9200/_plugins/_content_manager/kvdbs/9d4ec6d5-8e30-4ea3-be05-957968c02dae"
```

#### Example response

```json
{
  "message": "9d4ec6d5-8e30-4ea3-be05-957968c02dae",
  "status": 200
}
```

#### Status codes

- **200** — KVDB deleted.
- **404** — KVDB not found.
- **500** — internal error.

---

## Promotion

### Preview promotion changes

Returns a preview of changes that would be applied when promoting from the specified space. This is a dry-run operation that does not modify any content.

#### Request

- Method: `GET`
- Path: `/_plugins/_content_manager/promote`

#### Parameters

- **`space`** (Query, String, required) — source space to preview: `draft` or `test`.

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET \
  "https://127.0.0.1:9200/_plugins/_content_manager/promote?space=draft"
```

#### Example response

```json
{
  "changes": {
    "kvdbs": [
      {
        "operation": "add",
        "id": "4441d331-847a-43ed-acc6-4e09d8d6abb9"
      }
    ],
    "rules": [],
    "decoders": [],
    "filters": [],
    "sigma_filters": [],
    "integrations": [
      {
        "operation": "add",
        "id": "f16f33ec-a5ea-4dc4-bf33-616b1562323a"
      }
    ],
    "policy": [
      {
        "operation": "update",
        "id": "f75bda3d-1926-4a8d-9c75-66382109ab04"
      }
    ]
  }
}
```

The response lists changes grouped by content type. Each change includes:
- `operation`: `add`, `update`, or `remove`.
- `id`: document ID of the affected resource.

#### Status codes

- **200** — preview returned successfully.
- **400** — invalid or missing `space` parameter.
- **500** — internal error.

---

### Execute promotion

Promotes content from the source space to the next space in the promotion chain (Draft → Test → Custom). The request body must include the source space and the changes to apply (typically obtained from the preview endpoint).

Both promotion targets (`test` and `custom`) are validated by the local Wazuh Engine. The Engine is called when the changeset includes decoders, kvdbs, or filters, and also when it does not but the target space already holds engine resources; a changeset limited to integrations, rules, or the policy against an empty target space skips the call.

A target space left without decoders, kvdbs, or filters, for example after its root decoder is unset and the decoder deleted, is sent to the Engine without integrations, even if it still holds empty or rule-only integrations. The Engine then removes the space's testing environment instead of asking for a root decoder, so the promotion succeeds. From then on `POST /logtest` against that space reports `The '<space>' environment does not exist.` in its `normalization` section, while `POST /logtest/detection` keeps evaluating the space's rules.

In addition to copying documents across CTI indices, promotion also synchronizes **integrations** and **rules** with the Ruleset Management plugin. For each promoted resource, a new document is created in the target space with:
- A newly generated UUID as the primary ID.
- A `document.id` field storing the original CTI document UUID for cross-reference.
- A `space` field indicating the target space (e.g., `test`, `custom`).

New resources (add operations) use `POST` to create these documents; existing resources (update operations) use `PUT` to update them in-place.

This ensures that the same CTI resource can exist in multiple spaces with independent Ruleset Management documents.

A rule promoted to the Custom space is sent with the Custom [Sigma filters](#sigma-filters) that target it applied. When a promotion to Custom adds, updates or removes Sigma filters, every rule they target or targeted is sent again with the filters now in place, and each detector that uses those rules is rebuilt once, so the change reaches the detectors without waiting for a content update.

#### Rollback on failure

If any Content Manager index mutation fails during the consolidation phase, the endpoint automatically performs a **LIFO rollback** to restore the system to its pre-promotion state:

1. **Pre-promotion snapshots** are captured before any writes — old versions for adds/updates, full documents for deletes.
2. **Content Manager rollback**: each completed mutation is undone in reverse order. Adds are deleted, updates are restored to their previous version, deletes are re-indexed from the snapshot.
3. **Ruleset Management reconciliation** (best-effort): rules and integrations synced during the forward pass are reverted — new documents are deleted, updated ones are restored, and the ones Ruleset Management deleted are re-created from snapshots. Deleting a rule from `custom` also removes it from the detectors that use it, so a re-created rule is added back to those detectors, read before the delete. The same is done for a rule whose delete did not complete, since the delete can remove the rule from some detectors before it fails on another one. The reconciliation runs with the plugin's permissions: it only puts back what was there before the request, and the user may lack a permission an undo needs, such as deleting a rule they were allowed to add.
4. **Engine reload**: if the promotion had already loaded the new content into the Engine of the node that handled the request, that Engine is loaded again with the restored space. The other nodes never got the new content.

Individual rollback or reconciliation step failures are logged but do not prevent remaining steps from executing. On rollback, the endpoint returns a `500` status.

The same rollback runs when Ruleset Management refuses a promoted rule or integration: the user lacks one of the Ruleset Management actions the promotion runs (granted by `plugin:content_manager/promote/post`), or Ruleset Management answers `403` itself, for example because a detector the change updates reads event indices the user cannot read. It also runs when Ruleset Management cannot store a promoted rule and answers `400`, for example a rule that, with the Custom [Sigma filters](#sigma-filters) that target it applied, compiles to a query longer than a detector can store: the detectors would keep the old rule. Every rule and integration is still sent, and the endpoint answers with the status of the first refusal (`403` or `400`) and a message naming each refused resource. The space hash is not updated, and the Engine is left with, or loaded again with, the restored space. Any other Ruleset Management failure is logged and the promotion completes.

```json
{
  "message": "The promotion was rolled back: Security Analytics refused integration 5f2eed2f-b509-4900-b102-6264130b9025, rule 83ecd5b0-2045-4b5f-a93a-b6d3aed221cd. Reason: no permissions for [cluster:admin/wazuh/securityanalytics/logtype/write] and User [name=promoter, backend_roles=[], requestedTenant=null]",
  "status": 403
}
```

#### Request

- Method: `POST`
- Path: `/_plugins/_content_manager/promote`

#### Request body

- **`space`** (String, required) — source space: `draft` or `test`.
- **`changes`** (Object, required) — changes to promote (from the preview response).

The `changes` object contains arrays for each content type (`policy`, `integrations`, `kvdbs`, `decoders`, `rules`, `filters`), each with `operation` and `id` fields. A `sigma_filters` array, with the same fields, is optional: a request without it promotes no Sigma filter.

The `policy` entry only accepts the `update` operation, and its `id` must be the source space policy's `document.id`, as returned by the preview — any other value is rejected. A space holds exactly one policy, and the promotion updates the target space's policy in place.

#### Changes that do not match the spaces

Before anything is written, every change is checked against the spaces:

- `add` and `update` need the id in the source space.
- `update` and `remove` need the id in the target space. An `update` never creates a resource: use `add`.

If any change does not fit, usually because the preview is stale, nothing is promoted and the endpoint answers a single `400` that names every offending change. Refresh the preview with `GET /promote` and try again:

```json
{
  "message": "The promotion does not match the content of the spaces: [kvdbs] add [00000000-0000-4000-8000-000000000000] is not in the 'draft' space; [rules] update [9f3b5c1e-2d4a-4b8e-9c6f-7a1d2e3f4b5c] is not in the 'test' space, use add. Refresh the promotion preview (GET /promote) and try again.",
  "status": 400
}
```

This check comes before the `409`: an `add` of an id the target space already holds answers `409` only when no change is missing from its space, and the `409` names the first such resource in processing order (`integrations`, `kvdbs`, `decoders`, `filters`, `rules`, then the order of the request).

Two rejections are answered on their own, before this check, so the missing ids are not listed with them: a policy `id` that does not match the source space policy (the policy is not part of this check), and a promotion into `custom` that would leave a detector without enabled rules. If a lookup fails during the check (an index that cannot be read in full, for example because a shard is unavailable), the promotion answers an error instead of the `400` or `409`, usually `500`, and nothing is promoted: neither is answered from a partial read. The check reflects the spaces as they were read; a change made to them while the promotion runs is not detected.

A promotion that changes the title of an integration while its current title is still in use in the target space is also refused with a `400`, once this check has passed and before anything is written. An integration's title is the name of its Security Analytics log type, and Security Analytics renames a log type only while no rule and no detector of that space use it:

- **Rules:** rules of the target space filed under the current title (their `logsource.product`) block the rename, unless the same promotion removes them. The removals are applied before the rename. Include the removal of those rules in the promotion. Rule additions and updates are applied after the rename, so a rule this promotion moves to the new title still counts.
- **Detectors:** in `custom`, a detector that runs on the current title blocks the rename, enabled or not. Delete it before promoting the new title.

The message names the integration, both titles and what uses the current one:

```json
{
  "message": "Integration [9e7a2f4c-1b3d-4e5f-8a6b-7c8d9e0f1a2b] cannot be promoted with the title [web-access-v2] because detectors [web-access-detector] in the 'custom' space still use its current title [web-access]. Delete those detectors, or keep the title.",
  "status": 400
}
```

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/promote" \
  -H 'Content-Type: application/json' \
  -d '{
    "space": "draft",
    "changes": {
      "kvdbs": [],
      "decoders": [
        {
          "operation": "add",
          "id": "f56f3865-2827-464b-8335-30561b0f381b"
        }
      ],
      "rules": [],
      "filters": [],
      "integrations": [
        {
          "operation": "add",
          "id": "0aa4fc6f-1cfd-4a7c-b30b-643f32950f1f"
        }
      ],
      "policy": [
        {
          "operation": "update",
          "id": "baf9b03f-5872-4409-ab02-507b7f93d0c8"
        }
      ]
    }
  }'
```

#### Example response

```json
{
  "message": "Promotion completed successfully",
  "status": 200
}
```

#### Status codes

- **200** — promotion successful.
- **400** — invalid request body, missing `space` field, a policy `id` that is not the space policy's `document.id`, changes that do not match the spaces (see [Changes that do not match the spaces](#changes-that-do-not-match-the-spaces)), Engine validation failure, or a rule Ruleset Management cannot store, in which case the promotion is rolled back (see [Rollback on failure](#rollback-on-failure)).
- **403** — the user lacks a permission the promotion needs. When the refusal comes from Ruleset Management, the promotion is rolled back (see [Rollback on failure](#rollback-on-failure)).
- **409** — an `add` of a resource that already exists in the target space (use an `update` operation instead), when no change is missing from its space.
- **500** — Engine communication error or internal error.

---

## Spaces

> **Concurrency**: the full reset and the two scoped clears run one at a time per space (a space lock), so they cannot interleave and leave an integration half-reconciled. A request that arrives while another reset or clear is already running on the same space is answered `429` (`Too many concurrent requests clearing this space. Please retry.`); retry shortly.

### Reset space

Resets a user space (`draft`): removes its content and resets the policy's settings to default, while **keeping the space's metadata** (title, author, description, …).

When resetting the `draft` space, this operation will:
- Remove all documents (integrations, rules, decoders, kvdbs, filters, Sigma filters, and the space's policy document) that belong to the given space.
- Re-generate the policy for the given space with default settings (`enrichments`, `enabled`, the `index_*` flags), **preserving its metadata**.

> **Note**: Only the `draft` space can be reset.

#### Request

- Method: `DELETE`
- Path: `/_plugins/_content_manager/space/{space}`

#### Parameters

- **`space`** (Path, String, required) — the name of the user space to reset (`draft`).

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X DELETE \
  "https://127.0.0.1:9200/_plugins/_content_manager/space/draft"
```

#### Example response

```json
{
  "message": "Space reset successfully",
  "status": 200
}
```

#### Status codes

- **200** — space reset successfully.
- **400** — invalid space identifier, or attempted to reset a space different from `draft`.
- **429** — another reset or clear is already running on this space; retry shortly.
- **500** — internal error (e.g., Engine unavailable or deletion failure).

---

### Clear space normalization resources

Clears only the **normalization** resources of the `draft` space: decoders, kvdbs, filters, and the policy's root decoder. The detection resources (rules) are left untouched. Any integration left with no decoders, rules or kvdbs is removed; protected integrations are kept.

> **Note**: Only the `draft` space can be cleared, and like [Reset space](#reset-space) it is authorized by the `cluster:admin/content_manager/space/delete` action, so it adds no new permission; see the [permissions reference](../../security/permissions.md) for the actions this action group grants.
>
> **Scope compared to a full reset**: the scoped clears remove resources and the policy's references to them (the root decoder, and integration and filter references) only. They do **not** reset the policy's own settings (`enrichments`, `enabled`, `index_unclassified_events`, `index_discarded_events`), which [Reset space](#reset-space) re-seeds to default. The policy metadata (title, author, description, …) is kept by both. Clearing normalization and then detection therefore empties the draft of every resource (the same resource end state a reset leaves) but keeps the space-level policy settings that a full reset would reset.

#### Request

- Method: `DELETE`
- Path: `/_plugins/_content_manager/space/{space}/normalization`

#### Parameters

- **`space`** (Path, String, required) — the name of the user space to clear (`draft`).

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X DELETE \
  "https://127.0.0.1:9200/_plugins/_content_manager/space/draft/normalization"
```

#### Example response

```json
{
  "message": "Successfully cleared normalization resources for space [draft].",
  "status": 200
}
```

#### Status codes

- **200** — normalization resources cleared successfully.
- **400** — invalid space identifier, or attempted to clear a space different from `draft`.
- **429** — another reset or clear is already running on this space; retry shortly.
- **500** — internal error (e.g., Engine unavailable or deletion failure).

---

### Clear space detection resources

Clears only the **detection** resources of the `draft` space: rules, removed from both the index and Security Analytics, and [Sigma filters](#sigma-filters), removed with their policy references. The normalization resources (decoders, kvdbs, filters and the root decoder) are left untouched. Any integration left with no decoders, rules or kvdbs is removed; protected integrations are kept.

> **Note**: Only the `draft` space can be cleared, and like [Reset space](#reset-space) it is authorized by the `cluster:admin/content_manager/space/delete` action, so it adds no new permission; see the [permissions reference](../../security/permissions.md) for the actions this action group grants.
>
> Like the normalization clear, this endpoint removes resources and their policy references only; it does **not** reset the policy's own settings (`enrichments`, `enabled`, the `index_*` flags), which a full [Reset space](#reset-space) re-seeds to default (both keep the policy metadata). See [Clear space normalization resources](#clear-space-normalization-resources) for the full comparison.

#### Request

- Method: `DELETE`
- Path: `/_plugins/_content_manager/space/{space}/detection`

#### Parameters

- **`space`** (Path, String, required) — the name of the user space to clear (`draft`).

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X DELETE \
  "https://127.0.0.1:9200/_plugins/_content_manager/space/draft/detection"
```

#### Example response

```json
{
  "message": "Successfully cleared detection resources for space [draft].",
  "status": 200
}
```

#### Status codes

- **200** — detection resources cleared successfully.
- **400** — invalid space identifier, or attempted to clear a space different from `draft`.
- **429** — another reset or clear is already running on this space; retry shortly.
- **500** — internal error (e.g., Engine unavailable or deletion failure).

---

## Version check

### Check available updates

Returns whether there are newer versions of Wazuh available for download. The endpoint queries the CTI API with the node's version tag, built at plugin startup from `VERSION.json` — `v<version>` when pointing to the production CTI, `v<version>-<stage>` when pointing to the pre-release CTI — and echoed back as `current_version`. The response includes the latest available major, minor, and patch updates when available.

Every call queries CTI; nothing is cached. Calls that arrive while a check is in progress share its result. Each node rate limits its CTI queries with a token bucket. Once the bucket is empty, the endpoint answers `429` with a `Retry-After` header holding the seconds until the next check is allowed.

A call can also be answered with `429` when the node's single-thread version check pool rejects it. That response carries no `Retry-After` header, and the rate-limit token is credited back, so the call can be repeated immediately.

#### Request

- Method: `GET`
- Path: `/_plugins/_content_manager/version/check`

#### Example request

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET \
  "https://127.0.0.1:9200/_plugins/_content_manager/version/check"
```

#### Example response (updates available)

```json
{
  "message": {
    "uuid": "bd7f0db0-d094-48ca-b883-7019484ce71f",
    "last_check_date": "2026-04-14T15:28:41.347387+00:00",
    "current_version": "v5.0.0",
    "last_available_major": {
      "tag": "v6.0.0",
      "title": "Wazuh v6.0.0",
      "description": "Major release with new features...",
      "published_date": "2026-03-01T10:00:00Z",
      "semver": { "major": 6, "minor": 0, "patch": 0 }
    },
    "last_available_minor": {
      "tag": "v5.1.0",
      "title": "Wazuh v5.1.0",
      "description": "Minor improvements and enhancements...",
      "published_date": "2026-02-15T10:00:00Z",
      "semver": { "major": 5, "minor": 1, "patch": 0 }
    },
    "last_available_patch": {
      "tag": "v5.0.1",
      "title": "Wazuh v5.0.1",
      "description": "Bug fixes and stability improvements...",
      "published_date": "2026-01-20T10:00:00Z",
      "semver": { "major": 5, "minor": 0, "patch": 1 }
    }
  },
  "status": 200
}
```

#### Example response (no updates)

```json
{
  "message": {
    "uuid": "bd7f0db0-d094-48ca-b883-7019484ce71f",
    "last_check_date": "2026-04-14T15:28:41.347387+00:00",
    "current_version": "v5.0.0",
    "last_available_major": {},
    "last_available_minor": {},
    "last_available_patch": {}
  },
  "status": 200
}
```

#### Example response (version not found)

```json
{
  "message": "Unable to determine current Wazuh version.",
  "status": 500
}
```

#### Example response (rate limited)

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 12
content-type: application/json; charset=UTF-8

{
  "message": "Too many version checks. Please retry in 12 seconds.",
  "status": 429
}
```

#### Example response (check pool busy)

```http
HTTP/1.1 429 Too Many Requests
content-type: application/json; charset=UTF-8

{
  "message": "The version check is busy. Please retry later.",
  "status": 429
}
```

#### Status codes

- **200** — version check completed (may include updates or empty).
- **429** — the rate limit is exhausted on this node, and the response carries the seconds to wait in its `Retry-After` header; or the version check pool rejected the call, and then there is no `Retry-After` and the call can be repeated at once.
- **500** — unable to determine version or internal error.
- **502** — CTI API returned an error.

> **Note**: Categories with no available updates are represented as empty objects `{}`.

---

## Documentation maintenance

To maintain technical consistency, any modification, addition or removal of endpoints in the REST API source code must be reflected in the `openapi.yml` specification and this `api.md` reference guide.
