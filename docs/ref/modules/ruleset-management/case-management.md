# Case management

Case management allows analysts to track and manage the lifecycle of findings produced by Ruleset Management detectors. Each finding can be annotated with case metadata enabling triage workflows directly on the indexed data.

## Overview

When a detection rule matches an event, Ruleset Management creates a **finding**. By default, findings contain only detection fields. Case management extends findings with a `wazuh.case` object that supports:

- **Classification** — a `title`, `description`, `severity`, `priority`, and TLP (Traffic Light Protocol) label to support prioritization and triage.
- **Status tracking** — move findings through a workflow (e.g., `active` → `acknowledged` → `completed`).
- **Multiple comments** — a discussion thread of any number of comments, each with its own author and timestamps, independent of the case-level user and timestamps.
- **Tags** — organize findings with keyword labels.
- **User attribution** — record which analyst last updated the case.
- **Timestamps** — track when the case was created and last updated.

The same `wazuh.case` object can be added to state documents (`wazuh-states-*`). See [Cases on state documents](#cases-on-state-documents).

## Case fields

The following fields are available under `wazuh.case` in the findings data stream and in the state indices:

- **`wazuh.case.title`** (`match_only_text`) — short summary of the case.
- **`wazuh.case.description`** (`match_only_text`) — longer free-form description of the case.
- **`wazuh.case.tags`** (`keyword[]`) — tags for organization and filtering.
- **`wazuh.case.user.name`** (`keyword`) — name of the user who last updated the case. Managed by the UI, not editable directly.
- **`wazuh.case.status`** (`keyword`) — current status. One of `active`, `acknowledged`, `completed`, `error`, `deleted`, `audit` (lowercase).
- **`wazuh.case.severity`** (`keyword`) — one of `informational`, `low`, `medium`, `high`, `critical` (lowercase).
- **`wazuh.case.priority`** (`keyword`) — one of `low`, `medium`, `high`, `urgent` (lowercase).
- **`wazuh.case.tlp`** (`keyword`) — Traffic Light Protocol classification. One of `TLP:RED`, `TLP:AMBER`, `TLP:GREEN`, `TLP:CLEAR` — uppercase, with the `TLP:` prefix, unlike the other enum fields.
- **`wazuh.case.created_at`** (`date`) — when the case was created.
- **`wazuh.case.updated_at`** (`date`) — when the case was last updated.
- **`wazuh.case.comments`** (array of objects) — the comment thread (replaces the earlier single `comment` field). Each comment has:
  - **`wazuh.case.comments.author`** (`keyword`) — the user who wrote the comment.
  - **`wazuh.case.comments.created_at`** (`date`) — when the comment was created.
  - **`wazuh.case.comments.updated_at`** (`date`) — when the comment was last edited.
  - **`wazuh.case.comments.comment`** (`match_only_text`) — the comment text.

A case with a single comment is represented as a one-element `comments` array — there's no separate single-comment shape.

The update endpoint normalizes the enum fields before storing them: `status`, `severity` and `priority` are lowercased and `tlp` is uppercased, so a request sending `"status": "ACKNOWLEDGED"` stores `acknowledged`. A value outside the lists above, or any key not listed here, is rejected.

## Updating findings

Use the **update findings** endpoint to set or modify case fields on one or more existing findings.

### Request

```
PUT /_plugins/_security_analytics/findings/_update
```

#### Body

```json
{
  "findings": [
    {
      "_id": "<finding-document-id>",
      "_index": "<finding-index-name>",
      "case": {
        "title": "Sample Case Title",
        "description": "This is a sample description for the case.",
        "tags": ["tag1", "tag2", "tag3"],
        "user": {
          "name": "admin"
        },
        "status": "acknowledged",
        "severity": "medium",
        "priority": "medium",
        "tlp": "TLP:CLEAR",
        "comments": [
          {
            "author": "admin",
            "created_at": "2026-06-10T08:00:00.000Z",
            "updated_at": "2026-06-10T08:00:00.000Z",
            "comment": "Reviewed by SOC analyst"
          }
        ]
      }
    }
  ]
}
```

> **Note:** The fields `user.name`, `created_at`, `updated_at`, `comments[].created_at`, and `comments[].updated_at` are automatically managed by the Wazuh Dashboard. They should not be set manually.

- **`findings`** (required) — array of finding updates. Maximum size is controlled by `plugins.security_analytics.max_case_management_bulk_size` (default `10`, dynamic; see [Configuration](configuration.md)). Setting it to `0` disables this endpoint entirely — every request is rejected with `400 Bad Request`.
- **`findings[]._id`** (required) — document ID of the finding.
- **`findings[]._index`** (required) — backing index where the finding is stored, as returned in the `_index` of a search hit (for example `.ds-wazuh-findings-v5-security-000001`). The data stream name (`wazuh-findings-v5-security`) is not accepted: that item fails with `400` inside a `207` response.
- **`findings[].case`** (required) — object with the case fields to set or update.

All fields inside `case` are optional — you can update only the fields you need (partial update). To add a new comment without disturbing existing ones, submit the full `comments` array including the previous entries plus the new one; the update replaces the array rather than appending to it.

### Response

```json
{
  "took": 12,
  "errors": false,
  "items": [
    {
      "_id": "abc123",
      "_index": ".ds-wazuh-findings-v5-security-000001",
      "status": 200,
      "result": "updated"
    }
  ]
}
```

### Error responses

- **400** — invalid JSON, missing required fields, empty array, unknown or invalid `case` field, exceeding the configured bulk-size limit, or case management disabled (limit set to `0`).
- **207** — partial failure; some items succeeded, some failed (e.g., document not found, `_index` naming the data stream instead of its backing index, an index whose mapping does not declare `wazuh.case`, or an item still in conflict after its retries).

Each update is retried up to 3 times when the document changes between the read and the write of the update. Only `wazuh.case` is merged, so applying the update again over the newer version of the document loses nothing. An item that still conflicts after its retries fails with status `409` inside a `207` response, and its case is not saved.

## Cases on state documents

State documents describe the current state of an agent, and the Wazuh manager writes them. A case can be added to these state indices:

- `wazuh-states-fim-files`, `wazuh-states-fim-registry-keys`, `wazuh-states-fim-registry-values`
- `wazuh-states-sca`
- `wazuh-states-vulnerabilities`
- `wazuh-states-inventory-*`: `browser-extensions`, `groups`, `hardware`, `hotfixes`, `interfaces`, `networks`, `packages`, `ports`, `processes`, `protocols`, `services`, `system`, `users`

The `wazuh-states-agent-config` and `wazuh-states-agent-stats` indices don't accept a case.

The fields are the same as on findings (see [Case fields](#case-fields)). The state indices map `wazuh.case.comments` as a plain object, as the findings indices do.

A case is set with the same [update findings](#updating-findings) endpoint. In `_index`, send the alias (for example `wazuh-states-inventory-packages`) or the index it points to, as returned in the `_index` of a search hit (for example `wazuh-states-inventory-packages-a`):

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT "https://127.0.0.1:9200/_plugins/_security_analytics/findings/_update" \
  -H "Content-Type: application/json" \
  -d '{
    "findings": [{
      "_id": "<state-document-id>",
      "_index": "wazuh-states-inventory-packages-a",
      "case": {
        "title": "Outdated curl on a production host",
        "status": "acknowledged",
        "severity": "medium"
      }
    }]
  }'
```

To remove the case from a state document, delete `wazuh.case` with a scripted update. Retry it on conflicts too:

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST "https://127.0.0.1:9200/wazuh-states-inventory-packages-a/_update/<state-document-id>?retry_on_conflict=3" \
  -H "Content-Type: application/json" \
  -d '{"script": {"lang": "painless", "source": "if (ctx._source.wazuh != null) { ctx._source.wazuh.remove(\"case\"); }"}}'
```

A document has no case until a user adds one, and no default value is written. The case takes no part in the document `_id`.

When the agent reports a change, the manager rewrites the state document and keeps its `wazuh.case`. The case is deleted together with the document, for example when the item no longer exists on the endpoint, or when the agent is removed.

The user who sets or removes a case needs the permissions listed in [Case management permissions](../../security/permissions.md#case-management-permissions).

On a cluster upgraded from an earlier version, the setup plugin adds the `wazuh.case` fields to the existing state indices when the node starts, without copying any data.

## Example: triage workflow

> **Note:** Case management is designed to be performed through the Wazuh Dashboard, which handles timestamps and user attribution automatically. The examples below use `curl` for illustration purposes.

```bash
# 1. Classify and acknowledge a finding
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT "https://127.0.0.1:9200/_plugins/_security_analytics/findings/_update" \
  -H "Content-Type: application/json" \
  -d '{
    "findings": [{
      "_id": "finding-001",
      "_index": ".ds-wazuh-findings-v5-security-000001",
      "case": {
        "title": "Suspicious SSH activity",
        "severity": "high",
        "priority": "high",
        "tlp": "TLP:AMBER",
        "status": "acknowledged",
        "comments": [
          {
            "author": "admin",
            "comment": "Under investigation"
          }
        ]
      }
    }]
  }'

# 2. Add a follow-up comment and close the finding after investigation
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X PUT "https://127.0.0.1:9200/_plugins/_security_analytics/findings/_update" \
  -H "Content-Type: application/json" \
  -d '{
    "findings": [{
      "_id": "finding-001",
      "_index": ".ds-wazuh-findings-v5-security-000001",
      "case": {
        "status": "completed",
        "comments": [
          {
            "author": "admin",
            "comment": "Under investigation"
          },
          {
            "author": "admin",
            "comment": "False positive - benign admin activity"
          }
        ]
      }
    }]
  }'
```

## Querying findings by case status

Since `wazuh.case.status` is a `keyword` field, you can filter findings by status using standard queries. Keyword matching is case-sensitive and the update endpoint always stores the status in lowercase, so query it in lowercase:

```bash
# Get all acknowledged findings
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET "https://127.0.0.1:9200/wazuh-findings-v5-*/_search" -H 'Content-Type: application/json' -d'
{
  "query": {
    "term": {
      "wazuh.case.status": {
        "value": "acknowledged"
      }
    }
  }
}'
```
