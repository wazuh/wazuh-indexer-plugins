# Permissions

This page lists the permissions registered by the Wazuh Indexer plugins, to grant in the roles you define. The [default roles](./access-control.md) use only a few of them. Content Manager permission names are **action groups** (defined in `action_groups.yml`) that resolve to the actual transport actions registered by the plugin: `cluster:admin/content_manager/*` for the actions that change state, and `cluster:monitor/content_manager/*` for the read-only ones (subscription get, logtest, promote get, policy resources get and version check); the Setup entries are raw cluster actions, each also exposed as an action group; the Ruleset Management entries are raw cluster actions.

## Setup plugin permissions

- `cluster:admin/setup/settings/update` — update the Wazuh settings (`PUT /_plugins/_setup/settings`), exposed as the action group `plugin:wazuh/settings/write`
- `cluster:admin/ai_assistant/session/write` — create, update and delete the caller's own AI assistant sessions (`POST /_plugins/_setup/ai_assistant/sessions`, `PUT`, `PATCH` and `DELETE /_plugins/_setup/ai_assistant/sessions/{id}`), exposed as the action group `plugin:wazuh/ai_assistant/session/write`. Granted to every user by the default `wazuh_ai_assistant` role.
- `cluster:admin/ai_assistant/settings/read` — read the AI assistant's providers, settings and field policy (`GET /_plugins/_setup/ai_assistant/settings`, `GET /_plugins/_setup/ai_assistant/providers`), exposed as the action group `plugin:wazuh/ai_assistant/settings/read`
- `cluster:admin/ai_assistant/settings/write` — write the AI assistant's providers, settings and field policy (`PUT /_plugins/_setup/ai_assistant/settings`, `POST /_plugins/_setup/ai_assistant/providers`, `PUT` and `DELETE /_plugins/_setup/ai_assistant/providers/{id}`), exposed as the action group `plugin:wazuh/ai_assistant/settings/write`

## Content Manager plugin permissions

Each resource exposes `create`, `update` and `delete`, plus a `*` action group that aggregates the three:

- `plugin:content_manager/integration/{create,update,delete}` (and `plugin:content_manager/integration/*`)
- `plugin:content_manager/decoder/{create,update,delete}` (and `plugin:content_manager/decoder/*`)
- `plugin:content_manager/rule/{create,update,delete}` (and `plugin:content_manager/rule/*`)
- `plugin:content_manager/kvdb/{create,update,delete}` (and `plugin:content_manager/kvdb/*`)
- `plugin:content_manager/filter/{create,update,delete}` (and `plugin:content_manager/filter/*`)
- `plugin:content_manager/sigma_filter/{create,update,delete}` (and `plugin:content_manager/sigma_filter/*`) — manage [Sigma filters](../modules/ruleset-management/sigma-filters.md) (`POST /_plugins/_content_manager/sigma_filters`, `PUT` and `DELETE /_plugins/_content_manager/sigma_filters/{id}`). They resolve to `cluster:admin/content_manager/sigma_filter/{create,update,delete}`. `create` and `update` also grant `cluster:admin/wazuh/securityanalytics/rule/validate`, which checks the target rules with the filter applied. The filter is written with the caller's permissions, so a role that uses these groups also needs the cluster `indices:data/write/bulk` and `read` and `write` on the `wazuh-threatintel-*` indices; `delete` also needs `indices:admin/exists` on them.

Other Content Manager permissions:

- `plugin:content_manager/policy/update` — create/update a policy (`PUT /_plugins/_content_manager/policy/{space}`)
- `plugin:content_manager/policy/resources/get` — list a space's resources grouped by pipeline phase (`GET /_plugins/_content_manager/policy/resources`)
- `plugin:content_manager/update` — trigger an on-demand CTI catalog sync (`POST /_plugins/_content_manager/update`)
- `plugin:content_manager/subscription/get` — read the CTI subscription
- `plugin:content_manager/subscription/post` — create/update the CTI subscription. Also the permission evaluated by `POST /_plugins/_content_manager/subscription?perform_permission_check=true`, which reports whether the caller holds it instead of registering.
- `plugin:content_manager/subscription/delete` — delete the CTI subscription. Also the permission evaluated by `DELETE /_plugins/_content_manager/subscription?perform_permission_check=true`, which reports whether the caller holds it instead of deleting.
- `plugin:content_manager/promote/get` — preview a promotion diff
- `plugin:content_manager/promote/post` — execute a space promotion. When a promotion changes Sigma filters in the Custom space, the rules they target are sent to Ruleset Management again with the caller's permissions, and the detectors that use them are rebuilt once: the group also grants `cluster:admin/wazuh/securityanalytics/rule/write` and `cluster:admin/wazuh/securityanalytics/rule/custom/write` (Standard and custom rules), `cluster:admin/opensearch/securityanalytics/rule/write` (which the custom rule write runs) and `cluster:admin/wazuh/securityanalytics/detectors/refresh`. Without them the promotion is refused with `403` and rolled back: the Sigma filters and the policy of the Custom space, and the rules in Ruleset Management, stay as they were.
- `plugin:content_manager/promote/*` — groups `promote/get` and `promote/post`
- `plugin:content_manager/logtest` — run the combined logtest (`POST /_plugins/_content_manager/logtest`). Also grants `cluster:admin/wazuh/securityanalytics/rules/evaluate`, which the logtest needs downstream.
- `plugin:content_manager/logtest/detection`, `plugin:content_manager/logtest/normalization` — run each logtest phase on its own (`POST /_plugins/_content_manager/logtest/detection`, `POST /_plugins/_content_manager/logtest/normalization`). `logtest/detection` also grants `cluster:admin/wazuh/securityanalytics/rules/evaluate`; `logtest/normalization` does not need it.
- `plugin:content_manager/logtest/*` — groups `logtest/detection` and `logtest/normalization`, and through `logtest/detection` also `cluster:admin/wazuh/securityanalytics/rules/evaluate`; it does not grant the combined `POST /_plugins/_content_manager/logtest`
- `plugin:content_manager/space/delete` — reset a space (`DELETE /_plugins/_content_manager/space/{space}`) and clear only its normalization or detection resources (`DELETE .../space/{space}/normalization`, `DELETE .../space/{space}/detection`); all three are authorized by this same action, so the scoped clears add no new permission. The three run one at a time per space (a space lock), so a request that arrives while another is clearing the same space is answered `429`. The action group also grants the Security Analytics delete actions and the cluster `indices:data/write/bulk`, `indices:data/read/scroll` and `indices:data/read/scroll/clear` these deletions run. A role that uses it also needs `read`, `write`, `delete` and `indices:admin/refresh` on the `wazuh-threatintel-*` and `.opensearch-sap-*` indices (the Security Analytics rule delete refreshes its index). `indices:admin/exists` is **not** required: the resource deletes and the hash recompute tolerate a missing index through lenient search options instead of an existence pre-check.
- `plugin:content_manager/version/check` — check the catalog version

### What a role built from these groups also needs

The Content Manager runs part of each request as the user who sent it: the Ruleset Management actions for rules, integrations and promotions, and the reads and writes on its own indices. Each action group grants the cluster actions its request runs: the Content Manager action itself, each Ruleset Management action together with the upstream OpenSearch Security Analytics action it calls, and the cluster `indices:data/write/bulk` that updates the space hash after a write. An action group can't grant index privileges, so a role that uses one also needs the index privileges listed for it:

| Action group | Also grants | Index privileges the role needs |
|---|---|---|
| `integration/create` | `cluster:admin/wazuh/securityanalytics/logtype/write`, `cluster:admin/opensearch/securityanalytics/logtype/write` | `read`, `write` on `wazuh-threatintel-*` |
| `integration/update` | the `logtype/write` pair above, `cluster:admin/wazuh/securityanalytics/detector/set_enabled`, `cluster:admin/opensearch/securityanalytics/detector/write` | `read`, `write` on `wazuh-threatintel-*`. To enable or disable a Standard integration, also `read` on `.opensearch-sap-detectors-config` and on the event indices its detector reads (`wazuh-events-v5-*`): Ruleset Management checks that the user who changes a detector can read its source indices. |
| `integration/delete` | `cluster:admin/wazuh/securityanalytics/logtype/delete`, `cluster:admin/opensearch/securityanalytics/logtype/delete` | `read`, `write` on `wazuh-threatintel-*`; `read` on `.opensearch-sap-log-types-config` |
| `rule/create`, `rule/update` | `cluster:admin/wazuh/securityanalytics/rule/custom/write`, `cluster:admin/opensearch/securityanalytics/rule/write` | `read`, `write` on `wazuh-threatintel-*`. `read` covers `wazuh-threatintel-sigma-filters`: a rule update is checked against the [Sigma filters](../modules/ruleset-management/sigma-filters.md) that target the rule, and is refused if they cannot be read. |
| `rule/delete` | `cluster:admin/wazuh/securityanalytics/rule/custom/delete`, `cluster:admin/opensearch/securityanalytics/rule/delete`, `indices:data/read/scroll`, `indices:data/read/scroll/clear` | `read`, `write` on `wazuh-threatintel-*` (including `wazuh-threatintel-sigma-filters`: a rule that a Sigma filter of its space targets cannot be deleted, and the delete is refused if the filters cannot be read); `read`, `write`, `indices:admin/refresh*` on `.opensearch-sap-custom-rules-config` (the Security Analytics rule delete runs a delete by query and refreshes the index) |
| `sigma_filter/create`, `sigma_filter/update` | `cluster:admin/wazuh/securityanalytics/rule/validate` | `read`, `write` on `wazuh-threatintel-*`: the filter is written to `wazuh-threatintel-sigma-filters`, and its target rules and the other filters on them are read to validate it |
| `sigma_filter/delete` | — | `read`, `write`, `indices:admin/exists` on `wazuh-threatintel-*` |
| `decoder/*`, `kvdb/*`, `filter/*`, `policy/update` | — | `read`, `write` on `wazuh-threatintel-*` |
| `promote/get` | — | `read` on `wazuh-threatintel-*` |
| `logtest`, `logtest/detection` | `cluster:admin/wazuh/securityanalytics/rules/evaluate` | `read` on `wazuh-threatintel-*`: the log test reads the integration, its rules and the Sigma filters that target them (`wazuh-threatintel-sigma-filters`) as the caller. If it cannot read them, `detection.status` is `"error"` with the reason, and no rule is evaluated. |
| `promote/post` | the `rule/custom/write`, `rule/custom/delete`, `logtype/write` and `logtype/delete` pairs above, `cluster:admin/wazuh/securityanalytics/rule/write` and `cluster:admin/wazuh/securityanalytics/detectors/refresh` (to send the rules that promoted Sigma filters target again, and rebuild their detectors), `cluster:admin/opensearch/securityanalytics/detector/write`, `indices:data/read/scroll`, `indices:data/read/scroll/clear` | `read`, `write` on `wazuh-threatintel-*` (including `wazuh-threatintel-sigma-filters`, read to send each rule with the filters that target it); `read` on `.opensearch-sap-detectors-config` and `.opensearch-sap-log-types-config`; `read`, `write`, `indices:admin/refresh*` on `.opensearch-sap-custom-rules-config`; `read` on the event indices the detectors read (`wazuh-events-v5-*`), when the promotion changes the rules of a detector: Ruleset Management checks that the user who changes a detector can read its source indices. |

The action groups are reserved, so a running cluster keeps the ones it was set up with until the security configuration is applied again (for example with `securityadmin.sh -t actiongroups`).

## Case management permissions

The [case management](../modules/ruleset-management/case-management.md) endpoint (`PUT /_plugins/_security_analytics/findings/_update`) has no permission of its own. It runs a bulk of partial updates as the user who sent the request, so that user needs the permissions of a bulk update. Removing a case is a scripted update of the document, which the security plugin also authorizes as a bulk write. Apart from `all_access`, only the `wazuh_manager` service role holds these permissions on the state indices; no default role grants them to dashboard users.

| Operation | Cluster permissions | Index permissions |
|---|---|---|
| Read a case | — | `read` on the index of the document |
| Set or change a case (`PUT /_plugins/_security_analytics/findings/_update`) | `indices:data/write/bulk` | `indices:data/write/update*`, `indices:data/write/bulk*` on the index of the document |
| Remove a case (scripted `POST <index>/_update/<id>`) | `indices:data/write/bulk` | `indices:data/write/index`, `indices:data/write/update*`, `indices:data/write/bulk*` on the index of the document |

For example, a role that lets its users manage the cases of state documents:

```yaml
state_case_management:
  cluster_permissions:
    - 'indices:data/write/bulk'
  index_permissions:
    - index_patterns:
        - 'wazuh-states-*'
      allowed_actions:
        - 'read'
        - 'indices:data/write/index'
        - 'indices:data/write/update*'
        - 'indices:data/write/bulk*'
```

These permissions apply to the whole document, not only to `wazuh.case`. A user who holds them can change any field of a state document with the index or update APIs, until the manager rewrites the document on its next update. A user can't delete documents or change the mapping with them.

The `wazuh_manager` role already holds `index` on `wazuh-states-*`, which covers the scripted updates the manager uses to keep `wazuh.case` when it rewrites a document.

## Ruleset Management plugin permissions

Wazuh custom actions:

- `cluster:admin/wazuh/securityanalytics/detector/write`
- `cluster:admin/wazuh/securityanalytics/detector/delete`
- `cluster:admin/wazuh/securityanalytics/detector/set_enabled` — switch an existing detector on or off without changing anything else (used by the Content Manager when an integration is enabled or disabled)
- `cluster:admin/wazuh/securityanalytics/detector/add_rule` — add a custom rule back to the detectors it was removed from, leaving the rest of each detector as it is (used by the Content Manager, with its own permissions, when it rolls back a promotion)
- `cluster:admin/wazuh/securityanalytics/logtype/write`
- `cluster:admin/wazuh/securityanalytics/logtype/delete`
- `cluster:admin/wazuh/securityanalytics/rule/write`
- `cluster:admin/wazuh/securityanalytics/rule/delete`
- `cluster:admin/wazuh/securityanalytics/rule/custom/write`
- `cluster:admin/wazuh/securityanalytics/rule/custom/delete`
- `cluster:admin/wazuh/securityanalytics/rules/evaluate`
- `cluster:admin/wazuh/securityanalytics/rule/validate` — check a rule as it would be compiled, without storing it (used by the Content Manager when a Sigma filter is created or updated)
- `cluster:admin/wazuh/securityanalytics/detectors/refresh` — rebuild, once each, the detectors that use a set of rules (used by the Content Manager when a promotion changes Sigma filters in the Custom space)
- `cluster:admin/wazuh/securityanalytics/space/delete`

No default role grants the upstream OpenSearch Security Analytics actions (`cluster:admin/opensearch/securityanalytics/*`); the full `/*` set is held only by `all_access`.

> **Note:** `cluster:admin/opensearch/securityanalytics/detector/write` is the permission that switches a detector on or off, and no default role holds it — out of the box only `all_access` does. The `plugin:content_manager/integration/update` and `plugin:content_manager/promote/post` action groups grant it, because enabling or disabling a Standard integration and promoting a rule removal run it. Disabling a detector stops detection for its integration and the interval missed is never re-evaluated — see [Enabling and disabling detectors](../modules/ruleset-management/index.md#enabling-and-disabling-detectors).
