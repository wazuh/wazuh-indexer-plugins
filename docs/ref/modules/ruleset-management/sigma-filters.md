# Sigma filters

A Sigma filter excludes events from one or more rules without changing the rules themselves. Use it to tune a rule for your environment, for example to ignore an internal scanner, and keep receiving the CTI updates of a Standard rule: copying the rule to the Custom space to edit it would stop those updates.

Sigma filters follow the [Sigma filters specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-filters-specification.md). They are managed through the Content Manager API; see [Sigma filters](../content-manager/api.md#sigma-filters) in the API reference.

## Example

The rule `26a8d32e-0838-5589-948c-501b5a301cf5` (Standard, `apache-http`) detects requests to `/.git/` paths. An internal audit scanner triggers it on purpose, so its requests are filtered out. In Sigma's YAML notation:

```yaml
metadata:
  title: Ignore the internal audit scanner
logsource:
  product: apache-http
filter:
  rules:
    - 26a8d32e-0838-5589-948c-501b5a301cf5
  selection:
    user_agent.original|startswith: internal-scanner
  condition: not selection
```

The API takes the same fields as JSON, inside a `resource` object: see [Create Sigma filter](../content-manager/api.md#create-sigma-filter) for this filter as a request. Once the filter reaches the Custom space, the rule keeps matching every request to a `/.git/` path except the scanner's.

## How a filter applies

- **The filter's condition is added to the rule's condition, as written.** The rule matches when `(<rule condition>) and (<filter condition>)` is true, as in pySigma, so the condition decides the effect:

  | Filter condition | The rule matches |
  |---|---|
  | `not selection` | every event it matched before, except those that match the selection |
  | `selection` | only the events it matched before that also match the selection |

  The example above excludes the scanner with `not selection`. With `condition: selection` the same filter would keep only the scanner's requests.
- **The rule is not modified.** It keeps its content, its hash and its CTI updates; the filter is applied again to each new version.
- **Several filters can target one rule.** All of them apply.
- **Deleting a filter restores the rule's original matching.**
- **The space sets where a filter applies:**

  | Filter space | Detectors | Log test |
  |---|---|---|
  | Draft | No | No |
  | Test | No | Yes, with `sigma_filters: test` (the default for the `test` space) |
  | Custom | Yes, for Standard and Custom rules | Yes, with `sigma_filters: custom` (the default for the `standard` and `custom` spaces) |

  A Standard rule runs in the standard detector of its integration. A Custom rule runs only in a detector you create, which lists it by its Content Manager id (see [Concepts](index.md#concepts)). To try a Test filter on a Standard rule, run the log test in the `standard` space with `sigma_filters: test`: the Standard integrations are not in the `test` space.

- **A change reaches the detectors when it is promoted to Custom.** The rules the filter targets are sent to Security Analytics again, and each detector that uses them is rebuilt once. Detectors keep their monitors: no monitor or query index is added.
- **Changing a rule cannot leave a Draft filter behind.** A Draft rule that a Draft filter targets cannot be deleted, and a change that the filter would no longer fit, such as a new `logsource`, is refused; both answer `400` and name the filter. Change or delete the filter first. A change CTI makes to a Standard rule is never refused: see [When CTI changes a rule](#when-cti-changes-a-rule).
- **A filter can be promoted before the rules it targets.** As for the other resources, a promotion does not check that the target rules are in the destination space. Until a target rule reaches the filter's space, the filter changes nothing; once it does, the filter applies to it.

## Filter format

A filter has the following fields:

- **`metadata.title`** (String, required) — title of the filter.
- **`metadata.author`**, **`metadata.description`** (String, optional).
- **`logsource`** (Object, required) — the log source the filter applies to. Each key the filter sets (`product`, `category`, `service`) must have the same value in the rules it targets. An empty object fits any rule.
- **`filter.rules`** (List of strings, required) — the ids of the rules the filter applies to, each listed once. A filter of a space can target the Standard rules and the rules of its own space. `rules: any` is not supported.
- **Selections** (at least one) — named like rule selections, under `filter`, with the same fields, modifiers and forms as in a rule: an object of fields, or a list of keywords; a `null` value matches an event without the field. Names use letters, digits and underscores, and do not start with a digit. A filter has no `timeframe`: it applies to each event its rules match.
- **`filter.condition`** (String, required) — a condition over the filter's selections, with the same grammar as a rule's condition and no aggregation (`|`): selections and selectors (`1 of sel*`, `all of them`) joined by `and` and `or`, negated with `not` and grouped with parentheses. It is applied as written (see [How a filter applies](#how-a-filter-applies)): for example, `not selection` or `not (sel_a or sel_b)` exclude events, and `selection` or `1 of sel*` keep only the events that match. As in a rule, `not` binds tighter than `and` and `or`, so `not a and b` negates `a` alone; and `them` and a pattern that does not start with an underscore skip the selections whose name starts with one.
- **`enabled`** (Boolean, optional) — a disabled filter is not applied. Defaults to `true`.

## Validation

A filter is checked against every rule it targets when it is created or updated. It is rejected with a 400 that names the reason when:

- a target rule does not exist in the Standard space or in the filter's space, or is listed twice;
- the filter's log source does not match a target rule;
- the condition is not a valid condition (for example `selection and`, an unbalanced parenthesis or an aggregation), or refers to a selection the filter does not define;
- the filter sets a `timeframe`;
- a field is not part of the Wazuh Common Schema (WCS);
- a target rule aggregates events (a `|` in its condition, or a `timeframe`);
- with the filter applied, a target rule compiles to a query that does not parse, or that a detector could not store (see [Query size](#query-size)).

When the target rule itself is not valid, with or without any filter, the response says so and names the rule instead of the filter.

### Query size

A filter's selections are added to the compiled query of each rule it targets, and that query must fit in `search.query.max_query_string_length` (default `32000` characters) once a detector stores it. A detector's query index appends the index name and the monitor id to each field the query names, about 50 characters each, so a filter that lists many values reaches the limit well before its own text does: on the example rule, a filter of about 350 IP addresses on `source.ip` is the most that fits. A filter that would push a rule over the limit is rejected, since the rule would stop matching any event. The check runs when a filter is created or updated, with the other filters of its space, and again when a promotion into Custom sends a rule with every Custom filter that targets it: if that combination does not fit, for example because another filter reached Custom in a separate promotion, the promotion is refused with `400` and rolled back. The check is skipped when `search.query.max_query_string_length_monitor_only` is `true`. See [Compiled query size limits](configuration.md#compiled-query-size-limits).

## When CTI changes a rule

CTI can change a Standard rule after a filter was written for it, for example its log source. A filter that no longer fits its rule is skipped, with a warning in the Wazuh Indexer log; the rule's other filters still apply, and the content update completes. If the new version of the rule, with its filters applied, is longer than a detector can store (see [Query size](#query-size)), the rule is sent without its filters, with a warning naming them; they apply again at the next content update that makes them fit. A filter never keeps a rule out of its detector.

To see which filters a rule runs with, and why one is skipped, read the [effective rule](#see-a-rule-with-its-filters).

## Log test

`POST /_plugins/_content_manager/logtest` and `POST /_plugins/_content_manager/logtest/detection` take an optional `sigma_filters` field that selects whose filters apply to the evaluated rules: `test`, `custom` or `none`. When it is omitted, a `test` run applies the Test filters and a `standard` or `custom` run the Custom ones, as the detectors do. See [Logtest usage](../content-manager/rule-testing.md).

## See a rule with its filters

[`GET /_plugins/_content_manager/rules/{id}/effective?space=<space>`](../content-manager/api.md#get-effective-rule) returns a rule with the filters that apply to it in a space composed into its detection, as described in [The filter inside the rule](#the-filter-inside-the-rule), and lists each filter with whether it is applied and, when it is not, why: the filter is disabled, it no longer fits its rule, or the rule does not fit in a detector with it. From `standard` and `custom` it shows what the detectors run (the Custom filters); from `test` and `draft`, what the log test applies for those spaces. Nothing is stored and the rule is not changed.

With `include_query=true` it also returns the rule's compiled query and, for `standard` and `custom`, the query the detectors run, and whether both match (`in_sync`).

## The filter inside the rule

Security Analytics receives each rule with its filters applied. Each filter's selections are added to the rule's detection under the name `_filt_<first ten hexadecimal digits of the filter id>_<selection name>`, and the filter's condition refers to them by that name. These names are not shown in the Content Manager's copy of the rule, in log test results or in findings; they are visible in the [effective rule](#see-a-rule-with-its-filters) and in the copy Security Analytics stores (`POST _plugins/_security_analytics/rules/_search`).

Selectors such as `1 of them` or `all of sel*` skip the identifiers that start with an underscore unless their own pattern starts with one, as the Sigma specification prescribes; a rule's selectors therefore never select a filter's selections. See [Selectors](rules.md#selectors).
