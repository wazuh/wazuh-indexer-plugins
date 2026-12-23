# Rule testing workflow

This guide explains how to create, test, and promote custom detection rules using the Content Manager's logtest feature. The logtest endpoint lets you validate that your rules and decoders correctly detect events before deploying them to production.

## Overview

The rule testing workflow follows the Content Manager's space promotion chain:

```
Draft → Test → Custom
```

1. **Draft**: Create your integration, decoders, and rules.
2. **Test**: Promote to the test space and validate with logtest.
3. **Custom**: Once validated, promote to custom for production use.

Logtest sends a raw log event through the full detection pipeline — the Wazuh Engine normalizes the event, and the Ruleset Management plugin evaluates your Sigma rules against the normalized output. The combined result shows exactly what was decoded and which rules matched.

Rules are evaluated the way a deployed threat detector evaluates them: compiled into the same
queries, analyzed by the same analyzers, and matched by the same percolator. A logtest result is
therefore a prediction of the finding, not an approximation of it.

Logtest supports the `test`, `standard`, and `custom` spaces. Use `test` for validating draft content, `standard` for testing against production rules, and `custom` for validating content promoted to production

---

## Step 1: create an integration

An integration groups related decoders, rules, and KVDBs together. Start by creating one:

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/integrations" \
  -H 'Content-Type: application/json' \
  -d '{
    "resource": {
      "category": "security",
      "enabled": true,
      "metadata": {
        "title": "ssh-brute-force",
        "author": "Security Team",
        "description": "Detects SSH brute force attempts from auth logs.",
        "references": ["https://attack.mitre.org/techniques/T1110/"]
      }
    }
  }'
```

Two constraints on this payload are worth noting, because both are rejected with `400 Bad Request`:

- **`category`** must be one of `access-management`, `applications`, `cloud-services`, `network-activity`, `other`, `security`, `system-activity` or `unclassified`, matched case-sensitively.
- **`metadata.title`** becomes the integration's name in the Engine, so it cannot contain spaces or any of `\ / : * ? " < > |`. It is also the value every rule in this integration must repeat in `logsource.product`.

The response returns the integration ID:

```json
{
  "message": "a0b448c8-3d3c-47d4-b7b9-cbc3c175f509",
  "status": 201
}
```

Save this ID — you'll need it for creating rules and running logtest.

## Step 2: create a decoder

Decoders tell the Engine how to parse and normalize raw log events. Link a decoder to your integration:

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/decoders" \
  -H 'Content-Type: application/json' \
  -d '{
    "integration": "a0b448c8-3d3c-47d4-b7b9-cbc3c175f509",
    "resource": {
      "enabled": true,
      "metadata": {
        "title": "SSH Auth Log Decoder",
        "author": "Security Team",
        "description": "Parses sshd authentication events from auth.log.",
        "module": "sshd",
        "references": ["https://wazuh.com"],
        "versions": ["Wazuh 5.*"]
      },
      "name": "decoder/sshd-auth/0",
      "check": [
        {"_tmp_json.event.original": "regex_match(sshd\\\\[)"}
      ],
      "normalize": [
        {
          "map": [
            {"event.category": "[\"authentication\"]"},
            {"event.kind": "event"},
            {"@timestamp": "now()"}
          ]
        }
      ]
    }
  }'
```

## Step 3: create a rule

Rules use the [Sigma format](../ruleset-management/rules.md) to define detection logic. Link a rule to the same integration:

`logsource.product` must repeat the parent integration's `metadata.title` exactly — `ssh-brute-force` here — otherwise the rule is rejected. `status` and `level` are required too, and each accepts a closed set of values (see [Create rule](api.md#create-rule)).

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/rules" \
  -H 'Content-Type: application/json' \
  -d '{
    "integration": "a0b448c8-3d3c-47d4-b7b9-cbc3c175f509",
    "resource": {
      "metadata": {
        "title": "SSH Failed Password Attempt",
        "description": "Detects failed SSH password authentication attempts.",
        "author": "Security Team",
        "references": ["https://attack.mitre.org/techniques/T1110/001/"]
      },
      "sigma_id": "ssh-failed-password",
      "enabled": true,
      "status": "experimental",
      "logsource": {
        "product": "ssh-brute-force",
        "category": "authentication"
      },
      "detection": {
        "condition": "selection",
        "selection": {
          "event.category": "authentication",
          "event.outcome": "failure"
        }
      },
      "level": "medium",
      "tags": ["attack.credential-access", "attack.t1110.001"],
      "mitre": {
        "tactic": {
          "id": ["TA0006"],
          "name": ["Credential Access"]
        },
        "technique": {
          "id": ["T1110"],
          "name": ["Brute Force"]
        },
        "subtechnique": {
          "id": ["T1110.001"],
          "name": ["Brute Force: Password Guessing"]
        }
      }
    }
  }'
```
## Step 4: promote to test space

Before running logtest, your content must be in the **test** space.

```bash
# 1. Preview what will be promoted
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET \
  "https://127.0.0.1:9200/_plugins/_content_manager/promote?space=draft"

# 2. Execute the promotion, passing back the changes the preview reported
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/promote" \
  -H 'Content-Type: application/json' \
  -d '{
    "space": "draft",
    "changes": {
      "integrations": [
        {"operation": "add", "id": "a0b448c8-3d3c-47d4-b7b9-cbc3c175f509"}
      ],
      "decoders": [
        {"operation": "add", "id": "f56f3865-2827-464b-8335-30561b0f381b"}
      ],
      "rules": [
        {"operation": "add", "id": "85bba177-a2e9-4468-9d59-26f4798906c9"}
      ],
      "kvdbs": [],
      "filters": [],
      "policy": []
    }
  }'
```

## Step 5: run logtest

Send a sample event to validate your detection pipeline:

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/logtest" \
  -H 'Content-Type: application/json' \
  -d '{
    "integration": "a0b448c8-3d3c-47d4-b7b9-cbc3c175f509",
    "space": "test",
    "queue": 1,
    "location": "/var/log/auth.log",
    "event": "Dec 19 12:00:00 host sshd[12345]: Failed password for root from 10.0.0.1 port 54321 ssh2",
    "trace_level": "ALL"
  }'
```

### Understanding the response

The response has two sections:

**`normalization`** — Shows how the Engine decoded and normalized the event:

```json
{
  "normalization": {
    "output": {
      "event": {
        "category": ["authentication"],
        "kind": "event",
        "outcome": "failure",
        "original": "Dec 19 12:00:00 host sshd[12345]: Failed password for root from 10.0.0.1 port 54321 ssh2"
      },
      "source": { "ip": "10.0.0.1" },
      "user": { "name": "root" }
    },
    "asset_traces": ["decoder/sshd-auth/0"],
    "validation": { "valid": true, "errors": [] }
  }
}
```

**`detection`** — Shows which Sigma rules matched the normalized event:

```json
{
  "detection": {
    "status": "success",
    "rules_evaluated": 1,
    "rules_matched": 1,
    "matches": [
      {
        "rule": {
          "id": "85bba177-a2e9-4468-9d59-26f4798906c9",
          "title": "SSH Failed Password Attempt",
          "level": "medium",
          "tags": ["attack.credential-access", "attack.t1110.001"]
        },
        "matched_conditions": [
          "event.category matched 'authentication'",
          "event.outcome matched 'failure'"
        ]
      }
    ]
  }
}
```

### Trace levels

The optional `trace_level` field controls how much detail the Engine returns (`NONE` when omitted):

- **`NONE`** — only the final normalized output. Use for quick checks.
- **`ASSET_ONLY`** — output plus the list of decoders that matched (asset traces).
- **`ALL`** — full trace including every decoder attempted. Use for debugging decoder issues.

### Sigma filters

The optional `sigma_filters` field selects whose [Sigma filters](../ruleset-management/sigma-filters.md) apply to the evaluated rules: `test`, `custom` or `none`. When it is omitted, a run in the `test` space applies the Test filters, and a run in the `standard` or `custom` space the Custom ones, as the detectors do. To try a Test filter on a Standard rule, run the log test in the `standard` space with `"sigma_filters": "test"`; compare with `"sigma_filters": "none"` to see the rule without its filters.

## Step 6: iterate

If the results aren't what you expect:

1. **Decoder not matching?** Check `asset_traces` — if your decoder isn't listed, review the `check` conditions. Use `trace_level: ALL` to see which decoders were attempted.
2. **Rule not matching?** Compare the normalized event fields with your rule's `detection` block. Field names must match exactly. String values match whatever their case, unless the rule uses the `cased` modifier or a regular expression (`|re`), which keep the case. A regular expression with the `i` flag (`|re|i`) matches whatever the case.
3. **Unexpected matches?** Review `matched_conditions`: it lists the conditions this event
   satisfies, so it shows what in the event triggered the rule rather than restating the rule.

After making changes:
- Update the rule or decoder via `PUT` on the respective endpoint.
- Re-promote draft → test.
- Run logtest again.

## Step 7: promote to custom

Once your rules are validated, promote from test to custom for production use:

```bash
# Preview
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X GET \
  "https://127.0.0.1:9200/_plugins/_content_manager/promote?space=test"

# Execute, passing back the changes the preview reported
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/promote" \
  -H 'Content-Type: application/json' \
  -d '{
    "space": "test",
    "changes": {
      "integrations": [
        {"operation": "add", "id": "a0b448c8-3d3c-47d4-b7b9-cbc3c175f509"}
      ],
      "decoders": [
        {"operation": "add", "id": "f56f3865-2827-464b-8335-30561b0f381b"}
      ],
      "rules": [
        {"operation": "add", "id": "85bba177-a2e9-4468-9d59-26f4798906c9"}
      ],
      "kvdbs": [],
      "filters": [],
      "policy": []
    }
  }'
```

Content in the custom space is picked up by the Wazuh Engine and actively used for log processing.

---

## Best practices

### Rule design

- **Start specific, broaden later.** Begin with tight detection conditions and loosen them as you understand the log patterns. Overly broad rules generate noise.
- **Use meaningful field names.** Align your decoder's `normalize` output with the Wazuh Common Schema (WCS) — e.g., `event.category`, `source.ip`, `user.name`.
- **Set appropriate severity levels.** Use `informational` for visibility rules, `low`/`medium` for suspicious activity, and `high`/`critical` only for confirmed threats or high-confidence detections.
- **Add context to rules.** Include `description`, `references`, `falsepositives`, and MITRE mappings. This helps analysts triage alerts and understand why a rule exists.

### Testing strategy

- **Test with real log samples.** Use actual log events from your environment, not fabricated examples. Real logs expose edge cases (encoding, missing fields, unexpected formats).
- **Test positive AND negative cases.** Verify that your rule matches what it should, and verify it does NOT match what it shouldn't. Send benign events that look similar to confirm no false positives.
- **Use `trace_level: ALL` when debugging.** The full trace shows every decoder attempt, making it easy to spot why a particular decoder was or wasn't selected.
- **Test one change at a time.** When iterating on rules or decoders, change one thing per cycle. This makes it clear what fixed (or broke) the detection.

### Promotion workflow

- **Always preview before promoting.** The promote preview shows exactly what will change. Review it to avoid promoting unintended modifications.
- **Keep draft as your working space.** Make all edits in draft. Never try to modify content directly in test or custom.
- **Promote frequently in small batches.** Smaller promotions are easier to validate and roll back. Avoid accumulating dozens of changes before testing.
- **Validate in test before promoting to custom.** The test space exists specifically for this purpose. Don't skip it.

---

## Split endpoints: normalization and detection

In addition to the combined logtest endpoint, you can run normalization and detection as separate steps. This is useful for:

- **Debugging decoders** without noise from detection results.
- **Testing multiple integrations** against the same normalized event without re-running the Engine each time.
- **Iterating on rules** without waiting for normalization on each call.

### Normalization only

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/logtest/normalization" \
  -H 'Content-Type: application/json' \
  -d '{
    "space": "test",
    "queue": 1,
    "location": "/var/log/auth.log",
    "event": "Dec 19 12:00:00 host sshd[12345]: Failed password for root from 10.0.0.1 port 54321 ssh2",
    "trace_level": "ALL"
  }'
```

The response contains only the Engine's normalized output (no detection section):

```json
{
  "status": 200,
  "message": {
    "output": {
      "event": {
        "category": ["authentication"],
        "kind": "event",
        "outcome": "failure"
      },
      "source": { "ip": "10.0.0.1" },
      "user": { "name": "root" }
    },
    "asset_traces": ["decoder/sshd-auth/0"],
    "validation": { "valid": true, "errors": [] }
  }
}
```

### Detection only

Take the normalized event (the `output` object from normalization) and pass it as `input` along with the integration ID:

```bash
curl -sk -u admin:$WAZUH_INDEXER_ADMIN_PASSWORD -X POST \
  "https://127.0.0.1:9200/_plugins/_content_manager/logtest/detection" \
  -H 'Content-Type: application/json' \
  -d '{
    "space": "test",
    "integration": "a0b448c8-3d3c-47d4-b7b9-cbc3c175f509",
    "input": {
      "event": {
        "category": ["authentication"],
        "kind": "event",
        "outcome": "failure"
      },
      "source": { "ip": "10.0.0.1" },
      "user": { "name": "root" }
    }
  }'
```

The response contains only the detection result:

```json
{
  "status": 200,
  "message": {
    "status": "success",
    "rules_evaluated": 1,
    "rules_matched": 1,
    "matches": [
      {
        "rule": {
          "id": "85bba177-a2e9-4468-9d59-26f4798906c9",
          "title": "SSH Failed Password Attempt",
          "level": "medium",
          "tags": ["attack.credential-access", "attack.t1110.001"]
        },
        "matched_conditions": [
          "event.category matched 'authentication'",
          "event.outcome matched 'failure'"
        ]
      }
    ]
  }
}
```

---

## Quick reference

| Action | Endpoint | Method |
| --- | --- | --- |
| Create integration | `/_plugins/_content_manager/integrations` | POST |
| Create decoder | `/_plugins/_content_manager/decoders` | POST |
| Create rule | `/_plugins/_content_manager/rules` | POST |
| Update rule | `/_plugins/_content_manager/rules/{id}` | PUT |
| Preview promotion | `/_plugins/_content_manager/promote?space={space}` | GET |
| Execute promotion | `/_plugins/_content_manager/promote` | POST |
| Create Sigma filter | `/_plugins/_content_manager/sigma_filters` | POST |
| Run logtest (combined) | `/_plugins/_content_manager/logtest` | POST |
| Normalization only | `/_plugins/_content_manager/logtest/normalization` | POST |
| Detection only | `/_plugins/_content_manager/logtest/detection` | POST |

For full endpoint details, see the [API Reference](api.md). For Sigma rule format details, see [Sigma Rules](../ruleset-management/rules.md).
