## [v5.1.0]

### Added

| Issue | Comment |
|-------|---------|
| [#1861](https://github.com/wazuh/wazuh-indexer-plugins/issues/1861) | Add the `wazuh.case` fields to the FIM, SCA, vulnerabilities and IT Hygiene inventory state indices, added to existing indices on upgrade |
| [#396](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/396) | Add `wazuh.detector.id`, `wazuh.detector.name`, `wazuh.monitor.id`, `wazuh.finding.id` and `wazuh.finding.detected_at` to the findings schema |

### Changed

| Issue | Comment |
|-------|---------|

### Removed

| Issue | Comment |
|-------|---------|

### Fixed

| Issue | Comment |
|-------|---------|
| [#1712](https://github.com/wazuh/wazuh-indexer-plugins/issues/1712) | Skip a CTI update of an IoC or vulnerability missing from the content instead of failing the consumer, apply the remaining changes, and list the skipped offsets in `skipped_changes` of `.wazuh-cti-consumers` |

## Prior versions
