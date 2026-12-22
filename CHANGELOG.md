## [v5.1.0]

### Added

| Issue | Comment |
|-------|---------|
| [#351](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/351) | Document user detectors that combine Standard and Custom rules |
| [#1861](https://github.com/wazuh/wazuh-indexer-plugins/issues/1861) | Add the `wazuh.case` fields to the FIM, SCA, vulnerabilities and IT Hygiene inventory state indices, added to existing indices on upgrade |

### Changed

| Issue | Comment |
|-------|---------|
| [#351](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/351) | Let a promotion disable or delete the last enabled rule of a running detector, which then produces no findings until a rule is enabled again |

### Removed

| Issue | Comment |
|-------|---------|

### Fixed

| Issue | Comment |
|-------|---------|
| [#1712](https://github.com/wazuh/wazuh-indexer-plugins/issues/1712) | Skip a CTI update of an IoC or vulnerability missing from the content instead of failing the consumer, apply the remaining changes, and list the skipped offsets in `skipped_changes` of `.wazuh-cti-consumers` |

## Prior versions
