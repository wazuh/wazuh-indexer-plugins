## [v5.1.0]

### Added

| Issue | Comment |
|-------|---------|
| [#1777](https://github.com/wazuh/wazuh-indexer-plugins/issues/1777) | Add Sigma filters: narrow the events Standard and Custom rules match without changing them, through `/_plugins/_content_manager/sigma_filters`, the promotion, log test (`sigma_filters`) and the `wazuh-threatintel-sigma-filters` index |
| [#1780](https://github.com/wazuh/wazuh-indexer-plugins/issues/1780) | Add `GET /_plugins/_content_manager/rules/{id}/effective`: a rule with the Sigma filters it runs with in a space, why a filter is not applied, and with `include_query` its compiled query compared with the one the detectors run |
| [#1861](https://github.com/wazuh/wazuh-indexer-plugins/issues/1861) | Add the `wazuh.case` fields to the FIM, SCA, vulnerabilities and IT Hygiene inventory state indices, added to existing indices on upgrade |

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
