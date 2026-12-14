## [v5.1.0]

### Added

| Issue | Comment |
|-------|---------|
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
| [#1899](https://github.com/wazuh/wazuh-indexer-plugins/issues/1899) | Map `user.password.last_change` of `wazuh-states-inventory-users` as a `date` instead of an `integer`, so password change dates on or after 2038-01-19 no longer reject the user document |

## Prior versions
