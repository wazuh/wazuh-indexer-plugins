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
| [#2244](https://github.com/wazuh/wazuh-indexer/issues/2244) | Fix the ruleset sync never finishing on slow storage such as NFS: refresh the rules once per sync, write only the changed ones, and create every detector even if the first one times out |

## Prior versions
