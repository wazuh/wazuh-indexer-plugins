## [v5.1.0]

### Added

| Issue | Comment |
|-------|---------|
| [#351](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/351) | Document user detectors that combine Standard and Custom rules |
| [#1772](https://github.com/wazuh/wazuh-indexer-plugins/issues/1772) | Disable and enable a single Standard rule with `PUT /rules/{id}`; the choice survives CTI updates, plan changes, snapshot loads and restarts |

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

## Prior versions
