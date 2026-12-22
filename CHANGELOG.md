## [v5.0.4]

### Added

| Issue | Comment |
|-------|---------|

### Changed

| Issue | Comment |
|-------|---------|
| [#1926](https://github.com/wazuh/wazuh-indexer-plugins/issues/1926) | Write the Content Manager indices with the plugin's own permissions, so content roles no longer need `write` on `wazuh-threatintel-*` |

### Removed

| Issue | Comment |
|-------|---------|

### Fixed

| Issue | Comment |
|-------|---------|
| [#1895](https://github.com/wazuh/wazuh-indexer-plugins/issues/1895) | Fix the policy update answering 500 instead of 400 to a null `resource` |
| [#1898](https://github.com/wazuh/wazuh-indexer-plugins/issues/1898) | Fix the AI assistant settings and provider endpoints answering 500 instead of 400 to a JSON `null` body |
| [#1897](https://github.com/wazuh/wazuh-indexer-plugins/issues/1897) | Fix Content Manager requests with a space name in upper or mixed case failing with 500 or moving the filter out of its space |
| [#2208](https://github.com/wazuh/wazuh-indexer/issues/2208) | Fix a CTI consumer left failed until the next scheduled run when a request to the cluster times out under load |
| [#1923](https://github.com/wazuh/wazuh-indexer-plugins/issues/1923) | Fix the draft policy update accepting a root decoder that is not a decoder of the draft space |

## Prior versions
- [v5.0.0](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.0/CHANGELOG.md)
