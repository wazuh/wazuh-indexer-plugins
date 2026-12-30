<!-- // ANCHOR: settings-table -->
## Setup settings

The Setup plugin is configured through settings in `opensearch.yml`. All settings use the `plugins.setup` prefix.

- **`plugins.setup.timeout`** (Integer, default `30`, range 5–120) — timeout in seconds for index and search operations.
- **`plugins.setup.backoff`** (Integer, default `15`, range 5–60) — delay in seconds before a retry: of an initialization task that timed out, and of the whole initialization after a temporary condition of the cluster interrupted it. See [Retry mechanism](architecture.md#retry-mechanism).
- **`plugins.setup.max_retries`** (Integer, default `1`, range 0–10) — number of times an initialization task that timed out is re-attempted, each attempt separated by `plugins.setup.backoff`. `0` disables retrying. The budget is per task: each index, index template and ISM policy gets its own. When it runs out the initialization stops and every index registered after the failing one is skipped. If the failure is a temporary condition of the cluster, such as a timeout, the whole initialization runs again after `plugins.setup.backoff`, with no limit and whatever this setting says; otherwise the setup status is marked `failed`.
- **`plugins.setup.settings_update.enabled`** (Boolean, default `true`) — when `false`, the settings update endpoint (`PUT /_plugins/_setup/settings`) returns `403 Forbidden` for every caller, regardless of role.

<!-- // ANCHOR_END: settings-table -->

The settings of the indices the plugin creates, and its ISM policies, are customized in a separate file, `setup.yml`. See [Customization](customization.md).

`plugins.setup.settings_update.enabled` follows the disable-endpoint pattern shared with Content Manager. See [Protecting sensitive configuration](../content-manager/configuration.md#protecting-sensitive-configuration) for the full pattern.
