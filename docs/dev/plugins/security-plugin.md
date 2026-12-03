# Wazuh Indexer Security plugin — development guide

This document describes the `wazuh-indexer-security` repository: what the fork is for, how it is laid out, how to build and test it, and how a change travels from a fix to a Wazuh Indexer package. For the users and roles the packages ship, see [Default users and roles](security.md). For the user-facing documentation of the plugin, see the Reference Manual's [Security](../../ref/security/index.md) section.

## Overview

The Security plugin provides encryption, authentication and authorization for the Wazuh Indexer: Transport Layer Security (TLS) on the HTTP and transport layers, an internal user database plus Lightweight Directory Access Protocol (LDAP), Kerberos, JSON Web Token (JWT), OpenID Connect (OIDC), Security Assertion Markup Language (SAML) and proxy authentication, role-based access control (RBAC) at cluster, index, document and field level, audit logging, and multi-tenancy for the Wazuh Dashboard.

[`wazuh-indexer-security`](https://github.com/wazuh/wazuh-indexer-security) is a Wazuh fork of the [OpenSearch Security plugin](https://github.com/opensearch-project/security), kept on the same footing as the Alerting, Notifications, Reporting, Security Analytics and Common Utils forks. The Wazuh Indexer packages install the plugin built from this repository instead of the release published on Maven Central.

The fork differs from upstream in three ways a contributor meets right away:

- The plugin is named `wazuh-indexer-security`. It installs under `plugins/wazuh-indexer-security/`, and its tools are at `plugins/wazuh-indexer-security/tools/` (`securityadmin.sh`, `hash.sh`, the audit configuration migrater).
- The plugin version is the Wazuh version, `<version>.<revision>` from the repository's `VERSION.json` (`5.0.0.0` for the first 5.0.0 build), not the OpenSearch version. `GET _cat/plugins` tells a Wazuh build apart from a stock one.
- The security configuration directory follows the plugin name: the plugin reads it from `wazuh-indexer-security/` under the node's configuration directory (`/etc/wazuh-indexer/wazuh-indexer-security/` on a package install), not from the upstream `opensearch-security/`. That is also where `opensearch-plugin install` places the plugin's bundled configuration. The `security.default_init.dir` JVM system property, not a setting in `opensearch.yml`, still overrides it.

## Why a fork

Upstream releases the Security plugin together with each OpenSearch version, and a Wazuh Indexer release is pinned to one OpenSearch version. A fix the Wazuh Indexer needs before the next OpenSearch bump can only ship through a build of our own. The fork carries such fixes, with the upstream test suite run on each, until the OpenSearch version they were merged into reaches the Wazuh Indexer.

The rule for fixes is upstream first: every fix in the fork has an upstream pull request, or a report through the OpenSearch private security channel when it fixes a vulnerability, and is dropped once the OpenSearch version that contains it reaches the Wazuh Indexer. The fork also carries a small number of Wazuh-specific changes that never go upstream: the adaptations listed above (the plugin name, its version and the configuration directory) and features the Wazuh product needs, such as the dashboard session timeout of the dynamic configuration. Each of those is marked in the code with a `Wazuh (<issue>)` comment, so that whoever re-cuts the branch at the next OpenSearch bump can tell what to carry over from what to drop.

## Repository layout

- **`src/main/java/org/opensearch/security/`** — The plugin: authentication backends, authorization, document- and field-level security, TLS, audit logging, the REST management API and the `securityadmin` tool.
- **`src/test/`, `src/integrationTest/`** — The upstream unit and integration test suites.
- **`spi/`** — The Service Provider Interface other plugins use to declare resources the Security plugin protects.
- **`sample-resource-plugin/`** — A reference plugin built on the SPI, used by the integration tests.
- **`bwc-test/`** — Backwards-compatibility tests between plugin versions (rolling and full-restart upgrades).
- **`libs/opensaml/`** — The OpenSAML dependencies bundled for the SAML authentication backend.
- **`config/`** — The upstream default security configuration. The Wazuh Indexer packages extend these files with the Wazuh users, roles, role mappings and action groups kept in the `wazuh-indexer` repository, and drop the upstream demo users and role mappings they do not ship.
- **`tools/`** — The scripts shipped inside the plugin (`securityadmin.sh`, `hash.sh`, `install_demo_configuration.sh`, the audit configuration migrater) and, next to them, the repository maintenance scripts (`repository_bumper.sh`, `changelog_sync.sh`, `workflow_refs_sync.sh`, the version helpers and the `pre-commit` hook). `build.gradle` excludes the maintenance scripts from the plugin bundle.
- **`VERSION.json`, `CHANGELOG.md`** — The Wazuh version and stage, and the changelog in the team's table format.
- **`DEVELOPER_GUIDE.md`** — The upstream developer guide, kept with its paths updated to the renamed plugin and configuration directory: it still describes the code, the demo configuration and the test layout.

## Branches and versions

The repository follows the branching of the other forks: one branch per Wazuh version under development (`5.0.0`) plus `main`. Each branch is cut from the upstream tag of the OpenSearch version that Wazuh version ships (`3.6.0.0` for 5.0.0, which runs OpenSearch 3.6.0) and carries the Wazuh adaptations and the patches on top of it.

Two versions matter when building:

- `opensearch_version` in `build.gradle` (`3.6.0-SNAPSHOT` on the 5.0.0 branch) is the OpenSearch version the plugin is compiled against and the `opensearch.version` written into the plugin descriptor. OpenSearch refuses to load a plugin whose descriptor does not match the node version exactly, so it must equal the Wazuh Indexer's OpenSearch version.
- The plugin version comes from `VERSION.json`, or from the `version` and `revision` system properties when a build passes them (`-Dversion=5.0.0 -Drevision=0`). The repository bumper Workflow keeps `VERSION.json` in step with the other repositories.

## Build

Build the plugin zip:

```bash
cd wazuh-indexer-security
./gradlew assemble -Dversion=5.0.0 -Drevision=0
ls build/distributions/wazuh-indexer-security-5.0.0.0.zip
```

Publish it to the local Maven repository, as `com.wazuh:wazuh-indexer-security:5.0.0.0`, for the builds that consume it from there:

```bash
./gradlew publishToMavenLocal -Dversion=5.0.0 -Drevision=0
```

Install the zip on a Wazuh Indexer or OpenSearch 3.6.0 node to try it:

```bash
bin/opensearch-plugin install file:///path/to/wazuh-indexer-security-5.0.0.0.zip
```

`opensearch-plugin install` places the plugin's bundled configuration under `config/wazuh-indexer-security/`, the directory the plugin reads it from, so nothing has to be moved. A Wazuh Indexer package adds the Wazuh users and roles to those files during assembly. On a bare OpenSearch node, run `plugins/wazuh-indexer-security/tools/install_demo_configuration.sh` to add the demo certificates and TLS settings, as the upstream developer guide describes.

The `build` task also installs the `tools/pre-commit` hook, which runs `spotlessCheck` before every commit.

## Tests and code quality

The unit suite is large, so upstream splits it into Gradle tasks that each run a slice of it; the fork's test Workflow runs the same tasks, one job each:

```bash
./gradlew listTasksAsJSON -q     # the tasks the suite is split into
./gradlew test                   # the whole unit suite
./gradlew integrationTest        # the integration suite under src/integrationTest
```

Formatting and static analysis:

```bash
./gradlew spotlessCheck          # or spotlessApply to fix
./gradlew checkstyleMain checkstyleTest checkstyleIntegrationTest spotbugsMain
```

## Carrying a patch

1. Open the upstream pull request first, or send the report through the OpenSearch private security channel if the change fixes a vulnerability. Link it from the Wazuh issue.
2. Branch from the version branch (`5.0.0`), apply the change with `git cherry-pick -x` when it already exists upstream, or write it against the branch when it does not. Mark a change that is not meant to go upstream with a `Wazuh (<issue>)` comment at every place it touches.
3. Add the tests the change needs; the upstream suites must still pass.
4. Add the `CHANGELOG.md` entry, linking the Wazuh issue.
5. Open the pull request against the version branch. The checks on the repository are the ones every indexer repository has: signed commits, a `@wazuh.com` author, a changelog entry (or the `no-changelog` label) and the test Workflow. CodeQL runs weekly, not on pull requests.

When the Wazuh Indexer moves to a new OpenSearch version, the branch is re-cut from the new upstream tag and the patches upstream has not yet released are cherry-picked onto it, the same procedure the other forks follow; the repository's "Compatibility request" issue template tracks it. A patch that upstream has released by then is dropped. The Wazuh-specific changes, the ones marked with a `Wazuh (<issue>)` comment, are always carried over, since they never go upstream.

## Continuous integration

- **`5_builderpackage_security.yml`** — Builds the plugin zip and uploads it as a Workflow artifact.
- **`5_testintegration_gradlecheck.yml`** — Runs the unit suite split into its tasks, the integration suite, Spotless, Checkstyle and SpotBugs on pull requests.
- **`5_codequality_changelog.yml`, `5_codequality_email.yml`, `5_codequality_signed_commits.yml`** — The changelog, author email and commit signature checks.
- **`5_bumper_repository.yml`** — The repository bumper that updates `VERSION.json` and the Workflow references.
- **`codeql.yml`, `links.yml`** — Static analysis and link checking.
