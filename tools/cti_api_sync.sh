#!/bin/bash

# =========================
# CTI API Sync
# =========================
# Points the Content Manager at the production CTI API: rewrites the host of the
# pre-release one in every tracked file under .github/workflows, docs and plugins
# (the default of plugins.content_manager.cti.api, the test clusters, the component
# tests, the unit tests and the documented default).
#
# The indexer package build fails when the snapshots it ships come from a CTI API
# other than the Content Manager's default. Development branches default to the
# pre-release API, but the RC stages are built against production.
#
# Called by repository_bumper.sh on the tag bump of an RC stage only. There is no
# switch back: the revert mode of 5_bumper_repository.yml reverts the bump commit,
# this change included. Running it again changes nothing.
#
# Runs from the root of the repository and takes no arguments.

set -euo pipefail

PRE_HOST="https://api.pre.cloud.wazuh.com"
PRODUCTION_HOST="https://api.cloud.wazuh.com"
SETTINGS_FILE="plugins/content-manager/src/main/java/com/wazuh/contentmanager/settings/PluginSettings.java"

function log() {
    echo "[$(date +"%Y-%m-%d %H:%M:%S")] $1"
}

function main() {
    local file
    while IFS= read -r file; do
        sed -i "s#${PRE_HOST//./\\.}#${PRODUCTION_HOST}#g" "$file"
        log "Pointed $file at the production CTI API"
    done < <(git grep -lF "$PRE_HOST" -- .github/workflows docs plugins)

    # A renamed constant or another URL would only show up later, as a failed package build.
    if ! grep -qF "String CTI_URL = \"${PRODUCTION_HOST}/" "$SETTINGS_FILE"; then
        log "Error: CTI_URL in $SETTINGS_FILE does not point at $PRODUCTION_HOST."
        exit 1
    fi
    log "The Content Manager defaults to the production CTI API."
}

main "$@"
