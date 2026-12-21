/*
 * Copyright (C) 2026, Wazuh Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
package com.wazuh.contentmanager.utils;

import java.util.Map;

import com.wazuh.contentmanager.cti.catalog.index.CredentialsIndex;

// spotless:off

/**
 * Central and unified storage for constants used by the plugin. Follow these guidelines:
 *
 * <ul>
 *   <li>Use uppercase letters only.</li>
 *   <li>Separate words with underscores.</li>
 *   <li>Log strings end with a dot.</li>
 *   <li>Index names are prefixed with <i>INDEX</i>.</li>
 *   <li>Map keys are prefixed with <i>KEY</i>.</li>
 *   <li>Response strings for the HTTP API are prefixed with the type of message and status code.</li>
 *   <li>When referencing from another class, used static qualifiers: {@code Constants.KEY_HASH}.</li>
 *   <li>Use common sense. Keep this file clean and organized.</li>
 * </ul>
 */
// spotless:on
public class Constants {
    // REST API responses. Pattern: <type>_<http_status_code>_<name>. Type is: E for error, S for
    // success.
    public static final String S_200_PROMOTION_COMPLETED = "Promotion completed successfully.";
    public static final String S_200_SPACE_RESET = "Successfully reset space [%s].";
    public static final String S_200_CLEAR_NORMALIZATION =
            "Successfully cleared normalization resources for space [%s].";
    public static final String S_200_CLEAR_DETECTION =
            "Successfully cleared detection resources for space [%s].";
    public static final String S_201_ACCESS_TOKEN_RECEIVED = "Access token received successfully.";
    public static final String S_200_PERMISSION_CHECK_ALLOWED =
            "Permission check passed: security plugin disabled.";
    public static final String S_200_CREDENTIALS_REMOVED = "Credentials removed";
    public static final String S_200_SIGMA_FILTER_DISABLED = "The Sigma filter is disabled.";
    public static final String S_200_SIGMA_FILTERS_DO_NOT_FIT =
            "Security Analytics cannot store the rule with its Sigma filters applied, so the detectors"
                    + " run it without them: %s";
    public static final String S_200_NO_CREDENTIALS_TO_REMOVE = "No credentials to remove";
    public static final String E_400_INVALID_REQUEST_BODY = "Invalid request body.";
    public static final String E_400_MISSING_FIELD = "Missing [%s] field.";
    public static final String E_400_INVALID_FIELD_FORMAT = "Invalid '%s' format.";
    public static final String E_400_RESOURCE_NOT_FOUND = "%s [%s] not found.";
    public static final String E_400_RESOURCE_NOT_IN_DRAFT = "%s with ID '%s' is not in draft space.";
    public static final String E_400_RESOURCE_SPACE_INVALID = "Invalid space value.";
    public static final String E_400_RESOURCE_SPACE_MISMATCH =
            "Invalid space value. Must be one of: %s.";
    public static final String E_400_INVALID_ENRICHMENT =
            "Invalid enrichment type '%s'. Allowed values are: %s";
    public static final String E_400_DUPLICATE_ENRICHMENT = "Duplicate enrichment type '%s'.";
    public static final String E_400_INTEGRATION_HAS_RESOURCES =
            "Cannot delete integration because it has %s attached.";
    public static final String E_400_PROTECTED_INTEGRATION =
            "Integration [%s] is protected and cannot be modified.";
    public static final String E_400_INVALID_PROMOTION_OPERATION_FOR_POLICY =
            "Only 'update' operation is supported for policy.";
    public static final String E_400_POLICY_ID_MISMATCH =
            "Policy [%s] not found in the '%s' space. The policy update must use the space's policy id [%s].";
    public static final String E_400_UNPROMOTABLE_SPACE = "Space [%s] cannot be promoted.";
    public static final String E_400_UNSUPPORTED_SPACE = "Space [%s] is not supported.";
    public static final String E_409_DUPLICATE_NAME =
            "A %s with the name '%s' already exists in the %s space.";
    public static final String E_400_TOO_MANY_INTEGRATIONS =
            "This request would create more than the allowed integrations [%d].";
    public static final String E_400_TOO_MANY_DECODERS =
            "This request would create more than the allowed decoders [%d].";
    public static final String E_400_TOO_MANY_RULES =
            "This request would create more than the allowed rules [%d].";
    public static final String E_400_TOO_MANY_KVDBS =
            "This request would create more than the allowed kvdbs [%d].";
    public static final String E_400_TOO_MANY_FILTERS =
            "This request would create more than the allowed filters [%d].";
    public static final String E_400_TOO_MANY_SIGMA_FILTERS =
            "This request would create more than the allowed Sigma filters [%d].";
    public static final String E_413_LOGTEST_EVENT_TOO_LARGE =
            "logtest payload exceeds the maximum allowed size of %d bytes.";
    public static final String E_429_LOGTEST_BUSY =
            "logtest is busy: too many concurrent requests. Please retry later.";
    public static final String E_429_VERSION_CHECK_BUSY =
            "The version check is busy. Please retry later.";
    public static final String E_429_VERSION_CHECK_RATE_LIMITED =
            "Too many version checks. Please retry in %d seconds.";
    public static final String E_400_UUID_SHOULD_NOT_BE_PROVIDED =
            "ID should not be provided in the payload.";
    public static final String E_400_ENGINE_VALIDATION_FAILED = "Engine validation failed.";
    public static final String E_400_CANNOT_REMOVE_ROOT_DECODER =
            "Cannot remove decoder [%s] as it is set as root decoder.";
    public static final String E_400_INVALID_SPACE =
            "Logtest is only supported for the 'test', 'custom' and 'standard' spaces. Received space: '%s'.";
    public static final String E_400_INTEGRATION_NOT_FOUND =
            "Integration [%s] not found in the '%s' space.";
    public static final String E_400_PROMOTION_EMPTIES_DETECTOR =
            "Rule [%s] cannot be promoted because it would leave detector [%s] without enabled rules. "
                    + "Disable or delete the detector, or keep one of its rules enabled.";

    public static final String E_400_PROMOTION_EMPTIES_DETECTORS =
            "This promotion would leave %d detectors without enabled rules: %s. "
                    + "Disable or delete them, or keep one of their rules enabled.";

    public static final String E_400_PROMOTION_RENAMES_LOG_TYPE_IN_USE =
            "Integration [%s] cannot be promoted with the title [%s] because %s in the '%s' space still "
                    + "use its current title [%s]. %s, or keep the title.";

    public static final String E_400_PROMOTION_RENAMES_LOG_TYPES_IN_USE =
            "This promotion would change the title of %d integrations whose current title is still in "
                    + "use in the '%s' space: %s. %s, or keep the titles.";

    public static final String PROMOTION_RENAME_ADVICE_DETECTORS = "Delete those detectors";

    public static final String PROMOTION_RENAME_ADVICE_RULES =
            "Include the removal of those rules in the promotion";

    public static final String PROMOTION_RENAME_ADVICE_BOTH =
            "Delete those detectors, include the removal of those rules in the promotion";
    public static final String E_PROMOTION_SAP_REFUSED =
            "The promotion was rolled back: Security Analytics refused %s. Reason: %s";

    public static final String E_400_PROMOTION_STALE_CHANGES =
            "The promotion does not match the content of the spaces: %s. "
                    + "Refresh the promotion preview (GET /promote) and try again.";
    public static final String E_400_PROMOTION_CHANGE_NOT_IN_SPACE =
            "[%s] %s [%s] is not in the '%s' space";
    public static final String E_400_PROMOTION_UPDATE_NOT_IN_TARGET =
            "[%s] update [%s] is not in the '%s' space, use add";

    // Sigma filters: why a filter cannot be applied to a rule (SigmaFilterComposer).
    public static final String E_400_SIGMA_FILTER_MISSING_FILTER = "The 'filter' object is missing.";
    public static final String E_400_SIGMA_FILTER_MISSING_LOGSOURCE =
            "The 'logsource' object is missing.";
    public static final String E_400_SIGMA_FILTER_RULES =
            "'filter.rules' must be a non-empty list of rule ids ('any' is not supported).";
    public static final String E_400_SIGMA_FILTER_RULE_REPEATED =
            "Rule [%s] is listed more than once in 'filter.rules'.";
    public static final String E_400_SIGMA_FILTER_TIMEFRAME =
            "A Sigma filter cannot set 'timeframe': it applies to each event its rules match.";
    public static final String E_400_SIGMA_FILTER_CONDITION_NOT_STRING =
            "'filter.condition' must be a string.";
    public static final String E_400_SIGMA_FILTER_NO_SELECTION = "The filter defines no selection.";
    public static final String E_400_SIGMA_FILTER_SELECTION_NAME =
            "Selection name [%s] is not a valid identifier: use letters, digits and underscores, not"
                    + " starting with a digit.";
    public static final String E_400_SIGMA_FILTER_CONDITION_SYNTAX =
            "Filter condition [%s] is not a valid Sigma condition.";
    public static final String E_400_SIGMA_FILTER_UNDEFINED_SELECTION =
            "Filter condition [%s] refers to [%s], which matches none of the filter's selections.";
    public static final String E_400_SIGMA_FILTER_LOGSOURCE_MISMATCH =
            "The filter logsource %s does not match the logsource %s of rule [%s].";
    public static final String E_400_SIGMA_FILTER_RULE_CONDITION =
            "Rule [%s] has no single condition string, so a filter cannot be applied to it.";
    public static final String E_400_SIGMA_FILTER_RULE_AGGREGATES =
            "Rule [%s] aggregates events, so a filter cannot be applied to it.";
    public static final String E_400_SIGMA_FILTER_IDENTIFIER_TAKEN =
            "Rule [%s] already defines the identifier [%s].";
    public static final String E_400_SIGMA_FILTER_RULE_NOT_FOUND =
            "Rule [%s] not found in the standard or the %s space.";
    public static final String E_400_SIGMA_FILTER_RULE_INVALID =
            "With the filter applied, rule [%s] is not valid: %s";
    public static final String E_400_SIGMA_FILTER_RULE_INVALID_COMBINED =
            "With the filter applied together with the Sigma filters %s that already target it, rule"
                    + " [%s] is not valid: %s";
    public static final String E_400_SIGMA_FILTER_RULE_INVALID_ALONE =
            "Rule [%s] is not valid even without the filter, so no filter can be applied to it: %s";
    public static final String E_400_INVALID_SIGMA_FILTERS =
            "Invalid 'sigma_filters' value [%s]. Must be one of: test, custom, none.";
    public static final String E_400_INVALID_EFFECTIVE_RULE_SPACE =
            "Invalid 'space' value [%s]. Must be one of: standard, custom, test, draft.";
    public static final String E_400_RULE_HAS_SIGMA_FILTERS =
            "Cannot delete rule [%s] because the Sigma filters %s target it. Remove the rule from those"
                    + " filters, or delete them, first.";
    public static final String E_400_RULE_CHANGE_BREAKS_SIGMA_FILTER =
            "This change to rule [%s] would stop the Sigma filter [%s] from applying to it: %s Change"
                    + " the filter first.";
    public static final String E_400_SIGMA_FILTER_RULE_SELECTOR =
            "Selector [%s] of rule [%s] would also select the filter's selections.";

    public static final String E_400_NO_OFFLINE_SNAPSHOTS =
            "No snapshot file to load in [%s] on node [%s]. Place the new snapshot files in that"
                    + " directory, on every node, before requesting an offline update.";

    public static final String E_404_RESOURCE_NOT_FOUND = "Resource not found.";
    public static final String E_404_RULE_NOT_FOUND_IN_SPACE =
            "Rule [%s] not found for the %s space.";
    public static final String E_412_UNPROTECTED_CREDENTIALS_INDEX =
            "Registration is disabled because the '"
                    + CredentialsIndex.INDEX_NAME
                    + "' index is not configured as a system index. "
                    + "Add it to plugins.security.system_indices.indices in opensearch.yml and restart.";
    public static final String E_403_UPDATE_ON_DEMAND_DISABLED =
            "On-demand content updates are disabled on this deployment.";
    public static final String E_403_POLICY_UPDATE_DISABLED =
            "Policy updates are disabled on this deployment.";
    public static final String E_500_INTERNAL_SERVER_ERROR = "Internal Server Error.";
    public static final String E_500_ENGINE_SOCKET_UNAVAILABLE =
            "Cannot reach the Wazuh Engine: its API socket is not available. "
                    + "Verify the Engine is running.";
    public static final String E_SECURITY_ANALYTICS_ERROR =
            "Error in Security Analytics."; // Used for both BAD_REQUEST and INTERNAL_SERVER_ERROR
    public static final String E_500_MISSING_DRAFT_POLICY = "Draft policy not found.";
    public static final String E_500_POLICY_NOT_FOUND_FOR_SPACE = "Policy of space [%s] not found.";
    public static final String E_500_POLICY_LINKS_RETRIES_EXHAUSTED =
            "Could not update the [%s] list of the [%s] policy after %d conflicting attempts.";
    public static final String E_500_VERSION_NOT_FOUND = "Unable to determine current Wazuh version.";
    public static final String E_500_CTI_UNREACHABLE =
            "Unable to reach the CTI API to check for updates.";
    public static final String E_500_DETECTOR_GUARD_FAILED =
            "The promotion was not applied: could not verify that it leaves every running detector "
                    + "with enabled rules (cause: %s).";
    public static final String E_DETECTOR_LOOKUP_TRUNCATED =
            "Found %d detectors, more than the %d that can be checked in one search.";
    public static final String E_RULE_LOOKUP_TRUNCATED =
            "Found %d rules, more than the %d that can be checked in one search.";
    public static final String E_502_CTI_PLAN_UNAVAILABLE =
            "Unable to retrieve the subscription plan from the CTI Console. "
                    + "The registration is unchanged; try again later.";

    // Log messages
    public static final String I_LOG_MAX_INTEGRATIONS_REACHED =
            "This request would create more than the allowed integrations [{}].";
    public static final String I_LOG_MAX_DECODERS_REACHED =
            "This request would create more than the allowed decoders [{}].";
    public static final String I_LOG_MAX_RULES_REACHED =
            "This request would create more than the allowed rules [{}].";
    public static final String I_LOG_MAX_KVDBS_REACHED =
            "This request would create more than the allowed kvdbs [{}].";
    public static final String I_LOG_MAX_FILTERS_REACHED =
            "This request would create more than the allowed filters [{}].";
    public static final String I_LOG_MAX_SIGMA_FILTERS_REACHED =
            "This request would create more than the allowed Sigma filters [{}].";
    public static final String I_LOG_SUCCESS = "{} {} successfully (id={})";
    public static final String D_LOG_OPERATION = "{} {} (id={})";
    public static final String E_LOG_ENGINE_IS_NULL = "Engine instance unavailable.";
    public static final String E_LOG_SAP_SYNC_FAILED = "Failed to sync {} in Security Analytics: {}";
    public static final String E_LOG_OPERATION_FAILED = "Error {} {}: {}";
    public static final String E_LOG_FAILED_TO =
            "Failed to {} {} (id={}): {}"; // Used for both WARN (4xx) and ERROR (5xx)
    public static final String E_LOG_UNEXPECTED = "Unexpected error {} {} (id={}): {}";
    public static final String E_LOG_MISSING_FIELD = "Missing '{}' field.";
    public static final String E_LOG_POLICY_DOCUMENT_MISSING =
            "Policy document missing in the [{}] space. Every space must have one, "
                    + "so this is a server-side inconsistency, not a client error.";
    public static final String E_LOG_MISSING_OBJECT = "Missing '{}' object.";
    public static final String W_LOG_VALIDATION_FAILED =
            "Validation failed: {}"; // Used for both WARN (4xx) and ERROR (5xx)
    public static final String W_LOG_OPERATION_FAILED = "{} failed for {}: {}";
    public static final String W_LOG_OPERATION_FAILED_ID = "{} failed for {} [{}]: {}";
    public static final String W_LOG_RESOURCE_NOT_FOUND = "{} [{}] not found.";
    public static final String W_LOG_EXTERNAL_NOT_FOUND =
            "Resource {} [{}] not found in external service, continuing deletion.";
    public static final String W_LOG_DETECTOR_LOOKUP_FAILED =
            "Could not read detectors while validating promotion: {}";
    public static final String W_LOG_RULE_LOOKUP_FAILED =
            "Could not read Security Analytics rules while validating promotion: {}";
    public static final String E_LOG_DETECTOR_GUARD_FAILED =
            "Detector guard failed while validating promotion ({}): {}";
    public static final String D_LOG_SAP_SEND = "Sending {} [{}] with ID [{}] to Security Analytics.";
    public static final String D_LOG_SAP_DELETE_ASYNC =
            "Sending delete request for {} to Security Analytics (document.id={}{}).";
    public static final String I_LOG_SAP_SUMMARY =
            "Sent {} of {} {} to Security Analytics for space [{}].";
    public static final String E_LOG_SAP_PARTIAL =
            "{} {} could not be sent to Security Analytics for space [{}]: {}";
    public static final String I_LOG_ACCESS_TOKEN_REMOVED =
            "Access token removed successfully. Environment is now unregistered.";
    public static final String I_LOG_NO_ACCESS_TOKEN_TO_REMOVE =
            "No access token was stored, so there was nothing to remove.";
    public static final String I_LOG_ACCESS_TOKEN_SET =
            "Access token stored successfully. Registration will be confirmed on next plan retrieval.";
    public static final String I_LOG_ACCESS_TOKEN_EXPIRED_OR_INVALID =
            "Access token is invalid or expired. Clearing credentials and falling back to public plan.";
    public static final String W_LOG_PLAN_LOOKUP_FAILED_TOKEN_KEPT =
            "Could not retrieve the subscription plan from the CTI Console ({}). The access token is kept.";
    public static final String D_LOG_ENVIRONMENT_PLAN_RETRIEVED =
            "Active plan for registered environment retrieved successfully from CTI Console. Active plan is: {}.";
    public static final String D_LOG_PUBLIC_PLAN_RETRIEVED =
            "Public plan retrieved successfully from CTI Console. Active plan is: {}.";

    // Log messages - consumer synchronization (AbstractConsumerService)
    public static final String D_LOG_SYNC_COMPLETED =
            "Synchronization completed for consumer [{}]. Updated: {}";
    public static final String D_LOG_CONSUMER_DOC_ABSENT =
            "Consumer [{}] doc not present; skipping status update to [{}]";
    public static final String D_LOG_CONSUMER_STATUS_SET = "Consumer [{}] status set to [{}]";
    public static final String D_LOG_CONSUMER_CONTENT_UPDATED_AT =
            "Consumer [{}] content updated at [{}]";
    public static final String D_LOG_CATALOG_CHECKED_AT = "CTI catalog checked at [{}]";
    public static final String W_LOG_CATALOG_CHECKED_AT_FAILED =
            "Failed to record the time of the last CTI catalog check: {}";
    public static final String W_LOG_CONSUMER_STATUS_FAILED =
            "Failed to set consumer [{}] status to [{}]: {}";
    public static final String D_LOG_CONSUMER_PENDING_PHASES_DOC_ABSENT =
            "Consumer [{}] doc not present; skipping pending sync phases update to {}";
    public static final String D_LOG_CONSUMER_PENDING_PHASES_READ_FAILED =
            "Could not read pending sync phases for [{}]: {}";
    public static final String W_LOG_CONSUMER_PENDING_PHASES_FAILED =
            "Failed to persist pending sync phases for [{}]: {}";
    public static final String D_LOG_CONSUMER_PHASES_OWED_RECORDED =
            "Consumer [{}] content is about to change; pending sync phases recorded as {}";
    public static final String D_LOG_CONSUMER_WRITE_CONFLICT =
            "Consumer [{}] document changed while it was being written (attempt {}); writing it again "
                    + "on top of that change.";
    public static final String D_LOG_CONSUMER_RESOURCE_READ_FAILED =
            "Could not read existing consumer resource for [{}]: {}";
    public static final String D_LOG_CONSUMER_T0_WRITTEN =
            "Recorded initial state for consumer [{}] (status RUNNING, local offset 0, remote offset {}).";
    public static final String W_LOG_CONSUMER_T0_FAILED =
            "Failed to write initial consumer state for [{}]: {}";
    public static final String W_LOG_REFRESH_INDICES_FAILED = "Error refreshing indices: {}";
    public static final String D_LOG_SNAPSHOTS_DIR_RESOLVE_FAILED =
            "Could not resolve snapshots directory for [{}]: {}";
    public static final String D_LOG_INDEX_SWAP_STARTED =
            "Data source for consumer [{}] changed from [{}] to [{}]; rebuilding in staging indices.";
    public static final String D_LOG_INDEX_SWAP_TO_FREE_PLAN =
            "Consumer [{}] reverted to the default data source (was [{}], now [{}]); rebuilding in staging indices.";
    public static final String I_LOG_CONTENT_SOURCE_CHANGED =
            "Data source changed for consumer [{}]; updating content.";
    public static final String D_LOG_SIGNED_URL_RESOLVER =
            "Consumer [{}] is registered; using signed download URLs.";
    public static final String D_LOG_REGULAR_URL_RESOLVER =
            "Consumer [{}] is not registered; using public download URLs.";
    public static final String E_LOG_SYNC_ABORTED_INDICES_MISSING =
            "Skipping [{}] synchronization: the Setup plugin reported ready but these indices are "
                    + "missing: {}. No content is downloaded until they exist. Restart to let the Setup "
                    + "plugin create them.";
    public static final String W_LOG_EMPTY_INDEX_OFFSET_RESET =
            "Index [{}] is empty but the local offset is [{}]. Resetting the offset to download the "
                    + "content again.";
    public static final String D_LOG_INDEX_COUNT_FAILED = "Could not count the documents in [{}]: {}";
    public static final String E_LOG_SETUP_PLUGIN_ABSENT =
            "The Setup plugin is not installed. It owns the indices this plugin reads and writes, so "
                    + "install it and restart.";
    public static final String D_LOG_SETUP_PLUGIN_LOOKUP_FAILED =
            "Could not read the installed plugin list, assuming the Setup plugin is present: {}";
    public static final String E_LOG_SETUP_INIT_FAILED =
            "Setup plugin initialization failed. Skipping catalog synchronization until Setup succeeds "
                    + "(typically after a node restart).";
    public static final String I_LOG_SETUP_NOT_READY_RETRYING =
            "Setup plugin initialization not complete yet. Retrying in {}s (attempt {}/{}).";
    public static final String D_LOG_SETUP_STATUS_READ_FAILED =
            "Could not read setup status marker: {}";
    public static final String E_LOG_SETUP_NOT_READY_INIT_ABORTED =
            "The Setup plugin has not configured the indexer, so initialization cannot continue. The "
                    + "threat intel indices are created by the Setup plugin; without them no content is "
                    + "downloaded and the custom ruleset endpoints will not work.";
    public static final String W_LOG_LOCAL_OFFSET_EXCEEDS_REMOTE =
            "Local offset [{}] exceeds remote offset [{}] for consumer [{}]. Resetting.";
    public static final String W_LOG_LOCAL_SNAPSHOT_CHECK_FAILED =
            "Failed to check local snapshot at [{}]: {}";
    public static final String E_LOG_CLEAR_RESOURCES_FAILED =
            "Failed to clear existing resources for consumer [{}] during snapshot initialization: {}";
    public static final String E_LOG_SNAPSHOT_WIPE_FAILED =
            "Snapshot load aborted for consumer [{}]: the content it replaces was not emptied, so nothing is written over it.";
    public static final String D_LOG_SNAPSHOT_INIT_CUSTOM_URL =
            "Initializing snapshot from custom consumer URL: {}";
    public static final String W_LOG_REMOTE_SNAPSHOT_FAILED_FALLBACK =
            "Remote snapshot initialization failed for consumer [{}]. Falling back to local snapshot [{}].";
    public static final String W_LOG_LOCAL_SNAPSHOT_FALLBACK_FAILED =
            "Local snapshot fallback failed for consumer [{}].";
    public static final String W_LOG_REMOTE_SNAPSHOT_FAILED_NO_LOCAL =
            "Remote snapshot initialization failed for consumer [{}] and no local snapshot was found at [{}].";
    public static final String W_LOG_CATALOG_UNREACHABLE_FALLBACK =
            "Could not reach catalog URL [{}] for consumer [{}]. Falling back to local snapshot [{}].";
    public static final String I_LOG_OFFLINE_RELOAD =
            "Offline update: rebuilding consumer [{}] from local snapshot [{}] (local offset {}).";
    public static final String I_LOG_OFFLINE_RELOADED =
            "Offline update: consumer [{}] rebuilt from its local snapshot, now at offset {}.";
    public static final String E_LOG_OFFLINE_RELOAD_FAILED =
            "Offline update: consumer [{}] could not be rebuilt from local snapshot [{}]; its current content was kept.";
    public static final String D_LOG_OFFLINE_PASS_NO_PLAN =
            "Offline update: the subscription plan is not looked up.";
    public static final String D_LOG_INIT_FROM_LOCAL_SNAPSHOT =
            "Initializing consumer [{}] from local snapshot [{}]";
    public static final String E_LOG_LOCAL_SNAPSHOT_INIT_FAILED =
            "Local snapshot initialization failed for consumer [{}].";
    public static final String E_LOG_INIT_FAILED_NO_LOCAL_NO_REMOTE_REACH =
            "Could not initialize consumer [{}]: no local snapshot at [{}] and the remote source could not be reached. Content will be retried on the next sync.";
    public static final String E_LOG_INIT_FAILED_NO_LOCAL_NO_REMOTE_CONFIG =
            "Could not initialize consumer [{}]: no local snapshot at [{}] and no remote source is configured.";
    public static final String I_LOG_UPDATING_CONSUMER_CONTENT =
            "Updating consumer [{}] content (offset {} → {}).";
    public static final String W_LOG_CTI_RATE_LIMITED =
            "CTI API rate-limited request [{}] (HTTP 429); retrying in {}s (attempt {}/{}).";
    public static final String W_LOG_CTI_TRANSIENT_ERROR =
            "CTI API request [{}] failed ({}); retrying in {}s (attempt {}/{}).";
    public static final String E_LOG_MANIFEST_NOT_FOUND =
            "Snapshot manifest not found at [{}]; consumer cannot be initialized and will be retried on the next sync.";
    public static final String E_LOG_MANIFEST_ENTRY_MISSING =
            "No snapshot entry for [{}] in manifest [{}]; consumer cannot be initialized and will be retried on the next sync.";
    public static final String D_LOG_SNAPSHOT_DETAILS_LOADED =
            "Snapshot details for [{}] loaded from [{}].";
    public static final String E_LOG_MANIFEST_READ_FAILED =
            "Failed to read snapshot manifest from [{}]: {}. Consumer cannot be initialized and will be retried on the next sync.";
    public static final String D_LOG_NO_PLAN_RETURNED =
            "No plan returned for registered environment.";
    public static final String D_LOG_PLAN_TOKEN_REJECTED =
            "The CTI Console rejected the access token; consumer [{}] has no plan resource.";
    public static final String D_LOG_NO_FEATURE_FOR_CONSUMER =
            "No feature found for consumer type [{}] in plan [{}].";
    public static final String D_LOG_PLAN_PROVIDES_RESOURCE =
            "Plan [{}] provides resource [{}] for consumer [{}].";
    public static final String W_LOG_PLAN_RESOURCE_RESOLVE_FAILED =
            "Could not retrieve the subscription plan for consumer [{}] ({}). Keeping the current data source.";
    public static final String E_LOG_SHADOW_SWAP_UNAVAILABLE =
            "Cannot rebuild content for consumer [{}]: the remote content source is unavailable.";
    public static final String D_LOG_SHADOW_INDICES_CREATING =
            "Creating staging indices to rebuild content for consumer [{}].";
    public static final String D_LOG_SHADOW_SNAPSHOT_DOWNLOADING =
            "Downloading the new content into staging indices for consumer [{}] from [{}].";
    public static final String E_LOG_SHADOW_SNAPSHOT_FAILED =
            "Failed to download the new content for consumer [{}]; keeping the current content.";
    public static final String D_LOG_REINDEX_USER_CONTENT =
            "Copying custom content into the staging indices for consumer [{}].";
    public static final String D_LOG_REFRESH_STAGING_INDICES =
            "Refreshing the new content indices of consumers {} so they are searchable when switched.";
    public static final String D_LOG_ATOMIC_ALIAS_SWAP =
            "Switching aliases to the new content indices for consumers {}.";
    public static final String D_LOG_CONSUMER_DOC_REWRITTEN =
            "Updated consumer [{}] record to the new content source [{}] (offset {}).";
    public static final String W_LOG_OLD_INDICES_DELETE_FAILED =
            "Failed to remove the previous content indices for consumer [{}]: {}";
    public static final String I_LOG_CONTENT_UPDATED_NEW_SOURCE =
            "Content updated to the new source for consumer [{}].";
    public static final String I_LOG_SWAP_SWITCHED =
            "Switched the content of consumers {} in one operation ({} aliases).";
    public static final String W_LOG_SWAP_POSTPONED =
            "The data source of consumers {} changes, but {} could not be prepared. Their current content is kept and the change is retried.";
    public static final String W_LOG_SWAP_POSTPONED_UNDECIDED =
            "The data source of consumers {} changes, but whether {} changes too could not be determined. Their current content is kept and the change is retried.";
    public static final String E_LOG_SWAP_FAILED_BEFORE_SWITCH =
            "Failed to prepare the new content of consumers {}: {}. Their current content is kept; cleaning up.";
    public static final String E_LOG_SWAP_ROLLBACK_FAILED =
            "Could not restore the records of consumers {} after a failed swap: {}. Their staging indices are kept so the next sync redoes the swap.";
    public static final String E_LOG_SWAP_RECORDS_FAILED =
            "The content of consumers {} was switched over but their records could not be saved: {}. The previous indices are kept and the next sync redoes the swap.";
    public static final String W_LOG_SWAP_INTERRUPTED =
            "Consumer [{}] was left in the middle of a swap by an interrupted sync; redoing the swap.";
    public static final String W_LOG_SWAP_DECISION_FAILED =
            "Could not determine whether consumer [{}] changes data source: {}. Its content is left untouched in this sync.";
    public static final String W_LOG_SWAP_HELD =
            "Consumer [{}] is waiting for a swap to complete; its content and record are left untouched in this sync.";
    public static final String D_LOG_SOURCE_CHANGE_PENDING =
            "The data source of consumer [{}] changes; its current content is kept until every changing consumer can switch together.";
    public static final String D_LOG_CONSUMER_REMOTE_OFFSET_SET =
            "Consumer [{}] is syncing from offset {} to {}.";
    public static final String W_LOG_STAGING_INDEX_CLEANUP_FAILED =
            "Could not check or delete the staging index of alias [{}]: {}";

    // Log messages - Security Analytics sync (SecurityAnalyticsServiceImpl, ConsumerRulesetService)
    public static final String D_LOG_SAP_DETECTOR_DELETED_THEN_INTEGRATION =
            "Detector [{}] deleted. Now deleting integration.";
    public static final String D_LOG_SAP_DETECTOR_NO_ENABLED_RULES =
            "Detector [{}] has no enabled rules. Skipping creation.";
    public static final String W_LOG_DETECTOR_INTERVAL_OUT_OF_BOUNDS =
            "Interval for detector [{}] is out of bounds ([{},{}], got: {}). Falling back to default value of {} minutes.";
    public static final String D_LOG_DETECTOR_FILTERED_DISABLED_RULES =
            "Filtered {} disabled rule(s) from detector rule list";
    public static final String E_LOG_FETCH_ENABLED_RULES_FAILED =
            "Failed to fetch enabled rule IDs: {}";
    public static final String W_LOG_SAP_SPACE_DELETE_PARTIAL =
            "Partial failures deleting Security Analytics resources for space [{}]: {}";
    public static final String I_LOG_SAP_SPACE_DELETED =
            "Deleted [{}] integrations and [{}] rules from Security Analytics for space [{}]";
    public static final String W_LOG_SIGMA_FILTER_NOT_APPLIED =
            "Sigma filter [{}] not applied to rule [{}], skipped: {}";
    public static final String W_LOG_SIGMA_FILTERS_DO_NOT_FIT =
            "Security Analytics cannot store rule [{}] with the Sigma filters {} applied, so it is sent"
                    + " without them: {}";
    public static final String W_LOG_SIGMA_FILTERS_READ_FAILED =
            "Could not read the Sigma filters of the [{}] space, its rules are sent without them: {}";
    // Space-parameterized Engine load logs (space name is the first {}). The "standard" rendering of
    // I_LOG_ENGINE_SPACE_LOADED is intentionally byte-identical to the original standard-only message
    // so existing log-based validation keeps matching.
    public static final String I_LOG_ENGINE_SPACE_LOADED =
            "Engine load for {} space completed successfully.";
    public static final String W_LOG_ENGINE_SPACE_LOAD_STATUS =
            "Engine load for {} space returned status [{}]: {}";
    public static final String E_LOG_ENGINE_SPACE_LOAD_FAILED =
            "Failed to load {} space into Engine: {}";
    public static final String E_LOG_ENGINE_RELOAD_SCHEDULE_FAILED =
            "Failed to schedule Engine content reload: {}";
    public static final String D_LOG_ENGINE_POLICIES_INDEX_NOT_READY =
            "Index [{}] does not exist yet; deferring Engine content load until it is created.";
    public static final String D_LOG_ENGINE_LOAD_NODE_STOPPING =
            "Node is shutting down; ending the Engine content load at the {} space: {}";
    public static final String D_LOG_ENGINE_CLUSTER_NOT_READY =
            "Cluster cannot serve content reads yet ({}); deferring Engine content load.";
    public static final String W_LOG_ENGINE_CONTENT_LOAD_STILL_DEFERRED =
            "Engine content load still deferred after [{}] of retries; the content indices are not "
                    + "serving reads ({}). The shared content spaces stay unloaded on this node until "
                    + "this clears.";
    public static final String D_LOG_ENGINE_RELOAD_RETRY_SCHEDULED =
            "An Engine content load failed; retrying the out-of-date spaces in [{}].";
    public static final String D_LOG_ENGINE_RELOAD_REPEATED =
            "Engine content reload triggered again while running; checking the spaces once more.";
    public static final String W_LOG_ENGINE_RELOAD_TIMED_OUT =
            "Engine content reload did not complete within [{}]; releasing the in-flight guard.";
    public static final String D_LOG_ENGINE_SPACE_NO_POLICY =
            "No policy found for {} space; skipping Engine load.";
    public static final String D_LOG_ENGINE_SPACE_NO_HASH =
            "No aggregate hash for {} space yet; skipping Engine load.";
    public static final String D_LOG_ENGINE_SPACE_UNCHANGED =
            "Content hash unchanged for {} space; Engine already up to date.";
    public static final String D_LOG_ENGINE_SPACE_REFUSED_UNCHANGED =
            "Engine refused the {} space at this content hash; skipping it until the scheduled retry "
                    + "or a content change.";
    // Engine load result recorded in the ruleset consumer document
    public static final String ENGINE_LOAD_CALL_FAILED_MESSAGE =
            "The load request could not be sent to the Engine.";
    public static final String D_LOG_ENGINE_LOAD_RESULT_RECORDED =
            "Engine load result of node [{}] recorded in consumer [{}]: {}";
    public static final String D_LOG_ENGINE_LOAD_RESULT_UNCHANGED =
            "Engine load result of node [{}] already recorded in consumer [{}]: {}";
    public static final String D_LOG_ENGINE_LOAD_RESULT_DOC_ABSENT =
            "Consumer [{}] document not present; the Engine load result of node [{}] is not recorded.";
    public static final String W_LOG_ENGINE_LOAD_RESULT_FAILED =
            "Could not record the Engine load result in consumer [{}], retrying in [{}]: {}";
    public static final String D_LOG_ENGINE_LOAD_RESULT_NODE_STOPPING =
            "Node is shutting down; the Engine load result is not recorded: {}";
    public static final String D_LOG_ENGINE_RELOAD_BROADCAST_SENT =
            "Broadcast engine content reload to all nodes after content update.";
    public static final String W_LOG_ENGINE_RELOAD_BROADCAST_FAILED =
            "Failed to broadcast engine content reload to cluster nodes: {}";
    public static final String E_LOG_SAP_INDEX_MISSING =
            "{} index is missing. Cannot sync {} to Security Analytics Plugin.";
    public static final String D_LOG_SAP_NOTHING_TO_SYNC =
            "No {} to synchronize with the Security Analytics plugin.";
    public static final String D_LOG_SAP_ITEM_FAILED =
            "{} [{}] could not be sent to Security Analytics: {}";
    public static final String E_LOG_RULE_MISSING_PRODUCT =
            "Rule [{}] declares no 'logsource.product'. It is not sent to Security Analytics, because "
                    + "the field is the log type the compiled query is filed under.";
    public static final String E_LOG_RULE_PRODUCT_MISMATCH =
            "Rule [{}] declares 'logsource.product' [{}] but belongs to integration [{}]. It is not "
                    + "sent to Security Analytics, because it would be filed under a log type that "
                    + "integration's detector does not read.";
    public static final String E_RULE_MISSING_PRODUCT =
            "Rule [%s] declares no 'logsource.product', so its Security Analytics log type cannot be "
                    + "resolved.";
    public static final String W_LOG_SAP_SYNC_TIMEOUT =
            "Timed out sending {} to Security Analytics; some may be unavailable until the next sync.";
    public static final String E_LOG_SAP_SYNC_INTERRUPTED =
            "Interrupted while sending {} to the Security Analytics plugin: {}";
    public static final String E_LOG_SAP_SYNC_UNEXPECTED =
            "Unexpected error sending {} to the Security Analytics plugin: {}";
    public static final String D_LOG_SAP_DETECTORS_SYNCING =
            "Syncing {} detectors ({} sequentially, {} in parallel)";
    public static final String D_LOG_SAP_DETECTORS_NO_INTEGRATIONS =
            "Integration documents could not be read; keeping the detectors phase pending.";
    public static final String W_LOG_SAP_DETECTORS_MISSING =
            "{} detector(s) missing from the Security Analytics plugin although nothing is pending:"
                    + " {}. Syncing integrations, rules and detectors again.";
    public static final String W_LOG_SAP_DETECTORS_CHECK_FAILED =
            "Could not check whether the detectors exist; trusting the pending sync phases: {}";
    public static final String E_LOG_DETECTOR_WAIT_INTERRUPTED =
            "Interrupted while waiting for detector sync to complete.";
    public static final String E_LOG_SAP_DETECTORS_STILL_IN_FLIGHT =
            "{} detector upserts still running {} s after the sync timeout; ending the pass anyway. A"
                    + " later pass may upsert the same detectors while they run.";
    public static final String W_LOG_HIT_MISSING_DOCUMENT =
            "Hit [{}] missing 'document' field, skipping";
    public static final String E_INTEGRATION_DELETE_STILL_HAS_RESOURCES =
            "CTI deleted integration [%s] while it still lists %d %s. Applying the change would leave"
                    + " those resources with no owner in Security Analytics, so the change is rejected and"
                    + " the consumer stops at this offset.";

    public static final String E_INTEGRATION_DELETE_UNREADABLE =
            "CTI deleted integration [%s] and its document could not be read, so whether it still"
                    + " lists resources is unknown. The change is rejected and the consumer stops at this"
                    + " offset rather than risk orphaning them.";

    public static final String E_SAP_RECONCILE_UNREADABLE =
            "%d content document(s) could not be read; the reconciliation would take them for content"
                    + " that is no longer published and delete their Security Analytics counterparts.";
    public static final String E_SAP_RECONCILE_TRUNCATED =
            "Found %d documents in [%s], more than the %d one search returns; the reconciliation"
                    + " will not act on a partial read.";

    public static final String E_SAP_RECONCILE_PAGINATION_CAP =
            "Reading [%s] took more than the %d pages of %d documents the reconciliation allows.";

    // Log messages - Security Analytics reconciliation (StandardSpaceReconciler)
    public static final String W_LOG_SAP_RECONCILE_READ_FAILED =
            "Could not read what Security Analytics and the content hold; nothing is deleted this"
                    + " pass: {}";
    public static final String D_LOG_SAP_RECONCILE_NO_CONTENT =
            "No standard integrations in the content indices; skipping the Security Analytics"
                    + " reconciliation rather than treating the space as emptied.";
    public static final String W_LOG_SAP_RECONCILE_NO_CONTENT_RULES =
            "No standard rules in the content indices, while Security Analytics holds {}; skipping the"
                    + " reconciliation. Every integration would read as having lost all of its rules,"
                    + " which would delete every standard detector.";
    public static final String D_LOG_SAP_RECONCILE_NOTHING_ANYWHERE =
            "Neither the content nor Security Analytics holds anything in the standard space;"
                    + " nothing to reconcile.";
    public static final String W_LOG_SAP_RECONCILE_UNREADABLE_ON_SAP =
            "{} Security Analytics document(s) carry no readable id and were left out of the"
                    + " comparison, so anything they stand for is not deleted.";
    public static final String D_LOG_SAP_RECONCILE_NO_SORT =
            "[{}] cannot be paged on, falling back to a single capped read: {}";
    public static final String D_LOG_SAP_RECONCILE_NOTHING_STALE =
            "Security Analytics holds nothing the content no longer has.";
    public static final String I_LOG_SAP_RECONCILE_STALE =
            "Deleting from Security Analytics content CTI no longer publishes: {} detector(s) whose"
                    + " rules are all gone, {} detector(s) no integration owns, {} rule(s) and {}"
                    + " integration(s).";
    public static final String I_LOG_SAP_RECONCILE_DELETED =
            "Deleted {} detector(s), {} rule(s) and {} integration(s) from Security Analytics.";
    public static final String D_LOG_SAP_RECONCILE_DELETE_FAILED =
            "Could not delete {} [{}] from Security Analytics: {}";
    public static final String E_LOG_SAP_RECONCILE_UNEXPECTED =
            "Unexpected error reconciling the standard space with Security Analytics; the rest of the"
                    + " pass continues: {}";
    public static final String E_LOG_SAP_RECONCILE_STILL_IN_FLIGHT =
            "{} deletion(s) of {} still running {} s after the timeout; the pass ends anyway and a"
                    + " later one may delete the same resources while they run.";
    public static final String D_LOG_SAP_INTEGRATION_HAD_NO_DETECTOR =
            "Integration [{}] had no detector to delete; deleting the log type alone.";
    public static final String W_LOG_SAP_RECONCILE_TIMEOUT =
            "Timed out deleting {} from Security Analytics with {} still unanswered; they are"
                    + " retried on the next sync pass.";
    public static final String W_LOG_SAP_RECONCILE_INTERRUPTED =
            "Interrupted while deleting {} from Security Analytics; they are retried on the next"
                    + " sync pass.";
    public static final String E_LOG_SAP_RECONCILE_PENDING =
            "{} resource(s) CTI no longer publishes could not be deleted from Security Analytics:"
                    + " {}. One immediate retry follows; after that they are retried on every scheduled"
                    + " sync pass.";
    public static final String D_LOG_SAP_RECONCILE_STILL_PENDING =
            "The same {} resource(s) still cannot be deleted from Security Analytics; already"
                    + " reported.";

    public static final String E_LOG_SAP_SYNC_DEGRADED =
            "Security Analytics content sync degraded for consumer [{}]: phase(s) {} still pending. "
                    + "One immediate retry follows; after that the phase is retried on every scheduled "
                    + "sync pass.";

    // Log messages - snapshot / update / IOC (SnapshotServiceImpl, UpdateServiceImpl,
    // ConsumerIocService)
    public static final String W_LOG_SNAPSHOT_URL_EMPTY =
            "Snapshot URL is empty. Skipping initialization.";
    public static final String D_LOG_SNAPSHOT_INIT_START =
            "Starting snapshot initialization for [{}]";
    public static final String E_LOG_SNAPSHOT_DOWNLOAD_FAILED =
            "Failed to download snapshot for consumer [{}] from [{}]";
    public static final String I_LOG_SNAPSHOT_DOWNLOAD_STARTED =
            "Starting snapshot download for consumer [{}] from [{}]";
    public static final String I_LOG_SNAPSHOT_DOWNLOADED =
            "Snapshot for consumer [{}] downloaded to [{}]";
    public static final String E_LOG_SNAPSHOT_DOWNLOAD_HTTP_STATUS =
            "Failed to download snapshot for consumer [{}], received HTTP status code: {}";
    public static final String E_LOG_SNAPSHOT_DOWNLOAD_EMPTY_RESPONSE =
            "Failed to download snapshot for consumer [{}], empty response entity.";
    public static final String D_LOG_SNAPSHOT_WAIT_PENDING_BULK =
            "Waiting for pending bulk updates to finish...";
    public static final String E_LOG_SNAPSHOT_PROCESS_FAILED =
            "Error processing snapshot for consumer [{}]: {}";

    // Log messages - user overrides registry (UserOverridesService)
    public static final String E_LOG_USER_OVERRIDES_REGISTRY_READ_FAILED =
            "Failed to read the user overrides registry: {}";
    public static final String E_LOG_USER_OVERRIDES_REGISTRY_WRITE_FAILED =
            "Failed to write the user overrides registry: {}";
    public static final String D_LOG_USER_OVERRIDES_REGISTRY_CONFLICT =
            "User overrides registry write conflicted on attempt {}; re-reading and retrying.";
    public static final String I_LOG_USER_OVERRIDES_APPLIED =
            "Applied user overrides for space [{}]: policy settings present={}, {} filter id(s) attached";
    public static final String I_LOG_USER_OVERRIDES_ENRICHMENTS_CONVERTED =
            "Converted the enrichments of the user overrides for space [{}] from the list kept to the"
                    + " types turned off: {}";
    public static final String W_LOG_USER_OVERRIDES_ENRICHMENTS_CONVERSION_FAILED =
            "Failed to store the converted enrichments of the user overrides for space [{}]; the"
                    + " conversion is retried on the next synchronization: {}";
    public static final String W_LOG_USER_OVERRIDES_FILTER_UNREADABLE =
            "Stored filter [{}] could not be parsed and was skipped; it will not be restored: {}";
    public static final String I_LOG_USER_OVERRIDES_INTEGRATIONS_APPLIED =
            "Applied user overrides to {} integration(s) in space [{}]";
    public static final String W_LOG_USER_OVERRIDES_INTEGRATION_MISSING =
            "Integration [{}] is recorded in the user overrides registry but is not in space [{}]; "
                    + "skipping it. The decision is kept in case the integration comes back.";
    public static final String W_LOG_USER_OVERRIDES_POLICY_MISSING =
            "No policy found for space [{}] while applying user overrides. The registry is durable, so the"
                    + " next synchronization will apply them.";
    public static final String W_LOG_USER_OVERRIDES_RECORD_FAILED =
            "Failed to record {} [{}] in the user overrides registry. The change itself is fine, but it"
                    + " will not survive the next content rebuild of the standard space: {}";

    // Log messages - a policy's id lists (PolicyDocumentWriter)
    public static final String D_LOG_POLICY_LINKS_CONFLICT =
            "Write of the [{}] policy's [{}] list conflicted on attempt {}; re-reading and retrying in {}.";
    public static final String W_LOG_POLICY_LINKS_RETRIES_EXHAUSTED =
            "Gave up writing the [{}] policy's [{}] list after {} conflicting attempts: {}";
    public static final String E_LOG_POLICY_LINKS_OPERATION_FAILED =
            "A queued change to a policy's id list failed before running: {}";

    public static final String D_LOG_SNAPSHOT_NO_INDEX_FOR_TYPE =
            "No ContentIndex found for type [{}]. Skipping.";
    public static final String D_LOG_SNAPSHOT_PARSE_LINE_FAILED =
            "Error parsing/indexing JSON line: {}";
    public static final String W_LOG_SNAPSHOT_ENTRIES_SKIPPED =
            "Skipped {} snapshot entries (missing payload: {}, unknown type: {}, unmapped type: {}, parse errors: {}).";
    public static final String E_LOG_SNAPSHOT_FILE_REJECTED =
            "Snapshot file [{}] rejected for consumer [{}]: {}. Nothing was loaded.";
    public static final String E_LOG_SNAPSHOT_FILE_CONTENT_REJECTED =
            "Snapshot file [{}] rejected for consumer [{}]: {} document(s) indexed, {} line(s) that are not content of this consumer, {} line(s) without offset. It was neither promoted nor recorded.";
    // Why a snapshot file is rejected, completing E_LOG_SNAPSHOT_FILE_REJECTED.
    public static final String REASON_SNAPSHOT_NOT_A_ZIP = "it cannot be read as a ZIP archive (%s)";
    public static final String REASON_SNAPSHOT_NO_JSON_ENTRY = "it holds no .json entry";
    public static final String REASON_SNAPSHOT_EMPTY = "it is empty";
    public static final String REASON_SNAPSHOT_NOT_CONTENT =
            "its first line is not a CTI content document";
    public static final String REASON_SNAPSHOT_NO_OFFSET = "its first line has no offset";
    public static final String REASON_SNAPSHOT_OTHER_CONSUMER =
            "its content is of type [%s], which this consumer does not hold";
    public static final String E_LOG_SNAPSHOT_INDEXING_INCOMPLETE =
            "Snapshot indexing for consumer [{}] dropped {} document(s); local_offset was not advanced so the next sync retries the snapshot.";
    public static final String D_LOG_SNAPSHOT_LOCAL_INIT_START =
            "Starting local snapshot initialization for [{}] from [{}]";
    public static final String E_LOG_SNAPSHOT_LOCAL_PROCESS_FAILED =
            "Error processing local snapshot for consumer [{}]: {}";
    public static final String W_LOG_SNAPSHOT_CONSUMER_DOC_MISSING =
            "Consumer [{}] record not found after loading the snapshot; skipping local offset update.";
    public static final String E_LOG_SNAPSHOT_CONSUMER_STATE_UPDATE_FAILED =
            "Failed to update consumer state in {}: {}";
    public static final String D_LOG_SNAPSHOT_LOCAL_DELETED = "Deleted local snapshot file [{}]";
    public static final String W_LOG_SNAPSHOT_LOCAL_DELETE_FAILED =
            "Failed to delete local snapshot file [{}]: {}";
    public static final String W_LOG_SNAPSHOT_CLEANUP_FAILED = "Error during cleanup: {}";
    public static final String D_LOG_SNAPSHOT_ELAPSED = "Snapshot [{}] processed in {} ms";
    public static final String D_LOG_SNAPSHOT_LOCAL_ELAPSED =
            "Local snapshot [{}] processed in {} ms";
    public static final String D_LOG_SNAPSHOT_PROMOTED_TO_STABLE =
            "Promoted snapshot to stable path [{}]";
    public static final String W_LOG_SNAPSHOT_PROMOTE_FAILED =
            "Failed to promote snapshot to stable path [{}]: {}";
    public static final String D_LOG_SNAPSHOT_PROMOTE_SOURCE_MISSING =
            "Packaged snapshot [{}] not found; skipping promote (already consumed).";
    public static final String W_LOG_SNAPSHOT_PROMOTE_CHECK_FAILED =
            "Failed to check packaged snapshot [{}]: {}";
    public static final String D_LOG_SNAPSHOT_PROMOTE_BROADCAST_DONE =
            "Snapshot promote broadcast for [{}] completed: {} succeeded, {} failed.";
    public static final String W_LOG_SNAPSHOT_PROMOTE_BROADCAST_FAILED =
            "Snapshot promote broadcast for [{}] failed: {}";
    public static final String I_LOG_ROLLBACK_FROM_STABLE =
            "Remote snapshot failed for consumer [{}]. Rolling back from stable snapshot [{}].";
    public static final String W_LOG_STABLE_ROLLBACK_FAILED =
            "Stable snapshot rollback failed for consumer [{}]. Falling back to packaged snapshot [{}].";
    public static final String D_LOG_UPDATE_START =
            "Starting content update for consumer [{}] from [{}] to [{}]";
    public static final String E_LOG_UPDATE_APPLY_OFFSET_FAILED =
            "Failed to apply offset [{}] (type={}, resource={}): {}";
    public static final String I_LOG_UPDATE_CONSUMER_SUCCESS =
            "Successfully updated consumer [{}] to offset [{}]";
    public static final String E_LOG_UPDATE_FAILED = "Error during content update: {}";
    public static final String W_LOG_UPDATE_FROM_SNAPSHOT_AFTER_FAILURE =
            "Offset [{}] of consumer [{}] cannot be applied to the stored content. Rebuilding the"
                    + " content from the snapshot at offset [{}], newer than the local offset [{}].";
    public static final String W_LOG_NO_NEWER_SNAPSHOT_FOR_FAILED_OFFSET =
            "Offset [{}] of consumer [{}] cannot be applied to the stored content, and there is no"
                    + " snapshot newer than the local offset [{}] (latest snapshot: [{}]). It will be"
                    + " retried on the next run.";
    public static final String E_LOG_UPDATE_FROM_SNAPSHOT_FAILED =
            "Failed to rebuild the content of consumer [{}] from the snapshot after offset [{}] could"
                    + " not be applied. The current content is kept.";
    public static final String I_LOG_CONTENT_RELOADED_FROM_SNAPSHOT =
            "Content of consumer [{}] rebuilt from the snapshot at offset [{}].";
    public static final String W_LOG_UPDATE_SKIPPED_MISSING_DOCUMENT =
            "Skipping offset [{}] of consumer [{}] (type={}, resource={}): the document was not found.";
    public static final String W_LOG_UPDATE_SKIPPED_MISSING_DOCUMENTS_SUMMARY =
            "Skipped [{}] changes of consumer [{}] whose document was not found ([{}] since the last"
                    + " snapshot load). The newest offsets are listed in the skipped_changes field of"
                    + " its .wazuh-cti-consumers document.";
    public static final String D_LOG_UPDATE_CHANGE_ALREADY_APPLIED =
            "Skipping offset [{}] for [{}]: the document is already at offset [{}].";
    public static final String W_LOG_UPDATE_NO_INDEX_FOR_TYPE = "No index mapped for type [{}]";
    public static final String D_LOG_UPDATE_SKIP_CVE_DELETE =
            "Skipping DELETE for CVE resource [{}] (CVE removals are not applied).";
    public static final String W_LOG_UPDATE_UNSUPPORTED_OPERATION =
            "Unsupported JSON patch operation [{}]";
    public static final String D_LOG_IOC_EXPORT_SKIPPED_TEST_ENV =
            "IOCs export skipped: test environment";
    public static final String D_LOG_IOC_TYPE_HASHES_STORED = "IOC type hashes stored successfully.";
    public static final String D_LOG_IOC_ENGINE_REPLY = "Engine reply to IOC load request: {}";
    public static final String D_LOG_IOC_PIT_RELEASE_FAILED =
            "Failed to release the IOC point-in-time context [{}]: {}";

    // Log messages - space / index / index swap (SpaceService, ContentIndex, IndexSwapHelper)
    public static final String E_LOG_DELETE_SPACE_RESOURCES_FAILED =
            "Failed to delete space resources for [{}]: {}";
    public static final String I_LOG_SPACE_INITIALIZED = "Initialized space [{}]";
    public static final String D_LOG_SPACE_ALREADY_INITIALIZED =
            "Space [{}] already initialized, skipping.";
    public static final String E_LOG_INITIALIZE_SPACE_FAILED = "Failed to initialize space [{}]: {}";
    public static final String W_LOG_FETCH_RESOURCE_TYPE_FAILED =
            "Failed to fetch [{}] from index [{}] for space [{}]: {}";
    public static final String E_LOG_CONSOLIDATE_RESOURCES_FAILED =
            "Failed to consolidate resources: {}";
    public static final String E_LOG_FETCH_RESOURCES_FAILED =
            "Failed to fetch resources from [{}] for space [{}]: {}";
    public static final String E_LOG_GET_DOCUMENT_FAILED =
            "Failed to get document [{}] from index [{}]: {}";
    public static final String E_LOG_GET_POLICY_FAILED = "Failed to get policy for space [{}]: {}";
    public static final String W_LOG_SPACE_HASH_MISSING_RECALCULATING =
            "Space [{}] has no aggregate hash; recalculating it.";
    public static final String D_LOG_SPACE_HASH_PRESENT =
            "Space [{}] already has an aggregate hash; nothing to recalculate.";
    public static final String D_LOG_SPACE_HASH_NO_POLICY =
            "No policy found for space [{}]; nothing to recalculate.";
    public static final String W_LOG_SPACE_HASH_CHECK_FAILED =
            "Could not read the policy for space [{}] to verify its aggregate hash: {}";
    public static final String I_LOG_SPACE_HASH_RECOVERED =
            "Recalculated the aggregate hash for space [{}] at startup.";
    public static final String D_LOG_SPACE_HASH_RETRY_SCHEDULED =
            "Standard space hash not readable yet; will retry on the next cluster-state update.";
    public static final String W_LOG_DOCUMENT_NOT_FOUND_FOR_DELETION =
            "Document with document.id [{}] not found in space [{}] for deletion";
    public static final String E_LOG_DELETE_RESOURCES_FAILED = "Failed to delete resources: {}";
    public static final String E_LOG_FIND_DOCUMENT_ID_FAILED =
            "Error finding document ID for space [{}] and docId [{}]: {}";
    public static final String D_LOG_RECALCULATING_HASH =
            "Recalculating content hash for policy [{}] in space [{}].";
    public static final String E_LOG_BULK_UPDATE_HASHES_FAILED =
            "Bulk update of policy space hashes failed: {}";
    public static final String I_LOG_CONTENT_HASH_CHANGED = "Content hash changed for space(s) {}.";
    public static final String E_LOG_CALCULATE_HASHES_FAILED = "Error calculating policy hashes: {}";
    public static final String W_LOG_RETRIEVE_DOCUMENT_FAILED =
            "Failed to retrieve document [{}] from index [{}]: {}";
    public static final String W_LOG_IOC_TYPE_HASHES_NOT_FOUND =
            "IOC type hashes document not found. Enrichment validation may fail.";
    public static final String E_LOG_RETRIEVE_ENRICHMENT_TYPES_FAILED =
            "Failed to retrieve valid enrichment types from IOC index: {}";
    public static final String W_LOG_CHECK_ENGINE_RESOURCES_FAILED =
            "Failed to check engine resources in space [{}] index [{}]: {}";
    public static final String E_LOG_CREATE_INDEX_NO_MAPPINGS =
            "Cannot create index [{}]: Mappings path not provided.";
    public static final String D_LOG_INDEX_CREATED_WITH_ALIAS = "Index [{}] created with alias [{}].";
    public static final String E_LOG_CREATE_SHADOW_INDEX_NO_MAPPINGS =
            "Cannot create staging index [{}]: mappings path not provided.";
    public static final String D_LOG_SHADOW_INDEX_CREATED =
            "Created staging index [{}] (hidden, no alias).";
    public static final String E_LOG_MAPPINGS_FILE_NOT_FOUND =
            "Could not find mappings file [{}] for index [{}]";
    public static final String E_LOG_READ_MAPPINGS_FAILED =
            "Could not read mappings for index [{}]: {}";
    public static final String D_LOG_DELETED_FROM_INDEX = "Deleted {} from {}";
    public static final String E_LOG_DELETE_DOCUMENT_FAILED = "Failed to delete {}: {}";
    public static final String D_LOG_NO_DOCUMENT_FOUND_QUERY =
            "No document found in [{}] with query {}";
    public static final String E_LOG_BULK_INDEX_OPERATION_FAILED = "Bulk index operation failed: {}";
    public static final String W_LOG_BULK_RETRY_SCHEDULED =
            "Bulk indexing shed {} document(s) under load; retry {}/{} in {}ms.";
    public static final String E_LOG_BULK_RETRIES_EXHAUSTED =
            "Bulk indexing dropped {} document(s) after {} retries. Last failure: {}";
    public static final String E_LOG_BULK_ITEMS_NOT_RETRYABLE =
            "Bulk indexing dropped {} document(s) with non-retryable failures. Last failure: {}";
    public static final String D_LOG_BULK_RETRY_SKIPPED_NODE_STOPPING =
            "The node is stopping; dropped {} bulk operation(s) instead of retrying them. Last failure: {}";
    public static final String E_LOG_BULK_RETRY_SCHEDULE_FAILED =
            "Bulk indexing dropped {} document(s): retry could not be scheduled: {}";
    public static final String W_LOG_BULK_RETRY_TOPOLOGY =
            "Bulk indexing deferred {} document(s) after a cluster-topology change; retry {}/{} in {}ms.";
    public static final String W_LOG_BULK_UPDATE_RETRY_SCHEDULED =
            "Bulk update shed {} document(s) under load; retry {}/{} in {}ms.";
    public static final String W_LOG_BULK_UPDATE_RETRY_TOPOLOGY =
            "Bulk update deferred {} document(s) after a cluster-topology change; retry {}/{} in {}ms.";
    public static final String W_LOG_SHED_CALL_RETRY_SCHEDULED =
            "Cluster shed the {} under load; retry {}/{} in {}ms.";
    public static final String W_LOG_TRANSIENT_CALL_RETRY_SCHEDULED =
            "Deferred the {} after a cluster-topology change; retry {}/{} in {}ms.";
    public static final String E_LOG_SEMAPHORE_INTERRUPTED =
            "Interrupted while waiting for semaphore: {}";
    public static final String E_LOG_CLEAR_INDEX_NO_MAPPINGS =
            "Cannot clear index [{}]: mappings path not set.";
    public static final String D_LOG_INDEX_WIPED_RECREATED =
            "[{}] cleared and recreated (backing index [{}]).";
    public static final String E_LOG_CLEAR_INDEX_FAILED = "[{}] clear failed: {}";
    public static final String E_LOG_PROCESS_PAYLOAD_FAILED =
            "Failed to process payload via models: {}";
    public static final String D_LOG_SHADOW_INDEX_CREATED_FOR_ALIAS =
            "Created staging index [{}] for alias [{}].";
    public static final String W_LOG_STALE_SHADOW_INDEX_DELETED =
            "Deleting leftover staging index [{}], which alias [{}] does not point at.";
    public static final String D_LOG_REINDEX_USER_CONTENT_START =
            "Copying custom content from [{}] to [{}].";
    public static final String D_LOG_REINDEX_USER_CONTENT_COMPLETE =
            "Finished copying custom content from [{}] to [{}].";
    public static final String D_LOG_ALIAS_SWAP_COMPLETED =
            "Switched {} aliases to the new content indices.";
    public static final String D_LOG_DELETED_PHYSICAL_INDEX = "Removed previous content index [{}].";
    public static final String W_LOG_DELETE_PHYSICAL_INDEX_FAILED =
            "Failed to remove previous content index [{}]: {}";

    // Log messages - CTI console / Engine socket / job runner
    public static final String W_LOG_CTI_REGISTRATION_FAILED =
            "Registration on the Wazuh Console failed.";
    public static final String D_LOG_CTI_REGISTRATION_DETAIL =
            "Wazuh Console registration response (HTTP {}): {}";
    public static final String E_LOG_CTI_ACCESS_TOKEN_FAILED =
            "Could not obtain an access token from the Wazuh Console.";
    public static final String D_LOG_CTI_ACCESS_TOKEN_DETAIL = "Wazuh Console access-token error: {}";
    public static final String E_LOG_CTI_ACCESS_TOKEN_PARSE_FAILED =
            "Could not parse the response from the Wazuh Console to obtain an access token.";
    public static final String W_LOG_RESOURCE_NULL_OR_EMPTY = "Resource must not be null or empty";
    public static final String W_LOG_ACCESS_TOKEN_NULL_OR_EMPTY =
            "Access token must not be null or empty";
    public static final String W_LOG_CTI_RESOURCE_TOKEN_FAILED =
            "Resource token exchange with the Wazuh Console failed.";
    public static final String D_LOG_CTI_RESOURCE_TOKEN_RESPONSE_DETAIL =
            "Wazuh Console resource-token response (HTTP {}): {}";
    public static final String E_LOG_CTI_RESOURCE_TOKEN_FAILED =
            "Could not obtain a resource token from the Wazuh Console.";
    public static final String D_LOG_CTI_RESOURCE_TOKEN_DETAIL =
            "Wazuh Console resource-token error: {}";
    public static final String E_LOG_CTI_RESOURCE_TOKEN_PARSE_FAILED =
            "Could not parse the response from the Wazuh Console to obtain a resource token.";
    public static final String W_LOG_CTI_RESOURCE_TOKEN_DECLINED =
            "The Wazuh Console declined to sign resource [{}] ({}); the plain URL is used.";
    public static final String D_LOG_CTI_ACCESS_TOKEN_UPDATED = "Wazuh Console access token updated.";
    public static final String E_LOG_ENGINE_SOCKET_UNAVAILABLE =
            "Cannot reach the Wazuh Engine: its API socket is not available. Verify the Engine is running.";
    public static final String D_LOG_ENGINE_SOCKET_NOT_FOUND = "Engine socket not found at [{}].";
    public static final String E_LOG_ENGINE_TIMEOUT =
            "Timed out communicating with the Wazuh Engine: {}";
    public static final String E_LOG_ENGINE_PERMISSION_DENIED =
            "Permission denied accessing the Wazuh Engine socket. Check the socket file permissions.";
    public static final String E_LOG_ENGINE_COMMUNICATION_FAILED =
            "Failed to communicate with the Wazuh Engine: {}";
    public static final String E_LOG_ENGINE_UNEXPECTED_ERROR =
            "Unexpected error communicating with the Wazuh Engine: {}";
    public static final String W_LOG_ENGINE_STATUS_LINE_PARSE_FAILED =
            "Could not parse the status line of the Wazuh Engine response; assuming HTTP 500.";
    public static final String D_LOG_ENGINE_RESPONSE_HEADERS = "Wazuh Engine response headers: {}";
    public static final String W_LOG_ENGINE_JSON_PARSE_FAILED =
            "Could not parse the Wazuh Engine JSON response.";
    public static final String D_LOG_ENGINE_RESPONSE_BODY = "Wazuh Engine response body: {}";
    public static final String I_LOG_JOB_HANDLER_REGISTERED =
            "Scheduled job handler registered for type [{}].";
    public static final String W_LOG_JOB_UNEXPECTED_TYPE =
            "Received an unexpected scheduled job type; skipping.";
    public static final String D_LOG_JOB_DELEGATING =
            "Delegating scheduled job of type [{}] to its handler.";
    public static final String E_LOG_JOB_EXECUTION_FAILED = "Error executing job [{}]: {}";
    public static final String W_LOG_JOB_NO_HANDLER =
            "No handler registered for scheduled job type [{}]; skipping.";

    // Log messages - plugin startup / REST promote (ContentManagerPlugin, RestPostPromoteAction,
    // AbstractContentAction)
    public static final String W_LOG_CREDENTIALS_INDEX_NOT_PROTECTED =
            "[{}] index is not configured as a system index. Registration will be disabled and any stored token will be removed on startup. Add it to plugins.security.system_indices.indices in opensearch.yml and ensure plugins.security.system_indices.enabled is true, then restart.";
    public static final String I_LOG_PLUGIN_INDEX_CREATED = "Index created: {} acknowledged={}";
    public static final String E_LOG_PLUGIN_INDEX_CREATE_FAILED =
            "Failed to create {} index, due to: {}";
    public static final String E_LOG_PLUGIN_INIT_FAILED = "Error during plugin initialization: {}";
    public static final String W_LOG_ACCESS_TOKEN_DELETED_UNPROTECTED =
            "Deleted stored access token because the credentials index is not configured as a system index.";
    public static final String I_LOG_CTI_TOKEN_LOADED =
            "Wazuh Console access token loaded from credentials index.";
    public static final String D_LOG_CREDENTIALS_INDEX_NO_TOKEN =
            "Credentials index exists but no access token is stored.";
    public static final String D_LOG_CREDENTIALS_INDEX_MISSING =
            "Credentials index does not exist yet; access token not loaded.";
    public static final String W_LOG_CTI_TOKEN_LOAD_FAILED =
            "Could not load the Wazuh Console access token from the credentials index: {}";
    public static final String I_LOG_JOB_INDEX_CREATED = "Created job index {}.";
    public static final String D_LOG_INDEX_ALREADY_EXISTS = "Index {} already exists. Skipping.";
    public static final String W_LOG_INDEX_CREATE_FAILED = "Could not create index {}: {}";
    public static final String I_LOG_CATALOG_SYNC_JOB_SCHEDULED =
            "Catalog Sync Job scheduled successfully.";
    public static final String W_LOG_CATALOG_SYNC_JOB_FAILED =
            "Failed to schedule Catalog Sync Job: {}, retrying";
    public static final String I_LOG_CATALOG_SYNC_JOB_RECONCILED =
            "Catalog Sync Job reconciled with the current settings (enabled: {} -> {}, interval: {} -> {} minutes).";
    public static final String D_LOG_CATALOG_SYNC_JOB_IN_SYNC =
            "Catalog Sync Job already matches the current settings (enabled: {}, interval: {} minutes). Nothing to do.";
    public static final String W_LOG_CATALOG_SYNC_JOB_UNREADABLE =
            "Could not parse the existing Catalog Sync Job document; rewriting it from the current settings: {}";
    public static final String I_LOG_CATALOG_SYNC_SKIPPED_DISABLED =
            "Scheduled catalog synchronization (ID: {}) skipped: plugins.content_manager.catalog.update_on_schedule is false.";
    public static final String I_LOG_CATALOG_SYNC_SKIPPED_ON_START =
            "Content update on start skipped: plugins.content_manager.catalog.update_on_start is false. Content not loaded yet, including the snapshots packaged with the Wazuh Indexer, is loaded by POST /_plugins/_content_manager/update?offline=true.";
    public static final String I_LOG_REGISTRATION_UPDATE_STARTED =
            "Access token registered; content update started to apply the environment's plan.";
    public static final String I_LOG_REGISTRATION_UPDATE_WAITING =
            "Access token registered while a content update is running; a new update starts once it ends, to apply the environment's plan.";
    public static final String I_LOG_REGISTRATION_UPDATE_SKIPPED_DISABLED =
            "Access token registered; no content update started because plugins.content_manager.catalog.update_on_schedule is false. The environment's plan is applied by the next on-demand update.";
    public static final String E_LOG_REGISTRATION_UPDATE_FAILED =
            "Access token registered, but the content update could not start: {}. The environment's plan is applied by the next synchronization.";
    public static final String E_LOG_JOB_SCHEDULE_GIVE_UP = "Giving up {} after {} attempts.";
    public static final String I_LOG_JOB_SCHEDULE_RETRY = "Retrying {} (attempt {}/{}) in {}s.";
    public static final String D_LOG_TELEMETRY_JOB_DISABLED =
            "Telemetry job is disabled via settings. Skipping registration.";
    public static final String I_LOG_TELEMETRY_JOB_SCHEDULED =
            "Telemetry Ping Job scheduled successfully (Interval: 1d).";
    public static final String W_LOG_TELEMETRY_JOB_FAILED =
            "Failed to schedule Telemetry Ping Job: {}";
    public static final String I_LOG_TELEMETRY_DYNAMICALLY_ENABLED =
            "Telemetry setting dynamically enabled. Scheduling job and triggering initial run...";
    public static final String I_LOG_TELEMETRY_DYNAMICALLY_DISABLED =
            "Telemetry setting dynamically disabled. Removing job...";
    public static final String I_LOG_TELEMETRY_JOB_REMOVED =
            "Telemetry Ping Job removed successfully.";
    public static final String E_LOG_TELEMETRY_JOB_REMOVE_FAILED =
            "Failed to remove Telemetry Ping Job: {}";
    public static final String I_LOG_VERSION_SET = "Version tag initialized to {}";
    public static final String I_LOG_VERSION_SET_OVERRIDE = "Version tag supplied: {}";
    public static final String W_LOG_VERSION_FIELD_MISSING =
            "VERSION.json found but '{}' field is empty or missing.";
    public static final String W_LOG_VERSION_READ_FAILED = "Could not read VERSION.json: {}";
    public static final String D_LOG_ENGINE_REJECTED_PAYLOAD =
            "Engine rejected promotion payload: {}";
    public static final String D_LOG_ENGINE_VALIDATION_COMPLETE =
            "Engine validation for space [{}] completed successfully.";
    public static final String D_LOG_ENGINE_PAYLOAD_WITHOUT_INTEGRATIONS =
            "Space [{}] has no decoders, kvdbs or filters. Its integrations are left out of the Engine payload.";
    public static final String W_LOG_SNAPSHOT_OLD_VERSION_FAILED =
            "Failed to snapshot old version of [{}] in [{}]: {}";
    public static final String E_LOG_SNAPSHOT_DELETE_TARGET_FAILED =
            "Failed to snapshot delete target [{}] in [{}]: {}. Aborting promotion.";
    public static final String W_LOG_RESOURCE_NOT_IN_TARGET_SPACE =
            "Resource '{}' to delete is in space '{}', not target space '{}'";
    public static final String D_LOG_RESOURCE_MARKED_FOR_DELETION =
            "Resource '{}' marked for deletion in target space {}";
    public static final String E_LOG_CONSOLIDATION_FAILED = "Consolidation failed, rolling back: {}";
    public static final String W_LOG_SAP_DELETE_RESOURCE_FAILED =
            "Failed to delete {} [{}] from Security Analytics for space [{}]: {}";
    public static final String W_LOG_SAP_SYNC_RESOURCE_FAILED =
            "Failed to sync {} [{}] to Security Analytics for space [{}]: {}";
    public static final String I_LOG_ROLLBACK_START =
            "Rolling back promotion to space [{}] ({} steps).";
    public static final String D_LOG_ROLLBACK_STEP_OK = "Rollback step OK: {}";
    public static final String E_LOG_ROLLBACK_STEP_FAILED =
            "Rollback step FAILED [{}]. Index: [{}], Affected IDs: {}. Manual intervention required. Error: {}";
    public static final String I_LOG_ROLLBACK_COMPLETE =
            "Rollback completed for promotion to space [{}].";
    public static final String D_LOG_SAP_ROLLBACK_DELETED =
            "Security Analytics rollback: deleted {} [{}] from space [{}]";
    public static final String D_LOG_SAP_ROLLBACK_RESTORED =
            "Security Analytics rollback: restored {} [{}] in space [{}]";
    public static final String W_LOG_SAP_UNDO_FAILED =
            "Failed to undo the Security Analytics change of {} [{}] after its content write failed: {}";
    public static final String W_LOG_SAP_ROLLBACK_FAILED =
            "Security Analytics rollback failed for {} [{}]: {}";
    public static final String D_LOG_SAP_ROLLBACK_RESTORED_DELETED =
            "Security Analytics rollback: restored deleted {} [{}] in space [{}]";
    public static final String W_LOG_SAP_ROLLBACK_RESTORE_DELETED_FAILED =
            "Security Analytics rollback failed to restore deleted {} [{}]: {}";
    public static final String D_LOG_SAP_ROLLBACK_DETECTORS_RESTORED =
            "Security Analytics rollback: added rule [{}] back to detectors {}";
    public static final String W_LOG_SAP_ROLLBACK_DETECTORS_FAILED =
            "Security Analytics rollback failed to add rule [{}] back to detectors {}: {}";
    public static final String W_LOG_ENGINE_ROLLBACK_RELOAD_FAILED =
            "Failed to load the rolled-back [{}] space into the Engine: {}";

    // Index Constants
    public static final String INDEX_POLICIES = "wazuh-threatintel-policies";
    public static final String INDEX_INTEGRATIONS = "wazuh-threatintel-integrations";
    public static final String INDEX_RULES = "wazuh-threatintel-rules";
    public static final String INDEX_KVDBS = "wazuh-threatintel-kvdbs";
    public static final String INDEX_DECODERS = "wazuh-threatintel-decoders";
    public static final String INDEX_IOCS = "wazuh-threatintel-enrichments";
    public static final String INDEX_CVES = ".wazuh-threatintel-vulnerabilities";
    public static final String INDEX_FILTERS = "wazuh-threatintel-filters";
    // Sigma filters, applied to rules. Not the Engine filters of INDEX_FILTERS.
    public static final String INDEX_SIGMA_FILTERS = "wazuh-threatintel-sigma-filters";

    /**
     * Prefix of the WCS event data streams a threat detector reads. Completed with the integration's
     * category when the integration document names no explicit detector source, the same fallback
     * Security Analytics applies when it builds the detector.
     */
    public static final String INDEX_EVENTS_PREFIX = "wazuh-events-v5-";

    /**
     * Document id of the single user-overrides registry document, stored in {@link #INDEX_POLICIES}.
     *
     * <p>That document deliberately carries no {@code space} field: the pre-snapshot wipe selects by
     * {@code space.name}, so leaving it out is what keeps the registry from deleting itself, and what
     * makes the plan-change reindex carry it into the new physical index.
     */
    public static final String USER_OVERRIDES_DOC_ID = "wazuh-user-overrides";

    // Consumer types
    public static final String CONSUMER_TYPE_VULNERABILITIES = "cti:catalog:consumer:vulnerabilities";
    public static final String CONSUMER_TYPE_IOCS = "cti:catalog:consumer:iocs";
    public static final String CONSUMER_TYPE_RULESET = "cti:catalog:consumer:ruleset";

    // Index settings
    public static final String KEY_INDEX_CODEC = "index.codec";
    public static final String CODEC_ZSTD = "zstd";
    public static final String CODEC_BEST_COMPRESSION = "best_compression";
    public static final String KEY_INDEX_REFRESH_INTERVAL = "index.refresh_interval";
    public static final String REFRESH_INTERVAL_DISABLED = "-1";

    // Resource Types Keys
    public static final String KEY_POLICY = "policy";
    public static final String KEY_OFFLINE = "offline";
    public static final String KEY_INTEGRATIONS = "integrations";
    public static final String KEY_KVDBS = "kvdbs";
    public static final String KEY_RULES = "rules";
    public static final String KEY_DECODERS = "decoders";
    public static final String KEY_IOCS = "iocs";
    public static final String KEY_CVES = "cves";
    public static final String KEY_FILTERS = "filters";
    public static final String KEY_SIGMA_FILTERS = "sigma_filters";
    public static final String KEY_ENRICHMENTS = "enrichments";
    public static final String KEY_DISABLED_ENRICHMENTS = "disabled_enrichments";
    public static final String KEY_ROOT_DECODER = "root_decoder";

    // Pipeline phase keys (policy resources response)
    public static final String KEY_NORMALIZATION = "normalization";
    public static final String KEY_DETECTION = "detection";

    // Resource Metadata Keys
    public static final String KEY_DOCUMENT = "document";
    public static final String KEY_HASH = "hash";
    public static final String KEY_SHA256 = "sha256";
    public static final String KEY_SPACE = "space";
    public static final String KEY_NAME = "name";
    public static final String KEY_ID = "id";
    public static final String KEY_DATE = "date";
    public static final String KEY_METADATA = "metadata";
    public static final String KEY_AUTHOR = "author";
    public static final String KEY_MODIFIED = "modified";
    public static final String KEY_OFFSET = "offset";
    public static final String KEY_ENABLED = "enabled";
    public static final String KEY_INDEX_UNCLASSIFIED_EVENTS = "index_unclassified_events";
    public static final String KEY_INDEX_DISCARDED_EVENTS = "index_discarded_events";

    // User overrides registry keys
    public static final String KEY_USER_OVERRIDES = "user_overrides";
    public static final String KEY_POLICY_SETTINGS = "policy";
    public static final String KEY_STORED_FILTERS = "filters";
    public static final String KEY_INTEGRATION_OVERRIDES = "integrations";
    public static final String KEY_DETECTOR_ENABLED = "detector_enabled";
    public static final String KEY_MODE = "mode";
    public static final String KEY_DETECTOR = "detector";
    public static final String KEY_SOURCE = "source";
    public static final String KEY_INTERVAL = "interval";
    public static final String KEY_TITLE = "title";
    public static final String KEY_DESCRIPTION = "description";
    public static final String KEY_UPDATING = "updating";
    public static final String KEY_PAYLOAD = "payload";
    public static final String KEY_MESSAGE = "message";
    public static final String KEY_ENVIRONMENT = "environment";
    // Owned by the security plugin: field names of
    // org.opensearch.security.action.simulate.PermissionCheckResponse.
    public static final String KEY_ACCESS_ALLOWED = "accessAllowed";
    public static final String KEY_MISSING_PRIVILEGES = "missingPrivileges";
    public static final String KEY_STATUS = "status";
    public static final String KEY_INPUT = "input";
    public static final String KEY_YAML = "yaml";

    // Newly added keys for ResourceMetadata
    public static final String KEY_REFERENCES = "references";
    public static final String KEY_DOCUMENTATION = "documentation";
    public static final String KEY_COMPATIBILITY = "compatibility";
    public static final String KEY_SUPPORTS = "supports";

    // Consumer's metadata
    public static final String KEY_IS_PUBLIC = "is_public";
    public static final String KEY_CONTEXT = "context";
    public static final String KEY_REMOTE_OFFSET = "remote_offset";
    public static final String KEY_UPDATED_AT = "updated_at";
    public static final String KEY_LAST_CHECKED_AT = "last_checked_at";
    public static final String KEY_SKIPPED_CHANGES = "skipped_changes";
    public static final String KEY_COUNT = "count";
    public static final String KEY_OFFSETS = "offsets";

    // API request content fields
    public static final String KEY_TYPE = "type";
    public static final String KEY_RESOURCE = "resource";
    public static final String KEY_INTEGRATION = "integration";
    public static final String KEY_KVDB = "kvdb";
    public static final String KEY_DECODER = "decoder";
    public static final String KEY_RULE = "rule";
    public static final String KEY_APPLIED = "applied";
    public static final String KEY_REASON = "reason";
    public static final String KEY_INCLUDE_QUERY = "include_query";
    public static final String KEY_QUERY = "query";
    public static final String KEY_COMPILED = "compiled";
    public static final String KEY_DEPLOYED = "deployed";
    public static final String KEY_IN_SYNC = "in_sync";
    public static final String KEY_LOGSOURCE = "logsource";
    public static final String KEY_PRODUCT = "product";
    public static final String KEY_CATEGORY = "category";
    public static final String KEY_FILTER = "filter";
    public static final String KEY_SIGMA_FILTER = "sigma_filter";
    public static final String KEY_TRACE_LEVEL = "trace_level";
    // Logtest: the "sigma_filters" value that applies no Sigma filter.
    public static final String SIGMA_FILTERS_NONE = "none";

    // Logtest trace level sent to the Engine when the request omits it.
    public static final String TRACE_LEVEL_NONE = "NONE";

    // Integration mode values. Protected integrations cannot be modified; user-managed ones can.
    public static final String MODE_PROTECTED = "protected";
    public static final String MODE_USER_MANAGED = "user-managed";

    // Engine promotion payload keys
    public static final String KEY_RESOURCES = "resources";
    public static final String KEY_FULL_POLICY = "full_policy";
    public static final String KEY_PROMOTE = "load_in_tester";

    // Resource Types
    public static final String TYPE_POLICY = "policy";
    public static final String TYPE_INTEGRATION = "integration";
    public static final String TYPE_RULE = "rule";
    public static final String TYPE_KVDB = "kvdb";
    public static final String TYPE_DECODER = "decoder";
    public static final String TYPE_IOC = "ioc";
    public static final String TYPE_FILTER = "filter";
    public static final String TYPE_PREFILTER = "pre-filter";
    public static final String TYPE_POSTFILTER = "post-filter";

    // CTI resource index mapping files (classpath resources).
    public static final String MAPPING_POLICIES = "/mappings/cti-policies-mappings.json";
    public static final String MAPPING_INTEGRATIONS = "/mappings/cti-integrations-mappings.json";
    public static final String MAPPING_RULES = "/mappings/cti-rules-mappings.json";
    public static final String MAPPING_KVDBS = "/mappings/cti-kvdbs-mappings.json";
    public static final String MAPPING_DECODERS = "/mappings/cti-decoders-mappings.json";
    public static final String MAPPING_FILTERS = "/mappings/cti-filters-mappings.json";

    // Resources Indices Mapping for space-aware resources (used by SpaceService for promotion).
    // Note: IoCs and CVEs are NOT included here because they use flat storage without spaces.
    public static final Map<String, String> RESOURCE_INDICES =
            Map.of(
                    KEY_POLICY,
                    INDEX_POLICIES,
                    KEY_INTEGRATIONS,
                    INDEX_INTEGRATIONS,
                    KEY_RULES,
                    INDEX_RULES,
                    KEY_KVDBS,
                    INDEX_KVDBS,
                    KEY_DECODERS,
                    INDEX_DECODERS,
                    KEY_FILTERS,
                    INDEX_FILTERS,
                    KEY_SIGMA_FILTERS,
                    INDEX_SIGMA_FILTERS);

    // Snapshot constants
    public static final String PLUGIN_DIR_NAME = "wazuh-indexer-content-manager";
    public static final String CTI_SNAPSHOTS_DIR = "snapshots";
    public static final String CONTENT_SNAPSHOT_FILENAME = "ruleset.zip";
    public static final String IOC_SNAPSHOT_FILENAME = "iocs.zip";
    public static final String CVE_SNAPSHOT_FILENAME = "vulnerabilities.zip";
    public static final String MANIFEST_FILENAME = "manifest.json";
    public static final String STABLE_SNAPSHOT_SUFFIX = ".stable.zip";

    // HTTP headers
    public static final String USER_AGENT_PREFIX = "Wazuh Indexer ";
    public static final String ACCEPT_ENCODING_GZIP = "gzip";
    public static final String WAZUH_UUID_HEADER = "wazuh-uid";
    public static final String WAZUH_VERSION_HEADER = "wazuh-tag";

    // IOC type hashes
    public static final String IOC_TYPE_HASHES_ID = "__ioc_type_hashes__";
    public static final String KEY_TYPE_HASHES = "type_hashes";

    // Queries
    public static final String Q_DOCUMENT_TYPE = "document.type";
    public static final String Q_SPACE_NAME = "space.name";
    public static final String Q_DOCUMENT_ID = "document.id";
    public static final String Q_SIGMA_FILTER_RULES = "document.filter.rules";
    public static final String Q_DOCUMENT_ENABLED = "document.enabled";
    public static final String Q_DOCUMENT_TITLE = "document.metadata.title";
    public static final String Q_HASH = "hash.sha256";
    public static final String Q_HITS = "hits";

    // IOC export
    public static final String IOC_EXPORT_FILENAME = "iocs.ndjson";
    public static final String D_LOG_IOC_EXPORT_COMPLETE = "IOC export completed: {}";
    public static final String E_LOG_IOC_LOAD_FAILED =
            "Failed to store the IOC type hashes or export the IOCs: {}";
    public static final String I_LOG_IOC_ENGINE_NOTIFIED =
            "Notified the Wazuh Engine to load the updated IOCs.";
    public static final String E_LOG_IOC_ENGINE_NOTIFY_FAILED =
            "Failed to notify Engine to load IOCs: {}";
    public static final String W_LOG_IOC_ENGINE_BUSY =
            "Engine is currently processing a previous IOC update, skipping notification.";
    public static final String W_LOG_IOC_STATE_CHECK_FAILED =
            "Failed to check Engine IOC state, skipping notification: {}";

    // Operations
    public static final String KEY_OPERATION = "operation";
    public static final String KEY_CHANGES = "changes";
    public static final String OP_ADD = "add";
    public static final String OP_REMOVE = "remove";
    public static final String OP_UPDATE = "update";

    /**
     * The OpenSearch {@code index.max_result_window} default. The searches using it fetch a complete
     * result set in a single request and have no {@code search_after} or PIT, so this is an
     * "everything" bound rather than a page size: lowering it would silently truncate them. The
     * genuinely paginated IoC reconciliation scan uses {@code PluginSettings#SEARCH_PAGE_SIZE}
     * instead.
     */
    public static final int MAX_RESULT_WINDOW = 10_000;

    // Bounds Security Analytics accepts for a detector schedule interval, in minutes: one minute to
    // one week.
    public static final int DETECTOR_INTERVAL_MIN_MINUTES = 1;
    public static final int DETECTOR_INTERVAL_MAX_MINUTES = 60 * 24 * 7;

    /**
     * How many times a filter or integration link or unlink re-reads and rewrites a space's policy
     * after losing a version conflict to a concurrent writer of the same policy. Each conflict means
     * another writer succeeded, so this bounds the number of concurrent writers one request can
     * outlast.
     */
    public static final int POLICY_LINKS_MAX_UPDATE_ATTEMPTS = 10;

    // Randomized exponential backoff between those attempts, in milliseconds: retry n waits up to
    // min(MAX, BASE * 2^(n-1)).
    public static final long POLICY_LINKS_RETRY_BASE_DELAY_MS = 20;
    public static final long POLICY_LINKS_RETRY_MAX_DELAY_MS = 1_000;

    // Setup plugin readiness marker (written by the Setup plugin once all its
    // index templates, indices and data streams have been created).
    public static final String INDEX_SETUP_STATUS = ".wazuh-setup-status";
    public static final String SETUP_STATUS_DOC_ID = "setup-status";
    public static final String SETUP_STATUS_READY = "ready";
    public static final String SETUP_STATUS_FAILED = "failed";
    // The retry count and backoff base for waitForSetup() are configurable settings; see
    // PluginSettings#SETUP_WAIT_MAX_RETRIES and PluginSettings#SETUP_WAIT_BACKOFF_BASE_SECONDS.

    // Resource-creation limit locks: serialize the count-then-create sequence used to enforce
    // plugins.content_manager.max_{integrations,decoders,rules,kvdbs,filters}, keyed per
    // resource type and space.
    public static final String INDEX_RESOURCE_LOCKS = ".wazuh-content-manager-resource-locks";
    // The retry count, backoff and stale threshold are configurable settings; see
    // PluginSettings#RESOURCE_LOCK_MAX_RETRIES, PluginSettings#RESOURCE_LOCK_RETRY_BACKOFF_MILLIS
    // and PluginSettings#RESOURCE_LOCK_STALE_THRESHOLD_MILLIS.
    public static final String E_429_RESOURCE_LOCK_TIMEOUT =
            "Too many concurrent requests creating this resource. Please retry.";

    /** Lock type that serializes the full reset and the scoped clears on a single space. */
    public static final String LOCK_TYPE_SPACE = "space";

    public static final String E_429_SPACE_BUSY =
            "Too many concurrent requests clearing this space. Please retry.";
}
