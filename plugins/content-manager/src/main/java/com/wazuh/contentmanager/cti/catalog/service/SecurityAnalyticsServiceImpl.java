/*
 * Copyright (C) 2024-2026, Wazuh Inc.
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
package com.wazuh.contentmanager.cti.catalog.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchException;
import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionType;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ContextPreservingActionListener;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.common.Strings;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.transport.client.Client;

import java.util.*;

import com.wazuh.contentmanager.cti.catalog.index.ContentIndex;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.securityanalytics.action.*;
import com.wazuh.securityanalytics.model.Integration;

/**
 * Implementation of the SecurityAnalyticsService. Handles the direct execution of SAP actions using
 * the OpenSearch Client, providing both synchronous and asynchronous methods.
 */
public class SecurityAnalyticsServiceImpl implements SecurityAnalyticsService {
    private static final Logger log = LogManager.getLogger(SecurityAnalyticsServiceImpl.class);

    private final Client client;

    /**
     * Constructs a SecurityAnalyticsServiceImpl.
     *
     * @param client The OpenSearch client used to execute SAP actions.
     */
    public SecurityAnalyticsServiceImpl(Client client) {
        this.client = client;
    }

    @Override
    public void upsertIntegration(
            JsonNode doc, Space space, Method method, ActionListener<? extends ActionResponse> listener) {
        WIndexIntegrationRequest request = this.buildIntegrationRequest(doc, space, method);
        if (request != null) {
            this.executeAsync(WIndexIntegrationAction.INSTANCE, request, listener);
        } else {
            listener.onResponse(null);
        }
    }

    /**
     * Builds a {@link WIndexIntegrationRequest} from the given document and parameters.
     *
     * @param doc The JSON document containing the integration data.
     * @param space The space of the integration.
     * @param method The HTTP method (POST/PUT).
     * @return The built request, or {@code null} if the document is missing an ID.
     */
    private WIndexIntegrationRequest buildIntegrationRequest(
            JsonNode doc, Space space, Method method) {
        // Fail-fast.
        if (!doc.has(Constants.KEY_ID)) {
            log.error(Constants.E_LOG_MISSING_FIELD, Constants.KEY_ID);
            return null;
        }
        if (!doc.has(Constants.KEY_METADATA) || !doc.get(Constants.KEY_METADATA).isObject()) {
            log.error(Constants.E_LOG_MISSING_OBJECT, Constants.KEY_METADATA);
            return null;
        }

        String id = doc.get(Constants.KEY_ID).asText();
        JsonNode metadata = doc.get(Constants.KEY_METADATA);
        String name =
                metadata.has(Constants.KEY_TITLE) ? metadata.get(Constants.KEY_TITLE).asText() : "";
        String description =
                metadata.has(Constants.KEY_DESCRIPTION)
                        ? metadata.get(Constants.KEY_DESCRIPTION).asText()
                        : "";
        String category = this.formatCategory(doc, false);

        log.debug(Constants.D_LOG_SAP_SEND, "integration", name, id);
        return new WIndexIntegrationRequest(
                id,
                WriteRequest.RefreshPolicy.IMMEDIATE,
                method,
                new Integration(
                        null, null, name, description, category, space.toString(), new HashMap<>(), id));
    }

    @Override
    public void deleteIntegration(
            String id, Space space, ActionListener<? extends ActionResponse> listener) {
        String source = space.toString();
        if (Space.STANDARD.equals(space)) {
            // Delete detector first, then delete integration on success. An integration that has no
            // detector is not a failure: most do not have one, because one is only built from
            // enabled rules, and chaining the log type behind a detector that was never there would
            // leave the integration undeletable.
            this.deleteDetector(
                    id,
                    ActionListener.wrap(
                            detectorResponse -> {
                                log.debug(Constants.D_LOG_SAP_DETECTOR_DELETED_THEN_INTEGRATION, id);
                                this.deleteIntegrationOnly(id, source, listener);
                            },
                            e -> {
                                if (ExceptionsHelper.status(e) == RestStatus.NOT_FOUND) {
                                    log.debug(Constants.D_LOG_SAP_INTEGRATION_HAD_NO_DETECTOR, id);
                                    this.deleteIntegrationOnly(id, source, listener);
                                    return;
                                }
                                listener.onFailure(e);
                            }));
        } else {
            this.executeAsync(
                    WDeleteIntegrationAction.INSTANCE,
                    new WDeleteIntegrationRequest(id, WriteRequest.RefreshPolicy.IMMEDIATE, id, source),
                    listener);
        }
    }

    /**
     * Deletes the Security Analytics integration alone, without touching its detector.
     *
     * @param id the content-manager id of the integration.
     * @param source the space name.
     * @param listener receives the outcome.
     */
    private void deleteIntegrationOnly(
            String id, String source, ActionListener<? extends ActionResponse> listener) {
        this.executeAsync(
                WDeleteIntegrationAction.INSTANCE,
                new WDeleteIntegrationRequest(id, WriteRequest.RefreshPolicy.IMMEDIATE, id, source),
                listener);
    }

    /**
     * Extracts a clean error message from a SAP JSON error response. SAP wraps errors as JSON objects
     * (e.g. {@code {"SigmaError":"...message..."}}). This method parses the JSON and returns the
     * concatenated values, falling back to the raw message if parsing fails.
     *
     * @param message the raw exception message, potentially JSON-formatted
     * @return the extracted error message
     */
    public static String extractErrorMessage(String message) {
        try {
            ObjectMapper mapper = new ObjectMapper();
            JsonNode errorNode = mapper.readTree(message);
            List<String> errorMessages = new ArrayList<>();
            errorNode.elements().forEachRemaining(node -> errorMessages.add(node.asText()));
            if (!errorMessages.isEmpty()) {
                return String.join(" ", errorMessages);
            }
        } catch (Exception ignored) {
            // If parsing fails, fallback to the raw message
        }
        return message;
    }

    @Override
    public void upsertRule(
            JsonNode doc, Space space, Method method, ActionListener<? extends ActionResponse> listener) {
        this.upsertRule(doc, space, method, false, listener);
    }

    @Override
    public void validateRule(
            JsonNode doc, Space space, ActionListener<? extends ActionResponse> listener) {
        String product = ContentIndex.extractProduct(doc);
        if (product == null) {
            listener.onFailure(
                    new IllegalArgumentException(
                            String.format(
                                    Locale.ROOT,
                                    Constants.E_RULE_MISSING_PRODUCT,
                                    doc.path(Constants.KEY_ID).asText())));
            return;
        }
        this.executeAsync(
                WValidateRuleAction.INSTANCE,
                new WValidateRuleRequest(product, doc.toString(), space != Space.STANDARD),
                listener);
    }

    @Override
    public void getRule(
            String documentId, Space space, ActionListener<? extends ActionResponse> listener) {
        this.executeAsync(
                WGetRuleAction.INSTANCE, new WGetRuleRequest(documentId, space.toString()), listener);
    }

    @Override
    public void refreshDetectors(
            List<String> ruleIds, ActionListener<? extends ActionResponse> listener) {
        this.executeAsync(
                WRefreshDetectorsAction.INSTANCE, new WRefreshDetectorsRequest(ruleIds), listener);
    }

    @Override
    public void upsertRule(
            JsonNode doc,
            Space space,
            Method method,
            boolean skipDetectorRebuild,
            ActionListener<? extends ActionResponse> listener) {
        // Every rejection below must notify the listener. Callers count these requests down against a
        // latch, so returning silently leaves the caller waiting out its whole timeout and reporting
        // that instead of the rule that is malformed.
        if (!doc.has(Constants.KEY_ID)) {
            log.error(Constants.E_LOG_MISSING_FIELD, Constants.KEY_ID);
            listener.onFailure(
                    new IllegalArgumentException(
                            String.format(Locale.ROOT, "Rule is missing the '%s' field.", Constants.KEY_ID)));
            return;
        }
        if (!doc.has(Constants.KEY_METADATA) || !doc.get(Constants.KEY_METADATA).isObject()) {
            log.error(Constants.E_LOG_MISSING_OBJECT, Constants.KEY_METADATA);
            listener.onFailure(
                    new IllegalArgumentException(
                            String.format(
                                    Locale.ROOT, "Rule is missing the '%s' object.", Constants.KEY_METADATA)));
            return;
        }

        String id = doc.get(Constants.KEY_ID).asText();
        String title = doc.get(Constants.KEY_METADATA).path(Constants.KEY_TITLE).asText("");
        // A rule with no product has no log type to be filed under. Sending it anyway would either
        // throw inside the request or, before this check existed, file it under a substituted default
        // where no detector reads it.
        String product = ContentIndex.extractProduct(doc);
        if (product == null) {
            log.error(Constants.E_LOG_RULE_MISSING_PRODUCT, id);
            listener.onFailure(
                    new IllegalArgumentException(
                            String.format(Locale.ROOT, Constants.E_RULE_MISSING_PRODUCT, id)));
            return;
        }
        String body = doc.toString();
        String sourceName = space.toString();

        log.debug(Constants.D_LOG_SAP_SEND, "rule", title, id);
        if (space != Space.STANDARD) {
            this.executeAsync(
                    WIndexCustomRuleAction.INSTANCE,
                    new WIndexCustomRuleRequest(
                            id,
                            WriteRequest.RefreshPolicy.IMMEDIATE,
                            product,
                            method,
                            body,
                            true,
                            id,
                            sourceName,
                            skipDetectorRebuild),
                    listener);
        } else {
            this.executeAsync(
                    WIndexRuleAction.INSTANCE,
                    new WIndexRuleRequest(
                            id,
                            WriteRequest.RefreshPolicy.IMMEDIATE,
                            product,
                            method,
                            body,
                            true,
                            id,
                            sourceName,
                            skipDetectorRebuild),
                    listener);
        }
    }

    @Override
    public void deleteRule(
            String id, Space space, ActionListener<? extends ActionResponse> listener) {
        String source = space.toString();
        if (Space.STANDARD.equals(space)) {
            this.executeAsync(
                    WDeleteRuleAction.INSTANCE,
                    new WDeleteRuleRequest(id, WriteRequest.RefreshPolicy.IMMEDIATE, true, id, source),
                    listener);
        } else {
            this.executeAsync(
                    WDeleteCustomRuleAction.INSTANCE,
                    new WDeleteCustomRuleRequest(id, WriteRequest.RefreshPolicy.IMMEDIATE, true, id, source),
                    listener);
        }
        log.debug(Constants.D_LOG_SAP_DELETE_ASYNC, "rule", id, ", source=" + source);
    }

    @Override
    public void upsertDetectorAsync(
            JsonNode doc,
            boolean rawCategory,
            Method method,
            Boolean detectorOverride,
            ActionListener<? extends ActionResponse> listener) {
        WIndexDetectorRequest request = this.buildDetectorRequest(doc, rawCategory, detectorOverride);
        if (request != null) {
            this.executeAsync(WIndexDetectorAction.INSTANCE, request, listener);
        } else {
            listener.onResponse(null);
        }
    }

    /**
     * Builds a {@link WIndexDetectorRequest} from the given document.
     *
     * <p>The detector's schedule and source indices come from the integration's {@code detector}
     * block, which is CTI-owned. Its enabled state is resolved as {@code integration.enabled &&
     * (override ?? document.detector.enabled)} — see the field below.
     *
     * @param doc The JSON document containing the detector data.
     * @param detectorOverride the state the user chose for this detector, or {@code null} if they
     *     never chose, in which case CTI's default applies.
     * @param rawCategory Whether to use the raw category string (true) or formatted/pretty (false).
     * @return The built request, or {@code null} if the document is missing an ID or has no rules.
     */
    public WIndexDetectorRequest buildDetectorRequest(
            JsonNode doc, boolean rawCategory, Boolean detectorOverride) {
        // Fail-fast.
        if (!doc.has(Constants.KEY_ID)) {
            log.error(Constants.E_LOG_MISSING_FIELD, Constants.KEY_ID);
            return null;
        }
        if (!doc.has(Constants.KEY_METADATA) || !doc.get(Constants.KEY_METADATA).isObject()) {
            log.error(Constants.E_LOG_MISSING_OBJECT, Constants.KEY_METADATA);
            return null;
        }
        if (!doc.has(Constants.KEY_RULES)) {
            log.error(Constants.E_LOG_MISSING_FIELD, Constants.KEY_RULES);
            return null;
        }

        String id = doc.get(Constants.KEY_ID).asText();
        JsonNode metadata = doc.get(Constants.KEY_METADATA);
        String title =
                metadata.has(Constants.KEY_TITLE) ? metadata.get(Constants.KEY_TITLE).asText() : "";
        String category = this.formatCategory(doc, rawCategory);
        List<String> rules = this.fetchEnabledRuleIds(doc.get(Constants.KEY_RULES));
        if (rules.isEmpty()) {
            log.debug(Constants.D_LOG_SAP_DETECTOR_NO_ENABLED_RULES, id);
            return null;
        }

        List<String> sourceIndices = new ArrayList<>();
        int DEFAULT_INTERVAL = PluginSettings.getInstance().getSaDetectorInterval();
        int interval = DEFAULT_INTERVAL;

        // The integration gates the detector: disabled means no detector, whatever the user chose for
        // it, because an integration that produces nothing has nothing to detect on. When it is on, the
        // user's override wins, and CTI's document.detector.enabled is the default. An absent default
        // means CTI has no preference, so the integration alone decides -- which is the behaviour that
        // shipped before this override existed.
        boolean ctiDefault =
                doc.path(Constants.KEY_DETECTOR).path(Constants.KEY_ENABLED).asBoolean(true);
        boolean enabled =
                doc.path(Constants.KEY_ENABLED).asBoolean(false)
                        && (detectorOverride != null ? detectorOverride.booleanValue() : ctiDefault);

        if (doc.has(Constants.KEY_DETECTOR) && doc.get(Constants.KEY_DETECTOR).isObject()) {
            JsonNode detectorNode = doc.get(Constants.KEY_DETECTOR);

            if (detectorNode.has(Constants.KEY_SOURCE)
                    && detectorNode.get(Constants.KEY_SOURCE).isArray()) {
                detectorNode.get(Constants.KEY_SOURCE).forEach(s -> sourceIndices.add(s.asText()));
            }

            if (detectorNode.has(Constants.KEY_INTERVAL)) {
                interval = detectorNode.path(Constants.KEY_INTERVAL).asInt();

                int MIN = Constants.DETECTOR_INTERVAL_MIN_MINUTES;
                int MAX = Constants.DETECTOR_INTERVAL_MAX_MINUTES;
                if (interval < MIN || interval > MAX) {
                    log.warn(
                            Constants.W_LOG_DETECTOR_INTERVAL_OUT_OF_BOUNDS,
                            id,
                            MIN,
                            MAX,
                            interval,
                            DEFAULT_INTERVAL);
                    interval = DEFAULT_INTERVAL;
                }
            }
        }

        log.debug(Constants.D_LOG_SAP_SEND, "detector", title, id);
        return new WIndexDetectorRequest(
                id,
                title,
                category,
                rules,
                WriteRequest.RefreshPolicy.IMMEDIATE,
                sourceIndices,
                interval,
                enabled);
    }

    /**
     * Queries the {@code wazuh-threatintel-rules} index for documents whose {@code _id} matches the
     * given rule IDs and whose {@code document.enabled} is {@code true}. Filtering is done entirely
     * using an IDs query combined with a term filter; no source is fetched — only the matching {@code
     * _id} values are collected.
     *
     * @param rulesNode the JSON array of candidate rule IDs from the integration document
     * @return list of enabled rule IDs (may be empty)
     */
    private List<String> fetchEnabledRuleIds(JsonNode rulesNode) {
        List<String> candidateIds = new ArrayList<>();
        rulesNode.forEach(item -> candidateIds.add(item.asText()));
        if (candidateIds.isEmpty()) {
            return candidateIds;
        }

        try {
            SearchResponse response =
                    this.client
                            .prepareSearch(Constants.INDEX_RULES)
                            .setSource(
                                    new SearchSourceBuilder()
                                            .query(
                                                    QueryBuilders.boolQuery()
                                                            .must(
                                                                    QueryBuilders.idsQuery()
                                                                            .addIds(candidateIds.toArray(String[]::new)))
                                                            .must(QueryBuilders.termQuery(Constants.Q_DOCUMENT_ENABLED, true)))
                                            .fetchSource(false)
                                            .size(candidateIds.size()))
                            .get();
            List<String> enabledIds = new ArrayList<>();
            for (SearchHit hit : response.getHits().getHits()) {
                enabledIds.add(hit.getId());
            }
            int filtered = candidateIds.size() - enabledIds.size();
            if (filtered > 0) {
                log.debug(Constants.D_LOG_DETECTOR_FILTERED_DISABLED_RULES, filtered);
            }
            return enabledIds;
        } catch (Exception e) {
            log.error(Constants.E_LOG_FETCH_ENABLED_RULES_FAILED, e.getMessage());
            return candidateIds;
        }
    }

    @Override
    public void setDetectorEnabled(
            String id, boolean enabled, ActionListener<? extends ActionResponse> listener) {
        this.executeAsync(
                WSetDetectorEnabledAction.INSTANCE,
                new WSetDetectorEnabledRequest(id, enabled, WriteRequest.RefreshPolicy.IMMEDIATE),
                listener);
        log.debug("Detector [{}] enabled set to {}.", id, enabled);
    }

    @Override
    public void addRuleToDetectors(
            String ruleId, List<String> detectorIds, ActionListener<? extends ActionResponse> listener) {
        this.executeAsync(
                WAddRuleToDetectorsAction.INSTANCE,
                new WAddRuleToDetectorsRequest(ruleId, detectorIds, WriteRequest.RefreshPolicy.IMMEDIATE),
                listener);
        log.debug("Rule [{}] sent to be added back to detectors {}.", ruleId, detectorIds);
    }

    @Override
    public void deleteDetector(String id, ActionListener<? extends ActionResponse> listener) {
        this.executeAsync(
                WDeleteDetectorAction.INSTANCE,
                new WDeleteDetectorRequest(id, WriteRequest.RefreshPolicy.IMMEDIATE),
                listener);
        log.debug(Constants.D_LOG_SAP_DELETE_ASYNC, "detector", id, "");
    }

    @Override
    public void deleteSpaceResources(Space space, ActionListener<? extends ActionResponse> listener) {
        String source = space.toString();
        ActionListener<WDeleteSpaceResourcesResponse> wrappedListener =
                ActionListener.wrap(
                        response -> {
                            if (response.hasFailures()) {
                                log.warn(
                                        Constants.W_LOG_SAP_SPACE_DELETE_PARTIAL, space, response.getFailureMessage());
                            }
                            log.info(
                                    Constants.I_LOG_SAP_SPACE_DELETED,
                                    response.getDeletedIntegrations(),
                                    response.getDeletedRules(),
                                    space);
                            listener.onResponse(null);
                        },
                        e -> {
                            String message =
                                    String.format(
                                            Locale.ROOT,
                                            "Failed to delete Security Analytics resources for space [%s]: %s",
                                            space,
                                            e.getMessage());
                            log.error(message);
                            listener.onFailure(new OpenSearchException(message, e));
                        });
        this.executeAsync(
                WDeleteSpaceResourcesAction.INSTANCE,
                new WDeleteSpaceResourcesRequest(source, WriteRequest.RefreshPolicy.IMMEDIATE),
                wrappedListener);
    }

    /**
     * Executes an action asynchronously, bridging between the wildcard listener from the interface
     * and the concrete response type required by {@link Client#execute}.
     *
     * @param <Req> The request type.
     * @param <Resp> The response type.
     * @param action The action to execute.
     * @param request The request to send.
     * @param listener The listener to notify on completion.
     */
    @SuppressWarnings("unchecked")
    private <Req extends ActionRequest, Resp extends ActionResponse> void executeAsync(
            ActionType<Resp> action, Req request, ActionListener<? extends ActionResponse> listener) {
        this.executeAsCaller(action, request, (ActionListener<Resp>) listener);
    }

    /**
     * Executes a Security Analytics action and keeps the caller's thread context for what runs after
     * it.
     *
     * <p>The Security Analytics actions run on this node and switch to the plugin's thread context
     * without switching back. Left as is, the listener would run as the plugin, and so would every
     * request the caller sends from it: index writes, links and hash updates would be authorized as
     * the plugin instead of the caller. The caller's context is captured before the call and restored
     * around the listener, whichever thread answers, and on the calling thread once {@link
     * Client#execute} returns. It is not stashed before the call, so Security Analytics checks the
     * caller's own permissions.
     *
     * @param <Req> The request type.
     * @param <Resp> The response type.
     * @param action The action to execute.
     * @param request The request to send.
     * @param listener The listener to notify on completion, in the caller's context.
     */
    private <Req extends ActionRequest, Resp extends ActionResponse> void executeAsCaller(
            ActionType<Resp> action, Req request, ActionListener<Resp> listener) {
        ThreadContext threadContext = this.client.threadPool().getThreadContext();
        ActionListener<Resp> callerContextListener =
                ContextPreservingActionListener.wrapPreservingContext(listener, threadContext);
        try (ThreadContext.StoredContext ignored = threadContext.newStoredContext(true)) {
            this.client.execute(action, request, callerContextListener);
        }
    }

    @Override
    public void evaluateRulesAsync(
            String eventJson,
            java.util.List<String> ruleBodies,
            String integrationId,
            String logType,
            java.util.List<String> sourceIndices,
            ActionListener<String> listener) {
        WEvaluateRulesRequest request =
                new WEvaluateRulesRequest(eventJson, ruleBodies, integrationId, logType, sourceIndices);
        this.executeAsCaller(
                WEvaluateRulesAction.INSTANCE,
                request,
                ActionListener.wrap(
                        response -> listener.onResponse(response.getResultJson()), listener::onFailure));
    }

    /**
     * Formats category strings from CTI documents. Transforms raw category identifiers into
     * human-readable format. This method was moved from CategoryFormatter.
     *
     * @param doc The JSON document containing the category field.
     * @param isDetector If true, returns the raw category without formatting.
     * @return The formatted category string, or the raw category for detectors.
     */
    private String formatCategory(JsonNode doc, boolean isDetector) {
        if (!doc.has(Constants.KEY_CATEGORY)) {
            return "";
        }
        String rawCategory = doc.get(Constants.KEY_CATEGORY).asText();

        // Do not pretty print category for detectors
        if (isDetector) {
            return rawCategory;
        }

        return Arrays.stream(rawCategory.split("-"))
                .reduce("", (current, next) -> current + " " + Strings.capitalize(next))
                .trim();
    }
}
