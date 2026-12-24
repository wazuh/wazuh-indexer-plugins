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
package com.wazuh.contentmanager.cti.catalog.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.transport.client.Client;

import java.util.*;

import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.utils.SigmaFilterComposer;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.utils.Constants;

/**
 * Service that orchestrates logtest execution by combining Wazuh Engine event processing with
 * Security Analytics Plugin (SAP) Sigma rule evaluation.
 *
 * <p>Steps:
 *
 * <ol>
 *   <li>Look up the integration in the {@code wazuh-threatintel-integrations} index (test or
 *       standard space)
 *   <li>Send the event to the Wazuh Engine for decoding and normalization
 *   <li>Extract rule IDs from the integration and fetch rule bodies from {@code
 *       wazuh-threatintel-rules}
 *   <li>Evaluate the Sigma rules against the Engine's normalized event via SAP
 *   <li>Return a combined response with both engine and SAP results
 * </ol>
 *
 * <p>If the Engine fails, SAP evaluation is skipped. If the integration has no rules, the SAP
 * result returns zero matches with a success status.
 */
public class LogtestService {
    private static final Logger log = LogManager.getLogger(LogtestService.class);

    private final EngineService engine;
    private final SecurityAnalyticsService securityAnalytics;
    private final Client client;
    private SigmaFilterService sigmaFilterService;

    /**
     * Constructs a new LogtestService.
     *
     * @param engine the Engine service for event decoding and normalization
     * @param securityAnalytics the SAP service for Sigma rule evaluation
     * @param client the OpenSearch client for index queries
     */
    public LogtestService(
            EngineService engine, SecurityAnalyticsService securityAnalytics, Client client) {
        this.engine = engine;
        this.securityAnalytics = securityAnalytics;
        this.client = client;
        this.sigmaFilterService = new SigmaFilterService(client);
    }

    /** Injects a {@link SigmaFilterService} instance, used by tests to provide a mock. */
    void setSigmaFilterService(SigmaFilterService sigmaFilterService) {
        this.sigmaFilterService = sigmaFilterService;
    }

    /**
     * Executes the full logtest flow: integration lookup, engine processing, rule fetching, and SAP
     * evaluation.
     *
     * @param integrationId the integration document ID to look up
     * @param space the space to search in (test or standard)
     * @param enginePayload the request payload to forward to the Engine (without the integration
     *     field)
     * @param listener the listener to be notified with the combined engine and SAP results
     */
    public void executeLogtest(
            String integrationId,
            Space space,
            ObjectNode enginePayload,
            ActionListener<RestResponse> listener) {
        this.executeLogtest(
                integrationId,
                space,
                SigmaFilterService.resolveLogtestFilterSpace(null, space),
                enginePayload,
                listener);
    }

    /**
     * Same as {@link #executeLogtest(String, Space, ObjectNode, ActionListener)}, with the rules
     * evaluated with the Sigma filters of {@code filterSpace} applied, as the detectors run them.
     *
     * @param integrationId the integration document ID to look up
     * @param space the space to search in (test or standard)
     * @param filterSpace the space whose Sigma filters apply, or {@code null} for none
     * @param enginePayload the request payload to forward to the Engine (without the integration
     *     field)
     * @param listener the listener to be notified with the combined engine and SAP results
     */
    public void executeLogtest(
            String integrationId,
            Space space,
            Space filterSpace,
            ObjectNode enginePayload,
            ActionListener<RestResponse> listener) {
        if (integrationId == null) {
            listener.onResponse(this.executeEngineOnly(enginePayload));
            return;
        }

        this.client
                .prepareSearch(Constants.INDEX_INTEGRATIONS)
                .setSource(
                        new SearchSourceBuilder()
                                .query(
                                        QueryBuilders.boolQuery()
                                                .must(QueryBuilders.termQuery(Constants.Q_DOCUMENT_ID, integrationId))
                                                .must(QueryBuilders.termQuery(Constants.Q_SPACE_NAME, space.toString())))
                                .size(1))
                .execute(
                        ActionListener.wrap(
                                integrationSearchResponse -> {
                                    if (Objects.requireNonNull(integrationSearchResponse.getHits().getTotalHits())
                                                    .value()
                                            == 0) {
                                        listener.onResponse(
                                                new RestResponse(
                                                        String.format(
                                                                Locale.ROOT,
                                                                Constants.E_400_INTEGRATION_NOT_FOUND,
                                                                integrationId,
                                                                space),
                                                        RestStatus.BAD_REQUEST.getStatus()));
                                        return;
                                    }

                                    Map<String, Object> engineResult = this.executeEngine(enginePayload);
                                    if ("error".equals(engineResult.get(Constants.KEY_STATUS))) {
                                        Map<String, Object> sapResult = new LinkedHashMap<>();
                                        sapResult.put(Constants.KEY_STATUS, "skipped");
                                        sapResult.put("reason", "Engine processing failed");
                                        listener.onResponse(this.buildCombinedResponse(engineResult, sapResult));
                                        return;
                                    }

                                    Map<String, Object> integrationSource =
                                            integrationSearchResponse.getHits().getAt(0).getSourceAsMap();
                                    List<String> ruleIds = this.extractRuleIds(integrationSource);
                                    DetectorTarget target =
                                            this.extractDetectorTarget(integrationId, integrationSource, space);
                                    String normalizedEventJson = (String) engineResult.remove("_normalized_event");

                                    if (ruleIds.isEmpty()) {
                                        listener.onResponse(
                                                this.buildCombinedResponse(engineResult, this.createEmptySapResult()));
                                        return;
                                    }

                                    this.fetchRuleBodiesAsync(
                                            integrationId,
                                            ruleIds,
                                            space,
                                            filterSpace,
                                            ActionListener.wrap(
                                                    ruleBodies ->
                                                            this.evaluateAndRespond(
                                                                    engineResult, normalizedEventJson, ruleBodies, target, listener),
                                                    e -> {
                                                        log.warn(
                                                                "Failed to fetch rules for" + " integration [{}]: {}",
                                                                integrationId,
                                                                e.getMessage());
                                                        listener.onResponse(
                                                                this.buildCombinedResponse(
                                                                        engineResult, this.createUnreadableRulesResult(e)));
                                                    }));
                                },
                                e -> {
                                    log.error(
                                            "Failed to look up integration [{}]: {}", integrationId, e.getMessage());
                                    listener.onResponse(
                                            new RestResponse(
                                                    Constants.E_500_INTERNAL_SERVER_ERROR,
                                                    RestStatus.INTERNAL_SERVER_ERROR.getStatus()));
                                }));
    }

    /**
     * Executes engine normalization only, returning the engine's response directly.
     *
     * @param enginePayload the payload to send to the Engine
     * @return a {@link RestResponse} with the engine normalization result
     */
    public RestResponse executeNormalization(ObjectNode enginePayload) {
        try {
            RestResponse engineResponse = this.engine.logtest(enginePayload);
            return engineResponse.parseMessageAsJson();
        } catch (Exception e) {
            log.error("Engine normalization failed: {}", e.getMessage());
            return new RestResponse(
                    Constants.E_500_INTERNAL_SERVER_ERROR, RestStatus.INTERNAL_SERVER_ERROR.getStatus());
        }
    }

    /**
     * Executes detection only: looks up integration, fetches rules, evaluates via SAP.
     *
     * @param integrationId the integration document ID to look up
     * @param space the space to search in (test, standard, or custom)
     * @param inputEvent the normalized event JSON object to evaluate
     * @param listener the listener to be notified with the SAP detection result
     */
    public void executeDetectionAsync(
            String integrationId,
            Space space,
            JsonNode inputEvent,
            ActionListener<RestResponse> listener) {
        this.executeDetectionAsync(
                integrationId,
                space,
                SigmaFilterService.resolveLogtestFilterSpace(null, space),
                inputEvent,
                listener);
    }

    /**
     * Same as {@link #executeDetectionAsync(String, Space, JsonNode, ActionListener)}, with the rules
     * evaluated with the Sigma filters of {@code filterSpace} applied, as the detectors run them.
     *
     * @param integrationId the integration document ID to look up
     * @param space the space to search in (test, standard, or custom)
     * @param filterSpace the space whose Sigma filters apply, or {@code null} for none
     * @param inputEvent the normalized event JSON object to evaluate
     * @param listener the listener to be notified with the SAP detection result
     */
    public void executeDetectionAsync(
            String integrationId,
            Space space,
            Space filterSpace,
            JsonNode inputEvent,
            ActionListener<RestResponse> listener) {
        String eventJson = inputEvent.toString();

        this.client
                .prepareSearch(Constants.INDEX_INTEGRATIONS)
                .setSource(
                        new SearchSourceBuilder()
                                .query(
                                        QueryBuilders.boolQuery()
                                                .must(QueryBuilders.termQuery(Constants.Q_DOCUMENT_ID, integrationId))
                                                .must(QueryBuilders.termQuery(Constants.Q_SPACE_NAME, space.toString())))
                                .size(1))
                .execute(
                        ActionListener.wrap(
                                integrationSearchResponse -> {
                                    if (Objects.requireNonNull(integrationSearchResponse.getHits().getTotalHits())
                                                    .value()
                                            == 0) {
                                        listener.onResponse(
                                                new RestResponse(
                                                        String.format(
                                                                Locale.ROOT,
                                                                Constants.E_400_INTEGRATION_NOT_FOUND,
                                                                integrationId,
                                                                space),
                                                        RestStatus.BAD_REQUEST.getStatus()));
                                        return;
                                    }

                                    Map<String, Object> integrationSource =
                                            integrationSearchResponse.getHits().getAt(0).getSourceAsMap();
                                    List<String> ruleIds = this.extractRuleIds(integrationSource);

                                    if (ruleIds.isEmpty()) {
                                        listener.onResponse(this.buildDetectionResponse(this.createEmptySapResult()));
                                        return;
                                    }

                                    this.fetchRuleBodiesAsync(
                                            integrationId,
                                            ruleIds,
                                            space,
                                            filterSpace,
                                            ActionListener.wrap(
                                                    ruleBodies ->
                                                            this.evaluateDetectionRules(
                                                                    eventJson,
                                                                    ruleBodies,
                                                                    this.extractDetectorTarget(
                                                                            integrationId, integrationSource, space),
                                                                    listener),
                                                    e -> {
                                                        log.warn(
                                                                "Failed to fetch rules for" + " integration [{}]: {}",
                                                                integrationId,
                                                                e.getMessage());
                                                        listener.onResponse(
                                                                this.buildDetectionResponse(this.createUnreadableRulesResult(e)));
                                                    }));
                                },
                                e -> {
                                    log.error(
                                            "Failed to look up integration [{}]: {}", integrationId, e.getMessage());
                                    listener.onResponse(
                                            new RestResponse(
                                                    Constants.E_500_INTERNAL_SERVER_ERROR,
                                                    RestStatus.INTERNAL_SERVER_ERROR.getStatus()));
                                }));
    }

    /**
     * Sends the event payload to the Wazuh Engine and builds the engine result map.
     *
     * <p>On success, the normalized event JSON is stored under the internal key {@code
     * _normalized_event} for later SAP evaluation. This key is removed before building the final
     * response.
     *
     * @param enginePayload the payload to send to the Engine
     * @return engine result map with status, processed event or error details
     */
    private Map<String, Object> executeEngine(ObjectNode enginePayload) {
        Map<String, Object> engineResult = new LinkedHashMap<>();
        ObjectMapper mapper = new ObjectMapper();

        RestResponse engineResponse;
        try {
            engineResponse = this.engine.logtest(enginePayload);
        } catch (Exception e) {
            log.error("Engine logtest call failed: {}", e.getMessage(), e);
            return this.buildEngineErrorResult("ENGINE_ERROR", e.getMessage(), engineResult);
        }

        // Checked before parsing: the Engine's error text reaches us as plain text, not JSON.
        if (engineResponse.getStatus() >= 400) {
            String errorMsg = this.extractEngineErrorMessage(mapper, engineResponse.getMessage());
            log.warn(
                    "Engine rejected logtest payload (status {}): {}", engineResponse.getStatus(), errorMsg);
            return this.buildEngineErrorResult("ENGINE_ERROR", errorMsg, engineResult);
        }

        try {
            JsonNode engineJson = mapper.readTree(engineResponse.getMessage());

            Map<String, Object> processedEvent = mapper.readValue(engineResponse.getMessage(), Map.class);
            engineResult.putAll(processedEvent);

            engineResult.put(
                    "_normalized_event",
                    this.extractNormalizedEvent(engineJson, engineResponse.getMessage()));

        } catch (Exception e) {
            log.error("Failed to parse engine logtest response: {}", engineResponse.getMessage(), e);
            return this.buildEngineErrorResult("PARSE_ERROR", engineResponse.getMessage(), engineResult);
        }

        return engineResult;
    }

    /**
     * Extracts the error text from an Engine error response. The socket client already unwraps the
     * Engine's {@code error} field into plain text (for example {@code The 'test' environment does
     * not exist.}), so a message that is not JSON is returned as is. A JSON object with a {@code
     * message} field yields that field.
     *
     * @param mapper the mapper used to try parsing the message
     * @param message the Engine response message
     * @return the error text
     */
    private String extractEngineErrorMessage(ObjectMapper mapper, String message) {
        try {
            JsonNode errorJson = mapper.readTree(message);
            if (errorJson.has("message")) {
                return errorJson.get("message").asText();
            }
        } catch (Exception e) {
            // Plain text: the message is the error itself.
        }
        return message;
    }

    /**
     * Extracts the normalized event from the Engine response JSON. Looks for the {@code output} field
     * at the top level. Falls back to the raw engine response message if not found.
     *
     * @param engineJson the parsed Engine response
     * @param rawResponse the raw Engine response
     * @return the normalized event as a JSON string
     */
    private String extractNormalizedEvent(JsonNode engineJson, String rawResponse) {
        JsonNode directOutput = engineJson.at("/output");
        if (!directOutput.isMissingNode()) {
            return directOutput.isTextual() ? directOutput.asText() : directOutput.toString();
        }

        return rawResponse;
    }

    /**
     * Populates the engine result map with error details.
     *
     * @param code the error code (e.g., {@code "ENGINE_ERROR"} or {@code "PARSE_ERROR"})
     * @param message the error message
     * @param engineResult the result map to populate
     * @return the populated engine result map
     */
    private Map<String, Object> buildEngineErrorResult(
            String code, String message, Map<String, Object> engineResult) {
        Map<String, Object> errorDetail = new LinkedHashMap<>();
        errorDetail.put("message", message);
        errorDetail.put("code", code);
        engineResult.put(Constants.KEY_STATUS, "error");
        engineResult.put("error", errorDetail);
        return engineResult;
    }

    /**
     * Builds the final combined JSON response with engine and SAP results.
     *
     * @param engineResult the engine result map
     * @param sapResult the Security Analytics result map
     * @return a {@link RestResponse} with HTTP 200 and the combined JSON, or 500 on serialization
     *     failure
     */
    private RestResponse buildCombinedResponse(
            Map<String, Object> engineResult, Map<String, Object> sapResult) {
        ObjectMapper mapper = new ObjectMapper();
        Map<String, Object> combinedResponse = new LinkedHashMap<>();
        combinedResponse.put("normalization", engineResult);
        combinedResponse.put("detection", sapResult);

        try {
            String json = mapper.writeValueAsString(combinedResponse);
            return new RestResponse(json, RestStatus.OK.getStatus()).parseMessageAsJson();
        } catch (Exception e) {
            return new RestResponse(
                    Constants.E_500_INTERNAL_SERVER_ERROR, RestStatus.INTERNAL_SERVER_ERROR.getStatus());
        }
    }

    /**
     * What Security Analytics needs to percolate an integration's rules the way its detector would:
     * the integration itself, its log type, and the source indices whose field mappings the compiled
     * queries must resolve against.
     *
     * @param integrationId the integration document id.
     * @param logType the integration's log type, taken from its title as the detector does.
     * @param sourceIndices the detector's source indices.
     */
    record DetectorTarget(String integrationId, String logType, List<String> sourceIndices) {}

    /**
     * Reads the detector coordinates off an integration document.
     *
     * <p>Deliberately mirrors how a detector is built from the same document ({@code
     * SecurityAnalyticsServiceImpl.buildDetectorRequest}): the log type is the integration title, the
     * source indices are {@code document.detector.source}, and when CTI names none the category
     * yields {@code wazuh-events-v5-<category>}. Reading them from the same place is what keeps
     * logtest evaluating against the same mappings as the detector.
     *
     * <p>Only the standard space is read that way. Everywhere else the document is user-written, and
     * a detector is never built from it, so the sources it names are its author's choice rather than
     * CTI's and the category decides them instead.
     *
     * @param integrationId the integration document id.
     * @param integrationSource the integration document source map.
     * @param space the space the integration was found in.
     * @return the detector coordinates for this integration.
     */
    @SuppressWarnings("unchecked")
    private DetectorTarget extractDetectorTarget(
            String integrationId, Map<String, Object> integrationSource, Space space) {
        String logType = integrationId;
        List<String> sourceIndices = new ArrayList<>();
        String category = null;

        Object documentObj = integrationSource.get(Constants.KEY_DOCUMENT);
        if (documentObj instanceof Map) {
            Map<String, Object> document = (Map<String, Object>) documentObj;

            Object metadataObj = document.get(Constants.KEY_METADATA);
            if (metadataObj instanceof Map) {
                Object title = ((Map<String, Object>) metadataObj).get(Constants.KEY_TITLE);
                if (title != null && !title.toString().isEmpty()) {
                    logType = title.toString();
                }
            }

            Object categoryObj = document.get(Constants.KEY_CATEGORY);
            if (categoryObj != null) {
                category = categoryObj.toString();
            }

            if (Space.STANDARD.equals(space)) {
                Object detectorObj = document.get(Constants.KEY_DETECTOR);
                if (detectorObj instanceof Map) {
                    Object sourcesObj = ((Map<String, Object>) detectorObj).get(Constants.KEY_SOURCE);
                    if (sourcesObj instanceof List) {
                        for (Object source : (List<?>) sourcesObj) {
                            sourceIndices.add(source.toString());
                        }
                    }
                }
            }
        }

        if (sourceIndices.isEmpty() && category != null && !category.isEmpty()) {
            sourceIndices.add(Constants.INDEX_EVENTS_PREFIX + category.toLowerCase(Locale.ROOT));
        }

        return new DetectorTarget(integrationId, logType, sourceIndices);
    }

    private List<String> extractRuleIds(Map<String, Object> integrationSource) {
        List<String> ruleIds = new ArrayList<>();
        Object documentObj = integrationSource.get(Constants.KEY_DOCUMENT);
        if (documentObj instanceof Map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> document = (Map<String, Object>) documentObj;
            Object rulesObj = document.get(Constants.KEY_RULES);
            if (rulesObj instanceof List) {
                for (Object ruleId : (List<?>) rulesObj) {
                    ruleIds.add(ruleId.toString());
                }
            }
        }

        return ruleIds;
    }

    private void fetchRuleBodiesAsync(
            String integrationId,
            List<String> ruleIds,
            Space space,
            Space filterSpace,
            ActionListener<List<String>> listener) {
        this.client
                .prepareSearch(Constants.INDEX_RULES)
                .setSource(
                        new SearchSourceBuilder()
                                .query(
                                        QueryBuilders.boolQuery()
                                                .must(QueryBuilders.termsQuery(Constants.Q_DOCUMENT_ID, ruleIds))
                                                .must(QueryBuilders.termQuery(Constants.Q_SPACE_NAME, space.toString()))
                                                .must(QueryBuilders.termQuery(Constants.Q_DOCUMENT_ENABLED, true)))
                                .size(ruleIds.size()))
                .execute(
                        ActionListener.wrap(
                                rulesSearchResponse -> {
                                    ObjectMapper mapper = new ObjectMapper();
                                    List<String> ruleBodies = new ArrayList<>();
                                    for (SearchHit hit : rulesSearchResponse.getHits().getHits()) {
                                        Map<String, Object> ruleSource = hit.getSourceAsMap();
                                        Object ruleDocObj = ruleSource.get(Constants.KEY_DOCUMENT);
                                        if (ruleDocObj != null) {
                                            ruleBodies.add(
                                                    ruleDocObj instanceof Map
                                                            ? mapper.writeValueAsString(ruleDocObj)
                                                            : ruleDocObj.toString());
                                        }
                                    }
                                    this.applySigmaFilters(ruleBodies, ruleIds, filterSpace, listener);
                                },
                                listener::onFailure));
    }

    /**
     * Applies to the rule bodies the Sigma filters of {@code filterSpace} that target them, as the
     * detectors do, so the log test predicts the detectors' findings.
     */
    private void applySigmaFilters(
            List<String> ruleBodies,
            List<String> ruleIds,
            Space filterSpace,
            ActionListener<List<String>> listener) {
        if (filterSpace == null || ruleBodies.isEmpty()) {
            listener.onResponse(ruleBodies);
            return;
        }
        this.sigmaFilterService.filtersByRule(
                filterSpace,
                ruleIds,
                ActionListener.wrap(
                        filtersByRule -> {
                            ObjectMapper mapper = new ObjectMapper();
                            List<String> filtered = new ArrayList<>(ruleBodies.size());
                            for (String body : ruleBodies) {
                                filtered.add(
                                        SigmaFilterComposer.applyOrKeep(mapper.readTree(body), filtersByRule)
                                                .toString());
                            }
                            listener.onResponse(filtered);
                        },
                        listener::onFailure));
    }

    @SuppressWarnings("unchecked")
    private void evaluateAndRespond(
            Map<String, Object> engineResult,
            String normalizedEventJson,
            List<String> ruleBodies,
            DetectorTarget target,
            ActionListener<RestResponse> listener) {
        if (ruleBodies.isEmpty()) {
            listener.onResponse(this.buildCombinedResponse(engineResult, this.createEmptySapResult()));
            return;
        }
        if (target.sourceIndices().isEmpty()) {
            listener.onResponse(this.buildCombinedResponse(engineResult, this.createErrorSapResult()));
            return;
        }

        this.securityAnalytics.evaluateRulesAsync(
                normalizedEventJson,
                ruleBodies,
                target.integrationId(),
                target.logType(),
                target.sourceIndices(),
                ActionListener.wrap(
                        saResultJson -> {
                            ObjectMapper mapper = new ObjectMapper();
                            Map<String, Object> sapResult;
                            try {
                                sapResult = mapper.readValue(saResultJson, Map.class);
                            } catch (Exception e) {
                                sapResult = this.createErrorSapResult();
                            }
                            listener.onResponse(this.buildCombinedResponse(engineResult, sapResult));
                        },
                        e -> {
                            log.error("Failed to evaluate rules: {}", e.getMessage());
                            listener.onResponse(
                                    this.buildCombinedResponse(engineResult, this.createErrorSapResult()));
                        }));
    }

    @SuppressWarnings("unchecked")
    private void evaluateDetectionRules(
            String eventJson,
            List<String> ruleBodies,
            DetectorTarget target,
            ActionListener<RestResponse> listener) {
        if (ruleBodies.isEmpty()) {
            listener.onResponse(this.buildDetectionResponse(this.createEmptySapResult()));
            return;
        }
        if (target.sourceIndices().isEmpty()) {
            listener.onResponse(this.buildDetectionResponse(this.createErrorSapResult()));
            return;
        }

        this.securityAnalytics.evaluateRulesAsync(
                eventJson,
                ruleBodies,
                target.integrationId(),
                target.logType(),
                target.sourceIndices(),
                ActionListener.wrap(
                        saResultJson -> {
                            ObjectMapper mapper = new ObjectMapper();
                            Map<String, Object> sapResult;
                            try {
                                sapResult = mapper.readValue(saResultJson, Map.class);
                            } catch (Exception e) {
                                sapResult = this.createErrorSapResult();
                            }
                            listener.onResponse(this.buildDetectionResponse(sapResult));
                        },
                        e -> {
                            log.error("Failed to evaluate rules: {}", e.getMessage());
                            listener.onResponse(this.buildDetectionResponse(this.createErrorSapResult()));
                        }));
    }

    private RestResponse buildDetectionResponse(Map<String, Object> sapResult) {
        ObjectMapper mapper = new ObjectMapper();
        try {
            String json = mapper.writeValueAsString(sapResult);
            return new RestResponse(json, RestStatus.OK.getStatus()).parseMessageAsJson();
        } catch (Exception e) {
            return new RestResponse(
                    Constants.E_500_INTERNAL_SERVER_ERROR, RestStatus.INTERNAL_SERVER_ERROR.getStatus());
        }
    }

    /**
     * Executes engine normalization only, skipping integration lookup and rule evaluation. Used when
     * no integration ID is provided in the request.
     *
     * @param enginePayload the payload to send to the Engine
     * @return a {@link RestResponse} with engine results and a skipped detection section
     */
    private RestResponse executeEngineOnly(ObjectNode enginePayload) {
        Map<String, Object> engineResult = this.executeEngine(enginePayload);
        engineResult.remove("_normalized_event");

        Map<String, Object> sapResult = new LinkedHashMap<>();
        sapResult.put(Constants.KEY_STATUS, "skipped");
        sapResult.put("reason", "'integration' field not provided");

        return this.buildCombinedResponse(engineResult, sapResult);
    }

    /** Creates a success SAP result with zero matches. */
    private Map<String, Object> createEmptySapResult() {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put(Constants.KEY_STATUS, "success");
        response.put("rules_evaluated", 0);
        response.put("rules_matched", 0);
        response.put("matches", List.of());
        return response;
    }

    /**
     * Creates the SAP result of a log test that could not read the rules to evaluate or the Sigma
     * filters that target them, for example because the user cannot read their index. Answering no
     * match instead would look like the rules let the event through.
     */
    private Map<String, Object> createUnreadableRulesResult(Exception e) {
        Map<String, Object> response = this.createErrorSapResult();
        response.put(
                Constants.KEY_REASON,
                String.format(Locale.ROOT, Constants.E_LOGTEST_RULES_UNREADABLE, e.getMessage()));
        return response;
    }

    /** Creates an error SAP result. */
    private Map<String, Object> createErrorSapResult() {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put(Constants.KEY_STATUS, "error");
        response.put("rules_evaluated", 0);
        response.put("rules_matched", 0);
        response.put("matches", List.of());
        return response;
    }
}
