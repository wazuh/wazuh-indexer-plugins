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

import org.apache.logging.log4j.Level;
import org.apache.lucene.search.TotalHits;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.search.SearchRequestBuilder;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.client.Client;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.utils.CapturingAppender;
import com.wazuh.contentmanager.utils.Constants;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/**
 * Unit tests for {@link LogtestService}. Tests the orchestration of engine processing, integration
 * lookup, rule fetching, and SAP evaluation.
 */
public class LogtestServiceTests extends OpenSearchTestCase {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private LogtestService service;
    private AutoCloseable closeable;

    @Mock private EngineService engine;
    @Mock private SecurityAnalyticsService securityAnalytics;
    @Mock private Client client;
    @Mock private SearchRequestBuilder searchRequestBuilder;

    private static final String INTEGRATION_ID = "a0b448c8-3d3c-47d4-b7b9-cbc3c175f509";
    private static final String RULE_ID = "85bba177-a2e9-4468-9d59-26f4798906c9";

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.closeable = MockitoAnnotations.openMocks(this);
        this.service = new LogtestService(this.engine, this.securityAnalytics, this.client);
        // The evaluated rules get the Sigma filters of a space; none unless a test says otherwise.
        this.service.setSigmaFilterService(sigmaFilters(Collections.emptyMap()));
    }

    /** A Sigma filter source that answers at once with the given filters, by target rule id. */
    @SuppressWarnings("unchecked")
    private static SigmaFilterService sigmaFilters(Map<String, List<JsonNode>> byRule) {
        SigmaFilterService filters = mock(SigmaFilterService.class);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Map<String, List<JsonNode>>>>getArgument(2)
                                    .onResponse(byRule);
                            return null;
                        })
                .when(filters)
                .filtersByRule(any(Space.class), any(), any(ActionListener.class));
        return filters;
    }

    /**
     * The detection log test evaluates the rules with the Sigma filters of the requested space
     * applied, as the detectors run them.
     */
    @SuppressWarnings("unchecked")
    public void testDetection_appliesTheSigmaFiltersOfTheRequestedSpace() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "test", "metadata": {"title": "Test Integration"}}}
            """, RULE_ID));
        SearchHit ruleHit = createHit(2, "rule-1",
            String.format(Locale.ROOT, """
            {"document": {"id": "%s", "detection": {"selection": {"event.kind": "event"}, "condition": "selection"}, "logsource": {"product": "test"}}}
            """, RULE_ID));
        JsonNode filter = MAPPER.readTree(String.format(Locale.ROOT, """
            {"id": "a1776000-0000-4000-8000-000000000001", "logsource": {"product": "test"},
             "filter": {"rules": ["%s"], "selection": {"user.name": "scanner"}, "condition": "not selection"}}
            """, RULE_ID));
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));
        SigmaFilterService filters = sigmaFilters(Map.of(RULE_ID, List.of(filter)));
        this.service.setSigmaFilterService(filters);
        ArgumentCaptor<List<String>> bodies = ArgumentCaptor.forClass(List.class);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<String>>getArgument(5).onResponse("{\"matches\":[]}");
                            return null;
                        })
                .when(this.securityAnalytics)
                .evaluateRulesAsync(
                        anyString(),
                        bodies.capture(),
                        anyString(),
                        anyString(),
                        anyList(),
                        any(ActionListener.class));

        ActionListener<RestResponse> listener = mock(ActionListener.class);
        this.service.executeDetectionAsync(
                INTEGRATION_ID, Space.STANDARD, Space.TEST, MAPPER.readTree("{}"), listener);

        verify(filters).filtersByRule(eq(Space.TEST), eq(List.of(RULE_ID)), any(ActionListener.class));
        Assert.assertEquals(
                "(selection) and (not _filt_a177600000_selection)",
                MAPPER.readTree(bodies.getValue().get(0)).at("/detection/condition").asText());
    }

    /** With no filter space ("sigma_filters": "none"), no Sigma filter is read or applied. */
    @SuppressWarnings("unchecked")
    public void testDetection_withoutAFilterSpaceAppliesNoSigmaFilter() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "test", "metadata": {"title": "Test Integration"}}}
            """, RULE_ID));
        SearchHit ruleHit = createHit(2, "rule-1",
            String.format(Locale.ROOT, """
            {"document": {"id": "%s", "detection": {"selection": {"event.kind": "event"}, "condition": "selection"}, "logsource": {"product": "test"}}}
            """, RULE_ID));
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));
        SigmaFilterService filters = sigmaFilters(Collections.emptyMap());
        this.service.setSigmaFilterService(filters);
        ArgumentCaptor<List<String>> bodies = ArgumentCaptor.forClass(List.class);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<String>>getArgument(5).onResponse("{\"matches\":[]}");
                            return null;
                        })
                .when(this.securityAnalytics)
                .evaluateRulesAsync(
                        anyString(),
                        bodies.capture(),
                        anyString(),
                        anyString(),
                        anyList(),
                        any(ActionListener.class));

        this.service.executeDetectionAsync(
                INTEGRATION_ID, Space.STANDARD, null, MAPPER.readTree("{}"), mock(ActionListener.class));

        verify(filters, never()).filtersByRule(any(Space.class), any(), any(ActionListener.class));
        Assert.assertEquals(
                "selection", MAPPER.readTree(bodies.getValue().get(0)).at("/detection/condition").asText());
    }

    @After
    @Override
    public void tearDown() throws Exception {
        if (this.closeable != null) {
            this.closeable.close();
        }
        super.tearDown();
    }

    /** Helper methods */
    private ObjectNode createEnginePayload() throws Exception {
        // spotless:off
        return (ObjectNode) MAPPER.readTree(
            """
            {
              "space": "test",
              "queue": 1,
              "location": "/var/log/cassandra/system.log",
              "event": "INFO  [main] 2026-03-31 10:00:00 StorageService.java:123 - Node is ready to serve",
              "trace_level": "NONE"
            }
            """
        );
        // spotless:on
    }

    private SearchHit createHit(int docId, String id, String sourceJson) {
        SearchHit hit = new SearchHit(docId, id, Collections.emptyMap(), Collections.emptyMap());
        hit.sourceRef(new BytesArray(sourceJson.getBytes(StandardCharsets.UTF_8)));
        return hit;
    }

    private SearchResponse createSearchResponse(SearchHit... hits) {
        SearchHits searchHits =
                new SearchHits(hits, new TotalHits(hits.length, TotalHits.Relation.EQUAL_TO), 1.0f);
        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits()).thenReturn(searchHits);
        return response;
    }

    private SearchResponse createEmptySearchResponse() {
        SearchHits searchHits =
                new SearchHits(new SearchHit[0], new TotalHits(0, TotalHits.Relation.EQUAL_TO), 0.0f);
        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits()).thenReturn(searchHits);
        return response;
    }

    @SuppressWarnings("unchecked")
    private void mockClientSearchAsync(SearchResponse... responses) {
        when(this.client.prepareSearch(anyString())).thenReturn(this.searchRequestBuilder);
        when(this.searchRequestBuilder.setSource(any(SearchSourceBuilder.class)))
                .thenReturn(this.searchRequestBuilder);
        AtomicInteger callCount = new AtomicInteger(0);
        doAnswer(
                        invocation -> {
                            ActionListener<SearchResponse> l = invocation.getArgument(0);
                            l.onResponse(responses[callCount.getAndIncrement()]);
                            return null;
                        })
                .when(this.searchRequestBuilder)
                .execute(any(ActionListener.class));
    }

    @SuppressWarnings("unchecked")
    private void mockClientSearchAsyncFailure(Exception exception) {
        when(this.client.prepareSearch(anyString())).thenReturn(this.searchRequestBuilder);
        when(this.searchRequestBuilder.setSource(any(SearchSourceBuilder.class)))
                .thenReturn(this.searchRequestBuilder);
        doAnswer(
                        invocation -> {
                            ActionListener<SearchResponse> l = invocation.getArgument(0);
                            l.onFailure(exception);
                            return null;
                        })
                .when(this.searchRequestBuilder)
                .execute(any(ActionListener.class));
    }

    private RestResponse createEngineSuccess(String outputJson) {
        RestResponse response = new RestResponse();
        response.setStatus(RestStatus.OK.getStatus());
        response.setMessage(outputJson);
        return response;
    }

    private RestResponse createEngineError(String message) {
        RestResponse response = new RestResponse();
        response.setStatus(RestStatus.BAD_REQUEST.getStatus());
        response.setMessage(String.format(Locale.ROOT, "{\"message\": \"%s\"}", message));
        return response;
    }

    @SuppressWarnings("unchecked")
    private RestResponse executeAndCapture(String integrationId, Space space, ObjectNode payload) {
        ActionListener<RestResponse> listener = mock(ActionListener.class);
        this.service.executeLogtest(integrationId, space, payload, listener);
        ArgumentCaptor<RestResponse> captor = ArgumentCaptor.forClass(RestResponse.class);
        verify(listener).onResponse(captor.capture());
        return captor.getValue();
    }

    /** Integration not found returns 400. */
    public void testIntegrationNotFound() throws Exception {
        mockClientSearchAsync(createEmptySearchResponse());

        RestResponse response = executeAndCapture(INTEGRATION_ID, Space.TEST, createEnginePayload());
        Assert.assertEquals(RestStatus.BAD_REQUEST.getStatus(), response.getStatus());
        Assert.assertTrue(response.getMessage().contains(INTEGRATION_ID));
        verify(this.engine, never()).logtest(any());
    }

    /** Integration search failure returns 500. */
    public void testIntegrationSearchFailure() throws Exception {
        mockClientSearchAsyncFailure(new RuntimeException("search failed"));

        RestResponse response = executeAndCapture(INTEGRATION_ID, Space.TEST, createEnginePayload());
        Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR.getStatus(), response.getStatus());
        verify(this.engine, never()).logtest(any());
    }

    /** When engine returns HTTP error, SAP is skipped. */
    public void testEngineHttpErrorSkipsSA() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "test", "metadata": {"title": "Test Integration"}}}
            """, RULE_ID));
        SearchHit ruleHit = createHit(2, "rule-1",
            """
            {"document": {"detection": {"selection": {"event.kind": "event"}, "condition": "selection"}, "logsource": {"product": "test"}, "level": "low", "status": "experimental"}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));

        when(this.engine.logtest(any(JsonNode.class)))
                .thenReturn(createEngineError("Engine processing failed"));

        RestResponse response = executeAndCapture(INTEGRATION_ID, Space.TEST, createEnginePayload());
        Assert.assertEquals(RestStatus.OK.getStatus(), response.getStatus());
        Assert.assertTrue(response.getMessage().contains("\"skipped\""));
        Assert.assertTrue(response.getMessage().contains("Engine processing failed"));
        verify(this.securityAnalytics, never())
                .evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any());
    }

    /** When engine throws exception, SAP is skipped. */
    public void testEngineExceptionSkipsSA() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            """
            {"document": {"rules": [], "category": "test", "metadata": {"title": "Test Integration"}}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit));

        when(this.engine.logtest(any(JsonNode.class)))
                .thenThrow(new RuntimeException("socket timeout"));

        RestResponse response = executeAndCapture(INTEGRATION_ID, Space.TEST, createEnginePayload());
        Assert.assertEquals(RestStatus.OK.getStatus(), response.getStatus());
        Assert.assertTrue(response.getMessage().contains("\"skipped\""));
        Assert.assertTrue(response.getMessage().contains("socket timeout"));
        verify(this.securityAnalytics, never())
                .evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any());
    }

    /**
     * The Engine answers 400 when the space has no testing environment, and the socket client hands
     * its error over as plain text. Without an integration, the response carries ENGINE_ERROR and the
     * Engine's text, and the log has one WARN line with no stack trace.
     */
    public void testEnvironmentNotFoundReturnsEngineError() throws Exception {
        String engineError = "The 'test' environment does not exist.";
        when(this.engine.logtest(any(JsonNode.class)))
                .thenReturn(new RestResponse(engineError, RestStatus.BAD_REQUEST.getStatus()));

        try (CapturingAppender appender = CapturingAppender.attach(LogtestService.class)) {
            RestResponse response = executeAndCapture(null, Space.TEST, createEnginePayload());

            Assert.assertEquals(RestStatus.OK.getStatus(), response.getStatus());
            JsonNode body = MAPPER.readTree(response.getMessage());
            Assert.assertEquals("error", body.at("/normalization/status").asText());
            Assert.assertEquals("ENGINE_ERROR", body.at("/normalization/error/code").asText());
            Assert.assertEquals(engineError, body.at("/normalization/error/message").asText());
            Assert.assertEquals("skipped", body.at("/detection/status").asText());

            Assert.assertEquals(0, appender.count(Level.ERROR));
            Assert.assertEquals(1, appender.count(Level.WARN));
            Assert.assertTrue(appender.messages(Level.WARN).get(0).contains(engineError));
            Assert.assertEquals(0, appender.countWithThrowable());
        }
    }

    /**
     * Same Engine answer with an integration: ENGINE_ERROR, SAP skipped, and no ERROR or stack trace
     * in the log.
     */
    public void testEnvironmentNotFoundWithIntegrationSkipsSA() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            """
            {"document": {"rules": [], "category": "test", "metadata": {"title": "Test Integration"}}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit));
        String engineError = "The 'test' environment does not exist.";
        when(this.engine.logtest(any(JsonNode.class)))
                .thenReturn(new RestResponse(engineError, RestStatus.BAD_REQUEST.getStatus()));

        try (CapturingAppender appender = CapturingAppender.attach(LogtestService.class)) {
            RestResponse response = executeAndCapture(INTEGRATION_ID, Space.TEST, createEnginePayload());

            Assert.assertEquals(RestStatus.OK.getStatus(), response.getStatus());
            JsonNode body = MAPPER.readTree(response.getMessage());
            Assert.assertEquals("ENGINE_ERROR", body.at("/normalization/error/code").asText());
            Assert.assertEquals(engineError, body.at("/normalization/error/message").asText());
            Assert.assertEquals("skipped", body.at("/detection/status").asText());
            verify(this.securityAnalytics, never())
                    .evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any());

            Assert.assertEquals(0, appender.count(Level.ERROR));
            Assert.assertEquals(1, appender.count(Level.WARN));
            Assert.assertEquals(0, appender.countWithThrowable());
        }
    }

    /** An Engine error body that is a JSON object yields its message field, not the raw JSON. */
    public void testEngineJsonErrorBodyReturnsItsMessage() throws Exception {
        when(this.engine.logtest(any(JsonNode.class)))
                .thenReturn(createEngineError("Engine processing failed"));

        RestResponse response = executeAndCapture(null, Space.TEST, createEnginePayload());

        JsonNode body = MAPPER.readTree(response.getMessage());
        Assert.assertEquals("ENGINE_ERROR", body.at("/normalization/error/code").asText());
        Assert.assertEquals(
                "Engine processing failed", body.at("/normalization/error/message").asText());
    }

    /** A 2xx Engine answer that is not JSON is still reported as PARSE_ERROR. */
    public void testNonJsonEngineSuccessReturnsParseError() throws Exception {
        when(this.engine.logtest(any(JsonNode.class))).thenReturn(createEngineSuccess("not json"));

        RestResponse response = executeAndCapture(null, Space.TEST, createEnginePayload());

        Assert.assertEquals(RestStatus.OK.getStatus(), response.getStatus());
        JsonNode body = MAPPER.readTree(response.getMessage());
        Assert.assertEquals("PARSE_ERROR", body.at("/normalization/error/code").asText());
        Assert.assertEquals("not json", body.at("/normalization/error/message").asText());
    }

    /** Integration with no rules returns success with zero matches. */
    public void testNoRulesReturnsEmptyMatches() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            """
            {"document": {}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit));

        // spotless:off
        when(this.engine.logtest(any(JsonNode.class)))
            .thenReturn(createEngineSuccess(
                """
                {"output": {"event": {"kind": "event"}}, "asset_traces": []}
                """
            ));
        // spotless:on

        RestResponse response = executeAndCapture(INTEGRATION_ID, Space.TEST, createEnginePayload());
        Assert.assertEquals(RestStatus.OK.getStatus(), response.getStatus());
        Assert.assertTrue(response.getMessage().contains("\"rules_evaluated\":0"));
        Assert.assertTrue(response.getMessage().contains("\"rules_matched\":0"));
        Assert.assertTrue(response.getMessage().contains("\"success\""));
        verify(this.securityAnalytics, never())
                .evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any());
    }

    /** Full flow: engine success + SAP evaluation. */
    @SuppressWarnings("unchecked")
    public void testFullFlowWithRules() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "test", "metadata": {"title": "Test Integration"}}}
            """, RULE_ID));
        SearchHit ruleHit = createHit(2, "rule-1",
            """
            {"document": {"detection": {"selection": {"event.kind": "event"}, "condition": "selection"}, "logsource": {"product": "test"}, "level": "low", "status": "experimental"}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));

        // spotless:off
        when(this.engine.logtest(any(JsonNode.class)))
            .thenReturn(createEngineSuccess(
                """
                {"output": {"event": {"kind": "event", "category": ["database"]}}, "asset_traces": []}
                """
            ));
        doAnswer(invocation -> {
            ActionListener<String> l = invocation.getArgument(5);
            l.onResponse(
                """
                {"status":"success","rules_evaluated":1,"rules_matched":1,"matches":[{"rule_name":"Test Rule"}],"evaluation_time_ms":10}
                """
            );
            return null;
        }).when(this.securityAnalytics).evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any(ActionListener.class));
        // spotless:on

        RestResponse response = executeAndCapture(INTEGRATION_ID, Space.TEST, createEnginePayload());
        Assert.assertEquals(RestStatus.OK.getStatus(), response.getStatus());
        Assert.assertTrue(response.getMessage().contains("normalization"));
        Assert.assertTrue(response.getMessage().contains("detection"));
        Assert.assertTrue(response.getMessage().contains("\"rules_matched\":1"));
        verify(this.securityAnalytics, times(1))
                .evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any());
    }

    /** Normalized event from engine output is passed to SAP. */
    @SuppressWarnings("unchecked")
    public void testNormalizedEventPassedToSA() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "test", "metadata": {"title": "Test Integration"}}}
            """, RULE_ID));
        SearchHit ruleHit = createHit(2, "rule-1",
            """
            {"document": {"detection": {"selection": {"event.kind": "event"}, "condition": "selection"}, "logsource": {"product": "test"}, "level": "low", "status": "experimental"}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));

        // spotless:off
        when(this.engine.logtest(any(JsonNode.class)))
            .thenReturn(createEngineSuccess(
                """
                {"output": {"event": {"kind": "event"}, "custom_field": "value"}, "asset_traces": []}
                """
            ));
        doAnswer(invocation -> {
            ActionListener<String> l = invocation.getArgument(5);
            l.onResponse("{\"status\":\"success\",\"rules_evaluated\":0,\"rules_matched\":0,\"matches\":[]}");
            return null;
        }).when(this.securityAnalytics).evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any(ActionListener.class));
        // spotless:on

        ActionListener<RestResponse> listener = mock(ActionListener.class);
        this.service.executeLogtest(INTEGRATION_ID, Space.TEST, createEnginePayload(), listener);

        var eventCaptor = ArgumentCaptor.forClass(String.class);
        verify(this.securityAnalytics)
                .evaluateRulesAsync(
                        eventCaptor.capture(), anyList(), anyString(), anyString(), anyList(), any());
        String normalizedEvent = eventCaptor.getValue();
        Assert.assertTrue(normalizedEvent.contains("custom_field"));
        Assert.assertTrue(normalizedEvent.contains("event"));
    }

    /**
     * The rule-fetch query must filter to {@code document.enabled: true} -- a disabled rule must
     * never be evaluated in Log Test, matching the same gate {@code fetchEnabledRuleIds} applies when
     * building a Security Analytics detector.
     */
    @SuppressWarnings("unchecked")
    public void testFetchRuleBodiesFiltersDisabledRules() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "test", "metadata": {"title": "Test Integration"}}}
            """, RULE_ID));
        SearchHit ruleHit = createHit(2, "rule-1",
            """
            {"document": {"detection": {"selection": {"event.kind": "event"}, "condition": "selection"}, "logsource": {"product": "test"}, "level": "low", "status": "experimental"}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));

        // spotless:off
        when(this.engine.logtest(any(JsonNode.class)))
            .thenReturn(createEngineSuccess(
                """
                {"output": {"event": {"kind": "event"}}, "asset_traces": []}
                """
            ));
        doAnswer(invocation -> {
            ActionListener<String> l = invocation.getArgument(5);
            l.onResponse(
                """
                {"status":"success","rules_evaluated":1,"rules_matched":0,"matches":[]}
                """
            );
            return null;
        }).when(this.securityAnalytics).evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any(ActionListener.class));
        // spotless:on

        executeAndCapture(INTEGRATION_ID, Space.TEST, createEnginePayload());

        ArgumentCaptor<SearchSourceBuilder> sourceCaptor =
                ArgumentCaptor.forClass(SearchSourceBuilder.class);
        verify(this.searchRequestBuilder, times(2)).setSource(sourceCaptor.capture());
        // First setSource call is the integration lookup; second is the rule-body fetch.
        String rulesQuery = sourceCaptor.getAllValues().get(1).toString();
        Assert.assertTrue(
                "Rule fetch query must filter by document.enabled=true, got: " + rulesQuery,
                rulesQuery.contains("document.enabled"));
    }

    /** Integration with rules but rule index unavailable still returns empty SAP matches. */
    public void testRuleFetchFailureReturnsEmptyMatches() throws Exception {
        // Integration has rules, but we mock an empty rule fetch result (simulating failure)
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "test", "metadata": {"title": "Test Integration"}}}
            """, RULE_ID));
        // spotless:on
        // Return integration, then empty rules (simulates no rules found)
        mockClientSearchAsync(createSearchResponse(integrationHit), createEmptySearchResponse());

        // spotless:off
        when(this.engine.logtest(any(JsonNode.class)))
            .thenReturn(createEngineSuccess(
                """
                {"output": {"event": {"kind": "event"}}, "asset_traces": []}
                """
            ));
        // spotless:on

        RestResponse response = executeAndCapture(INTEGRATION_ID, Space.TEST, createEnginePayload());
        Assert.assertEquals(RestStatus.OK.getStatus(), response.getStatus());
        Assert.assertTrue(response.getMessage().contains("\"rules_evaluated\":0"));
        verify(this.securityAnalytics, never())
                .evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any());
    }

    /** SAP evaluation error returns error SAP result but still 200. */
    @SuppressWarnings("unchecked")
    public void testSAEvaluationErrorReturns200() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "test", "metadata": {"title": "Test Integration"}}}
            """, RULE_ID));
        SearchHit ruleHit = createHit(2, "rule-1",
            """
            {"document": {"detection": {"selection": {"event.kind": "event"}, "condition": "selection"}, "logsource": {"product": "test"}, "level": "low", "status": "experimental"}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));

        // spotless:off
        when(this.engine.logtest(any(JsonNode.class)))
            .thenReturn(createEngineSuccess(
                """
                {"output": {"event": {"kind": "event"}}, "asset_traces": []}
                """
            ));
        // spotless:on
        // SAP returns unparseable response
        doAnswer(
                        invocation -> {
                            ActionListener<String> l = invocation.getArgument(5);
                            l.onResponse("not valid json");
                            return null;
                        })
                .when(this.securityAnalytics)
                .evaluateRulesAsync(
                        anyString(), anyList(), anyString(), anyString(), anyList(), any(ActionListener.class));

        RestResponse response = executeAndCapture(INTEGRATION_ID, Space.TEST, createEnginePayload());
        Assert.assertEquals(RestStatus.OK.getStatus(), response.getStatus());
        Assert.assertTrue(response.getMessage().contains("\"error\""));
    }

    // --- Detection-only tests (executeDetectionAsync) ---

    @SuppressWarnings("unchecked")
    private RestResponse executeDetectionAndCapture(
            String integrationId, Space space, JsonNode inputEvent) {
        ActionListener<RestResponse> listener = mock(ActionListener.class);
        this.service.executeDetectionAsync(integrationId, space, inputEvent, listener);
        ArgumentCaptor<RestResponse> captor = ArgumentCaptor.forClass(RestResponse.class);
        verify(listener).onResponse(captor.capture());
        return captor.getValue();
    }

    /** Detection: integration not found returns 400. */
    public void testDetection_IntegrationNotFound() throws Exception {
        mockClientSearchAsync(createEmptySearchResponse());
        JsonNode inputEvent = MAPPER.readTree("{\"key\":\"value\"}");

        RestResponse response = executeDetectionAndCapture(INTEGRATION_ID, Space.TEST, inputEvent);
        Assert.assertEquals(RestStatus.BAD_REQUEST.getStatus(), response.getStatus());
        Assert.assertTrue(response.getMessage().contains(INTEGRATION_ID));
    }

    /** Detection: integration search failure returns 500. */
    public void testDetection_IntegrationSearchFailure() throws Exception {
        mockClientSearchAsyncFailure(new RuntimeException("search failed"));
        JsonNode inputEvent = MAPPER.readTree("{\"key\":\"value\"}");

        RestResponse response = executeDetectionAndCapture(INTEGRATION_ID, Space.TEST, inputEvent);
        Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR.getStatus(), response.getStatus());
    }

    /** Detection: integration with no rules returns empty matches. */
    public void testDetection_NoRulesReturnsEmptyMatches() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            """
            {"document": {}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit));
        JsonNode inputEvent = MAPPER.readTree("{\"key\":\"value\"}");

        RestResponse response = executeDetectionAndCapture(INTEGRATION_ID, Space.TEST, inputEvent);
        Assert.assertEquals(RestStatus.OK.getStatus(), response.getStatus());
        Assert.assertTrue(response.getMessage().contains("\"rules_evaluated\":0"));
        Assert.assertTrue(response.getMessage().contains("\"rules_matched\":0"));
        verify(this.securityAnalytics, never())
                .evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any());
    }

    /** Detection: full flow with SAP evaluation. */
    @SuppressWarnings("unchecked")
    public void testDetection_FullFlowWithRules() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "test", "metadata": {"title": "Test Integration"}}}
            """, RULE_ID));
        SearchHit ruleHit = createHit(2, "rule-1",
            """
            {"document": {"detection": {"selection": {"event.kind": "event"}, "condition": "selection"}, "logsource": {"product": "test"}, "level": "low", "status": "experimental"}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));

        // spotless:off
        doAnswer(invocation -> {
            ActionListener<String> l = invocation.getArgument(5);
            l.onResponse(
                """
                {"status":"success","rules_evaluated":1,"rules_matched":1,"matches":[{"rule_name":"Test Rule"}],"evaluation_time_ms":10}
                """
            );
            return null;
        }).when(this.securityAnalytics).evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any(ActionListener.class));
        // spotless:on

        JsonNode inputEvent = MAPPER.readTree("{\"event\":{\"kind\":\"event\"}}");
        RestResponse response = executeDetectionAndCapture(INTEGRATION_ID, Space.TEST, inputEvent);
        Assert.assertEquals(RestStatus.OK.getStatus(), response.getStatus());
        Assert.assertTrue(response.getMessage().contains("\"rules_matched\":1"));
        verify(this.securityAnalytics, times(1))
                .evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any());
    }

    /**
     * Detection: a rule fetch failure answers a detection error with the reason, not an empty match
     * list, which would look like the rules let the event through.
     */
    @SuppressWarnings("unchecked")
    public void testDetection_RuleFetchFailureAnswersADetectionError() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "test", "metadata": {"title": "Test Integration"}}}
            """, RULE_ID));
        // spotless:on
        // Integration succeeds, rule fetch fails
        when(this.client.prepareSearch(anyString())).thenReturn(this.searchRequestBuilder);
        when(this.searchRequestBuilder.setSource(any(SearchSourceBuilder.class)))
                .thenReturn(this.searchRequestBuilder);
        AtomicInteger callCount = new AtomicInteger(0);
        doAnswer(
                        invocation -> {
                            ActionListener<SearchResponse> l = invocation.getArgument(0);
                            if (callCount.getAndIncrement() == 0) {
                                l.onResponse(createSearchResponse(integrationHit));
                            } else {
                                l.onFailure(new RuntimeException("rule fetch failed"));
                            }
                            return null;
                        })
                .when(this.searchRequestBuilder)
                .execute(any(ActionListener.class));

        JsonNode inputEvent = MAPPER.readTree("{\"key\":\"value\"}");
        RestResponse response = executeDetectionAndCapture(INTEGRATION_ID, Space.TEST, inputEvent);
        Assert.assertEquals(RestStatus.OK.getStatus(), response.getStatus());
        JsonNode detection = MAPPER.readTree(response.getMessage());
        Assert.assertEquals(response.getMessage(), "error", detection.at("/status").asText());
        Assert.assertEquals(
                String.format(Locale.ROOT, Constants.E_LOGTEST_RULES_UNREADABLE, "rule fetch failed"),
                detection.at("/reason").asText());
        verify(this.securityAnalytics, never())
                .evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any());
    }

    /** A Sigma filter source that fails, as when the user cannot read the Sigma filters index. */
    @SuppressWarnings("unchecked")
    private static SigmaFilterService unreadableSigmaFilters(Exception failure) {
        SigmaFilterService filters = mock(SigmaFilterService.class);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Map<String, List<JsonNode>>>>getArgument(2)
                                    .onFailure(failure);
                            return null;
                        })
                .when(filters)
                .filtersByRule(any(Space.class), any(), any(ActionListener.class));
        return filters;
    }

    /**
     * A log test that cannot read the Sigma filters answers a detection error naming why, and
     * evaluates nothing: the rules without their filters would match events the detectors skip.
     */
    public void testSigmaFilterReadFailureAnswersADetectionError() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "test", "metadata": {"title": "Test Integration"}}}
            """, RULE_ID));
        SearchHit ruleHit = createHit(2, "rule-1",
            String.format(Locale.ROOT, """
            {"document": {"id": "%s", "detection": {"selection": {"event.kind": "event"}, "condition": "selection"}, "logsource": {"product": "test"}}}
            """, RULE_ID));
        when(this.engine.logtest(any(JsonNode.class)))
            .thenReturn(createEngineSuccess(
                """
                {"output": {"event": {"kind": "event"}}, "asset_traces": []}
                """
            ));
        // spotless:on
        String denied = "no permissions for [indices:data/read/search]";
        this.service.setSigmaFilterService(
                unreadableSigmaFilters(new OpenSearchSecurityException(denied, RestStatus.FORBIDDEN)));

        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));
        RestResponse combined = executeAndCapture(INTEGRATION_ID, Space.TEST, createEnginePayload());
        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));
        RestResponse detectionOnly =
                executeDetectionAndCapture(INTEGRATION_ID, Space.TEST, MAPPER.readTree("{}"));

        String reason = String.format(Locale.ROOT, Constants.E_LOGTEST_RULES_UNREADABLE, denied);
        JsonNode combinedDetection = MAPPER.readTree(combined.getMessage()).at("/detection");
        Assert.assertEquals(combined.getMessage(), "error", combinedDetection.at("/status").asText());
        Assert.assertEquals(reason, combinedDetection.at("/reason").asText());
        JsonNode detection = MAPPER.readTree(detectionOnly.getMessage());
        Assert.assertEquals(detectionOnly.getMessage(), "error", detection.at("/status").asText());
        Assert.assertEquals(reason, detection.at("/reason").asText());
        verify(this.securityAnalytics, never())
                .evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any());
    }

    /**
     * Outside the standard space the integration document is user-written, so the data sources it
     * names are not trusted: the category decides them, as it does for an integration that names
     * none.
     */
    @SuppressWarnings("unchecked")
    public void testDetection_UserWrittenDetectorSourceIsIgnored() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "security", "metadata": {"title": "Test Integration"},
             "detector": {"source": [".opendistro_security"], "interval": 5, "enabled": false}}}
            """, RULE_ID));
        SearchHit ruleHit = createHit(2, "rule-1",
            """
            {"document": {"detection": {"selection": {"event.kind": "event"}, "condition": "selection"}, "logsource": {"product": "test"}, "level": "low", "status": "experimental"}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));

        // spotless:off
        doAnswer(invocation -> {
            ActionListener<String> l = invocation.getArgument(5);
            l.onResponse("""
                {"status":"success","rules_evaluated":1,"rules_matched":0,"matches":[]}
                """);
            return null;
        }).when(this.securityAnalytics).evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any(ActionListener.class));
        // spotless:on

        JsonNode inputEvent = MAPPER.readTree("{\"event\":{\"kind\":\"event\"}}");
        executeDetectionAndCapture(INTEGRATION_ID, Space.TEST, inputEvent);

        ArgumentCaptor<List> sourcesCaptor = ArgumentCaptor.forClass(List.class);
        verify(this.securityAnalytics)
                .evaluateRulesAsync(
                        anyString(),
                        anyList(),
                        anyString(),
                        anyString(),
                        sourcesCaptor.capture(),
                        any(ActionListener.class));
        Assert.assertEquals(List.of("wazuh-events-v5-security"), sourcesCaptor.getValue());
    }

    /**
     * The combined route reads the detector coordinates from the same place the detection-only route
     * does, so a user-written source is ignored there too.
     */
    @SuppressWarnings("unchecked")
    public void testCombinedRoute_UserWrittenDetectorSourceIsIgnored() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "security", "metadata": {"title": "Test Integration"},
             "detector": {"source": [".opendistro_security"], "interval": 5, "enabled": false}}}
            """, RULE_ID));
        SearchHit ruleHit = createHit(2, "rule-1",
            """
            {"document": {"detection": {"selection": {"event.kind": "event"}, "condition": "selection"}, "logsource": {"product": "test"}, "level": "low", "status": "experimental"}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));

        // spotless:off
        when(this.engine.logtest(any(JsonNode.class)))
            .thenReturn(createEngineSuccess(
                """
                {"output": {"event": {"kind": "event"}}, "asset_traces": []}
                """
            ));
        doAnswer(invocation -> {
            ActionListener<String> l = invocation.getArgument(5);
            l.onResponse("""
                {"status":"success","rules_evaluated":1,"rules_matched":0,"matches":[]}
                """);
            return null;
        }).when(this.securityAnalytics).evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any(ActionListener.class));
        // spotless:on

        executeAndCapture(INTEGRATION_ID, Space.TEST, createEnginePayload());

        ArgumentCaptor<List> sourcesCaptor = ArgumentCaptor.forClass(List.class);
        verify(this.securityAnalytics)
                .evaluateRulesAsync(
                        anyString(),
                        anyList(),
                        anyString(),
                        anyString(),
                        sourcesCaptor.capture(),
                        any(ActionListener.class));
        Assert.assertEquals(List.of("wazuh-events-v5-security"), sourcesCaptor.getValue());
    }

    /**
     * In the standard space the document is Wazuh's own content and a detector really is deployed
     * from it, so the sources it names are the ones the rules must resolve against.
     */
    @SuppressWarnings("unchecked")
    public void testDetection_StandardDetectorSourceIsHonoured() throws Exception {
        // spotless:off
        SearchHit integrationHit = createHit(1, "int-1",
            String.format(Locale.ROOT, """
            {"document": {"rules": ["%s"], "category": "security", "metadata": {"title": "Test Integration"},
             "detector": {"source": ["wazuh-events-v5-applications", "wazuh-events-v5-other"], "interval": 5, "enabled": true}}}
            """, RULE_ID));
        SearchHit ruleHit = createHit(2, "rule-1",
            """
            {"document": {"detection": {"selection": {"event.kind": "event"}, "condition": "selection"}, "logsource": {"product": "test"}, "level": "low", "status": "experimental"}}
            """);
        // spotless:on
        mockClientSearchAsync(createSearchResponse(integrationHit), createSearchResponse(ruleHit));

        // spotless:off
        doAnswer(invocation -> {
            ActionListener<String> l = invocation.getArgument(5);
            l.onResponse("""
                {"status":"success","rules_evaluated":1,"rules_matched":0,"matches":[]}
                """);
            return null;
        }).when(this.securityAnalytics).evaluateRulesAsync(anyString(), anyList(), anyString(), anyString(), anyList(), any(ActionListener.class));
        // spotless:on

        JsonNode inputEvent = MAPPER.readTree("{\"event\":{\"kind\":\"event\"}}");
        executeDetectionAndCapture(INTEGRATION_ID, Space.STANDARD, inputEvent);

        ArgumentCaptor<List> sourcesCaptor = ArgumentCaptor.forClass(List.class);
        verify(this.securityAnalytics)
                .evaluateRulesAsync(
                        anyString(),
                        anyList(),
                        anyString(),
                        anyString(),
                        sourcesCaptor.capture(),
                        any(ActionListener.class));
        Assert.assertEquals(
                List.of("wazuh-events-v5-applications", "wazuh-events-v5-other"), sourcesCaptor.getValue());
    }
}
