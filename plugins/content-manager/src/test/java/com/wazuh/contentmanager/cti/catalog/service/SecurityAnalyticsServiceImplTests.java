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

import org.apache.lucene.search.TotalHits;
import org.opensearch.action.search.SearchRequestBuilder;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.action.ActionListener;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.ActionType;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.IdsQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.TermQueryBuilder;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.client.Client;
import org.junit.After;
import org.junit.Before;

import org.opensearch.threadpool.ThreadPool;
import org.junit.Assert;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.securityanalytics.action.WIndexCustomRuleRequest;
import com.wazuh.securityanalytics.action.WIndexDetectorRequest;
import com.wazuh.securityanalytics.action.WIndexRuleRequest;
import com.wazuh.securityanalytics.action.WRefreshDetectorsAction;
import com.wazuh.securityanalytics.action.WRefreshDetectorsRequest;
import com.wazuh.securityanalytics.action.WValidateRuleAction;
import com.wazuh.securityanalytics.action.WValidateRuleRequest;
import com.wazuh.securityanalytics.action.WAddRuleToDetectorsAction;
import com.wazuh.securityanalytics.action.WAddRuleToDetectorsRequest;
import com.wazuh.securityanalytics.action.WDeleteDetectorAction;
import com.wazuh.securityanalytics.action.WDeleteIntegrationAction;
import com.wazuh.securityanalytics.action.WEvaluateRulesResponse;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/**
 * Unit tests for {@link SecurityAnalyticsServiceImpl#buildDetectorRequest(JsonNode, boolean)},
 * verifying that {@code fetchEnabledRuleIds} builds the correct query (IDs + enabled filter) and
 * that only enabled rules are included in detectors.
 */
public class SecurityAnalyticsServiceImplTests extends OpenSearchTestCase {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private SecurityAnalyticsServiceImpl service;
    private AutoCloseable closeable;

    @Mock private Client client;
    @Mock private ThreadPool threadPool;
    @Mock private SearchRequestBuilder searchRequestBuilder;
    private ThreadContext threadContext;

    private static final String RULE_1 = "5312c4d3-0aa6-4690-b2d9-e8175416d889";
    private static final String RULE_2 = "d1638368-27f8-4071-a22c-7b0e4e05cbe8";
    private static final String RULE_3 = "a1b2c3d4-e5f6-7890-abcd-ef1234567890";

    /** Captures the SearchSourceBuilder passed to the mock client. */
    private final ArgumentCaptor<SearchSourceBuilder> sourceCaptor =
            ArgumentCaptor.forClass(SearchSourceBuilder.class);

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.closeable = MockitoAnnotations.openMocks(this);
        PluginSettings.getInstance(Settings.EMPTY);
        this.threadContext = new ThreadContext(Settings.EMPTY);
        when(this.threadPool.getThreadContext()).thenReturn(this.threadContext);
        when(this.client.threadPool()).thenReturn(this.threadPool);
        this.service = new SecurityAnalyticsServiceImpl(this.client);
    }

    @After
    @Override
    public void tearDown() throws Exception {
        if (this.closeable != null) {
            this.closeable.close();
        }
        super.tearDown();
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private JsonNode integrationDoc(String... ruleIds) throws Exception {
        StringBuilder rules = new StringBuilder("[");
        for (int i = 0; i < ruleIds.length; i++) {
            if (i > 0) rules.append(",");
            rules.append("\"").append(ruleIds[i]).append("\"");
        }
        rules.append("]");

        // spotless:off
        return MAPPER.readTree(
            String.format(
                Locale.ROOT,
                """
                {
                  "id": "integration-1",
                  "metadata": {"title": "Test Integration"},
                  "category": "security",
                  "rules": %s
                }
                """,
                rules));
        // spotless:on
    }

    private JsonNode integrationDocWithDetector(String detectorJson, boolean enabled, String... ruleIds) throws Exception {
        StringBuilder rules = new StringBuilder();
        for (int i = 0; i < ruleIds.length; i++) {
            if (i > 0) rules.append(",");
            rules.append("\"").append(ruleIds[i]).append("\"");
        }

        String detectorPart = (detectorJson != null && !detectorJson.isEmpty())
            ? ",\"detector\": " + detectorJson
            : "";

        // spotless:off
        String fullJson = String.format(
            Locale.ROOT,
            """
            {
              "id": "integration-1",
              "metadata": {"title": "Test Integration"},
              "category": "security",
              "enabled": %s,
              "rules": [%s]
              %s
            }
            """,
            enabled, rules.toString(), detectorPart);

        return MAPPER.readTree(fullJson);
        // spotless:on
    }

    private SearchHit createHit(String id) {
        return new SearchHit(id.hashCode(), id, Collections.emptyMap(), Collections.emptyMap());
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

    private void mockSearch(SearchResponse response) {
        when(this.client.prepareSearch(anyString())).thenReturn(this.searchRequestBuilder);
        when(this.searchRequestBuilder.setSource(this.sourceCaptor.capture()))
                .thenReturn(this.searchRequestBuilder);
        when(this.searchRequestBuilder.get()).thenReturn(response);
    }

    /**
     * Extracts and validates the query structure built by {@code fetchEnabledRuleIds}. Asserts that
     * the query is a BoolQuery with an IDs clause and a term filter on {@code document.enabled =
     * true}, and that source fetching is disabled.
     *
     * @param expectedIds the rule IDs that should appear in the IDs query
     */
    private void assertQueryCorrect(String... expectedIds) {
        SearchSourceBuilder captured = this.sourceCaptor.getValue();

        // Source fetching must be disabled (we only need _id)
        assertFalse("fetchSource should be false", captured.fetchSource().fetchSource());

        // Size must match the number of candidate IDs
        assertEquals("size must match candidate count", expectedIds.length, captured.size());

        // Top-level query must be a BoolQuery
        QueryBuilder topQuery = captured.query();
        assertNotNull("Query should not be null", topQuery);
        assertTrue(
                "Top query should be BoolQuery, got " + topQuery.getClass().getSimpleName(),
                topQuery instanceof BoolQueryBuilder);

        BoolQueryBuilder boolQuery = (BoolQueryBuilder) topQuery;
        List<QueryBuilder> musts = boolQuery.must();
        assertEquals("BoolQuery should have exactly 2 must clauses", 2, musts.size());

        // Find the IDs query and the term query among the must clauses
        IdsQueryBuilder idsQuery = null;
        TermQueryBuilder termQuery = null;
        for (QueryBuilder clause : musts) {
            if (clause instanceof IdsQueryBuilder) {
                idsQuery = (IdsQueryBuilder) clause;
            } else if (clause instanceof TermQueryBuilder) {
                termQuery = (TermQueryBuilder) clause;
            }
        }

        // Verify IDs query contains the expected rule IDs
        assertNotNull("Must contain an IDs query", idsQuery);
        Set<String> actualIds = idsQuery.ids();
        assertEquals(
                "IDs query should contain all candidate IDs", expectedIds.length, actualIds.size());
        for (String expectedId : expectedIds) {
            assertTrue("IDs query should contain " + expectedId, actualIds.contains(expectedId));
        }

        // Verify term filter on document.enabled = true
        assertNotNull("Must contain a term query", termQuery);
        assertEquals(
                "Term query field should be document.enabled",
                Constants.Q_DOCUMENT_ENABLED,
                termQuery.fieldName());
        assertEquals("Term query value should be true", true, termQuery.value());
    }

    // ── Tests ────────────────────────────────────────────────────────────────

    /** Integration with no rules: no query executed, returns null. */
    public void testNoRulesReturnsNull() throws Exception {
        JsonNode doc = this.integrationDoc();
        WIndexDetectorRequest request = this.service.buildDetectorRequest(doc, true, null);
        assertNull("Detector should not be created when integration has no rules", request);
        // No search should have been triggered
        verify(this.client, never()).prepareSearch(anyString());
    }

    /** All rules enabled: query built correctly, all IDs returned in detector. */
    public void testAllRulesEnabled() throws Exception {
        JsonNode doc = this.integrationDoc(RULE_1, RULE_2);
        this.mockSearch(this.createSearchResponse(this.createHit(RULE_1), this.createHit(RULE_2)));

        WIndexDetectorRequest request = this.service.buildDetectorRequest(doc, true, null);

        // Verify the query was built correctly
        verify(this.client).prepareSearch(Constants.INDEX_RULES);
        this.assertQueryCorrect(RULE_1, RULE_2);

        // Verify all enabled rules are in the detector
        assertNotNull("Detector should be created when all rules are enabled", request);
        List<String> rules = request.getRules();
        assertEquals(2, rules.size());
        assertTrue(rules.contains(RULE_1));
        assertTrue(rules.contains(RULE_2));
    }

    /** Some rules disabled: query includes all candidates, only enabled ones in detector. */
    public void testSomeRulesDisabled() throws Exception {
        JsonNode doc = this.integrationDoc(RULE_1, RULE_2, RULE_3);
        // Query returns only RULE_1 and RULE_3 (RULE_2 has enabled=false in the index)
        this.mockSearch(this.createSearchResponse(this.createHit(RULE_1), this.createHit(RULE_3)));

        WIndexDetectorRequest request = this.service.buildDetectorRequest(doc, true, null);

        // Verify the query was built with ALL three candidate IDs
        verify(this.client).prepareSearch(Constants.INDEX_RULES);
        this.assertQueryCorrect(RULE_1, RULE_2, RULE_3);

        // Verify only the enabled rules are in the detector
        assertNotNull("Detector should be created when some rules are enabled", request);
        List<String> rules = request.getRules();
        assertEquals(2, rules.size());
        assertTrue(rules.contains(RULE_1));
        assertTrue(rules.contains(RULE_3));
        assertFalse("Disabled rule should not be in detector", rules.contains(RULE_2));
    }

    // --- Rules CTI deleted (wazuh-indexer-plugins#1818) -------------------------------------

    /**
     * A rule CTI deleted has to leave the detectors that used it, which the issue asks for
     * explicitly.
     *
     * <p>Deleting a standard rule in Security Analytics does not strip it from them: {@code
     * TransportDeleteRuleAction} only cleans detector references for rules in the {@code custom}
     * space. What does strip it is this rebuild. The detector is built from the rule ids its
     * integration lists, and {@code fetchEnabledRuleIds} resolves them against the content index, so
     * an id CTI removed is not there to be returned and does not reach the request. The integration
     * document still lists it -- CTI does not unlink before deleting, measured on the issue -- and
     * that is exactly the case this covers.
     */
    public void testARuleDeletedByCtiIsStrippedFromTheDetector() throws Exception {
        JsonNode doc = this.integrationDoc(RULE_1, RULE_2, RULE_3);
        // RULE_2 is no longer a document in the content index: CTI deleted it, and the integration
        // was never updated to stop listing it.
        this.mockSearch(this.createSearchResponse(this.createHit(RULE_1), this.createHit(RULE_3)));

        WIndexDetectorRequest request = this.service.buildDetectorRequest(doc, true, null);

        verify(this.client).prepareSearch(Constants.INDEX_RULES);
        this.assertQueryCorrect(RULE_1, RULE_2, RULE_3);

        assertNotNull("the detector is still built from the rules that survive", request);
        List<String> rules = request.getRules();
        assertEquals(2, rules.size());
        assertTrue(rules.contains(RULE_1));
        assertTrue(rules.contains(RULE_3));
        assertFalse(
                "a rule CTI deleted must not reach the detector", rules.contains(RULE_2));
    }

    /**
     * When CTI deleted every rule an integration lists, there is no detector to rebuild: this returns
     * null, the detectors phase skips the document and the detector already in Security Analytics is
     * left as it was, keeping the monitor it was built with and going on producing findings. That is
     * the state measured on the issue, and the reason {@link StandardSpaceReconciler} deletes such a
     * detector instead of trusting the rebuild.
     *
     * <p>Note what this does <em>not</em> distinguish: the same null comes back when the user
     * disables the last rule, which is why the reconciliation triggers on "no rule this integration
     * lists still exists in the content" and never on this return value. See {@code
     * StandardSpaceReconcilerTests.testPlan_integrationWhoseRulesTheUserDisabled_keepsItsDetector}.
     */
    public void testEveryRuleDeletedByCtiLeavesNoDetectorToRebuild() throws Exception {
        JsonNode doc = this.integrationDoc(RULE_1, RULE_2);
        this.mockSearch(this.createEmptySearchResponse());

        WIndexDetectorRequest request = this.service.buildDetectorRequest(doc, true, null);

        verify(this.client).prepareSearch(Constants.INDEX_RULES);
        this.assertQueryCorrect(RULE_1, RULE_2);
        assertNull(
                "with no rule left in the content there is nothing to rebuild the detector from",
                request);
    }

    /** All rules disabled: query sent with all candidates, returns null (empty result). */
    public void testAllRulesDisabledReturnsNull() throws Exception {
        JsonNode doc = this.integrationDoc(RULE_1, RULE_2);
        this.mockSearch(this.createEmptySearchResponse());

        WIndexDetectorRequest request = this.service.buildDetectorRequest(doc, true, null);

        // Verify the query was still built correctly with both IDs
        verify(this.client).prepareSearch(Constants.INDEX_RULES);
        this.assertQueryCorrect(RULE_1, RULE_2);

        // No enabled rules → no detector
        assertNull("Detector should not be created when all rules are disabled", request);
    }

    /** * Verifies that dynamic detector configuration is correctly extracted
     * from the CTI integration JSON when all fields are present.
     */
    public void testDetectorsDynamicConfigExtraction() throws Exception {
        String detectorJson = """
        {
          "enabled": true,
          "interval": 10,
          "source": ["custom-index-*", "another-index"]
        }
        """;
        JsonNode doc = integrationDocWithDetector(detectorJson, true, RULE_1);
        mockSearch(createSearchResponse(createHit(RULE_1)));

        WIndexDetectorRequest request = this.service.buildDetectorRequest(doc, true, null);

        assertNotNull("Request should not be null", request);
        assertEquals("Scan interval should match CTI value", 10, request.getInterval());
        assertTrue("Detector should be enabled, as the integration is", request.isEnabled());
        assertEquals("Should extract the exact number of source patterns", 2, request.getSources().size());
        assertTrue("Sources should contain the specified index pattern", request.getSources().contains("custom-index-*"));
    }

    /** * Verifies that the service applies safe default values when the
     * "detector" configuration node is missing from the integration document.
     */
    public void testDetectorsDynamicConfigFallback() throws Exception {
        // Document without the "detector" node
        JsonNode doc = integrationDocWithDetector(null, false, RULE_1);
        mockSearch(createSearchResponse(createHit(RULE_1)));

        WIndexDetectorRequest request = this.service.buildDetectorRequest(doc, true, null);

        assertNotNull("Request should not be null even without detector config", request);
        // Validates internal fallback logic (defaults: 2m, disabled, empty sources)
        assertEquals("Should fallback to default interval (2m)", 2, request.getInterval());
        assertFalse("Should be disabled by default", request.isEnabled());
        assertTrue("Sources should be empty to trigger SAP legacy pattern fallback", request.getSources().isEmpty());
    }

    /** * Verifies that the service is resilient to malformed data types in the
     * CTI payload, falling back to defaults instead of throwing exceptions.
     */
    public void testDynamicConfigInvalidTypes() throws Exception {
        String detectorJson = """
        {
          "interval": "invalid-int",
          "enabled": "not-a-boolean"
        }
        """;
        JsonNode doc = integrationDocWithDetector(detectorJson, true, RULE_1);
        mockSearch(createSearchResponse(createHit(RULE_1)));

        // The service should handle parsing errors gracefully
        WIndexDetectorRequest request = this.service.buildDetectorRequest(doc, true, null);

        assertNotNull("Request should be created despite invalid field types", request);
        assertEquals("Should use default interval when CTI value is invalid", 2, request.getInterval());
        assertTrue(
                "A malformed detector.enabled cannot affect the result: it is not consulted",
                request.isEnabled());
    }

    /**
     * The detector's state follows the integration's own {@code enabled} flag.
     *
     * <p>CTI publishes {@code document.detector.enabled} as {@code true} for every integration that
     * ships a detector, so deriving the detector's state from it left a disabled integration with a
     * running detector on every synchronization.
     */
    public void testDetectorIsDisabledWhenTheIntegrationIs() throws Exception {
        JsonNode doc = integrationDocWithDetector("{\"enabled\": true}", false, RULE_1);
        mockSearch(createSearchResponse(createHit(RULE_1)));

        WIndexDetectorRequest request = this.service.buildDetectorRequest(doc, true, null);

        assertNotNull("Request should be created", request);
        assertFalse(
                "a disabled integration must not leave a running detector behind", request.isEnabled());
    }

    /**
     * And an enabled integration gets a running detector when CTI expresses no preference.
     *
     * <p>An absent {@code document.detector.enabled} leaves the integration alone deciding, which is
     * the behaviour shipped before the override existed and must not change.
     */
    public void testDetectorIsEnabledWhenTheIntegrationIs() throws Exception {
        JsonNode doc = integrationDocWithDetector(null, true, RULE_1);
        mockSearch(createSearchResponse(createHit(RULE_1)));

        WIndexDetectorRequest request = this.service.buildDetectorRequest(doc, true, null);

        assertNotNull("Request should be created", request);
        assertTrue("an enabled integration must get a running detector", request.isEnabled());
    }

    /** The user's override beats CTI's default. */
    public void testTheOverrideBeatsCti() throws Exception {
        JsonNode doc = integrationDocWithDetector("{\"enabled\": true}", true, RULE_1);
        mockSearch(createSearchResponse(createHit(RULE_1)));

        assertFalse(
                "the user stopped this detector",
                this.service.buildDetectorRequest(doc, true, Boolean.FALSE).isEnabled());
    }

    /** With no override, CTI's default decides — including when it says off. */
    public void testCtiDefaultAppliesWhenThereIsNoOverride() throws Exception {
        JsonNode doc = integrationDocWithDetector("{\"enabled\": false}", true, RULE_1);
        mockSearch(createSearchResponse(createHit(RULE_1)));

        assertFalse(
                "CTI ships this detector off and nobody overrode it",
                this.service.buildDetectorRequest(doc, true, null).isEnabled());
    }

    /** And the override wins over a CTI default of off, too. */
    public void testTheOverrideBeatsADisabledCtiDefault() throws Exception {
        JsonNode doc = integrationDocWithDetector("{\"enabled\": false}", true, RULE_1);
        mockSearch(createSearchResponse(createHit(RULE_1)));

        assertTrue(
                "the user started a detector CTI ships off",
                this.service.buildDetectorRequest(doc, true, Boolean.TRUE).isEnabled());
    }

    /**
     * A disabled integration wins over everything.
     *
     * <p>This is the one asymmetry in the rule: the integration gates the detector, so no override can
     * start a detector for an integration that produces nothing.
     */
    public void testADisabledIntegrationBeatsTheOverride() throws Exception {
        JsonNode doc = integrationDocWithDetector("{\"enabled\": true}", false, RULE_1);
        mockSearch(createSearchResponse(createHit(RULE_1)));

        assertFalse(
                "a disabled integration cannot have a running detector",
                this.service.buildDetectorRequest(doc, true, Boolean.TRUE).isEnabled());
    }

    // ── extractSapErrorMessage tests ─────────────────────────────────────────

    /** JSON with a single key: extracts the value. */
    public void testExtractErrorMessage_singleKey() {
        String raw = "{\"SigmaError\":\"Unknown WCS fields in detection: [proceso.ejecutable]\"}";
        String result = SecurityAnalyticsServiceImpl.extractErrorMessage(raw);
        assertEquals("Unknown WCS fields in detection: [proceso.ejecutable]", result);
    }

    /** JSON with multiple keys: concatenates values with space. */
    public void testExtractErrorMessage_multipleKeys() {
        String raw = "{\"Error1\":\"first problem\",\"Error2\":\"second problem\"}";
        String result = SecurityAnalyticsServiceImpl.extractErrorMessage(raw);
        assertEquals("first problem second problem", result);
    }

    /** Non-JSON input: returns the raw message unchanged. */
    public void testExtractErrorMessage_nonJson() {
        String raw = "Some plain text error message";
        String result = SecurityAnalyticsServiceImpl.extractErrorMessage(raw);
        assertEquals(raw, result);
    }

    /** Empty JSON object: returns the raw message (no values to extract). */
    public void testExtractErrorMessage_emptyJsonObject() {
        String raw = "{}";
        String result = SecurityAnalyticsServiceImpl.extractErrorMessage(raw);
        assertEquals(raw, result);
    }

    // ── Repro: missing metadata (#1714) ──────────────────────────────────────

    /** Control: a document whose metadata is an object goes through the guard without throwing. */
    public void testRepro_DetectorWithMetadataDoesNotThrow() throws Exception {
        JsonNode doc = MAPPER.readTree("{\"id\":\"x\",\"metadata\":{\"title\":\"t\"},\"rules\":[]}");
        this.service.buildDetectorRequest(doc, true, null);
    }

    /** A document without metadata must be rejected (null), not crash with a NullPointerException. */
    public void testRepro_DetectorWithoutMetadataReturnsNull() throws Exception {
        JsonNode doc = MAPPER.readTree("{\"id\":\"x\",\"rules\":[]}");
        assertNull(this.service.buildDetectorRequest(doc, true, null));
    }

    /** Same guard in buildIntegrationRequest, reached through upsertIntegration. */
    public void testRepro_IntegrationWithoutMetadataAnswersNull() throws Exception {
        JsonNode doc = MAPPER.readTree("{\"id\":\"x\"}");
        ActionListener<ActionResponse> listener = mock(ActionListener.class);
        this.service.upsertIntegration(doc, Space.DRAFT, Method.POST, listener);
        verify(listener).onResponse(null);
    }

    // ── Sigma filters: skipping the per-rule rebuild, and the refresh ────────

    private static JsonNode ruleDoc() throws Exception {
        return MAPPER.readTree(
                "{\"id\":\"" + RULE_1 + "\",\"metadata\":{\"title\":\"r\"},"
                        + "\"logsource\":{\"product\":\"apache-http\"}}");
    }

    @SuppressWarnings("unchecked")
    public void testUpsertRuleCarriesTheSkipFlagForStandardAndCustomRules() throws Exception {
        org.mockito.ArgumentCaptor<org.opensearch.action.ActionRequest> requests =
                org.mockito.ArgumentCaptor.forClass(org.opensearch.action.ActionRequest.class);

        this.service.upsertRule(
                ruleDoc(), Space.STANDARD, Method.POST, true, ActionListener.wrap(r -> {}, e -> {}));
        this.service.upsertRule(
                ruleDoc(), Space.CUSTOM, Method.PUT, true, ActionListener.wrap(r -> {}, e -> {}));
        this.service.upsertRule(
                ruleDoc(), Space.CUSTOM, Method.PUT, ActionListener.wrap(r -> {}, e -> {}));

        verify(this.client, org.mockito.Mockito.times(3))
                .execute(any(), requests.capture(), any(ActionListener.class));
        List<org.opensearch.action.ActionRequest> sent = requests.getAllValues();
        assertTrue(((WIndexRuleRequest) sent.get(0)).isSkipDetectorRebuild());
        assertTrue(((WIndexCustomRuleRequest) sent.get(1)).isSkipDetectorRebuild());
        assertFalse(
                "the four-argument upsert keeps rebuilding the detectors",
                ((WIndexCustomRuleRequest) sent.get(2)).isSkipDetectorRebuild());
    }

    @SuppressWarnings("unchecked")
    public void testRefreshDetectorsSendsTheRuleIds() {
        org.mockito.ArgumentCaptor<WRefreshDetectorsRequest> request =
                org.mockito.ArgumentCaptor.forClass(WRefreshDetectorsRequest.class);

        this.service.refreshDetectors(List.of(RULE_1, RULE_2), ActionListener.wrap(r -> {}, e -> {}));

        verify(this.client).execute(eq(WRefreshDetectorsAction.INSTANCE), request.capture(), any(ActionListener.class));
        assertEquals(List.of(RULE_1, RULE_2), request.getValue().getRuleIds());
    }

    @SuppressWarnings("unchecked")
    public void testValidateRuleCompilesStandardAndCustomRulesInTheirConfiguration() throws Exception {
        org.mockito.ArgumentCaptor<WValidateRuleRequest> requests =
                org.mockito.ArgumentCaptor.forClass(WValidateRuleRequest.class);

        this.service.validateRule(ruleDoc(), Space.STANDARD, ActionListener.wrap(r -> {}, e -> {}));
        this.service.validateRule(ruleDoc(), Space.CUSTOM, ActionListener.wrap(r -> {}, e -> {}));

        verify(this.client, times(2))
                .execute(eq(WValidateRuleAction.INSTANCE), requests.capture(), any(ActionListener.class));
        assertEquals("apache-http", requests.getAllValues().get(0).getLogType());
        assertFalse(requests.getAllValues().get(0).isCustom());
        assertTrue(requests.getAllValues().get(1).isCustom());
        assertEquals(ruleDoc().toString(), requests.getAllValues().get(1).getRule());
    }

    // --- Deleting an integration that has no detector (wazuh-indexer-plugins#1818) -------------

    /**
     * Records which Security Analytics actions were executed, answering the detector deletion with
     * {@code status} and every other action with success.
     *
     * @param status what the detector deletion answers, or {@code null} for success.
     * @return the names of the actions executed, in order.
     */
    @SuppressWarnings("unchecked")
    private List<String> executedWithDetectorDeleteAnswering(RestStatus status) {
        List<String> executed = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            ActionType<?> action = invocation.getArgument(0);
                            ActionListener<Object> listener = invocation.getArgument(2);
                            executed.add(action.name());
                            if (WDeleteDetectorAction.INSTANCE.name().equals(action.name())
                                    && status != null) {
                                listener.onFailure(
                                        new OpenSearchStatusException("detector is not found", status));
                            } else {
                                listener.onResponse(null);
                            }
                            return null;
                        })
                .when(this.client)
                .execute(any(ActionType.class), any(), any());
        return executed;
    }

    /**
     * Most standard integrations have no detector: one is only built from enabled rules, and an
     * integration that lists none never gets one. Chaining the log type deletion behind a detector
     * that was never there left those integrations impossible to delete, so the reconciliation would
     * report them as pending on every pass and never converge.
     */
    public void testDeleteIntegration_withNoDetector_stillDeletesTheLogType() {
        List<String> executed = executedWithDetectorDeleteAnswering(RestStatus.NOT_FOUND);
        AtomicBoolean ok = new AtomicBoolean();

        this.service.deleteIntegration(
                "integration-1",
                Space.STANDARD,
                ActionListener.wrap(r -> ok.set(true), e -> ok.set(false)));

        assertTrue("the deletion must be reported as done", ok.get());
        assertEquals(
                "the detector is tried first, then the log type",
                List.of(WDeleteDetectorAction.INSTANCE.name(), WDeleteIntegrationAction.INSTANCE.name()),
                executed);
    }

    /** A detector deletion that fails for any other reason still holds the log type back. */
    public void testDeleteIntegration_detectorDeletionFailing_doesNotDeleteTheLogType() {
        List<String> executed = executedWithDetectorDeleteAnswering(RestStatus.INTERNAL_SERVER_ERROR);
        AtomicBoolean failed = new AtomicBoolean();

        this.service.deleteIntegration(
                "integration-1",
                Space.STANDARD,
                ActionListener.wrap(r -> failed.set(false), e -> failed.set(true)));

        assertTrue("the failure must reach the caller", failed.get());
        assertEquals(
                "the log type must not be deleted behind a detector that failed",
                List.of(WDeleteDetectorAction.INSTANCE.name()),
                executed);
    }

    /** With a detector present, the order is unchanged: detector first, log type second. */
    public void testDeleteIntegration_withDetector_deletesBothInOrder() {
        List<String> executed = executedWithDetectorDeleteAnswering(null);
        AtomicBoolean ok = new AtomicBoolean();

        this.service.deleteIntegration(
                "integration-1",
                Space.STANDARD,
                ActionListener.wrap(r -> ok.set(true), e -> ok.set(false)));

        assertTrue(ok.get());
        assertEquals(
                List.of(WDeleteDetectorAction.INSTANCE.name(), WDeleteIntegrationAction.INSTANCE.name()),
                executed);
    }

    // --- The caller's thread context around a Security Analytics call --------------------------

    private static final String CALLER_TRANSIENT = "caller_context_test";
    private static final String CALLER = "the-caller";

    /**
     * Stands in for the Security Analytics actions, which run on this node, switch to the plugin's
     * thread context and do not switch back. The action records the caller's transient as it sees
     * it, switches to the plugin's context, and answers either on the calling thread or from another
     * one, which starts with an empty context.
     *
     * @param answer what the action does with its listener.
     * @param fromAnotherThread whether the action answers from another thread.
     * @return the caller's transient as the action saw it when it was called.
     */
    @SuppressWarnings("unchecked")
    private AtomicReference<Object> whenActionsSwitchToThePluginAndAnswer(
            Consumer<ActionListener<Object>> answer, boolean fromAnotherThread) {
        AtomicReference<Object> seenByTheAction = new AtomicReference<>();
        doAnswer(
                        invocation -> {
                            ActionListener<Object> listener = invocation.getArgument(2);
                            seenByTheAction.set(this.threadContext.getTransient(CALLER_TRANSIENT));
                            this.threadContext.stashContext();
                            if (fromAnotherThread) {
                                Thread thread = new Thread(() -> answer.accept(listener));
                                thread.start();
                                thread.join();
                            } else {
                                answer.accept(listener);
                            }
                            return null;
                        })
                .when(this.client)
                .execute(any(ActionType.class), any(), any());
        return seenByTheAction;
    }

    /**
     * Upserts a rule as the caller and asserts that the caller's context reached Security Analytics,
     * the listener, and the calling thread after the call.
     *
     * @param fromAnotherThread whether the action answers from another thread.
     * @param succeed whether the action answers with a response or a failure.
     */
    private void assertRuleUpsertKeepsTheCallersContext(boolean fromAnotherThread, boolean succeed)
            throws Exception {
        AtomicReference<Object> seenByTheAction =
                this.whenActionsSwitchToThePluginAndAnswer(
                        listener -> {
                            if (succeed) {
                                listener.onResponse(null);
                            } else {
                                listener.onFailure(
                                        new OpenSearchStatusException("invented failure", RestStatus.FORBIDDEN));
                            }
                        },
                        fromAnotherThread);
        AtomicReference<Object> seenByTheListener = new AtomicReference<>();
        AtomicReference<Boolean> succeeded = new AtomicReference<>();
        JsonNode rule =
                MAPPER.readTree(
                        "{\"id\":\"rule-1\",\"metadata\":{\"title\":\"Invented rule\"},"
                                + "\"logsource\":{\"product\":\"invented-product\"}}");
        this.threadContext.putTransient(CALLER_TRANSIENT, CALLER);

        this.service.upsertRule(
                rule,
                Space.DRAFT,
                Method.POST,
                ActionListener.wrap(
                        response -> {
                            succeeded.set(true);
                            seenByTheListener.set(this.threadContext.getTransient(CALLER_TRANSIENT));
                        },
                        e -> {
                            succeeded.set(false);
                            seenByTheListener.set(this.threadContext.getTransient(CALLER_TRANSIENT));
                        }));

        Assert.assertEquals("the listener was not notified as expected", succeed, succeeded.get());
        Assert.assertEquals(
                "Security Analytics must check the caller's permissions", CALLER, seenByTheAction.get());
        Assert.assertEquals("the listener must run as the caller", CALLER, seenByTheListener.get());
        Assert.assertEquals(
                "the calling thread must go on as the caller",
                CALLER,
                this.threadContext.getTransient(CALLER_TRANSIENT));
    }

    public void testUpsertRule_answeredOnTheCallingThread_keepsTheCallersContext()
            throws Exception {
        this.assertRuleUpsertKeepsTheCallersContext(false, true);
    }

    public void testUpsertRule_answeredFromAnotherThread_keepsTheCallersContext() throws Exception {
        this.assertRuleUpsertKeepsTheCallersContext(true, true);
    }

    public void testUpsertRule_failingOnTheCallingThread_keepsTheCallersContext() throws Exception {
        this.assertRuleUpsertKeepsTheCallersContext(false, false);
    }

    public void testUpsertRule_failingFromAnotherThread_keepsTheCallersContext() throws Exception {
        this.assertRuleUpsertKeepsTheCallersContext(true, false);
    }

    /**
     * Rule evaluation for the log test goes through its own call site; the caller's context must
     * survive it too, whichever thread answers.
     */
    public void testEvaluateRules_keepsTheCallersContext() throws Exception {
        for (boolean fromAnotherThread : List.of(false, true)) {
            this.threadContext = new ThreadContext(Settings.EMPTY);
            when(this.threadPool.getThreadContext()).thenReturn(this.threadContext);
            AtomicReference<Object> seenByTheAction =
                    this.whenActionsSwitchToThePluginAndAnswer(
                            listener -> listener.onResponse(new WEvaluateRulesResponse("{\"matches\":[]}")),
                            fromAnotherThread);
            AtomicReference<String> result = new AtomicReference<>();
            AtomicReference<Object> seenByTheListener = new AtomicReference<>();
            this.threadContext.putTransient(CALLER_TRANSIENT, CALLER);

            this.service.evaluateRulesAsync(
                    "{}",
                    List.of(),
                    "integration-1",
                    "invented-product",
                    List.of(),
                    ActionListener.wrap(
                            json -> {
                                result.set(json);
                                seenByTheListener.set(this.threadContext.getTransient(CALLER_TRANSIENT));
                            },
                            e -> Assert.fail("unexpected failure: " + e)));

            String where = fromAnotherThread ? "from another thread" : "on the calling thread";
            Assert.assertEquals("{\"matches\":[]}", result.get());
            Assert.assertEquals(where, CALLER, seenByTheAction.get());
            Assert.assertEquals(where, CALLER, seenByTheListener.get());
            Assert.assertEquals(where, CALLER, this.threadContext.getTransient(CALLER_TRANSIENT));
        }
    }

    /**
     * A rule is added back to detectors through the Wazuh action, which identifies the rule by its
     * content-manager id, the way detectors reference it.
     */
    @SuppressWarnings("unchecked")
    public void testAddRuleToDetectorsSendsTheRuleAndTheDetectors() {
        AtomicReference<String> sent = new AtomicReference<>();
        doAnswer(
                        invocation -> {
                            ActionType<?> action = invocation.getArgument(0);
                            WAddRuleToDetectorsRequest request = invocation.getArgument(1);
                            sent.set(
                                    action.name()
                                            + " "
                                            + request.getRuleId()
                                            + " "
                                            + request.getDetectorIds()
                                            + " "
                                            + request.getRefreshPolicy());
                            invocation.<ActionListener<Object>>getArgument(2).onResponse(null);
                            return null;
                        })
                .when(this.client)
                .execute(any(ActionType.class), any(), any());
        AtomicBoolean ok = new AtomicBoolean();

        this.service.addRuleToDetectors(
                "rule-1",
                List.of("detector-1", "detector-2"),
                ActionListener.wrap(r -> ok.set(true), e -> ok.set(false)));

        assertTrue(ok.get());
        assertEquals(
                WAddRuleToDetectorsAction.NAME
                        + " rule-1 [detector-1, detector-2] "
                        + WriteRequest.RefreshPolicy.IMMEDIATE,
                sent.get());
    }
}
