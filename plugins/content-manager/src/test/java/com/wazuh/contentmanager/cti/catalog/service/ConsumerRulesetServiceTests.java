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

import org.apache.logging.log4j.Level;
import org.apache.lucene.tests.util.LuceneTestCase;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.admin.indices.exists.indices.IndicesExistsRequestBuilder;
import org.opensearch.action.admin.indices.exists.indices.IndicesExistsResponse;
import org.opensearch.action.admin.indices.resolve.ResolveIndexAction;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.PlainActionFuture;
import org.opensearch.common.action.ActionFuture;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.env.Environment;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.AdminClient;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.IndicesAdminClient;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import com.wazuh.contentmanager.action.GetEffectiveRuleRequest;
import com.wazuh.contentmanager.action.GetEffectiveRuleResponse;
import com.wazuh.contentmanager.cti.catalog.index.ConsumersIndex;
import com.wazuh.contentmanager.cti.catalog.index.ContentIndex;
import com.wazuh.contentmanager.cti.catalog.model.LocalConsumer;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.model.UserOverrides;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.transport.TransportGetEffectiveRuleAction;
import com.wazuh.contentmanager.utils.CapturingAppender;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.securityanalytics.action.WIndexDetectorRequest;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Tests for the UnifiedConsumerSynchronizer class. */
public class ConsumerRulesetServiceTests extends OpenSearchTestCase {

    private ConsumerRulesetService synchronizer;
    private AutoCloseable closeable;

    @Mock private Client client;
    @Mock private ConsumersIndex consumersIndex;
    @Mock private Environment environment;
    @Mock private SpaceService spaceService;
    @Mock private SecurityAnalyticsService securityAnalyticsService;
    @Mock private UserOverridesService userOverridesService;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.closeable = MockitoAnnotations.openMocks(this);
        PluginSettings.getInstance(Settings.EMPTY);
        this.synchronizer =
                new ConsumerRulesetService(
                        this.client,
                        this.consumersIndex,
                        this.environment,
                        this.spaceService,
                        this.securityAnalyticsService,
                        this.userOverridesService);
        // The rules phase reads the Custom Sigma filters; none unless a test says otherwise.
        this.synchronizer.setSigmaFilterService(sigmaFilters(Collections.emptyMap()));

        // initializeSpaces() runs unconditionally at the top of onSyncComplete(); stub it so tests
        // that don't care about it don't block on awaitResult()'s 60s timeout.
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Void>>getArgument(0).onResponse(null);
                            return null;
                        })
                .when(this.spaceService)
                .initializeDefaultSpaces(any());

        // calculateAndUpdate() runs at the end of onSyncComplete() whenever isUpdated is true; stub
        // it the same way so isUpdated=true tests don't block either.
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Set<String>>>getArgument(1)
                                    .onResponse(Collections.emptySet());
                            return null;
                        })
                .when(this.spaceService)
                .calculateAndUpdate(any(), any());

        // syncDetectors() reads the user overrides registry before building any detector request;
        // stub it to "no overrides" so tests that don't care about it don't block on awaitResult()'s
        // 60s timeout.
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<UserOverrides>>getArgument(1)
                                    .onResponse(new UserOverrides(null, null, null));
                            return null;
                        })
                .when(this.userOverridesService)
                .read(any(), any());

        // onSyncComplete() re-applies the user overrides whenever isUpdated is true; stub it the
        // same way so isUpdated=true tests don't block either.
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Void>>getArgument(1).onResponse(null);
                            return null;
                        })
                .when(this.userOverridesService)
                .apply(any(), any());
    }

    /**
     * Stubs {@code client.admin().indices().resolveIndex(...)} so {@code indexIsMissing(name)}
     * returns {@code true} only for names accepted by {@code missing}. Same
     * AdminClient/IndicesAdminClient wiring as {@link
     * #testMissingSourceIndices_dataStreamResolved_returnsOnlyMissingOnes}, generalized to answer for
     * any index name instead of a fixed pair.
     */
    @SuppressWarnings("unchecked")
    private void mockIndexResolution(Predicate<String> missing) throws Exception {
        AdminClient adminClient = mock(AdminClient.class);
        IndicesAdminClient indicesAdminClient = mock(IndicesAdminClient.class);
        when(this.client.admin()).thenReturn(adminClient);
        when(adminClient.indices()).thenReturn(indicesAdminClient);

        // syncConsumerServices() checks prepareExists(...).get().isExists() before creating each
        // content index; only reached via the full synchronize() path, not onSyncComplete() directly.
        IndicesExistsRequestBuilder existsBuilder = mock(IndicesExistsRequestBuilder.class);
        IndicesExistsResponse existsResponse = mock(IndicesExistsResponse.class);
        when(existsResponse.isExists()).thenReturn(true);
        when(existsBuilder.get()).thenReturn(existsResponse);
        when(indicesAdminClient.prepareExists(any(String[].class))).thenReturn(existsBuilder);

        when(indicesAdminClient.resolveIndex(any(ResolveIndexAction.Request.class)))
                .thenAnswer(
                        invocation -> {
                            ResolveIndexAction.Request request = invocation.getArgument(0);
                            String indexName = request.indices()[0];
                            ResolveIndexAction.Response response = mock(ResolveIndexAction.Response.class);
                            boolean isMissing = missing.test(indexName);
                            when(response.getIndices())
                                    .thenReturn(
                                            isMissing ? Collections.emptyList() : Collections.singletonList(null));
                            when(response.getAliases()).thenReturn(Collections.emptyList());
                            when(response.getDataStreams()).thenReturn(Collections.emptyList());
                            ActionFuture<ResolveIndexAction.Response> future = mock(ActionFuture.class);
                            when(future.actionGet()).thenReturn(response);
                            return future;
                        });
    }

    /** Stubs {@code spaceService.getResourcesBySpace(indexName, STANDARD, ..., listener)}. */
    private void mockResourcesBySpace(String indexName, Map<String, Map<String, Object>> result) {
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Map<String, Map<String, Object>>>>getArgument(3)
                                    .onResponse(result);
                            return null;
                        })
                .when(this.spaceService)
                .getResourcesBySpace(eq(indexName), eq(Space.STANDARD), any(), any());
    }

    /**
     * Stubs {@code consumersIndex.getConsumer(...)} to return a ruleset doc with the given pending
     * phases.
     */
    private void mockExistingConsumerDoc(List<String> pendingPhases) throws Exception {
        GetResponse response = mock(GetResponse.class);
        when(response.isExists()).thenReturn(true);
        StringBuilder phasesJson = new StringBuilder("[");
        for (int i = 0; i < pendingPhases.size(); i++) {
            if (i > 0) {
                phasesJson.append(",");
            }
            phasesJson.append("\"").append(pendingPhases.get(i)).append("\"");
        }
        phasesJson.append("]");
        when(response.getSourceAsString())
                .thenReturn(
                        "{\"name\":\"name\",\"context\":\"ctx\",\"status\":\"ready\","
                                + "\"type\":\"cti:catalog:consumer:ruleset\","
                                + "\"resource\":\"\",\"is_public\":true,"
                                + "\"local_offset\":0,\"remote_offset\":0,"
                                + "\"pending_sync_phases\":"
                                + phasesJson
                                + "}");
        when(this.consumersIndex.getConsumer(any())).thenReturn(response);
    }

    @After
    @Override
    public void tearDown() throws Exception {
        if (this.closeable != null) {
            this.closeable.close();
        }
        super.tearDown();
    }

    // --- User overrides registry -------------------------------------------------------------

    /**
     * Wires a {@link SpaceService} whose async calls answer immediately, recording the order in which
     * the interesting ones happen. Without this the real service would sit on {@code awaitResult}'s
     * 60-second timeout for every call.
     */
    private SpaceService stubSpaceServiceRecording(List<String> order) {
        SpaceService spaceService = mock(SpaceService.class);

        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Void>>getArgument(0).onResponse(null);
                            return null;
                        })
                .when(spaceService)
                .initializeDefaultSpaces(any());
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Map<String, Map<String, Object>>>>getArgument(3)
                                    .onResponse(Collections.emptyMap());
                            return null;
                        })
                .when(spaceService)
                .getResourcesBySpace(any(), any(), any(), any());
        doAnswer(
                        invocation -> {
                            order.add("hash");
                            invocation
                                    .<ActionListener<Set<String>>>getArgument(1)
                                    .onResponse(Collections.emptySet());
                            return null;
                        })
                .when(spaceService)
                .calculateAndUpdate(any(), any());
        return spaceService;
    }

    /**
     * Records the engine reload, which is broadcast to every node with {@code
     * ReloadEngineContentAction} rather than built through the space service.
     */
    private void recordEngineReload(List<String> order) {
        doAnswer(
                        invocation -> {
                            order.add("engine");
                            return null;
                        })
                .when(this.client)
                .execute(any(), any(), any());
    }

    /** A {@link UserOverridesService} whose apply succeeds, recording when it ran. */
    private UserOverridesService stubOverridesServiceRecording(List<String> order) {
        UserOverridesService overridesService = mock(UserOverridesService.class);
        doAnswer(
                        invocation -> {
                            order.add("apply");
                            invocation.<ActionListener<Void>>getArgument(1).onResponse(null);
                            return null;
                        })
                .when(overridesService)
                .apply(any(), any());
        return overridesService;
    }

    /** A Sigma filter source that answers at once with the given filters, by target rule id. */
    private static SigmaFilterService sigmaFilters(Map<String, List<JsonNode>> byRule) {
        SigmaFilterService filters = mock(SigmaFilterService.class);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Map<String, List<JsonNode>>>>getArgument(1)
                                    .onResponse(byRule);
                            return null;
                        })
                .when(filters)
                .filtersByRule(any(), any());
        return filters;
    }

    /**
     * The Standard rules reach Security Analytics with the Custom Sigma filters that target them
     * applied. A filter that no longer fits its rule is skipped, and the others still apply.
     */
    @SuppressWarnings("unchecked")
    public void testOnSyncComplete_standardRulesAreSentWithTheirCustomSigmaFilters()
            throws Exception {
        this.mockExistingConsumerDoc(Collections.emptyList());
        this.mockIndexResolution(name -> false);
        this.mockResourcesBySpace(Constants.INDEX_INTEGRATIONS, Collections.emptyMap());
        Map<String, Map<String, Object>> rules = new LinkedHashMap<>();
        rules.put(
                "rule-1",
                Map.of(
                        "document",
                        Map.of(
                                "id",
                                "rule-1",
                                "metadata",
                                Map.of("title", "git"),
                                "logsource",
                                Map.of("product", "apache-http"),
                                "detection",
                                Map.of(
                                        "selection",
                                        Map.of("url.original|contains", ".git/"),
                                        "condition",
                                        "selection"))));
        this.mockResourcesBySpace(Constants.INDEX_RULES, rules);
        ObjectMapper json = new ObjectMapper();
        JsonNode fits =
                json.readTree(
                        "{\"id\":\"a1776000-0000-4000-8000-000000000001\",\"logsource\":{\"product\":\"apache-http\"},"
                                + "\"filter\":{\"rules\":[\"rule-1\"],\"selection\":{\"user.name\":\"scanner\"},"
                                + "\"condition\":\"not selection\"}}");
        JsonNode drifted =
                json.readTree(
                        "{\"id\":\"b2776000-0000-4000-8000-000000000002\",\"logsource\":{\"product\":\"windows\"},"
                                + "\"filter\":{\"rules\":[\"rule-1\"],\"selection\":{\"user.name\":\"x\"},"
                                + "\"condition\":\"not selection\"}}");
        SigmaFilterService filters = sigmaFilters(Map.of("rule-1", List.of(drifted, fits)));
        this.synchronizer.setSigmaFilterService(filters);
        List<JsonNode> sent = Collections.synchronizedList(new ArrayList<>());
        doAnswer(
                        invocation -> {
                            sent.add(invocation.getArgument(0));
                            invocation.<ActionListener<?>>getArgument(3).onResponse(null);
                            return null;
                        })
                .when(this.securityAnalyticsService)
                .upsertRule(any(), eq(Space.STANDARD), any(), any());

        this.synchronizer.onSyncComplete(true);

        verify(filters).filtersByRule(eq(Space.CUSTOM), any());
        Assert.assertEquals(1, sent.size());
        Assert.assertEquals(
                "(selection) and (not _filt_a177600000_selection)",
                sent.get(0).at("/detection/condition").asText());
        Assert.assertFalse(sent.get(0).at("/detection").has("_filt_b277600000_selection"));
    }

    /**
     * Sets up one Standard rule and one Custom Sigma filter that fits it, and a Security Analytics
     * that answers the rule with the filter applied with {@code composedFailure}, and the rule
     * without it with success. Returns the rules sent, in order.
     */
    /** The Custom Sigma filter of {@link #oneFilteredRule}, which targets {@code rule-1}. */
    private static final String RULE_1_FILTER =
            "{\"id\":\"a1776000-0000-4000-8000-000000000001\",\"logsource\":{\"product\":\"apache-http\"},"
                    + "\"filter\":{\"rules\":[\"rule-1\"],\"selection\":{\"user.name\":\"scanner\"},"
                    + "\"condition\":\"not selection\"}}";

    /** The Standard rule of {@link #oneFilteredRule}, as the rules index holds it. */
    private static Map<String, Object> rule1() {
        return Map.of(
                "id",
                "rule-1",
                "metadata",
                Map.of("title", "git"),
                "logsource",
                Map.of("product", "apache-http"),
                "detection",
                Map.of("selection", Map.of("url.original|contains", ".git/"), "condition", "selection"));
    }

    private List<JsonNode> oneFilteredRule(Exception composedFailure) throws Exception {
        this.mockExistingConsumerDoc(Collections.emptyList());
        this.mockIndexResolution(name -> false);
        this.mockResourcesBySpace(Constants.INDEX_INTEGRATIONS, Collections.emptyMap());
        Map<String, Map<String, Object>> rules = new LinkedHashMap<>();
        rules.put("rule-1", Map.of("document", rule1()));
        this.mockResourcesBySpace(Constants.INDEX_RULES, rules);
        JsonNode fits = new ObjectMapper().readTree(RULE_1_FILTER);
        this.synchronizer.setSigmaFilterService(sigmaFilters(Map.of("rule-1", List.of(fits))));
        List<JsonNode> sent = Collections.synchronizedList(new ArrayList<>());
        doAnswer(
                        invocation -> {
                            JsonNode rule = invocation.getArgument(0);
                            sent.add(rule);
                            ActionListener<?> l = invocation.getArgument(3);
                            if (composedFailure != null
                                    && rule.at("/detection/condition").asText().contains("_filt_")) {
                                l.onFailure(composedFailure);
                            } else {
                                l.onResponse(null);
                            }
                            return null;
                        })
                .when(this.securityAnalyticsService)
                .upsertRule(any(), eq(Space.STANDARD), any(), any());
        return sent;
    }

    /**
     * A rule that, with its Custom Sigma filters applied, Security Analytics cannot store (a {@code
     * 400}, such as a query too long for a detector after CTI changed the rule) is sent again without
     * them: a filter never blocks the rule it targets.
     */
    public void testOnSyncComplete_aRuleTooLongWithItsFiltersIsSentWithoutThem() throws Exception {
        List<JsonNode> sent =
                this.oneFilteredRule(
                        new OpenSearchStatusException(
                                "The rule compiles to a query of about 35096 characters once a detector stores it",
                                RestStatus.BAD_REQUEST));

        this.synchronizer.onSyncComplete(true);

        Assert.assertEquals(2, sent.size());
        Assert.assertEquals(
                "(selection) and (not _filt_a177600000_selection)",
                sent.get(0).at("/detection/condition").asText());
        Assert.assertEquals("selection", sent.get(1).at("/detection/condition").asText());
    }

    /**
     * The effective rule view shows the rule the CTI sync sends to Security Analytics. Here Security
     * Analytics cannot store the rule with its filter (a {@code 400}, answered alike to the sync's
     * write and to the view's validation): the sync sends it without the filter, and the view shows
     * it without the filter.
     */
    public void testEffectiveRuleViewShowsTheRuleTheSyncSent_withoutFiltersThatDoNotFit()
            throws Exception {
        Exception tooLong =
                new OpenSearchStatusException(
                        "The rule compiles to a query of about 35096 characters once a detector stores it",
                        RestStatus.BAD_REQUEST);
        List<JsonNode> sent = this.oneFilteredRule(tooLong);
        this.validateLikeTheWrite(tooLong);

        this.synchronizer.onSyncComplete(true);
        JsonNode view = this.effectiveRuleViewOfRule1();

        Assert.assertEquals(2, sent.size());
        Assert.assertEquals(sent.get(1), view.path("rule"));
        Assert.assertEquals("selection", view.at("/rule/detection/condition").asText());
        Assert.assertFalse(view.at("/sigma_filters/0/applied").asBoolean());
    }

    /** As above, when the rule fits with its filter: both send and show it with the filter. */
    public void testEffectiveRuleViewShowsTheRuleTheSyncSent_withFiltersThatFit() throws Exception {
        List<JsonNode> sent = this.oneFilteredRule(null);
        this.validateLikeTheWrite(null);

        this.synchronizer.onSyncComplete(true);
        JsonNode view = this.effectiveRuleViewOfRule1();

        Assert.assertEquals(1, sent.size());
        Assert.assertEquals(sent.get(0), view.path("rule"));
        Assert.assertTrue(view.at("/sigma_filters/0/applied").asBoolean());
    }

    /** Security Analytics validates a rule as {@link #oneFilteredRule} makes it store one. */
    private void validateLikeTheWrite(Exception composedFailure) {
        doAnswer(
                        invocation -> {
                            JsonNode rule = invocation.getArgument(0);
                            ActionListener<?> l = invocation.getArgument(2);
                            if (composedFailure != null
                                    && rule.at("/detection/condition").asText().contains("_filt_")) {
                                l.onFailure(composedFailure);
                            } else {
                                l.onResponse(null);
                            }
                            return null;
                        })
                .when(this.securityAnalyticsService)
                .validateRule(any(), eq(Space.STANDARD), any());
    }

    /**
     * Runs the effective rule view of {@code rule-1} in the standard space, with this test's Security
     * Analytics service, the rules index holding {@code rule-1} and Custom holding its filter.
     */
    private JsonNode effectiveRuleViewOfRule1() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode source =
                mapper.valueToTree(Map.of("document", rule1(), "space", Map.of("name", "standard")));
        JsonNode filter = mapper.readTree(RULE_1_FILTER);
        SigmaFilterService filters = mock(SigmaFilterService.class);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Map<String, JsonNode>>>getArgument(2)
                                    .onResponse(Map.of("rule-1", source));
                            return null;
                        })
                .when(filters)
                .findRules(any(), any(), any());
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Map<String, List<JsonNode>>>>getArgument(2)
                                    .onResponse(Map.of("rule-1", List.of(filter)));
                            return null;
                        })
                .when(filters)
                .filtersByRule(any(), any(), any());
        TransportGetEffectiveRuleAction view =
                new TransportGetEffectiveRuleAction(
                        mock(TransportService.class),
                        new ActionFilters(Collections.emptySet()),
                        filters,
                        this.securityAnalyticsService);
        PlainActionFuture<GetEffectiveRuleResponse> future = new PlainActionFuture<>();
        view.execute(mock(Task.class), new GetEffectiveRuleRequest("rule-1", "standard"), future);
        return future.actionGet().getBody();
    }

    /** Any other failure of the rule with its filters is not retried without them. */
    public void testOnSyncComplete_aRuleWithFiltersIsNotResentOnOtherFailures() throws Exception {
        List<JsonNode> sent =
                this.oneFilteredRule(
                        new OpenSearchStatusException("node unavailable", RestStatus.SERVICE_UNAVAILABLE));

        this.synchronizer.onSyncComplete(true);

        Assert.assertEquals(1, sent.size());
    }

    /** Both collaborators are injected at construction, so a test that stubs them builds its own. */
    private ConsumerRulesetService synchronizerWith(
            SpaceService spaceService, UserOverridesService overridesService) {
        return new ConsumerRulesetService(
                this.client,
                this.consumersIndex,
                this.environment,
                spaceService,
                this.securityAnalyticsService,
                overridesService);
    }

    /**
     * The overrides must be re-applied before the space hash is recalculated and before the space is
     * loaded into the engine, so both see the merged values rather than CTI's raw ones.
     */
    public void testUserOverridesAreAppliedBeforeTheHashAndTheEngineLoad() {
        List<String> order = new java.util.ArrayList<>();
        recordEngineReload(order);
        ConsumerRulesetService service =
                synchronizerWith(stubSpaceServiceRecording(order), stubOverridesServiceRecording(order));

        service.onSyncComplete(true);

        Assert.assertEquals("the overrides must be applied first", "apply", order.get(0));
        Assert.assertTrue(
                "the space hash must be recalculated after the merge",
                order.indexOf("apply") < order.indexOf("hash"));
        Assert.assertTrue(
                "the engine must be loaded after the merge",
                order.indexOf("apply") < order.indexOf("engine"));
    }

    /**
     * A failure to apply the overrides is logged and the synchronization continues. The registry is
     * durable, so the next sync retries; aborting here would leave the space half-built.
     */
    public void testSyncContinuesWhenApplyingOverridesFails() {
        List<String> order = new java.util.ArrayList<>();
        SpaceService spaceService = stubSpaceServiceRecording(order);
        UserOverridesService overridesService = mock(UserOverridesService.class);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Void>>getArgument(1)
                                    .onFailure(new java.io.IOException("registry unavailable"));
                            return null;
                        })
                .when(overridesService)
                .apply(any(), any());

        ConsumerRulesetService service = synchronizerWith(spaceService, overridesService);

        service.onSyncComplete(true);

        verify(spaceService).calculateAndUpdate(any(), any());
        Assert.assertTrue("the sync must still recalculate the hash", order.contains("hash"));
    }

    /** A sync that changed nothing must not touch the registry. */
    public void testNothingIsAppliedWhenTheSyncChangedNothing() {
        List<String> order = new java.util.ArrayList<>();
        UserOverridesService overridesService = stubOverridesServiceRecording(order);
        ConsumerRulesetService service =
                synchronizerWith(stubSpaceServiceRecording(order), overridesService);

        service.onSyncComplete(false);

        verify(overridesService, never()).apply(any(), any());
    }

    /**
     * Issue #1712: the ruleset's resources are linked, so an update of one missing from the content
     * still fails the update rather than leaving a partial ruleset.
     */
    public void testDoesNotSkipUpdatesOfMissingDocuments() {
        Assert.assertFalse(this.synchronizer.skipsUpdatesOfMissingDocuments());
    }

    /** Tests that getMappings returns the expected index mappings. */
    public void testGetMappingsReturnsExpectedMappings() {
        Map<String, String> mappings = this.synchronizer.getMappings();

        Assert.assertNotNull(mappings);
        Assert.assertEquals(6, mappings.size());
        Assert.assertEquals("/mappings/cti-rules-mappings.json", mappings.get("rule"));
        Assert.assertEquals("/mappings/cti-decoders-mappings.json", mappings.get("decoder"));
        Assert.assertEquals("/mappings/cti-kvdbs-mappings.json", mappings.get("kvdb"));
        Assert.assertEquals("/mappings/cti-integrations-mappings.json", mappings.get("integration"));
        Assert.assertEquals("/mappings/cti-policies-mappings.json", mappings.get("policy"));
    }

    /** Tests that getIndexName returns the correct unified name. */
    public void testGetIndexNameFormatsCorrectly() {
        Assert.assertEquals("wazuh-threatintel-rules", this.synchronizer.getIndexName("rule"));
        Assert.assertEquals("wazuh-threatintel-decoders", this.synchronizer.getIndexName("decoder"));
        Assert.assertEquals("wazuh-threatintel-kvdbs", this.synchronizer.getIndexName("kvdb"));
        Assert.assertEquals(
                "wazuh-threatintel-integrations", this.synchronizer.getIndexName("integration"));
        Assert.assertEquals("wazuh-threatintel-policies", this.synchronizer.getIndexName("policy"));
    }

    public void testGetIndexNameReturnsErrorOnInvalidType() {
        Exception exception =
                LuceneTestCase.expectThrows(
                        IllegalArgumentException.class,
                        () -> {
                            this.synchronizer.getIndexName("invalid_resource");
                        });

        String expectedMessage = "Unknown type: invalid_resource";
        String actualMessage = exception.getMessage();

        Assert.assertTrue(actualMessage.contains(expectedMessage));
    }

    /**
     * missingSourceIndices() collects the detector source indices from the integration documents and
     * returns only those missing from the cluster. Source indices are usually data streams
     * (wazuh-events-v5-*), so resolution must be data-stream-aware: a name that resolves to a data
     * stream is NOT missing, and an unresolvable name is missing.
     */
    @SuppressWarnings("unchecked")
    public void testMissingSourceIndices_dataStreamResolved_returnsOnlyMissingOnes()
            throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode doc1 =
                mapper.readTree(
                        "{\"detector\":{\"source\":[\"wazuh-events-v5-security\",\"wazuh-events-v5-other\"]}}");
        JsonNode doc2 = mapper.readTree("{\"detector\":{\"source\":[\"wazuh-events-v5-security\"]}}");

        AdminClient adminClient = mock(AdminClient.class);
        IndicesAdminClient indicesAdminClient = mock(IndicesAdminClient.class);
        when(this.client.admin()).thenReturn(adminClient);
        when(adminClient.indices()).thenReturn(indicesAdminClient);

        // wazuh-events-v5-security exists as a data stream (no plain index, no alias).
        ResolveIndexAction.Response dataStreamResponse = mock(ResolveIndexAction.Response.class);
        when(dataStreamResponse.getIndices()).thenReturn(Collections.emptyList());
        when(dataStreamResponse.getAliases()).thenReturn(Collections.emptyList());
        when(dataStreamResponse.getDataStreams()).thenReturn(Collections.singletonList(null));
        ActionFuture<ResolveIndexAction.Response> dataStreamFuture = mock(ActionFuture.class);
        when(dataStreamFuture.actionGet()).thenReturn(dataStreamResponse);

        when(indicesAdminClient.resolveIndex(any(ResolveIndexAction.Request.class)))
                .thenAnswer(
                        invocation -> {
                            ResolveIndexAction.Request request = invocation.getArgument(0);
                            if ("wazuh-events-v5-security".equals(request.indices()[0])) {
                                return dataStreamFuture;
                            }
                            throw new IndexNotFoundException(request.indices()[0]);
                        });

        List<String> missing = this.synchronizer.missingSourceIndices(List.of(doc1, doc2));

        Assert.assertEquals(List.of("wazuh-events-v5-other"), missing);
    }

    /** A name resolving to a plain index (e.g. a state index) is not reported as missing. */
    @SuppressWarnings("unchecked")
    public void testMissingSourceIndices_plainIndexResolved_returnsEmpty() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode doc = mapper.readTree("{\"detector\":{\"source\":[\"wazuh-states-sca\"]}}");

        AdminClient adminClient = mock(AdminClient.class);
        IndicesAdminClient indicesAdminClient = mock(IndicesAdminClient.class);
        when(this.client.admin()).thenReturn(adminClient);
        when(adminClient.indices()).thenReturn(indicesAdminClient);

        ResolveIndexAction.Response indexResponse = mock(ResolveIndexAction.Response.class);
        when(indexResponse.getIndices()).thenReturn(Collections.singletonList(null));
        when(indexResponse.getAliases()).thenReturn(Collections.emptyList());
        when(indexResponse.getDataStreams()).thenReturn(Collections.emptyList());
        ActionFuture<ResolveIndexAction.Response> future = mock(ActionFuture.class);
        when(future.actionGet()).thenReturn(indexResponse);
        when(indicesAdminClient.resolveIndex(any(ResolveIndexAction.Request.class))).thenReturn(future);

        List<String> missing = this.synchronizer.missingSourceIndices(List.of(doc));

        Assert.assertTrue(missing.isEmpty());
    }

    /** Documents without a detector.source array contribute nothing; no cluster calls are made. */
    public void testMissingSourceIndices_noDetectorSource_returnsEmpty() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode doc = mapper.readTree("{\"metadata\":{\"title\":\"no detector here\"}}");

        List<String> missing = this.synchronizer.missingSourceIndices(List.of(doc));

        Assert.assertTrue(missing.isEmpty());
        verifyNoInteractions(this.client);
    }

    /**
     * synchronize() must transition the consumer to FAILED — not leave it stuck at RUNNING — when an
     * unexpected exception is thrown mid-sync, and must rethrow so CatalogSyncJob's existing
     * log-and-continue catch still fires for the next synchronizer in the list.
     */
    public void testSynchronize_unexpectedException_setsFailedStatusAndRethrows() throws Exception {
        GetResponse existingConsumerResponse = mock(GetResponse.class);
        when(existingConsumerResponse.isExists()).thenReturn(true);
        when(existingConsumerResponse.getSourceAsString())
                .thenReturn(
                        "{\"name\":\"name\",\"context\":\"ctx\",\"status\":\"ready\","
                                + "\"type\":\"cti:catalog:consumer:ruleset\","
                                + "\"resource\":\"\",\"is_public\":true,"
                                + "\"local_offset\":0,\"remote_offset\":0}");
        when(this.consumersIndex.getConsumer(any())).thenReturn(existingConsumerResponse);

        ConsumerService failingConsumerService = mock(ConsumerService.class);
        when(failingConsumerService.getLocalConsumer())
                .thenThrow(new RuntimeException("Cluster unavailable"));
        this.synchronizer.setConsumerService(failingConsumerService);

        LuceneTestCase.expectThrows(RuntimeException.class, this.synchronizer::synchronize);

        ArgumentCaptor<LocalConsumer> captor = ArgumentCaptor.forClass(LocalConsumer.class);
        verify(this.consumersIndex, org.mockito.Mockito.atLeastOnce()).setConsumer(captor.capture());
        LocalConsumer lastWrite = captor.getValue();
        Assert.assertEquals(LocalConsumer.Status.FAILED, lastWrite.getStatus());
    }

    /**
     * A partial failure isolated to integrations sets only "integrations" as pending, leaving rules
     * and detectors untouched. securityAnalyticsService stays a plain interface mock here, so
     * syncDetectors() takes its "not a SecurityAnalyticsServiceImpl" early-return path and never
     * interferes with the assertion.
     */
    @SuppressWarnings("unchecked")
    public void testOnSyncComplete_integrationsPartialFailure_setsOnlyIntegrationsPending()
            throws Exception {
        this.mockExistingConsumerDoc(Collections.emptyList());
        this.mockIndexResolution(name -> false);

        Map<String, Map<String, Object>> integrations = new LinkedHashMap<>();
        integrations.put("int-good", Map.of("document", Map.of("name", "good")));
        integrations.put("int-bad", Map.of("document", Map.of("name", "bad")));
        this.mockResourcesBySpace(Constants.INDEX_INTEGRATIONS, integrations);
        this.mockResourcesBySpace(Constants.INDEX_RULES, Collections.emptyMap());

        doAnswer(
                        invocation -> {
                            JsonNode doc = invocation.getArgument(0);
                            ActionListener<?> listener = invocation.getArgument(3);
                            if ("bad".equals(doc.get("name").asText())) {
                                listener.onFailure(new RuntimeException("boom"));
                            } else {
                                listener.onResponse(null);
                            }
                            return null;
                        })
                .when(this.securityAnalyticsService)
                .upsertIntegration(any(), eq(Space.STANDARD), any(), any());

        this.synchronizer.onSyncComplete(true);

        ArgumentCaptor<LocalConsumer> captor = ArgumentCaptor.forClass(LocalConsumer.class);
        verify(this.consumersIndex).setConsumer(captor.capture());
        Assert.assertEquals(List.of("integrations"), captor.getValue().getPendingSyncPhases());
    }

    /** Symmetric to the integrations case: a rules-only failure sets only "rules" as pending. */
    @SuppressWarnings("unchecked")
    public void testOnSyncComplete_rulesPartialFailure_setsOnlyRulesPending() throws Exception {
        this.mockExistingConsumerDoc(Collections.emptyList());
        this.mockIndexResolution(name -> false);

        this.mockResourcesBySpace(Constants.INDEX_INTEGRATIONS, Collections.emptyMap());
        Map<String, Map<String, Object>> rules = new LinkedHashMap<>();
        rules.put("rule-good", Map.of("document", Map.of("name", "good")));
        rules.put("rule-bad", Map.of("document", Map.of("name", "bad")));
        this.mockResourcesBySpace(Constants.INDEX_RULES, rules);

        doAnswer(
                        invocation -> {
                            JsonNode doc = invocation.getArgument(0);
                            ActionListener<?> listener = invocation.getArgument(3);
                            if ("bad".equals(doc.get("name").asText())) {
                                listener.onFailure(new RuntimeException("boom"));
                            } else {
                                listener.onResponse(null);
                            }
                            return null;
                        })
                .when(this.securityAnalyticsService)
                .upsertRule(any(), eq(Space.STANDARD), any(), any());

        this.synchronizer.onSyncComplete(true);

        ArgumentCaptor<LocalConsumer> captor = ArgumentCaptor.forClass(LocalConsumer.class);
        verify(this.consumersIndex).setConsumer(captor.capture());
        Assert.assertEquals(List.of("rules"), captor.getValue().getPendingSyncPhases());
    }

    /**
     * A rule whose {@code logsource.product} does not name the integration that lists it is held back
     * rather than sent: Security Analytics files a rule's compiled query under the log type that
     * field names, so sending it would put the rule where the owning integration's detector does not
     * read it, and the sync would report success. The rule that agrees with its integration is still
     * sent, and only "rules" is left pending.
     */
    @SuppressWarnings("unchecked")
    public void testOnSyncComplete_ruleProductMismatchesIntegration_isNotSent() throws Exception {
        this.mockExistingConsumerDoc(Collections.emptyList());
        this.mockIndexResolution(name -> false);

        this.mockResourcesBySpace(
                Constants.INDEX_INTEGRATIONS,
                Map.of(
                        "int-apache",
                        Map.of(
                                "document",
                                Map.of(
                                        "id",
                                        "int-apache",
                                        "metadata",
                                        Map.of("title", "apache-http"),
                                        "rules",
                                        List.of("rule-ok", "rule-mismatch")))));

        Map<String, Map<String, Object>> rules = new LinkedHashMap<>();
        rules.put(
                "rule-ok",
                Map.of(
                        "document",
                        Map.of(
                                "id",
                                "rule-ok",
                                "name",
                                "ok",
                                "metadata",
                                Map.of("title", "ok"),
                                "logsource",
                                Map.of("product", "apache-http"))));
        rules.put(
                "rule-mismatch",
                Map.of(
                        "document",
                        Map.of(
                                "id",
                                "rule-mismatch",
                                "name",
                                "mismatch",
                                "metadata",
                                Map.of("title", "mismatch"),
                                // Names a real product, but not the integration that lists this rule.
                                "logsource",
                                Map.of("product", "windows"))));
        this.mockResourcesBySpace(Constants.INDEX_RULES, rules);

        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<?>>getArgument(3).onResponse(null);
                            return null;
                        })
                .when(this.securityAnalyticsService)
                .upsertIntegration(any(), eq(Space.STANDARD), any(), any());

        List<String> sentRules = Collections.synchronizedList(new ArrayList<>());
        doAnswer(
                        invocation -> {
                            JsonNode doc = invocation.getArgument(0);
                            sentRules.add(doc.get("id").asText());
                            invocation.<ActionListener<?>>getArgument(3).onResponse(null);
                            return null;
                        })
                .when(this.securityAnalyticsService)
                .upsertRule(any(), eq(Space.STANDARD), any(), any());

        this.synchronizer.onSyncComplete(true);

        Assert.assertEquals(List.of("rule-ok"), sentRules);

        ArgumentCaptor<LocalConsumer> captor = ArgumentCaptor.forClass(LocalConsumer.class);
        verify(this.consumersIndex).setConsumer(captor.capture());
        Assert.assertEquals(List.of("rules"), captor.getValue().getPendingSyncPhases());
    }

    /**
     * missingSourceIndices() aborting the detector push sets "detectors" as pending and never reaches
     * upsertDetectorAsync, without affecting integrations/rules. Requires a
     * SecurityAnalyticsServiceImpl mock (not the plain interface) since syncDetectors() only runs its
     * real logic for that concrete type.
     */
    @SuppressWarnings("unchecked")
    public void testOnSyncComplete_missingSourceIndices_setsDetectorsPending() throws Exception {
        this.mockExistingConsumerDoc(Collections.emptyList());
        // Only the detector's source index is missing; every other resolveIndex() check succeeds.
        this.mockIndexResolution("wazuh-events-v5-test"::equals);

        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        ConsumerRulesetService svc =
                new ConsumerRulesetService(
                        this.client,
                        this.consumersIndex,
                        this.environment,
                        this.spaceService,
                        sapServiceImpl,
                        this.userOverridesService);

        Map<String, Map<String, Object>> integrations = new LinkedHashMap<>();
        integrations.put(
                "int-1",
                Map.of(
                        "document",
                        Map.of(
                                "id", "int-1",
                                "metadata", Map.of("title", "Test"),
                                "detector", Map.of("source", List.of("wazuh-events-v5-test")))));
        this.mockResourcesBySpace(Constants.INDEX_INTEGRATIONS, integrations);
        this.mockResourcesBySpace(Constants.INDEX_RULES, Collections.emptyMap());

        doAnswer(
                        invocation -> {
                            ActionListener<?> listener = invocation.getArgument(3);
                            listener.onResponse(null);
                            return null;
                        })
                .when(sapServiceImpl)
                .upsertIntegration(any(), eq(Space.STANDARD), any(), any());
        when(sapServiceImpl.buildDetectorRequest(any(), eq(true), any()))
                .thenReturn(mock(WIndexDetectorRequest.class));

        svc.onSyncComplete(true);

        verify(sapServiceImpl, never()).upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());

        ArgumentCaptor<LocalConsumer> captor = ArgumentCaptor.forClass(LocalConsumer.class);
        verify(this.consumersIndex).setConsumer(captor.capture());
        Assert.assertEquals(List.of("detectors"), captor.getValue().getPendingSyncPhases());
    }

    /**
     * The core regression test: with isUpdated=false and only "detectors" persisted as pending, the
     * next pass still retries detectors — reading (but not re-pushing) integrations, and never
     * touching rules at all. This is the fix for the permanent-loss bug: today's code skips the whole
     * SAP block whenever isUpdated is false, regardless of what failed last time.
     */
    @SuppressWarnings("unchecked")
    public void testOnSyncComplete_notUpdatedButDetectorsPending_onlyRetriesDetectors()
            throws Exception {
        this.mockExistingConsumerDoc(List.of("detectors"));
        this.mockIndexResolution(name -> false);

        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        ConsumerRulesetService svc =
                new ConsumerRulesetService(
                        this.client,
                        this.consumersIndex,
                        this.environment,
                        this.spaceService,
                        sapServiceImpl,
                        this.userOverridesService);

        Map<String, Map<String, Object>> integrations = new LinkedHashMap<>();
        integrations.put(
                "int-1",
                Map.of(
                        "document",
                        Map.of(
                                "id", "int-1",
                                "metadata", Map.of("title", "Test"),
                                "detector", Map.of("source", List.of("wazuh-events-v5-test")))));
        this.mockResourcesBySpace(Constants.INDEX_INTEGRATIONS, integrations);

        when(sapServiceImpl.buildDetectorRequest(any(), eq(true), any()))
                .thenReturn(mock(WIndexDetectorRequest.class));
        doAnswer(
                        invocation -> {
                            ActionListener<?> listener = invocation.getArgument(4);
                            listener.onResponse(null);
                            return null;
                        })
                .when(sapServiceImpl)
                .upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());

        svc.onSyncComplete(false);

        // Integration data was read (detectors need it to build their request) but never pushed.
        verify(this.spaceService)
                .getResourcesBySpace(eq(Constants.INDEX_INTEGRATIONS), eq(Space.STANDARD), any(), any());
        verify(sapServiceImpl, never()).upsertIntegration(any(), any(), any(), any());
        // Rules was never pending and isUpdated is false, so it's not touched at all.
        verify(this.spaceService, never())
                .getResourcesBySpace(eq(Constants.INDEX_RULES), eq(Space.STANDARD), any(), any());
        verify(sapServiceImpl, never()).upsertRule(any(), any(), any(), any());
        verify(sapServiceImpl).upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());

        ArgumentCaptor<LocalConsumer> captor = ArgumentCaptor.forClass(LocalConsumer.class);
        verify(this.consumersIndex).setConsumer(captor.capture());
        Assert.assertTrue(captor.getValue().getPendingSyncPhases().isEmpty());
    }

    /**
     * When every previously-pending phase succeeds on retry, the persisted list is cleared back to
     * empty.
     */
    @SuppressWarnings("unchecked")
    public void testOnSyncComplete_fullSuccess_clearsPendingPhases() throws Exception {
        this.mockExistingConsumerDoc(List.of("integrations", "rules", "detectors"));
        this.mockIndexResolution(name -> false);

        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        ConsumerRulesetService svc =
                new ConsumerRulesetService(
                        this.client,
                        this.consumersIndex,
                        this.environment,
                        this.spaceService,
                        sapServiceImpl,
                        this.userOverridesService);

        Map<String, Map<String, Object>> integrations = new LinkedHashMap<>();
        integrations.put(
                "int-1",
                Map.of(
                        "document",
                        Map.of(
                                "id", "int-1",
                                "metadata", Map.of("title", "Test"),
                                "detector", Map.of("source", List.of("wazuh-events-v5-test")))));
        this.mockResourcesBySpace(Constants.INDEX_INTEGRATIONS, integrations);
        this.mockResourcesBySpace(Constants.INDEX_RULES, Collections.emptyMap());

        doAnswer(
                        invocation -> {
                            ActionListener<?> listener = invocation.getArgument(3);
                            listener.onResponse(null);
                            return null;
                        })
                .when(sapServiceImpl)
                .upsertIntegration(any(), eq(Space.STANDARD), any(), any());
        when(sapServiceImpl.buildDetectorRequest(any(), eq(true), any()))
                .thenReturn(mock(WIndexDetectorRequest.class));
        doAnswer(
                        invocation -> {
                            ActionListener<?> listener = invocation.getArgument(4);
                            listener.onResponse(null);
                            return null;
                        })
                .when(sapServiceImpl)
                .upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());

        svc.onSyncComplete(false);

        ArgumentCaptor<LocalConsumer> captor = ArgumentCaptor.forClass(LocalConsumer.class);
        verify(this.consumersIndex).setConsumer(captor.capture());
        Assert.assertTrue(captor.getValue().getPendingSyncPhases().isEmpty());
    }

    /**
     * With nothing new to sync (isUpdated=false) and nothing pending, onSyncComplete is a true no-op
     * beyond initializeSpaces(): no index reads, no SAP calls, no consumer doc write.
     */
    public void testOnSyncComplete_notUpdatedAndNothingPending_isNoOp() throws Exception {
        this.mockExistingConsumerDoc(Collections.emptyList());

        this.synchronizer.onSyncComplete(false);

        verify(this.consumersIndex, never()).setConsumer(any());
        verify(this.spaceService, never()).getResourcesBySpace(any(), any(), any(), any());
        verifyNoInteractions(this.securityAnalyticsService);
    }

    /**
     * engine_load records Engine load failures, which the Engine content loader owns: it is not a
     * synchronization phase. A pass with nothing to sync and only engine_load stored syncs nothing,
     * writes no phases and asks for no retry, as with nothing pending.
     */
    public void testOnSyncComplete_engineLoadPending_isNotASyncPhase() throws Exception {
        this.mockExistingConsumerDoc(List.of(LocalConsumer.PHASE_ENGINE_LOAD));

        this.synchronizer.onSyncComplete(false);

        verify(this.consumersIndex, never()).setConsumer(any());
        verify(this.spaceService, never()).getResourcesBySpace(any(), any(), any(), any());
        verifyNoInteractions(this.securityAnalyticsService);
    }

    /**
     * A pass that only finds engine_load stored has finished no owed phase, so it neither requests an
     * immediate retry nor records a content update time.
     */
    public void testSynchronize_engineLoadPending_doesNotMoveUpdatedAt() throws Exception {
        this.mockExistingConsumerDoc(List.of(LocalConsumer.PHASE_ENGINE_LOAD));
        this.mockIndexResolution(name -> false);
        ConsumerService consumerService = mock(ConsumerService.class);
        when(consumerService.getLocalConsumer())
                .thenReturn(
                        new LocalConsumer(
                                "ctx",
                                "name",
                                "cti:catalog:consumer:ruleset",
                                "",
                                true,
                                LocalConsumer.Status.READY,
                                100L,
                                100L,
                                List.of()));
        this.synchronizer.setConsumerService(consumerService);

        Assert.assertFalse(this.synchronizer.synchronize());

        ArgumentCaptor<LocalConsumer> captor = ArgumentCaptor.forClass(LocalConsumer.class);
        verify(this.consumersIndex, org.mockito.Mockito.atLeastOnce()).setConsumer(captor.capture());
        LocalConsumer lastWrite = captor.getValue();
        Assert.assertEquals(LocalConsumer.Status.READY, lastWrite.getStatus());
        Assert.assertNull(lastWrite.getUpdatedAt());
        Assert.assertTrue(lastWrite.getPendingSyncPhases().isEmpty());
    }

    /**
     * synchronize() calls setConsumerStatus(READY) right after onSyncComplete() on every pass; that
     * status write must preserve pending_sync_phases, not reset it. Drives synchronize() end to end
     * (not onSyncComplete() directly) so the trailing status write is actually exercised.
     */
    @SuppressWarnings("unchecked")
    public void testSynchronize_pendingPhaseSurvivesTrailingStatusWrite() throws Exception {
        this.mockExistingConsumerDoc(List.of("detectors"));
        this.mockIndexResolution(name -> false);

        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        ConsumerRulesetService svc =
                new ConsumerRulesetService(
                        this.client,
                        this.consumersIndex,
                        this.environment,
                        this.spaceService,
                        sapServiceImpl,
                        this.userOverridesService);

        // No catalog configured and the offset is already caught up, so syncConsumerServices()
        // reports isUpdated=false — the retry must come entirely from the persisted pending phase.
        ConsumerService consumerService = mock(ConsumerService.class);
        LocalConsumer localConsumer =
                new LocalConsumer(
                        "ctx",
                        "name",
                        "cti:catalog:consumer:ruleset",
                        "",
                        true,
                        LocalConsumer.Status.READY,
                        100L,
                        100L,
                        List.of("detectors"));
        when(consumerService.getLocalConsumer()).thenReturn(localConsumer);
        svc.setConsumerService(consumerService);

        // Detectors fail again on this retry, so onSyncComplete() ends the pass with "detectors"
        // still pending.
        Map<String, Map<String, Object>> integrations = new LinkedHashMap<>();
        integrations.put(
                "int-1",
                Map.of(
                        "document",
                        Map.of(
                                "id", "int-1",
                                "metadata", Map.of("title", "Test"),
                                "detector", Map.of("source", List.of("wazuh-events-v5-test")))));
        this.mockResourcesBySpace(Constants.INDEX_INTEGRATIONS, integrations);
        when(sapServiceImpl.buildDetectorRequest(any(), eq(true), any()))
                .thenReturn(mock(WIndexDetectorRequest.class));
        doAnswer(
                        invocation -> {
                            ActionListener<?> listener = invocation.getArgument(4);
                            listener.onFailure(new RuntimeException("still broken"));
                            return null;
                        })
                .when(sapServiceImpl)
                .upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());

        svc.synchronize();

        ArgumentCaptor<LocalConsumer> captor = ArgumentCaptor.forClass(LocalConsumer.class);
        verify(this.consumersIndex, org.mockito.Mockito.atLeastOnce()).setConsumer(captor.capture());
        LocalConsumer lastWrite = captor.getValue();
        Assert.assertEquals(LocalConsumer.Status.READY, lastWrite.getStatus());
        Assert.assertEquals(List.of("detectors"), lastWrite.getPendingSyncPhases());
    }

    /**
     * A degraded pass must ask CatalogSyncJob for its immediate retry. Persisting the pending phase
     * alone only guarantees a retry one full sync interval later (60 minutes by default), which is
     * long enough for a deployment to finish and be assessed with an incomplete detector set, and
     * long enough for the "will retry" the log promises to look like it never arrived.
     */
    @SuppressWarnings("unchecked")
    public void testSynchronize_degradedPassRequestsImmediateRetry() throws Exception {
        ConsumerRulesetService svc = this.serviceWithOneDetector(this.failingSapService());

        Assert.assertTrue(
                "a pass that ends with a phase pending must request an immediate retry", svc.synchronize());
    }

    /**
     * The retry request describes the pass that just ran and nothing earlier, so a clean pass on a
     * service that degraded before must not keep asking to be retried. Without the reset, one
     * degraded pass would make every later pass claim it needs retrying too.
     */
    @SuppressWarnings("unchecked")
    public void testSynchronize_retryRequestIsClearedOnTheNextPass() throws Exception {
        SecurityAnalyticsServiceImpl sapServiceImpl = this.failingSapService();
        ConsumerRulesetService svc = this.serviceWithOneDetector(sapServiceImpl);

        Assert.assertTrue(svc.synchronize());

        // Same service, same consumer doc, but the detector now goes through.
        doAnswer(
                        invocation -> {
                            ActionListener<Object> listener = invocation.getArgument(4);
                            listener.onResponse(null);
                            return null;
                        })
                .when(sapServiceImpl)
                .upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());

        Assert.assertFalse(
                "a pass that left nothing pending must not request a retry", svc.synchronize());
    }

    /**
     * Builds a ruleset service with "detectors" already pending and exactly one integration to push,
     * wired to the given Security Analytics service. Shared by the immediate-retry tests.
     */
    @SuppressWarnings("unchecked")
    private ConsumerRulesetService serviceWithOneDetector(SecurityAnalyticsServiceImpl sapServiceImpl)
            throws Exception {
        this.mockExistingConsumerDoc(List.of("detectors"));
        this.mockIndexResolution(name -> false);

        ConsumerRulesetService svc =
                new ConsumerRulesetService(
                        this.client,
                        this.consumersIndex,
                        this.environment,
                        this.spaceService,
                        sapServiceImpl,
                        this.userOverridesService);

        // No catalog configured and the offset already caught up: isUpdated=false, so the pass is
        // driven entirely by the persisted pending phase.
        ConsumerService consumerService = mock(ConsumerService.class);
        when(consumerService.getLocalConsumer())
                .thenReturn(
                        new LocalConsumer(
                                "ctx",
                                "name",
                                "cti:catalog:consumer:ruleset",
                                "",
                                true,
                                LocalConsumer.Status.READY,
                                100L,
                                100L,
                                List.of("detectors")));
        svc.setConsumerService(consumerService);

        Map<String, Map<String, Object>> integrations = new LinkedHashMap<>();
        integrations.put(
                "int-1",
                Map.of(
                        "document",
                        Map.of(
                                "id", "int-1",
                                "metadata", Map.of("title", "Test"),
                                "detector", Map.of("source", List.of("wazuh-events-v5-test")))));
        this.mockResourcesBySpace(Constants.INDEX_INTEGRATIONS, integrations);
        when(sapServiceImpl.buildDetectorRequest(any(), eq(true), any()))
                .thenReturn(mock(WIndexDetectorRequest.class));
        return svc;
    }

    /** A Security Analytics service whose detector pushes all fail. */
    @SuppressWarnings("unchecked")
    private SecurityAnalyticsServiceImpl failingSapService() {
        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        doAnswer(
                        invocation -> {
                            ActionListener<Object> listener = invocation.getArgument(4);
                            listener.onFailure(new RuntimeException("still broken"));
                            return null;
                        })
                .when(sapServiceImpl)
                .upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());
        return sapServiceImpl;
    }

    /**
     * A failed integrations read must not clear a pending "detectors" phase. syncDetectors() reports
     * an empty document map as success ("nothing to create"), so mistaking the failed read for an
     * empty result would drop the retry for good — the very bug the pending-phase list exists to
     * prevent.
     */
    @SuppressWarnings("unchecked")
    public void testOnSyncComplete_integrationsReadFailure_keepsDetectorsPending() throws Exception {
        this.mockExistingConsumerDoc(List.of("detectors"));
        this.mockIndexResolution(name -> false);

        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        ConsumerRulesetService svc =
                new ConsumerRulesetService(
                        this.client,
                        this.consumersIndex,
                        this.environment,
                        this.spaceService,
                        sapServiceImpl,
                        this.userOverridesService);

        // The integrations index resolves, but reading it fails, so no document reaches detectors.
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Map<String, Map<String, Object>>>>getArgument(3)
                                    .onFailure(new RuntimeException("read failed"));
                            return null;
                        })
                .when(this.spaceService)
                .getResourcesBySpace(eq(Constants.INDEX_INTEGRATIONS), eq(Space.STANDARD), any(), any());

        svc.onSyncComplete(false);

        verify(sapServiceImpl, never()).upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());
        // "detectors" must survive as pending. It was already the persisted state and the retry did
        // not change it, so the correct outcome is no consumer write at all -- in particular not the
        // write clearing the phase that treating the failed read as "nothing to sync" would produce.
        verify(this.consumersIndex, never()).setConsumer(any());
    }

    /**
     * A "detectors" phase left pending from when detector creation was still enabled is dropped once
     * the setting is off: it can never be retried, so keeping it would cost a consumer document read
     * on every sync pass forever.
     */
    public void testOnSyncComplete_detectorsDisabled_dropsUnreachableDetectorsPhase()
            throws Exception {
        this.mockExistingConsumerDoc(List.of("detectors"));

        PluginSettings.resetForTesting();
        try {
            PluginSettings.getInstance(
                    Settings.builder().put(PluginSettings.CREATE_DETECTORS.getKey(), false).build());

            this.synchronizer.onSyncComplete(false);

            ArgumentCaptor<LocalConsumer> captor = ArgumentCaptor.forClass(LocalConsumer.class);
            verify(this.consumersIndex).setConsumer(captor.capture());
            Assert.assertTrue(captor.getValue().getPendingSyncPhases().isEmpty());
            verify(this.spaceService, never()).getResourcesBySpace(any(), any(), any(), any());
            verifyNoInteractions(this.securityAnalyticsService);
        } finally {
            PluginSettings.resetForTesting();
            PluginSettings.getInstance(Settings.EMPTY);
        }
    }

    /**
     * A phase that fails again on retry leaves the persisted list exactly as it was, so the consumer
     * document is not rewritten: a permanently degraded consumer would otherwise pay a cluster health
     * check and an immediate-refresh index request on every scheduled pass.
     */
    @SuppressWarnings("unchecked")
    public void testOnSyncComplete_pendingPhasesUnchanged_skipsConsumerWrite() throws Exception {
        this.mockExistingConsumerDoc(List.of("detectors"));
        // The detector's source index stays missing, so detectors fails exactly as it did last pass.
        this.mockIndexResolution("wazuh-events-v5-test"::equals);

        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        ConsumerRulesetService svc =
                new ConsumerRulesetService(
                        this.client,
                        this.consumersIndex,
                        this.environment,
                        this.spaceService,
                        sapServiceImpl,
                        this.userOverridesService);

        Map<String, Map<String, Object>> integrations = new LinkedHashMap<>();
        integrations.put(
                "int-1",
                Map.of(
                        "document",
                        Map.of(
                                "id", "int-1",
                                "metadata", Map.of("title", "Test"),
                                "detector", Map.of("source", List.of("wazuh-events-v5-test")))));
        this.mockResourcesBySpace(Constants.INDEX_INTEGRATIONS, integrations);
        when(sapServiceImpl.buildDetectorRequest(any(), eq(true), any()))
                .thenReturn(mock(WIndexDetectorRequest.class));

        svc.onSyncComplete(false);

        verify(this.consumersIndex, never()).setConsumer(any());
    }

    // --- Phases owed by a content change ---------------------------------------------------

    /** New ruleset content owes all three phases while detector creation is enabled. */
    public void testPhasesOwedByContentChange_includeDetectors() {
        Assert.assertEquals(
                List.of("integrations", "rules", "detectors"),
                this.synchronizer.phasesOwedByContentChange());
    }

    /** With detector creation disabled, no detectors phase is owed: it could never be run. */
    public void testPhasesOwedByContentChange_detectorsDisabled_omitsDetectors() {
        PluginSettings.resetForTesting();
        try {
            PluginSettings.getInstance(
                    Settings.builder().put(PluginSettings.CREATE_DETECTORS.getKey(), false).build());

            Assert.assertEquals(
                    List.of("integrations", "rules"), this.synchronizer.phasesOwedByContentChange());
        } finally {
            PluginSettings.resetForTesting();
            PluginSettings.getInstance(Settings.EMPTY);
        }
    }

    // --- Resuming a cut pass ----------------------------------------------------------------

    /**
     * Builds a ruleset service over recording collaborators, with the given phases pending and an
     * empty standard space, so every push succeeds. The consumer document write is recorded as
     * "pending-write".
     */
    private ConsumerRulesetService serviceResuming(List<String> pendingPhases, List<String> order)
            throws Exception {
        this.mockExistingConsumerDoc(pendingPhases);
        this.mockIndexResolution(name -> false);
        this.recordEngineReload(order);
        doAnswer(
                        invocation -> {
                            order.add("pending-write");
                            return null;
                        })
                .when(this.consumersIndex)
                .setConsumer(any());
        return this.synchronizerWith(
                this.stubSpaceServiceRecording(order), this.stubOverridesServiceRecording(order));
    }

    /**
     * A pass that resumes the phases a cut pass recorded redoes the content work that pass may not
     * have reached: the user's overrides are re-applied before anything is pushed, and the pending
     * phases are cleared only once the space hash is recalculated and the engines are told to reload.
     */
    public void testOnSyncComplete_resumedPass_redoesTheContentWork() throws Exception {
        List<String> order = new ArrayList<>();
        ConsumerRulesetService svc =
                this.serviceResuming(List.of("integrations", "rules", "detectors"), order);

        svc.onSyncComplete(false);

        Assert.assertEquals(List.of("apply", "hash", "engine", "pending-write"), order);
        ArgumentCaptor<LocalConsumer> captor = ArgumentCaptor.forClass(LocalConsumer.class);
        verify(this.consumersIndex).setConsumer(captor.capture());
        Assert.assertTrue(captor.getValue().getPendingSyncPhases().isEmpty());
    }

    /**
     * A pass cut while it recalculates the space hash keeps its phases pending, so the next pass
     * redoes the content work instead of finding nothing left to do.
     */
    public void testOnSyncComplete_passCutBeforeTheSpaceHash_keepsThePhasesPending()
            throws Exception {
        List<String> order = new ArrayList<>();
        this.mockExistingConsumerDoc(List.of("integrations", "rules", "detectors"));
        this.mockIndexResolution(name -> false);
        SpaceService spaceService = this.stubSpaceServiceRecording(order);
        doAnswer(
                        invocation -> {
                            throw new IllegalStateException("node closed");
                        })
                .when(spaceService)
                .calculateAndUpdate(any(), any());
        ConsumerRulesetService svc =
                this.synchronizerWith(spaceService, this.stubOverridesServiceRecording(order));

        expectThrows(IllegalStateException.class, () -> svc.onSyncComplete(false));

        verify(this.consumersIndex, never()).setConsumer(any());
    }

    /**
     * Only a failed detectors phase pending is not a resumed content change: the pass retries the
     * detectors without re-applying the overrides or reloading the space.
     */
    public void testOnSyncComplete_onlyDetectorsPending_skipsTheContentWork() throws Exception {
        List<String> order = new ArrayList<>();
        ConsumerRulesetService svc = this.serviceResuming(List.of("detectors"), order);

        svc.onSyncComplete(false);

        Assert.assertEquals(List.of("pending-write"), order);
    }

    // --- Detector existence check ----------------------------------------------------------

    /**
     * Builds a ruleset service with nothing pending and one integration that lists a rule, over the
     * given Security Analytics service and detector lookup. Every push succeeds.
     */
    @SuppressWarnings("unchecked")
    private ConsumerRulesetService serviceCheckingDetectors(
            SecurityAnalyticsServiceImpl sapServiceImpl, DetectorLookupService lookup) throws Exception {
        this.mockExistingConsumerDoc(Collections.emptyList());
        this.mockIndexResolution(name -> false);

        ConsumerRulesetService svc =
                new ConsumerRulesetService(
                        this.client,
                        this.consumersIndex,
                        this.environment,
                        this.spaceService,
                        sapServiceImpl,
                        this.userOverridesService);
        svc.setDetectorLookupService(lookup);

        Map<String, Map<String, Object>> integrations = new LinkedHashMap<>();
        integrations.put(
                "int-1",
                Map.of(
                        "document",
                        Map.of(
                                "id", "int-1",
                                "metadata", Map.of("title", "Test"),
                                "rules", List.of("rule-1"),
                                "detector", Map.of("source", List.of("wazuh-events-v5-test")))));
        this.mockResourcesBySpace(Constants.INDEX_INTEGRATIONS, integrations);
        this.mockResourcesBySpace(Constants.INDEX_RULES, Collections.emptyMap());

        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Object>>getArgument(3).onResponse(null);
                            return null;
                        })
                .when(sapServiceImpl)
                .upsertIntegration(any(), eq(Space.STANDARD), any(), any());
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Object>>getArgument(4).onResponse(null);
                            return null;
                        })
                .when(sapServiceImpl)
                .upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());
        when(sapServiceImpl.buildDetectorRequest(any(), eq(true), any()))
                .thenReturn(mock(WIndexDetectorRequest.class));
        return svc;
    }

    /** A detector lookup that reports the given ids as missing. */
    private DetectorLookupService lookupReportingMissing(Set<String> missing) {
        DetectorLookupService lookup = mock(DetectorLookupService.class);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Set<String>>>getArgument(1).onResponse(missing);
                            return null;
                        })
                .when(lookup)
                .findMissingDetectors(any(), any());
        return lookup;
    }

    /**
     * The state of #1674: offsets in sync, nothing pending, and no detectors in Security Analytics. A
     * pass with nothing new to sync finds the missing detector and syncs all three phases again,
     * since the integration and rules may be gone with it.
     */
    public void testOnSyncComplete_missingDetector_syncsEveryPhaseAgain() throws Exception {
        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        DetectorLookupService lookup = this.lookupReportingMissing(Set.of("int-1"));
        ConsumerRulesetService svc = this.serviceCheckingDetectors(sapServiceImpl, lookup);

        svc.onSyncComplete(false);

        verify(lookup).findMissingDetectors(eq(Set.of("int-1")), any());
        verify(sapServiceImpl).upsertIntegration(any(), eq(Space.STANDARD), any(), any());
        verify(this.spaceService)
                .getResourcesBySpace(eq(Constants.INDEX_RULES), eq(Space.STANDARD), any(), any());
        verify(sapServiceImpl).upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());
        // The integrations are read once, for the check and the phases alike.
        verify(this.spaceService)
                .getResourcesBySpace(eq(Constants.INDEX_INTEGRATIONS), eq(Space.STANDARD), any(), any());
        // The detectors may have gone with a pass cut before the content work, so it is redone too.
        verify(this.userOverridesService).apply(eq(Space.STANDARD.toString()), any());
        verify(this.spaceService).calculateAndUpdate(eq(List.of(Space.STANDARD.toString())), any());
        // Everything succeeded and nothing was pending before: the document is left as it is.
        verify(this.consumersIndex, never()).setConsumer(any());
    }

    /** A missing detector that cannot be created again is left pending, like any failed phase. */
    public void testOnSyncComplete_missingDetectorFailsAgain_leavesDetectorsPending()
            throws Exception {
        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        ConsumerRulesetService svc =
                this.serviceCheckingDetectors(sapServiceImpl, this.lookupReportingMissing(Set.of("int-1")));
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Object>>getArgument(4)
                                    .onFailure(new RuntimeException("still broken"));
                            return null;
                        })
                .when(sapServiceImpl)
                .upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());

        svc.onSyncComplete(false);

        ArgumentCaptor<LocalConsumer> captor = ArgumentCaptor.forClass(LocalConsumer.class);
        verify(this.consumersIndex).setConsumer(captor.capture());
        Assert.assertEquals(List.of("detectors"), captor.getValue().getPendingSyncPhases());
    }

    /** With every detector in place, a pass with nothing to sync pushes nothing. */
    public void testOnSyncComplete_detectorsPresent_pushesNothing() throws Exception {
        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        ConsumerRulesetService svc =
                this.serviceCheckingDetectors(sapServiceImpl, this.lookupReportingMissing(Set.of()));

        svc.onSyncComplete(false);

        verify(sapServiceImpl, never()).upsertIntegration(any(), any(), any(), any());
        verify(sapServiceImpl, never()).upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());
        verify(this.consumersIndex, never()).setConsumer(any());
    }

    /**
     * An integration whose rules are all disabled builds no detector, so its absence is not a missing
     * detector; otherwise every pass would sync everything again.
     */
    public void testOnSyncComplete_absentDetectorThatWouldNotBeBuilt_isNotMissing() throws Exception {
        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        ConsumerRulesetService svc =
                this.serviceCheckingDetectors(sapServiceImpl, this.lookupReportingMissing(Set.of("int-1")));
        when(sapServiceImpl.buildDetectorRequest(any(), eq(true), any())).thenReturn(null);

        svc.onSyncComplete(false);

        verify(sapServiceImpl, never()).upsertIntegration(any(), any(), any(), any());
        verify(sapServiceImpl, never()).upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());
    }

    /** A failed check falls back to the pending phases alone: it neither pushes nor records. */
    public void testOnSyncComplete_detectorCheckFails_pushesNothing() throws Exception {
        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        DetectorLookupService lookup = mock(DetectorLookupService.class);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Set<String>>>getArgument(1)
                                    .onFailure(new RuntimeException("shard failure"));
                            return null;
                        })
                .when(lookup)
                .findMissingDetectors(any(), any());
        ConsumerRulesetService svc = this.serviceCheckingDetectors(sapServiceImpl, lookup);

        svc.onSyncComplete(false);

        verify(sapServiceImpl, never()).upsertIntegration(any(), any(), any(), any());
        verify(sapServiceImpl, never()).upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());
        verify(this.consumersIndex, never()).setConsumer(any());
    }

    /** A pass that updated the content syncs every phase anyway, so it does not check. */
    public void testOnSyncComplete_updated_skipsTheCheck() throws Exception {
        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        DetectorLookupService lookup = this.lookupReportingMissing(Set.of("int-1"));
        ConsumerRulesetService svc = this.serviceCheckingDetectors(sapServiceImpl, lookup);

        svc.onSyncComplete(true);

        verifyNoInteractions(lookup);
        verify(sapServiceImpl).upsertDetectorAsync(any(), anyBoolean(), any(), any(), any());
    }

    /** With detector creation disabled there are no detectors to expect, so nothing is checked. */
    public void testOnSyncComplete_detectorsDisabled_skipsTheCheck() throws Exception {
        SecurityAnalyticsServiceImpl sapServiceImpl = mock(SecurityAnalyticsServiceImpl.class);
        DetectorLookupService lookup = this.lookupReportingMissing(Set.of("int-1"));
        ConsumerRulesetService svc = this.serviceCheckingDetectors(sapServiceImpl, lookup);
        PluginSettings.resetForTesting();
        try {
            PluginSettings.getInstance(
                    Settings.builder().put(PluginSettings.CREATE_DETECTORS.getKey(), false).build());

            svc.onSyncComplete(false);

            verifyNoInteractions(lookup);
            verify(sapServiceImpl, never()).upsertIntegration(any(), any(), any(), any());
        } finally {
            PluginSettings.resetForTesting();
            PluginSettings.getInstance(Settings.EMPTY);
        }
    }

    /**
     * The ruleset empties only the Standard space, and does it through the Security Analytics and
     * space services this consumer was given, so a deployment running Security Analytics in mock mode
     * wipes through that same mock.
     *
     * <p>This is the decision issue #1773 was about: returning the index-clearing wiper here deletes
     * and recreates every index, and takes the Draft, Test and Custom spaces and the user overrides
     * registry with them.
     */
    public void testTheRulesetWiperDeletesOnlyTheStandardSpace() {
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Object>>getArgument(1).onResponse(null);
                            return null;
                        })
                .when(this.securityAnalyticsService)
                .deleteSpaceResources(any(Space.class), any());
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Void>>getArgument(1).onResponse(null);
                            return null;
                        })
                .when(this.spaceService)
                .deleteSpaceResources(any(Space.class), any());
        ContentIndex index = mock(ContentIndex.class);

        ContentWiper wiper = this.synchronizer.contentWiper(Map.of("rule", index));
        assertTrue(
                "the ruleset must not wipe by replacing its indices", wiper instanceof StandardSpaceWiper);
        assertTrue(wiper.wipe());

        verify(this.securityAnalyticsService).deleteSpaceResources(eq(Space.STANDARD), any());
        verify(this.spaceService).deleteSpaceResources(eq(Space.STANDARD), any());
        verify(index, never()).clear();
    }

    // --- Reconciliation of the standard space (#1818) ----------------------------------------

    /** A reconciler that reports the given outcome and counts how often it was asked. */
    private static final class RecordingReconciler extends StandardSpaceReconciler {
        private final List<StandardSpaceReconciler.Result> outcomes;
        private final List<String> order;
        private int calls;

        private RecordingReconciler(List<StandardSpaceReconciler.Result> outcomes, List<String> order) {
            super(null, null);
            this.outcomes = outcomes;
            this.order = order;
        }

        @Override
        Result reconcile() {
            if (this.order != null) {
                this.order.add("reconcile");
            }
            int index = Math.min(this.calls, this.outcomes.size() - 1);
            this.calls++;
            return this.outcomes.get(index);
        }
    }

    private static StandardSpaceReconciler.Result reconciled(String... pending) {
        return new StandardSpaceReconciler.Result(Set.of(pending), 0, 0, 0, true);
    }

    /** A pass that never compared the two sides: it knows of no failure, not that there is none. */
    private static StandardSpaceReconciler.Result abstained() {
        return StandardSpaceReconciler.Result.abstained();
    }

    /**
     * The reconciliation has to run even on a pass with nothing to sync and nothing pending. A
     * deletion that failed changes neither of those, so gating it on either would mean the early
     * return takes the pass out and the deletion is never retried -- which is the whole of C1.
     */
    public void testOnSyncComplete_passWithNothingToSyncStillReconciles() throws Exception {
        this.mockExistingConsumerDoc(List.of());
        RecordingReconciler reconciler =
                new RecordingReconciler(List.of(StandardSpaceReconciler.Result.nothing()), null);
        this.synchronizer.setStandardSpaceReconciler(reconciler);

        this.synchronizer.onSyncComplete(false);

        Assert.assertEquals(
                "an idle pass must still reconcile, or a failed deletion is never retried",
                1,
                reconciler.calls);
    }

    /**
     * On a pass that does sync, the reconciliation runs after the upserts: a resource that is both
     * pushed and reconciled is then replaced rather than left missing in between, and a change of
     * consumer keeps detecting throughout the transition.
     */
    public void testOnSyncComplete_reconciliationRunsAfterTheUpserts() throws Exception {
        List<String> order = new java.util.ArrayList<>();
        recordEngineReload(order);
        ConsumerRulesetService service =
                synchronizerWith(stubSpaceServiceRecording(order), stubOverridesServiceRecording(order));
        RecordingReconciler reconciler =
                new RecordingReconciler(List.of(StandardSpaceReconciler.Result.nothing()), order);
        service.setStandardSpaceReconciler(reconciler);

        service.onSyncComplete(true);

        Assert.assertEquals(1, reconciler.calls);
        Assert.assertTrue(
                "the reconciliation must come after the overrides have been merged in",
                order.indexOf("apply") < order.indexOf("reconcile"));
    }

    /**
     * A resource Security Analytics will not let go would be retried on every scheduled pass, by
     * default hourly, and would write one error line each time. It is reported in full the first time
     * and the repeats stay at debug.
     */
    public void testOnSyncComplete_theSameReconciliationFailureIsReportedOnce() throws Exception {
        this.mockExistingConsumerDoc(List.of());
        this.synchronizer.setStandardSpaceReconciler(
                new RecordingReconciler(List.of(reconciled("rule-stuck")), null));

        try (CapturingAppender appender = CapturingAppender.attach(ConsumerRulesetService.class)) {
            this.synchronizer.onSyncComplete(false);
            Assert.assertEquals("the first failure must be reported", 1, appender.count(Level.ERROR));

            this.synchronizer.onSyncComplete(false);
            Assert.assertEquals(
                    "the same failure must not be reported again", 1, appender.count(Level.ERROR));
        }
    }

    /** A different set of failures is news, so it is reported again. */
    public void testOnSyncComplete_aDifferentReconciliationFailureIsReportedAgain() throws Exception {
        this.mockExistingConsumerDoc(List.of());
        this.synchronizer.setStandardSpaceReconciler(
                new RecordingReconciler(
                        List.of(reconciled("rule-stuck"), reconciled("rule-stuck", "integration-stuck")),
                        null));

        try (CapturingAppender appender = CapturingAppender.attach(ConsumerRulesetService.class)) {
            this.synchronizer.onSyncComplete(false);
            this.synchronizer.onSyncComplete(false);

            Assert.assertEquals(
                    "a failure set that grew must be reported", 2, appender.count(Level.ERROR));
        }
    }

    /** And once everything goes through, the memory is cleared, so a relapse is reported afresh. */
    public void testOnSyncComplete_aRelapseAfterASuccessIsReportedAgain() throws Exception {
        this.mockExistingConsumerDoc(List.of());
        this.synchronizer.setStandardSpaceReconciler(
                new RecordingReconciler(
                        List.of(
                                reconciled("rule-stuck"),
                                StandardSpaceReconciler.Result.nothing(),
                                reconciled("rule-stuck")),
                        null));

        try (CapturingAppender appender = CapturingAppender.attach(ConsumerRulesetService.class)) {
            this.synchronizer.onSyncComplete(false);
            this.synchronizer.onSyncComplete(false);
            this.synchronizer.onSyncComplete(false);

            Assert.assertEquals(2, appender.count(Level.ERROR));
        }
    }

    /**
     * A pass that abstained must not clear the memory of what was already reported.
     *
     * <p>Abstaining means the two sides were never compared, so the pass knows of no failure rather
     * than knowing there is none. Reading it as a success makes an intermittent read re-report the
     * same resources, and ask for another immediate retry, every time it recovers.
     */
    public void testOnSyncComplete_abstainingDoesNotForgetWhatWasAlreadyReported() throws Exception {
        this.mockExistingConsumerDoc(List.of());
        this.synchronizer.setStandardSpaceReconciler(
                new RecordingReconciler(
                        List.of(reconciled("rule-stuck"), abstained(), reconciled("rule-stuck")), null));

        try (CapturingAppender appender = CapturingAppender.attach(ConsumerRulesetService.class)) {
            this.synchronizer.onSyncComplete(false);
            this.synchronizer.onSyncComplete(false);
            this.synchronizer.onSyncComplete(false);

            Assert.assertEquals(
                    "the same failure after an abstention is still the same failure",
                    1,
                    appender.count(Level.ERROR));
        }
    }

    /**
     * A reconciliation that could not delete everything asks the sync job for its one immediate
     * retry, rather than leaving the resource behind for a full sync interval -- 60 minutes by
     * default. Same reasoning as the pending phases, and what the reviewer asked for on #1773.
     */
    @SuppressWarnings("unchecked")
    public void testSynchronize_pendingReconciliationRequestsImmediateRetry() throws Exception {
        this.mockExistingConsumerDoc(List.of());
        this.mockIndexResolution(name -> false);

        ConsumerRulesetService svc =
                new ConsumerRulesetService(
                        this.client,
                        this.consumersIndex,
                        this.environment,
                        this.spaceService,
                        this.securityAnalyticsService,
                        this.userOverridesService);
        svc.setStandardSpaceReconciler(
                new RecordingReconciler(List.of(reconciled("rule-stuck")), null));

        ConsumerService consumerService = mock(ConsumerService.class);
        when(consumerService.getLocalConsumer())
                .thenReturn(
                        new LocalConsumer(
                                "ctx",
                                "name",
                                "cti:catalog:consumer:ruleset",
                                "",
                                true,
                                LocalConsumer.Status.READY,
                                100L,
                                100L,
                                List.of()));
        svc.setConsumerService(consumerService);

        Assert.assertTrue(
                "a pass that could not finish deleting must request an immediate retry", svc.synchronize());
    }

    /** Nothing left over means nothing to report and no retry to ask for. */
    @SuppressWarnings("unchecked")
    public void testSynchronize_cleanReconciliationRequestsNoRetry() throws Exception {
        this.mockExistingConsumerDoc(List.of());
        this.mockIndexResolution(name -> false);

        ConsumerRulesetService svc =
                new ConsumerRulesetService(
                        this.client,
                        this.consumersIndex,
                        this.environment,
                        this.spaceService,
                        this.securityAnalyticsService,
                        this.userOverridesService);
        svc.setStandardSpaceReconciler(
                new RecordingReconciler(List.of(StandardSpaceReconciler.Result.nothing()), null));

        ConsumerService consumerService = mock(ConsumerService.class);
        when(consumerService.getLocalConsumer())
                .thenReturn(
                        new LocalConsumer(
                                "ctx",
                                "name",
                                "cti:catalog:consumer:ruleset",
                                "",
                                true,
                                LocalConsumer.Status.READY,
                                100L,
                                100L,
                                List.of()));
        svc.setConsumerService(consumerService);

        Assert.assertFalse(svc.synchronize());
    }
}
