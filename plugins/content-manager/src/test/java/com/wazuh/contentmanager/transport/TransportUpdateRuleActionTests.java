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
package com.wazuh.contentmanager.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.apache.lucene.search.TotalHits;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.ActionType;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetRequestBuilder;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.common.SuppressForbidden;
import org.opensearch.common.action.ActionFuture;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.rest.RestRequest;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;

import com.wazuh.contentmanager.action.ContentResponse;
import com.wazuh.contentmanager.action.ContentUpdateRequest;
import com.wazuh.contentmanager.cti.catalog.index.ContentIndex;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.model.UserOverrides;
import com.wazuh.contentmanager.cti.catalog.service.DetectorLookupService;
import com.wazuh.contentmanager.cti.catalog.service.UserOverridesService;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.securityanalytics.action.WIndexCustomRuleRequest;
import com.wazuh.securityanalytics.action.WIndexRuleRequest;
import org.mockito.ArgumentCaptor;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Unit tests for {@link TransportUpdateRuleAction}. */
public class TransportUpdateRuleActionTests extends OpenSearchTestCase {

    private static final String RULE_ID = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";

    private static final Map<String, Object> STORED_RULE =
            Map.of(
                    Constants.KEY_ID,
                    RULE_ID,
                    Constants.KEY_ENABLED,
                    true,
                    Constants.KEY_METADATA,
                    Map.of(Constants.KEY_TITLE, "Stored rule", Constants.KEY_AUTHOR, "Tester"),
                    Constants.KEY_LOGSOURCE,
                    Map.of(Constants.KEY_PRODUCT, "test-product"));

    private static final String UPDATE_PAYLOAD =
            "{\"type\":\"rule\",\"resource\":{\"enabled\":true,"
                    + "\"metadata\":{\"title\":\"Updated rule\",\"author\":\"Tester\"},"
                    + "\"logsource\":{\"product\":\"test-product\"}}}";

    private Client client;
    private ThreadContext threadContext;
    private TransportUpdateRuleAction action;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        TransportUpdateRuleActionTests.clearPluginSettingsInstance();
        PluginSettings.getInstance(
                Settings.builder().put("plugins.content_manager.engine.mock", false).build());
        this.client = mock(Client.class);
        ThreadPool threadPool = mock(ThreadPool.class);
        this.threadContext = new ThreadContext(Settings.EMPTY);
        when(threadPool.getThreadContext()).thenReturn(this.threadContext);
        when(this.client.threadPool()).thenReturn(threadPool);
        TransportService transportService = mock(TransportService.class);
        when(transportService.getThreadPool()).thenReturn(threadPool);
        this.action =
                new TransportUpdateRuleAction(
                        transportService,
                        mock(ActionFilters.class),
                        this.client,
                        mock(EngineService.class),
                        mock(UserOverridesService.class));
    }

    @After
    @Override
    public void tearDown() throws Exception {
        TransportUpdateRuleActionTests.clearPluginSettingsInstance();
        super.tearDown();
    }

    @SuppressForbidden(reason = "Unit test reset")
    private static void clearPluginSettingsInstance() throws Exception {
        Field instance = PluginSettings.class.getDeclaredField("INSTANCE");
        instance.setAccessible(true);
        instance.set(null, null);
    }

    private static SearchResponse searchResponse(long total) {
        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits())
                .thenReturn(
                        new SearchHits(
                                new SearchHit[0], new TotalHits(total, TotalHits.Relation.EQUAL_TO), 0.0f));
        return response;
    }

    /**
     * Stubs what a rule update reads before it writes: the draft policy, the stored rule (in draft),
     * and no other rule with the new title. Every read of the stored rule answers {@code stored}.
     */
    @SuppressWarnings("unchecked")
    private void stubRuleUpdateReads(GetResponse stored) {
        SearchResponse draftPolicy = TransportUpdateRuleActionTests.searchResponse(1);
        SearchResponse noRules = TransportUpdateRuleActionTests.searchResponse(0);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(draftPolicy);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any(ActionListener.class));
        ActionFuture<SearchResponse> noDuplicate = mock(ActionFuture.class);
        when(noDuplicate.actionGet()).thenReturn(noRules);
        when(this.client.search(any(SearchRequest.class))).thenReturn(noDuplicate);

        GetRequestBuilder getBuilder = mock(GetRequestBuilder.class);
        when(getBuilder.setFetchSource(false)).thenReturn(getBuilder);
        when(getBuilder.get()).thenReturn(stored);
        when(this.client.prepareGet(anyString(), anyString())).thenReturn(getBuilder);
        ActionFuture<GetResponse> storedFuture = mock(ActionFuture.class);
        when(storedFuture.actionGet()).thenReturn(stored);
        when(this.client.get(any(GetRequest.class))).thenReturn(storedFuture);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<GetResponse>>getArgument(1).onResponse(stored);
                            return null;
                        })
                .when(this.client)
                .get(any(GetRequest.class), any(ActionListener.class));
    }

    /**
     * A user who may write the rule to Security Analytics but not to {@code wazuh-threatintel-rules}
     * is refused, and Security Analytics gets back the version the content still holds. The restore
     * is sent as the plugin; the update itself was the caller's.
     */
    @SuppressWarnings("unchecked")
    public void testRefusedContentWriteRestoresTheStoredRuleAsThePlugin() throws Exception {
        GetResponse stored = mock(GetResponse.class);
        when(stored.isExists()).thenReturn(true);
        Map<String, Object> source =
                Map.of(
                        Constants.KEY_SPACE,
                        Map.of(Constants.KEY_NAME, "draft"),
                        Constants.KEY_DOCUMENT,
                        STORED_RULE);
        when(stored.getSourceAsMap()).thenReturn(source);
        when(stored.getSourceAsString())
                .thenReturn(
                        "{\"space\":{\"name\":\"draft\"},\"document\":{\"id\":\""
                                + RULE_ID
                                + "\",\"metadata\":{\"title\":\"Stored rule\",\"author\":\"Tester\"}}}");
        this.stubRuleUpdateReads(stored);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onFailure(
                                            new OpenSearchSecurityException(
                                                    "no permissions for [indices:data/write/index]", RestStatus.FORBIDDEN));
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any(ActionListener.class));
        List<String> sentToSecurityAnalytics = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            ActionType<?> sent = invocation.getArgument(0);
                            WIndexCustomRuleRequest request = invocation.getArgument(1);
                            String title =
                                    request.getRule().contains("Updated rule") ? "Updated rule" : "Stored rule";
                            sentToSecurityAnalytics.add(
                                    sent.name()
                                            + " "
                                            + request.getMethod()
                                            + " '"
                                            + title
                                            + "' as "
                                            + this.threadContext.getTransient("caller"));
                            invocation.<ActionListener<Object>>getArgument(2).onResponse(null);
                            return null;
                        })
                .when(this.client)
                .execute(any(ActionType.class), argThat(r -> r instanceof WIndexCustomRuleRequest), any());
        this.threadContext.putTransient("caller", "the-caller");

        AtomicReference<ContentResponse> response = new AtomicReference<>();
        this.action.doExecute(
                mock(Task.class),
                new ContentUpdateRequest(
                        RestRequest.Method.PUT,
                        RULE_ID,
                        UPDATE_PAYLOAD.getBytes(StandardCharsets.UTF_8),
                        "json"),
                ActionListener.wrap(response::set, e -> Assert.fail(e.getMessage())));

        Assert.assertEquals(RestStatus.FORBIDDEN, response.get().getStatus());
        Assert.assertEquals(
                List.of(
                        "cluster:admin/wazuh/securityanalytics/rule/custom/write PUT 'Updated rule' as the-caller",
                        "cluster:admin/wazuh/securityanalytics/rule/custom/write PUT 'Stored rule' as null"),
                sentToSecurityAnalytics);
        Assert.assertEquals("the-caller", this.threadContext.getTransient("caller"));
    }

    // --- Standard rules: enabled only ---------------------------------------------------------

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String STANDARD_RULE_SOURCE =
            "{\"space\":{\"name\":\"standard\"},\"offset\":42,\"hash\":{\"sha256\":\"cti\"},"
                    + "\"document\":{\"id\":\""
                    + RULE_ID
                    + "\",\"enabled\":true,\"level\":\"high\","
                    + "\"metadata\":{\"title\":\"CTI rule\",\"author\":\"Wazuh\",\"modified\":\"2026-01-01\"},"
                    + "\"logsource\":{\"product\":\"test-product\"},"
                    + "\"detection\":{\"condition\":\"selection\"}}}";

    private static JsonNode json(String text) throws Exception {
        return MAPPER.readTree(text);
    }

    /** A Standard rule takes {@code enabled} and nothing else; the refusal names what was extra. */
    public void testAStandardRuleRefusesAnyFieldButEnabled() throws Exception {
        RestResponse refused =
                TransportUpdateRuleAction.validateStandardToggle(
                        RULE_ID, json("{\"id\":\"x\",\"enabled\":false,\"level\":\"low\",\"metadata\":{}}"));

        Assert.assertEquals(400, refused.getStatus());
        Assert.assertTrue(refused.getMessage(), refused.getMessage().contains("[level, metadata]"));
    }

    /** {@code enabled} must be a boolean, not a string that looks like one. */
    public void testAStandardRuleNeedsABooleanEnabled() throws Exception {
        RestResponse refused =
                TransportUpdateRuleAction.validateStandardToggle(
                        RULE_ID, json("{\"id\":\"x\",\"enabled\":\"false\"}"));

        Assert.assertEquals(400, refused.getStatus());
    }

    /** A plain toggle passes. */
    public void testAPlainToggleOfAStandardRuleIsAccepted() throws Exception {
        Assert.assertNull(
                TransportUpdateRuleAction.validateStandardToggle(
                        RULE_ID, json("{\"id\":\"x\",\"enabled\":false}")));
    }

    /**
     * The update of a Standard rule keeps the stored rule as CTI published it, timestamps included,
     * and changes {@code enabled} only.
     */
    public void testAStandardRuleKeepsItsStoredContent() throws Exception {
        ContentIndex index = mock(ContentIndex.class);
        when(index.getDocument(RULE_ID)).thenReturn(json(STANDARD_RULE_SOURCE));
        ObjectNode resource = (ObjectNode) json("{\"id\":\"" + RULE_ID + "\",\"enabled\":false}");
        resource.putObject("metadata").put("modified", "2026-12-03T00:00:00Z");

        Assert.assertNull(this.action.preserveMetadata(index, RULE_ID, resource, Space.STANDARD));

        ObjectNode expected = (ObjectNode) json(STANDARD_RULE_SOURCE).get("document").deepCopy();
        expected.put("enabled", false);
        Assert.assertEquals(expected, resource);
    }

    // --- Standard rules: the registry, the last-rule check, the order of the writes ------------

    /** What the tests' registry holds, and what each collaborator was asked to do, in order. */
    private final List<String> events = new ArrayList<>();

    private UserOverrides registryState = new UserOverrides(null, null, null, new ArrayList<>());

    /**
     * A registry that applies each mutator to {@link #registryState} and records it, or fails every
     * write with {@code failure} when it is not {@code null}.
     */
    @SuppressWarnings("unchecked")
    private UserOverridesService registry(Exception failure) {
        UserOverridesService registry = mock(UserOverridesService.class);
        doAnswer(
                        invocation -> {
                            ActionListener<Void> listener = invocation.getArgument(2);
                            if (failure != null) {
                                this.events.add("registry failed");
                                listener.onFailure(failure);
                                return null;
                            }
                            UnaryOperator<UserOverrides> mutator = invocation.getArgument(1);
                            this.registryState = mutator.apply(this.registryState);
                            this.events.add("registry " + this.recordedEntry());
                            listener.onResponse(null);
                            return null;
                        })
                .when(registry)
                .updateUntilApplied(any(), any(), any());
        return registry;
    }

    /** The registry entry of the test rule, as {@code offset=N}, or {@code none}. */
    private String recordedEntry() {
        return this.registryState.getRules().stream()
                .filter(entry -> RULE_ID.equals(entry.getId()))
                .findFirst()
                .map(entry -> "offset=" + entry.getOffset())
                .orElse("none");
    }

    /**
     * Stubs what a Standard update reaches after validation: the integrations that list the rule
     * (one, titled {@code windows-defender}, with {@code rules}), Security Analytics answering {@code
     * sapFailure} or success, and the content write answering {@code indexFailure} or success.
     */
    @SuppressWarnings("unchecked")
    private void stubStandardWrites(
            List<String> integrationRules, Exception sapFailure, Exception indexFailure)
            throws Exception {
        SearchResponse draftPolicy = TransportUpdateRuleActionTests.searchResponse(1);
        SearchHit integration = new SearchHit(0, "int-1", null, null);
        integration.sourceRef(
                new org.opensearch.core.common.bytes.BytesArray(
                        MAPPER.writeValueAsString(
                                Map.of(
                                        "document",
                                        Map.of(
                                                "metadata",
                                                Map.of("title", "windows-defender"),
                                                "rules",
                                                integrationRules)))));
        SearchResponse integrations = mock(SearchResponse.class);
        when(integrations.getHits())
                .thenReturn(
                        new SearchHits(
                                integrationRules.isEmpty() ? new SearchHit[0] : new SearchHit[] {integration},
                                new TotalHits(integrationRules.isEmpty() ? 0 : 1, TotalHits.Relation.EQUAL_TO),
                                1.0f));
        doAnswer(
                        invocation -> {
                            SearchRequest request = invocation.getArgument(0);
                            boolean isIntegrations =
                                    List.of(request.indices()).contains(Constants.INDEX_INTEGRATIONS)
                                            && request.source().toString().contains(RULE_ID);
                            if (isIntegrations) {
                                this.events.add("integrations read");
                            }
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onResponse(isIntegrations ? integrations : draftPolicy);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            WIndexRuleRequest request = invocation.getArgument(1);
                            boolean enabled = MAPPER.readTree(request.getRule()).path("enabled").asBoolean();
                            this.events.add("sap enabled=" + enabled);
                            ActionListener<Object> listener = invocation.getArgument(2);
                            if (sapFailure != null
                                    && this.events.stream().noneMatch(e -> e.startsWith("index"))) {
                                listener.onFailure(sapFailure);
                            } else {
                                listener.onResponse(null);
                            }
                            return null;
                        })
                .when(this.client)
                .execute(any(ActionType.class), argThat(r -> r instanceof WIndexRuleRequest), any());
        doAnswer(
                        invocation -> {
                            this.events.add("index");
                            ActionListener<IndexResponse> listener = invocation.getArgument(1);
                            if (indexFailure != null) {
                                listener.onFailure(indexFailure);
                            } else {
                                listener.onResponse(mock(IndexResponse.class));
                            }
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any(ActionListener.class));
    }

    /** An action whose rule state lookup answers {@code states}. */
    private TransportUpdateRuleAction actionWith(
            UserOverridesService registry, Map<String, Boolean> states) {
        DetectorLookupService lookup = mock(DetectorLookupService.class);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Map<String, Boolean>>>getArgument(2).onResponse(states);
                            return null;
                        })
                .when(lookup)
                .fetchRuleEnabledStates(any(), any(), any());
        return new TransportUpdateRuleAction(
                mock(TransportService.class),
                mock(ActionFilters.class),
                this.client,
                mock(EngineService.class),
                registry,
                lookup);
    }

    /**
     * Disabling the last enabled rule of a Standard integration is refused, whatever its detector
     * does, before anything is written: Security Analytics would no longer accept that detector, so
     * neither the integration toggle nor its detector's Stop and Start would work.
     */
    @SuppressWarnings("unchecked")
    public void testDisablingTheLastEnabledRuleOfAnIntegrationIsRefused() throws Exception {
        this.stubRuleUpdateReads(this.storedResponse(STANDARD_RULE_SOURCE));
        this.stubStandardWrites(List.of(RULE_ID, "r2"), null, null);
        UserOverridesService registry = this.registry(null);

        ContentResponse response =
                this.update(
                        this.actionWith(registry, Map.of(RULE_ID, true, "r2", false)),
                        "{\"type\":\"rule\",\"resource\":{\"enabled\":false}}");

        Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        Assert.assertTrue(response.getMessage(), response.getMessage().contains("[windows-defender]"));
        Assert.assertEquals(List.of("integrations read"), this.events);
        verifyNoInteractions(registry);
    }

    /** The rejection names every integration left without an enabled rule, in order. */
    public void testTheRejectionNamesEveryIntegrationLeftEmpty() {
        List<TransportUpdateRuleAction.IntegrationRules> integrations =
                List.of(
                        new TransportUpdateRuleAction.IntegrationRules("windows", List.of(RULE_ID)),
                        new TransportUpdateRuleAction.IntegrationRules("azure", List.of(RULE_ID, "r2")),
                        new TransportUpdateRuleAction.IntegrationRules("kept", List.of(RULE_ID, "r3")));

        RestResponse refused =
                TransportUpdateRuleAction.rejectionMessage(
                        RULE_ID, integrations, Map.of(RULE_ID, true, "r2", false, "r3", true));

        Assert.assertEquals(400, refused.getStatus());
        Assert.assertTrue(refused.getMessage(), refused.getMessage().contains("[azure, windows]"));
    }

    /**
     * An integration that keeps an enabled rule, or that had none to begin with, does not block the
     * request.
     */
    public void testNoRejectionWhenTheIntegrationKeepsAnEnabledRuleOrHadNone() {
        Assert.assertNull(
                TransportUpdateRuleAction.rejectionMessage(
                        RULE_ID,
                        List.of(new TransportUpdateRuleAction.IntegrationRules("i", List.of(RULE_ID, "r2"))),
                        Map.of(RULE_ID, true, "r2", true)));
        Assert.assertNull(
                TransportUpdateRuleAction.rejectionMessage(
                        RULE_ID,
                        List.of(new TransportUpdateRuleAction.IntegrationRules("i", List.of(RULE_ID))),
                        Map.of(RULE_ID, false)));
    }

    /**
     * The choice is recorded before the rule changes anywhere else, with the CTI offset the rule has,
     * then sent to Security Analytics, then written to the content.
     */
    @SuppressWarnings("unchecked")
    public void testTheChoiceIsRecordedBeforeTheRuleChanges() throws Exception {
        this.stubRuleUpdateReads(this.storedResponse(STANDARD_RULE_SOURCE));
        this.stubStandardWrites(List.of(RULE_ID, "r2"), null, null);
        TransportUpdateRuleAction target =
                this.actionWith(this.registry(null), Map.of(RULE_ID, true, "r2", true));

        try {
            this.update(target, "{\"type\":\"rule\",\"resource\":{\"enabled\":false}}");
        } catch (Exception | AssertionError ignored) {
            // The space hash recalculation after the write is not stubbed: only the order matters here.
        }

        Assert.assertEquals(
                List.of("integrations read", "registry offset=42", "sap enabled=false", "index"),
                this.events.subList(0, Math.min(4, this.events.size())));
    }

    /** Enabling a rule needs no check: it cannot leave an integration without an enabled rule. */
    @SuppressWarnings("unchecked")
    public void testEnablingIsNotChecked() throws Exception {
        this.stubRuleUpdateReads(this.storedResponse(STANDARD_RULE_SOURCE));
        this.stubStandardWrites(List.of(RULE_ID), null, null);
        this.registryState =
                new UserOverrides(
                        null,
                        null,
                        null,
                        new ArrayList<>(List.of(new UserOverrides.RuleOverride(RULE_ID, 7L))));

        try {
            this.update(
                    this.actionWith(this.registry(null), Map.of()),
                    "{\"type\":\"rule\",\"resource\":{\"enabled\":true}}");
        } catch (Exception | AssertionError ignored) {
            // As above.
        }

        Assert.assertEquals(
                List.of("registry none", "sap enabled=true", "index"),
                this.events.subList(0, Math.min(3, this.events.size())));
    }

    /**
     * A choice that cannot be recorded is refused with nothing changed: answering it would let the
     * next rebuild of the space undo it.
     */
    @SuppressWarnings("unchecked")
    public void testAChoiceThatCannotBeRecordedIsRefused() throws Exception {
        this.stubRuleUpdateReads(this.storedResponse(STANDARD_RULE_SOURCE));
        this.stubStandardWrites(List.of(RULE_ID, "r2"), null, null);

        ContentResponse response =
                this.update(
                        this.actionWith(
                                this.registry(new java.io.IOException("registry unavailable")),
                                Map.of(RULE_ID, true, "r2", true)),
                        "{\"type\":\"rule\",\"resource\":{\"enabled\":false}}");

        Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, response.getStatus());
        Assert.assertTrue(
                response.getMessage(), response.getMessage().contains("could not be recorded"));
        Assert.assertEquals(List.of("integrations read", "registry failed"), this.events);
    }

    /** When Security Analytics refuses the rule, the registry entry is put back as it was. */
    @SuppressWarnings("unchecked")
    public void testARefusalFromSecurityAnalyticsPutsTheEntryBack() throws Exception {
        this.stubRuleUpdateReads(this.storedResponse(STANDARD_RULE_SOURCE));
        this.stubStandardWrites(
                List.of(RULE_ID, "r2"),
                new OpenSearchSecurityException("no permissions", RestStatus.FORBIDDEN),
                null);

        ContentResponse response =
                this.update(
                        this.actionWith(this.registry(null), Map.of(RULE_ID, true, "r2", true)),
                        "{\"type\":\"rule\",\"resource\":{\"enabled\":false}}");

        Assert.assertEquals(RestStatus.FORBIDDEN, response.getStatus());
        Assert.assertEquals(
                List.of("integrations read", "registry offset=42", "sap enabled=false", "registry none"),
                this.events);
    }

    /** A check that cannot read the integrations refuses the request with nothing changed. */
    @SuppressWarnings("unchecked")
    public void testACheckThatCannotReadItsInputsRefusesTheRequest() throws Exception {
        this.stubRuleUpdateReads(this.storedResponse(STANDARD_RULE_SOURCE));
        this.stubStandardWrites(List.of(RULE_ID), null, null);
        DetectorLookupService lookup = mock(DetectorLookupService.class);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Map<String, Boolean>>>getArgument(2)
                                    .onFailure(new IllegalStateException("search failed"));
                            return null;
                        })
                .when(lookup)
                .fetchRuleEnabledStates(any(), any(), any());
        UserOverridesService registry = this.registry(null);
        TransportUpdateRuleAction target =
                new TransportUpdateRuleAction(
                        mock(TransportService.class),
                        mock(ActionFilters.class),
                        this.client,
                        mock(EngineService.class),
                        registry,
                        lookup);

        ContentResponse response =
                this.update(target, "{\"type\":\"rule\",\"resource\":{\"enabled\":false}}");

        Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, response.getStatus());
        verifyNoInteractions(registry);
        Assert.assertEquals(List.of("integrations read"), this.events);
    }

    private GetResponse storedResponse(String source) throws Exception {
        GetResponse stored = mock(GetResponse.class);
        when(stored.isExists()).thenReturn(true);
        when(stored.getSourceAsString()).thenReturn(source);
        @SuppressWarnings("unchecked")
        Map<String, Object> map = MAPPER.convertValue(json(source), Map.class);
        when(stored.getSourceAsMap()).thenReturn(map);
        return stored;
    }

    private ContentResponse update(TransportUpdateRuleAction target, String body) {
        AtomicReference<ContentResponse> response = new AtomicReference<>();
        target.doExecute(
                mock(Task.class),
                new ContentUpdateRequest(
                        RestRequest.Method.PUT, RULE_ID, body.getBytes(StandardCharsets.UTF_8), "json"),
                ActionListener.wrap(response::set, e -> Assert.fail(e.getMessage())));
        return response.get();
    }

    /** A Standard rule sent with any other field is refused before anything is written. */
    @SuppressWarnings("unchecked")
    public void testAStandardRuleEditIsRefusedBeforeAnyWrite() throws Exception {
        this.stubRuleUpdateReads(this.storedResponse(STANDARD_RULE_SOURCE));

        ContentResponse response =
                this.update(
                        this.action, "{\"type\":\"rule\",\"resource\":{\"enabled\":false,\"level\":\"low\"}}");

        Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        verify(this.client, never()).execute(any(ActionType.class), any(), any());
        verify(this.client, never()).index(any(IndexRequest.class), any(ActionListener.class));
    }

    /** Test and Custom rules keep the answer they had before Standard rules could be toggled. */
    public void testARuleOutsideDraftAndStandardKeepsItsAnswer() throws Exception {
        this.stubRuleUpdateReads(
                this.storedResponse(STANDARD_RULE_SOURCE.replace("\"standard\"", "\"custom\"")));

        ContentResponse response =
                this.update(this.action, "{\"type\":\"rule\",\"resource\":{\"enabled\":false}}");

        Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        Assert.assertEquals(
                "Rule with ID '" + RULE_ID + "' is not in draft space.", response.getMessage());
    }

    /**
     * Disabling a Standard rule sends it to Security Analytics as a Standard rule, and writes it with
     * its CTI offset and the rest of its content unchanged. When that write is refused, Security
     * Analytics gets the stored rule back, and the registry is put back in line with it.
     */
    @SuppressWarnings("unchecked")
    public void testARefusedContentWritePutsSecurityAnalyticsAndTheRegistryBack() throws Exception {
        this.stubRuleUpdateReads(this.storedResponse(STANDARD_RULE_SOURCE));
        this.stubStandardWrites(
                List.of(RULE_ID, "r2"),
                null,
                new OpenSearchSecurityException(
                        "no permissions for [indices:data/write/index]", RestStatus.FORBIDDEN));
        ArgumentCaptor<IndexRequest> indexed = ArgumentCaptor.forClass(IndexRequest.class);

        ContentResponse response =
                this.update(
                        this.actionWith(this.registry(null), Map.of(RULE_ID, true, "r2", true)),
                        "{\"type\":\"rule\",\"resource\":{\"enabled\":false}}");

        Assert.assertEquals(RestStatus.FORBIDDEN, response.getStatus());
        Assert.assertEquals(
                List.of(
                        "integrations read",
                        "registry offset=42",
                        "sap enabled=false",
                        "index",
                        "sap enabled=true",
                        "registry none"),
                this.events);
        verify(this.client).index(indexed.capture(), any(ActionListener.class));
        JsonNode written = MAPPER.readTree(indexed.getValue().source().utf8ToString());
        Assert.assertEquals(42L, written.path("offset").asLong());
        Assert.assertEquals("standard", written.path("space").path("name").asText());
        ObjectNode expected = (ObjectNode) json(STANDARD_RULE_SOURCE).get("document").deepCopy();
        expected.put("enabled", false);
        Assert.assertEquals(expected, written.get("document"));
    }
}
