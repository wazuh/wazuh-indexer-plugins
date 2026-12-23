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
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;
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
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import com.wazuh.contentmanager.action.ContentResponse;
import com.wazuh.contentmanager.action.ContentUpdateRequest;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.securityanalytics.action.WIndexCustomRuleRequest;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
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

    private static final String PARENT_TITLE = "test-product";

    private static final String UPDATE_PAYLOAD =
            TransportUpdateRuleActionTests.updatePayload("\"logsource\":{\"product\":\"test-product\"}");

    /** An update body with the given {@code logsource} member, or none if it is empty. */
    private static String updatePayload(String logsource) {
        return "{\"type\":\"rule\",\"resource\":{\"enabled\":true,"
                + "\"metadata\":{\"title\":\"Updated rule\",\"author\":\"Tester\"}"
                + (logsource.isEmpty() ? "" : "," + logsource)
                + "}}";
    }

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
                        transportService, mock(ActionFilters.class), this.client, mock(EngineService.class));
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

    /** The stored rule every read of it answers: in draft, with the parent's product. */
    private static GetResponse storedRule() {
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
        return stored;
    }

    /**
     * Stubs what a rule update reads before it writes: the draft policy, the stored rule (in draft),
     * no other rule with the new title, and the draft integration that lists the rule, titled {@code
     * parentTitle} ({@code null} for no such integration). Every read of the stored rule answers
     * {@code stored}.
     */
    @SuppressWarnings("unchecked")
    private void stubRuleUpdateReads(GetResponse stored, String parentTitle) {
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
        SearchHit[] parents = new SearchHit[0];
        if (parentTitle != null) {
            SearchHit parent = new SearchHit(0, "parent-integration", Map.of(), Map.of());
            parent.sourceRef(
                    new BytesArray("{\"document\":{\"metadata\":{\"title\":\"" + parentTitle + "\"}}}"));
            parents = new SearchHit[] {parent};
        }
        SearchResponse parentResponse = mock(SearchResponse.class);
        when(parentResponse.getHits())
                .thenReturn(
                        new SearchHits(
                                parents, new TotalHits(parents.length, TotalHits.Relation.EQUAL_TO), 0.0f));
        ActionFuture<SearchResponse> parentSearch = mock(ActionFuture.class);
        when(parentSearch.actionGet()).thenReturn(parentResponse);
        // Only the lookup of the draft integration that lists the rule gets the parent.
        QueryBuilder parentQuery =
                QueryBuilders.boolQuery()
                        .must(QueryBuilders.termQuery("document.rules", RULE_ID))
                        .filter(QueryBuilders.termQuery("space.name", "draft"));
        when(this.client.search(
                        argThat(
                                (SearchRequest r) ->
                                        r != null
                                                && Arrays.asList(r.indices()).equals(List.of(Constants.INDEX_INTEGRATIONS))
                                                && parentQuery.equals(r.source().query()))))
                .thenReturn(parentSearch);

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
     * An update whose content write fails with 403 after Security Analytics took the new version
     * answers 403, and Security Analytics gets back the version the content still holds. The restore
     * is sent as the plugin; the Security Analytics update itself was the caller's.
     */
    @SuppressWarnings("unchecked")
    public void testRefusedContentWriteRestoresTheStoredRuleAsThePlugin() throws Exception {
        this.stubRuleUpdateReads(TransportUpdateRuleActionTests.storedRule(), PARENT_TITLE);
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

    /** Sends {@code payload} as an update of the rule and returns the answer. */
    private ContentResponse update(String payload) {
        AtomicReference<ContentResponse> response = new AtomicReference<>();
        this.action.doExecute(
                mock(Task.class),
                new ContentUpdateRequest(
                        RestRequest.Method.PUT, RULE_ID, payload.getBytes(StandardCharsets.UTF_8), "json"),
                ActionListener.wrap(response::set, e -> Assert.fail(e.getMessage())));
        return response.get();
    }

    /**
     * Stubs the writes of an update so that they succeed: what is sent to Security Analytics (method
     * and whether it carries the parent's product) goes to {@code sentToSecurityAnalytics}, the ids
     * written to the content to {@code written}.
     */
    @SuppressWarnings("unchecked")
    private void stubWrites(List<String> sentToSecurityAnalytics, List<String> written) {
        doAnswer(
                        invocation -> {
                            WIndexCustomRuleRequest request = invocation.getArgument(1);
                            sentToSecurityAnalytics.add(
                                    request.getMethod()
                                            + " "
                                            + request.getRule().contains("\"" + PARENT_TITLE + "\""));
                            invocation.<ActionListener<Object>>getArgument(2).onResponse(null);
                            return null;
                        })
                .when(this.client)
                .execute(any(ActionType.class), argThat(r -> r instanceof WIndexCustomRuleRequest), any());
        doAnswer(
                        invocation -> {
                            written.add(invocation.<IndexRequest>getArgument(0).id());
                            invocation.<ActionListener<IndexResponse>>getArgument(1).onResponse(null);
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any(ActionListener.class));
    }

    /**
     * An update whose {@code logsource.product} is another integration's title is refused with the
     * create's message, and nothing is sent to Security Analytics or written.
     */
    public void testUpdateWithAnotherIntegrationsProductIsRefused() {
        this.stubRuleUpdateReads(TransportUpdateRuleActionTests.storedRule(), PARENT_TITLE);
        List<String> sentToSecurityAnalytics = new ArrayList<>();
        List<String> written = new ArrayList<>();
        this.stubWrites(sentToSecurityAnalytics, written);

        ContentResponse response =
                this.update(
                        TransportUpdateRuleActionTests.updatePayload(
                                "\"logsource\":{\"product\":\"other-integration\"}"));

        Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        Assert.assertEquals(
                "Rule logsource.product ('other-integration') must match the integration's"
                        + " metadata.title ('test-product').",
                response.getMessage());
        Assert.assertEquals(List.of(), sentToSecurityAnalytics);
        Assert.assertEquals(List.of(), written);
    }

    /**
     * An update with no {@code logsource}, or with a {@code product} that is missing, not a string or
     * empty, is refused with a 400 before Security Analytics is called, and nothing is written.
     */
    public void testUpdateWithoutAProductIsRefused() {
        this.stubRuleUpdateReads(TransportUpdateRuleActionTests.storedRule(), PARENT_TITLE);
        List<String> sentToSecurityAnalytics = new ArrayList<>();
        List<String> written = new ArrayList<>();
        this.stubWrites(sentToSecurityAnalytics, written);
        Map<String, String> productShownByLogsource =
                Map.of(
                        "", "null",
                        "\"logsource\":null", "null",
                        "\"logsource\":{}", "null",
                        "\"logsource\":{\"product\":null}", "null",
                        "\"logsource\":{\"product\":[]}", "",
                        "\"logsource\":{\"product\":{}}", "",
                        "\"logsource\":{\"product\":\"\"}", "");

        for (Map.Entry<String, String> entry : productShownByLogsource.entrySet()) {
            ContentResponse response =
                    this.update(TransportUpdateRuleActionTests.updatePayload(entry.getKey()));

            Assert.assertEquals(entry.getKey(), RestStatus.BAD_REQUEST, response.getStatus());
            Assert.assertEquals(
                    entry.getKey(),
                    "Rule logsource.product ('"
                            + entry.getValue()
                            + "') must match the integration's metadata.title ('test-product').",
                    response.getMessage());
        }
        Assert.assertEquals(List.of(), sentToSecurityAnalytics);
        Assert.assertEquals(List.of(), written);
    }

    /**
     * An update of a rule that no draft integration lists is refused, and nothing is sent to Security
     * Analytics or written.
     */
    public void testUpdateOfARuleWithoutParentIntegrationIsRefused() {
        this.stubRuleUpdateReads(TransportUpdateRuleActionTests.storedRule(), null);
        List<String> sentToSecurityAnalytics = new ArrayList<>();
        List<String> written = new ArrayList<>();
        this.stubWrites(sentToSecurityAnalytics, written);

        ContentResponse response = this.update(UPDATE_PAYLOAD);

        Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        Assert.assertEquals(
                String.format(Locale.ROOT, Constants.E_400_RULE_WITHOUT_INTEGRATION, RULE_ID),
                response.getMessage());
        Assert.assertEquals(List.of(), sentToSecurityAnalytics);
        Assert.assertEquals(List.of(), written);
    }

    /**
     * An update whose product is its parent integration's title is sent to Security Analytics and
     * written, and answers 200.
     */
    public void testUpdateWithTheParentsProductIsSyncedAndWritten() {
        this.stubRuleUpdateReads(TransportUpdateRuleActionTests.storedRule(), PARENT_TITLE);
        List<String> sentToSecurityAnalytics = new ArrayList<>();
        List<String> written = new ArrayList<>();
        this.stubWrites(sentToSecurityAnalytics, written);

        ContentResponse response = this.update(UPDATE_PAYLOAD);

        Assert.assertEquals(response.getMessage(), RestStatus.OK, response.getStatus());
        Assert.assertEquals(List.of("PUT true"), sentToSecurityAnalytics);
        Assert.assertEquals(List.of(RULE_ID), written);
    }
}
