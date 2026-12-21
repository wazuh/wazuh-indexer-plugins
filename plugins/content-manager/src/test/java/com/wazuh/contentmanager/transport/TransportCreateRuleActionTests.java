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
import org.opensearch.action.admin.indices.exists.indices.IndicesExistsResponse;
import org.opensearch.action.delete.DeleteRequest;
import org.opensearch.action.delete.DeleteResponse;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.common.SuppressForbidden;
import org.opensearch.common.action.ActionFuture;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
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
import org.opensearch.transport.client.AdminClient;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.IndicesAdminClient;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import com.wazuh.contentmanager.action.ContentCreateRequest;
import com.wazuh.contentmanager.action.ContentResponse;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.securityanalytics.action.WDeleteCustomRuleAction;
import com.wazuh.securityanalytics.action.WIndexCustomRuleAction;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.*;

public class TransportCreateRuleActionTests extends OpenSearchTestCase {

    // logsource.product must match the integration's document.metadata.title
    private static final String RULE_PAYLOAD =
            "{\"integration\":\"int-1\",\"resource\":{"
                    + "\"metadata\":{\"title\":\"Test Rule\"},"
                    + "\"logsource\":{\"product\":\"test-product\"}}}";

    private Client client;
    private ThreadContext threadContext;
    private TransportCreateRuleAction action;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        clearPluginSettingsInstance();
        PluginSettings.getInstance(
                Settings.builder().put("plugins.content_manager.engine.mock", true).build());
        this.client = mock(Client.class);
        stubResourceLock(this.client);
        TransportService transportService = mock(TransportService.class);
        ThreadPool threadPool = mock(ThreadPool.class);
        // ResourceLockService stashes the caller's context around every lock operation.
        this.threadContext = new ThreadContext(Settings.EMPTY);
        when(threadPool.getThreadContext()).thenReturn(this.threadContext);
        when(this.client.threadPool()).thenReturn(threadPool);
        doAnswer(
                        invocation -> {
                            ((Runnable) invocation.getArgument(0)).run();
                            return null;
                        })
                .when(threadPool)
                .schedule(any(Runnable.class), any(TimeValue.class), anyString());
        when(transportService.getThreadPool()).thenReturn(threadPool);
        this.action =
                new TransportCreateRuleAction(
                        transportService, mock(ActionFilters.class), this.client, mock(EngineService.class));
    }

    @After
    public void tearDown() throws Exception {
        clearPluginSettingsInstance();
        super.tearDown();
    }

    @SuppressForbidden(reason = "Unit test reset")
    private static void clearPluginSettingsInstance() throws Exception {
        Field instance = PluginSettings.class.getDeclaredField("INSTANCE");
        instance.setAccessible(true);
        instance.set(null, null);
    }

    /**
     * Stubs the resource-creation-lock plumbing (ResourceLockService) so create actions can
     * acquire/release the lock without NPEs: the lock index is reported as already existing, and lock
     * acquire/release always succeed.
     */
    @SuppressWarnings("unchecked")
    private static void stubResourceLock(Client client) {
        IndicesExistsResponse existsResponse = mock(IndicesExistsResponse.class);
        when(existsResponse.isExists()).thenReturn(true);
        IndicesAdminClient indicesAdminClient = mock(IndicesAdminClient.class);
        doAnswer(
                        invocation -> {
                            ActionListener<IndicesExistsResponse> l = invocation.getArgument(1);
                            l.onResponse(existsResponse);
                            return null;
                        })
                .when(indicesAdminClient)
                .exists(any(), any(ActionListener.class));
        AdminClient adminClient = mock(AdminClient.class);
        when(adminClient.indices()).thenReturn(indicesAdminClient);
        when(client.admin()).thenReturn(adminClient);

        doAnswer(
                        invocation -> {
                            ActionListener<IndexResponse> l = invocation.getArgument(1);
                            l.onResponse(mock(IndexResponse.class));
                            return null;
                        })
                .when(client)
                .index(any(IndexRequest.class), any(ActionListener.class));

        doAnswer(
                        invocation -> {
                            ActionListener<DeleteResponse> l = invocation.getArgument(1);
                            l.onResponse(mock(DeleteResponse.class));
                            return null;
                        })
                .when(client)
                .delete(any(DeleteRequest.class), any(ActionListener.class));
    }

    /**
     * INDEX_RULES is searched twice: once by validateDuplicateTitle (0 hits → no conflict) and once
     * for the count check (0 hits with max=0 → rejected). The same argThat stub covers both. The
     * integration prepareGet stub covers both validateDocumentInSpace and the logsource.product
     * check, so the source map carries both space and document.metadata.title.
     */
    @SuppressWarnings("unchecked")
    public void testDoExecute_maxRulesReached() {
        PluginSettings.getInstance().setMaxRules(0);
        try {
            // Draft policy exists (async search on the policies index); the async duplicate-title
            // search on the rules index returns no conflict (0 hits).
            doAnswer(
                            invocation -> {
                                SearchRequest req = invocation.getArgument(0);
                                ActionListener<SearchResponse> l = invocation.getArgument(1);
                                long total =
                                        req.indices().length > 0 && Constants.INDEX_POLICIES.equals(req.indices()[0])
                                                ? 1
                                                : 0;
                                SearchResponse resp = mock(SearchResponse.class);
                                when(resp.getHits())
                                        .thenReturn(
                                                new SearchHits(
                                                        new SearchHit[0],
                                                        new TotalHits(total, TotalHits.Relation.EQUAL_TO),
                                                        0.0f));
                                l.onResponse(resp);
                                return null;
                            })
                    .when(this.client)
                    .search(any(), any(ActionListener.class));

            // Existing-rule count for the limit check (blocking one-arg search). count=0 >= max=0 →
            // rejected.
            SearchResponse rulesResp = mock(SearchResponse.class);
            when(rulesResp.getHits())
                    .thenReturn(
                            new SearchHits(
                                    new SearchHit[0], new TotalHits(0, TotalHits.Relation.EQUAL_TO), 0.0f));
            ActionFuture<SearchResponse> rulesFuture = mock(ActionFuture.class);
            when(rulesFuture.actionGet()).thenReturn(rulesResp);
            when(this.client.search(
                            argThat(
                                    r ->
                                            r != null
                                                    && r.indices().length > 0
                                                    && Constants.INDEX_RULES.equals(r.indices()[0]))))
                    .thenReturn(rulesFuture);

            // Integration document: space.name=draft for validateDocumentInSpace,
            // document.metadata.title="test-product" for the logsource.product check.
            GetResponse integResp = mock(GetResponse.class);
            when(integResp.isExists()).thenReturn(true);
            Map<String, Object> metadataMap = new HashMap<>();
            metadataMap.put(Constants.KEY_TITLE, "test-product");
            Map<String, Object> documentMap = new HashMap<>();
            documentMap.put(Constants.KEY_METADATA, metadataMap);
            Map<String, Object> source = new HashMap<>();
            source.put(Constants.KEY_SPACE, Map.of(Constants.KEY_NAME, "draft"));
            source.put(Constants.KEY_DOCUMENT, documentMap);
            when(integResp.getSourceAsMap()).thenReturn(source);
            doAnswer(
                            invocation -> {
                                invocation.<ActionListener<GetResponse>>getArgument(1).onResponse(integResp);
                                return null;
                            })
                    .when(this.client)
                    .get(any(), any(ActionListener.class));

            ContentCreateRequest request =
                    new ContentCreateRequest(
                            RestRequest.Method.POST, RULE_PAYLOAD.getBytes(StandardCharsets.UTF_8), "json");

            ActionListener<ContentResponse> listener = mock(ActionListener.class);
            this.action.doExecute(mock(Task.class), request, listener);

            verify(listener)
                    .onResponse(
                            argThat(
                                    response -> {
                                        Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
                                        Assert.assertTrue(response.getMessage().contains("allowed rules [0]"));
                                        return true;
                                    }));
        } finally {
            PluginSettings.getInstance().setMaxRules(PluginSettings.DEFAULT_MAX_RULES);
        }
    }

    /**
     * Stubs what a rule create reads before it writes: the draft policy, no duplicate title, no
     * existing rules, and the integration in draft whose title is the rule's product.
     */
    @SuppressWarnings("unchecked")
    private void stubRuleCreateReads() {
        doAnswer(
                        invocation -> {
                            SearchRequest req = invocation.getArgument(0);
                            long total =
                                    req.indices().length > 0 && Constants.INDEX_POLICIES.equals(req.indices()[0])
                                            ? 1
                                            : 0;
                            SearchResponse resp = mock(SearchResponse.class);
                            when(resp.getHits())
                                    .thenReturn(
                                            new SearchHits(
                                                    new SearchHit[0],
                                                    new TotalHits(total, TotalHits.Relation.EQUAL_TO),
                                                    0.0f));
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(resp);
                            return null;
                        })
                .when(this.client)
                .search(any(), any(ActionListener.class));
        SearchResponse noRules = mock(SearchResponse.class);
        when(noRules.getHits())
                .thenReturn(
                        new SearchHits(new SearchHit[0], new TotalHits(0, TotalHits.Relation.EQUAL_TO), 0.0f));
        ActionFuture<SearchResponse> noRulesFuture = mock(ActionFuture.class);
        when(noRulesFuture.actionGet()).thenReturn(noRules);
        when(this.client.search(
                        argThat(
                                r ->
                                        r != null
                                                && r.indices().length > 0
                                                && Constants.INDEX_RULES.equals(r.indices()[0]))))
                .thenReturn(noRulesFuture);
        GetResponse integration = mock(GetResponse.class);
        when(integration.isExists()).thenReturn(true);
        Map<String, Object> source = new HashMap<>();
        source.put(Constants.KEY_SPACE, Map.of(Constants.KEY_NAME, "draft"));
        source.put(
                Constants.KEY_DOCUMENT,
                Map.of(Constants.KEY_METADATA, Map.of(Constants.KEY_TITLE, "test-product")));
        when(integration.getSourceAsMap()).thenReturn(source);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<GetResponse>>getArgument(1).onResponse(integration);
                            return null;
                        })
                .when(this.client)
                .get(any(), any(ActionListener.class));
    }

    /**
     * A user who may write the rule to Security Analytics but not to {@code wazuh-threatintel-rules}
     * is refused, and the rule Security Analytics already took is deleted again. The delete is sent
     * as the plugin, since such a user may not hold the delete; the write itself was the caller's.
     */
    @SuppressWarnings("unchecked")
    public void testRefusedContentWriteDeletesTheRuleFromSecurityAnalyticsAsThePlugin()
            throws Exception {
        clearPluginSettingsInstance();
        PluginSettings.getInstance(
                Settings.builder().put("plugins.content_manager.engine.mock", false).build());
        this.stubRuleCreateReads();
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
                .index(
                        argThat(r -> r != null && Constants.INDEX_RULES.equals(r.index())),
                        any(ActionListener.class));
        List<String> sentToSecurityAnalytics = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            ActionType<?> sent = invocation.getArgument(0);
                            sentToSecurityAnalytics.add(
                                    sent.name() + " as " + this.threadContext.getTransient("caller"));
                            invocation.<ActionListener<Object>>getArgument(2).onResponse(null);
                            return null;
                        })
                .when(this.client)
                .execute(any(ActionType.class), any(), any(ActionListener.class));
        this.threadContext.putTransient("caller", "the-caller");

        AtomicReference<ContentResponse> response = new AtomicReference<>();
        this.action.doExecute(
                mock(Task.class),
                new ContentCreateRequest(
                        RestRequest.Method.POST, RULE_PAYLOAD.getBytes(StandardCharsets.UTF_8), "json"),
                ActionListener.wrap(response::set, e -> Assert.fail(e.getMessage())));

        Assert.assertEquals(RestStatus.FORBIDDEN, response.get().getStatus());
        Assert.assertEquals(
                List.of(
                        WIndexCustomRuleAction.NAME + " as the-caller",
                        WDeleteCustomRuleAction.NAME + " as null"),
                sentToSecurityAnalytics);
        Assert.assertEquals("the-caller", this.threadContext.getTransient("caller"));
    }

    /**
     * A create whose link to the integration fails deletes the rule it had indexed, refreshed, and
     * answers only once that delete has completed, so a retry with the same title is not refused as a
     * duplicate. The answer is the link failure, also when the rollback delete fails.
     */
    @SuppressWarnings("unchecked")
    public void testLinkFailureRollbackIsRefreshedAndAwaited() {
        this.stubRuleCreateReads();
        // A mutable integration, so the link reaches its write, which fails.
        GetResponse integration = mock(GetResponse.class);
        when(integration.isExists()).thenReturn(true);
        when(integration.getId()).thenReturn("int-1");
        doAnswer(
                        invocation -> {
                            Map<String, Object> source = new HashMap<>();
                            source.put(Constants.KEY_SPACE, new HashMap<>(Map.of(Constants.KEY_NAME, "draft")));
                            Map<String, Object> document = new HashMap<>();
                            document.put(
                                    Constants.KEY_METADATA,
                                    new HashMap<>(Map.of(Constants.KEY_TITLE, "test-product")));
                            source.put(Constants.KEY_DOCUMENT, document);
                            when(integration.getSourceAsMap()).thenReturn(source);
                            invocation.<ActionListener<GetResponse>>getArgument(1).onResponse(integration);
                            return null;
                        })
                .when(this.client)
                .get(any(), any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onFailure(
                                            new org.opensearch.OpenSearchStatusException(
                                                    "integration changed meanwhile", RestStatus.CONFLICT));
                            return null;
                        })
                .when(this.client)
                .index(
                        argThat(r -> r != null && Constants.INDEX_INTEGRATIONS.equals(r.index())),
                        any(ActionListener.class));
        List<String> indexedRules = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            indexedRules.add(invocation.<IndexRequest>getArgument(0).id());
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onResponse(mock(IndexResponse.class));
                            return null;
                        })
                .when(this.client)
                .index(
                        argThat(r -> r != null && Constants.INDEX_RULES.equals(r.index())),
                        any(ActionListener.class));
        List<DeleteRequest> rollbacks = new ArrayList<>();
        List<ActionListener<DeleteResponse>> held = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            rollbacks.add(invocation.getArgument(0));
                            held.add(invocation.getArgument(1));
                            return null;
                        })
                .when(this.client)
                .delete(
                        argThat(r -> r != null && Constants.INDEX_RULES.equals(r.index())),
                        any(ActionListener.class));

        for (boolean rollbackFails : new boolean[] {false, true}) {
            List<ContentResponse> responses = new ArrayList<>();
            this.action.doExecute(
                    mock(Task.class),
                    new ContentCreateRequest(
                            RestRequest.Method.POST, RULE_PAYLOAD.getBytes(StandardCharsets.UTF_8), "json"),
                    ActionListener.wrap(responses::add, e -> Assert.fail(e.getMessage())));

            Assert.assertEquals("one rollback per create", indexedRules.size(), rollbacks.size());
            DeleteRequest rollback = rollbacks.get(rollbacks.size() - 1);
            Assert.assertEquals(
                    "the rule just indexed", indexedRules.get(indexedRules.size() - 1), rollback.id());
            Assert.assertEquals(WriteRequest.RefreshPolicy.IMMEDIATE, rollback.getRefreshPolicy());
            Assert.assertTrue("no answer before the rollback delete completes", responses.isEmpty());
            if (rollbackFails) {
                held.get(held.size() - 1).onFailure(new RuntimeException("rollback delete failed"));
            } else {
                held.get(held.size() - 1).onResponse(mock(DeleteResponse.class));
            }
            Assert.assertEquals(1, responses.size());
            Assert.assertEquals(RestStatus.CONFLICT, responses.get(0).getStatus());
        }
    }

    /**
     * A rule create reads the content indices and writes the rule to Security Analytics as the
     * caller, and writes the content indices as the plugin: the rule document and its link in the
     * integration. The answer reaches the caller in the caller's context.
     */
    @SuppressWarnings("unchecked")
    public void testCreateWritesTheContentIndicesAsThePluginAndTheRestAsTheCaller() throws Exception {
        TransportCreateRuleActionTests.clearPluginSettingsInstance();
        PluginSettings.getInstance(
                Settings.builder().put("plugins.content_manager.engine.mock", false).build());
        this.stubRuleCreateReads();
        List<String> reads = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            SearchRequest req = invocation.getArgument(0);
                            reads.add(
                                    "search "
                                            + req.indices()[0]
                                            + " as "
                                            + this.threadContext.getTransient("caller"));
                            long total = Constants.INDEX_POLICIES.equals(req.indices()[0]) ? 1 : 0;
                            SearchResponse resp = mock(SearchResponse.class);
                            when(resp.getHits())
                                    .thenReturn(
                                            new SearchHits(
                                                    new SearchHit[0],
                                                    new TotalHits(total, TotalHits.Relation.EQUAL_TO),
                                                    0.0f));
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(resp);
                            return null;
                        })
                .when(this.client)
                .search(any(), any(ActionListener.class));
        // A mutable integration, so the link reaches its write.
        GetResponse integration = mock(GetResponse.class);
        when(integration.isExists()).thenReturn(true);
        when(integration.getId()).thenReturn("int-1");
        doAnswer(
                        invocation -> {
                            GetRequest req = invocation.getArgument(0);
                            reads.add("get " + req.index() + " as " + this.threadContext.getTransient("caller"));
                            Map<String, Object> source = new HashMap<>();
                            source.put(Constants.KEY_SPACE, new HashMap<>(Map.of(Constants.KEY_NAME, "draft")));
                            Map<String, Object> document = new HashMap<>();
                            document.put(
                                    Constants.KEY_METADATA,
                                    new HashMap<>(Map.of(Constants.KEY_TITLE, "test-product")));
                            source.put(Constants.KEY_DOCUMENT, document);
                            when(integration.getSourceAsMap()).thenReturn(source);
                            invocation.<ActionListener<GetResponse>>getArgument(1).onResponse(integration);
                            return null;
                        })
                .when(this.client)
                .get(any(), any(ActionListener.class));
        List<String> contentWrites = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            IndexRequest req = invocation.getArgument(0);
                            if (req.index().startsWith("wazuh-threatintel-")) {
                                contentWrites.add(req.index() + " as " + this.threadContext.getTransient("caller"));
                            }
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onResponse(mock(IndexResponse.class));
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any(ActionListener.class));
        List<String> sentToSecurityAnalytics = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            ActionType<?> sent = invocation.getArgument(0);
                            sentToSecurityAnalytics.add(
                                    sent.name() + " as " + this.threadContext.getTransient("caller"));
                            invocation.<ActionListener<Object>>getArgument(2).onResponse(null);
                            return null;
                        })
                .when(this.client)
                .execute(any(ActionType.class), any(), any(ActionListener.class));
        this.threadContext.putTransient("caller", "the-caller");

        AtomicReference<ContentResponse> response = new AtomicReference<>();
        AtomicReference<String> answeredAs = new AtomicReference<>();
        this.action.doExecute(
                mock(Task.class),
                new ContentCreateRequest(
                        RestRequest.Method.POST, RULE_PAYLOAD.getBytes(StandardCharsets.UTF_8), "json"),
                ActionListener.wrap(
                        r -> {
                            response.set(r);
                            answeredAs.set(this.threadContext.getTransient("caller"));
                        },
                        e -> Assert.fail(e.getMessage())));

        Assert.assertEquals(RestStatus.CREATED, response.get().getStatus());
        Assert.assertEquals("the-caller", answeredAs.get());
        Assert.assertEquals(
                List.of(WIndexCustomRuleAction.NAME + " as the-caller"), sentToSecurityAnalytics);
        Assert.assertEquals(
                List.of(Constants.INDEX_RULES + " as null", Constants.INDEX_INTEGRATIONS + " as null"),
                contentWrites);
        Assert.assertFalse(reads.isEmpty());
        for (String read : reads) {
            Assert.assertTrue(read, read.endsWith(" as the-caller"));
        }
    }
}
