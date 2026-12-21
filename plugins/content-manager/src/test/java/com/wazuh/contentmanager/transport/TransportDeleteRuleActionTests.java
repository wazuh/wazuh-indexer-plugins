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
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.delete.DeleteRequest;
import org.opensearch.action.delete.DeleteResponse;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetRequestBuilder;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.common.SuppressForbidden;
import org.opensearch.common.action.ActionFuture;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesArray;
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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.wazuh.contentmanager.action.ContentDeleteRequest;
import com.wazuh.contentmanager.action.ContentResponse;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The index delete step of a rule DELETE (the flow shared by rules, integrations, decoders and
 * KVDBs in {@link AbstractTransportDeleteAction}): it is refreshed and awaited, and its failure is
 * answered instead of a 200.
 *
 * <p>Every step before it succeeds: the draft policy exists, the rule exists in draft, Security
 * Analytics is the mock and no integration lists the rule. The index delete is held, so each test
 * decides when and how it completes.
 */
public class TransportDeleteRuleActionTests extends OpenSearchTestCase {
    private static final String ID = "550e8400-e29b-41d4-a716-446655440000";

    private Client client;
    private TransportDeleteRuleAction action;
    private final List<DeleteRequest> deletes = new ArrayList<>();
    private final List<ActionListener<DeleteResponse>> deleteListeners = new ArrayList<>();

    private static final String DRAFT_POLICY =
            "{\"document\":{\"integrations\":[]},"
                    + "\"space\":{\"name\":\"draft\",\"hash\":{\"sha256\":\"stale\"}},"
                    + "\"hash\":{\"sha256\":\"policy\"}}";

    /** Async searches of the policies index: the draft-policy check, then the hash recalculation. */
    private final AtomicInteger policySearches = new AtomicInteger();

    /** Bulk writes of the recalculated space hash. */
    private final AtomicInteger hashWrites = new AtomicInteger();

    /** The policies search that throws instead of answering (0: none). */
    private int throwOnPolicySearch = 0;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        clearPluginSettingsInstance();
        PluginSettings.getInstance(
                Settings.builder().put("plugins.content_manager.engine.mock", true).build());
        this.client = mock(Client.class);
        ThreadPool threadPool = mock(ThreadPool.class);
        // The content writes are sent with the caller's context stashed.
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        when(this.client.threadPool()).thenReturn(threadPool);
        this.stubStepsBeforeTheIndexDelete();
        this.action =
                new TransportDeleteRuleAction(
                        mock(TransportService.class),
                        mock(ActionFilters.class),
                        this.client,
                        mock(EngineService.class));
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

    @SuppressWarnings("unchecked")
    private void stubStepsBeforeTheIndexDelete() {
        // Draft policy check and hash recalculation: the draft policy, with a stale hash, so the
        // recalculation writes a new one.
        doAnswer(
                        invocation -> {
                            SearchRequest req = invocation.getArgument(0);
                            if (Constants.INDEX_POLICIES.equals(req.indices()[0])
                                    && this.policySearches.incrementAndGet() == this.throwOnPolicySearch) {
                                throw new IllegalStateException("search rejected");
                            }
                            SearchHit policy =
                                    new SearchHit(0, "draft-policy", Collections.emptyMap(), Collections.emptyMap());
                            policy.sourceRef(new BytesArray(DRAFT_POLICY));
                            SearchResponse resp = mock(SearchResponse.class);
                            when(resp.getHits())
                                    .thenReturn(
                                            new SearchHits(
                                                    new SearchHit[] {policy},
                                                    new TotalHits(1, TotalHits.Relation.EQUAL_TO),
                                                    1.0f));
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(resp);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            this.hashWrites.incrementAndGet();
                            BulkResponse bulk = mock(BulkResponse.class);
                            when(bulk.hasFailures()).thenReturn(false);
                            invocation.<ActionListener<BulkResponse>>getArgument(1).onResponse(bulk);
                            return null;
                        })
                .when(this.client)
                .bulk(any(BulkRequest.class), any(ActionListener.class));

        // The rule exists (ContentIndex.exists) ...
        GetRequestBuilder exists = mock(GetRequestBuilder.class);
        GetResponse found = mock(GetResponse.class);
        when(found.isExists()).thenReturn(true);
        when(exists.setFetchSource(false)).thenReturn(exists);
        when(exists.get()).thenReturn(found);
        when(this.client.prepareGet(Constants.INDEX_RULES, ID)).thenReturn(exists);

        // ... and is in draft (PayloadValidations.validateDocumentInSpace).
        GetResponse inDraft = mock(GetResponse.class);
        when(inDraft.isExists()).thenReturn(true);
        when(inDraft.getSourceAsMap())
                .thenReturn(Map.of(Constants.KEY_SPACE, Map.of(Constants.KEY_NAME, "draft")));
        ActionFuture<GetResponse> inDraftFuture = mock(ActionFuture.class);
        when(inDraftFuture.actionGet()).thenReturn(inDraft);
        when(this.client.get(any(GetRequest.class))).thenReturn(inDraftFuture);

        // No integration lists the rule (IntegrationService.unlinkResourceFromIntegrations).
        SearchResponse noParents = mock(SearchResponse.class);
        when(noParents.getHits())
                .thenReturn(
                        new SearchHits(new SearchHit[0], new TotalHits(0, TotalHits.Relation.EQUAL_TO), 0.0f));
        ActionFuture<SearchResponse> noParentsFuture = mock(ActionFuture.class);
        when(noParentsFuture.actionGet()).thenReturn(noParents);
        when(this.client.search(argThat(r -> r != null && r.indices().length > 0)))
                .thenReturn(noParentsFuture);

        // The index delete is held: the test completes it.
        doAnswer(
                        invocation -> {
                            this.deletes.add(invocation.getArgument(0));
                            this.deleteListeners.add(invocation.getArgument(1));
                            return null;
                        })
                .when(this.client)
                .delete(any(DeleteRequest.class), any(ActionListener.class));
    }

    private List<ContentResponse> execute() {
        List<ContentResponse> responses = new ArrayList<>();
        this.action.doExecute(
                mock(Task.class),
                new ContentDeleteRequest(RestRequest.Method.DELETE, ID),
                ActionListener.wrap(responses::add, e -> Assert.fail(e.getMessage())));
        Assert.assertEquals("one index delete", 1, this.deleteListeners.size());
        return responses;
    }

    /**
     * The delete is sent with IMMEDIATE and the request is answered only once it has completed, so a
     * create with the same title sent after the 200 no longer finds the rule.
     */
    public void testIndexDeleteIsRefreshedAndAwaited() {
        List<ContentResponse> responses = this.execute();

        DeleteRequest sent = this.deletes.get(0);
        Assert.assertEquals(Constants.INDEX_RULES, sent.index());
        Assert.assertEquals(ID, sent.id());
        Assert.assertEquals(WriteRequest.RefreshPolicy.IMMEDIATE, sent.getRefreshPolicy());
        Assert.assertTrue("no answer before the delete completes", responses.isEmpty());

        this.deleteListeners.get(0).onResponse(mock(DeleteResponse.class));

        Assert.assertEquals(1, responses.size());
        Assert.assertEquals(RestStatus.OK, responses.get(0).getStatus());
        Assert.assertEquals(ID, responses.get(0).getMessage());
        Assert.assertEquals("hash written before the answer", 1, this.hashWrites.get());
    }

    /**
     * An index delete that fails is answered with a 500, not a 200, and the space hash is still
     * recalculated: the rule was already unlinked from its integration.
     */
    public void testIndexDeleteFailureIsAnswered500AndTheHashIsRecalculated() {
        List<ContentResponse> responses = this.execute();
        int searchesBefore = this.policySearches.get();

        this.deleteListeners.get(0).onFailure(new RuntimeException("index write blocked"));

        Assert.assertEquals(1, responses.size());
        Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, responses.get(0).getStatus());
        Assert.assertEquals(Constants.E_500_INTERNAL_SERVER_ERROR, responses.get(0).getMessage());
        Assert.assertEquals(
                "hash recalculated after the failure", searchesBefore + 1, this.policySearches.get());
        Assert.assertEquals("hash written before the answer", 1, this.hashWrites.get());
    }

    /** A delete that throws when it is sent is handled as a failed delete: hash, then 500. */
    @SuppressWarnings("unchecked")
    public void testIndexDeleteThatThrowsIsAnswered500() {
        doThrow(new IllegalStateException("node closing"))
                .when(this.client)
                .delete(any(DeleteRequest.class), any(ActionListener.class));
        List<ContentResponse> responses = new ArrayList<>();
        this.action.doExecute(
                mock(Task.class),
                new ContentDeleteRequest(RestRequest.Method.DELETE, ID),
                ActionListener.wrap(responses::add, e -> Assert.fail(e.getMessage())));

        Assert.assertEquals(1, responses.size());
        Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, responses.get(0).getStatus());
        Assert.assertEquals(1, this.hashWrites.get());
    }

    /** A hash step that throws after the delete still answers the request, once. */
    public void testAnsweredWhenTheHashStepThrows() {
        this.throwOnPolicySearch = 2; // 1: draft-policy check, 2: hash recalculation
        List<ContentResponse> responses = this.execute();

        this.deleteListeners.get(0).onResponse(mock(DeleteResponse.class));

        Assert.assertEquals(1, responses.size());
        Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, responses.get(0).getStatus());
    }

    /** A permission failure of the index delete keeps its own status. */
    public void testIndexDeletePermissionFailureKeepsItsStatus() {
        List<ContentResponse> responses = this.execute();

        this.deleteListeners
                .get(0)
                .onFailure(
                        new OpenSearchSecurityException(
                                "no permissions for [indices:data/write/delete]", RestStatus.FORBIDDEN));

        Assert.assertEquals(1, responses.size());
        Assert.assertEquals(RestStatus.FORBIDDEN, responses.get(0).getStatus());
    }

    /**
     * A delete that finds the rule already gone, deleted meanwhile by a concurrent request, answers
     * 200: the rule is gone.
     */
    public void testIndexDeleteOfAnAlreadyDeletedRuleIsAnswered200() {
        List<ContentResponse> responses = this.execute();
        DeleteResponse notFound = mock(DeleteResponse.class);
        when(notFound.getResult()).thenReturn(DeleteResponse.Result.NOT_FOUND);

        this.deleteListeners.get(0).onResponse(notFound);

        Assert.assertEquals(1, responses.size());
        Assert.assertEquals(RestStatus.OK, responses.get(0).getStatus());
    }

    /** The request is answered once even if the delete listener is notified twice. */
    public void testAnsweredOnceWhenTheDeleteListenerIsNotifiedTwice() {
        AtomicReference<Integer> answers = new AtomicReference<>(0);
        this.action.doExecute(
                mock(Task.class),
                new ContentDeleteRequest(RestRequest.Method.DELETE, ID),
                ActionListener.wrap(r -> answers.set(answers.get() + 1), e -> Assert.fail(e.getMessage())));

        this.deleteListeners.get(0).onResponse(mock(DeleteResponse.class));
        this.deleteListeners.get(0).onFailure(new RuntimeException("late failure"));

        Assert.assertEquals(Integer.valueOf(1), answers.get());
    }
}
