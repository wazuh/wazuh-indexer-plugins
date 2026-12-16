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
import org.opensearch.action.ActionType;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.delete.DeleteRequest;
import org.opensearch.action.delete.DeleteResponse;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetRequestBuilder;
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
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.query.TermQueryBuilder;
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

import com.wazuh.contentmanager.action.ContentDeleteRequest;
import com.wazuh.contentmanager.action.ContentResponse;
import com.wazuh.contentmanager.action.ReloadEngineContentAction;
import com.wazuh.contentmanager.cti.catalog.service.UserOverridesService;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The index delete step of a filter DELETE in the {@code standard} space ({@link
 * AbstractTransportDeleteActionSpaces}): refreshed and awaited; on success the space hash, the
 * Engine reload and the user-overrides update follow; on failure the hash and the Engine reload
 * still follow the unlink from the policy, but the overrides are left alone, since the filter is
 * still in the index.
 */
public class TransportDeleteFilterActionTests extends OpenSearchTestCase {
    private static final String ID = "550e8400-e29b-41d4-a716-446655440000";
    private static final String POLICY_ID = "policy-doc";
    private static final String POLICY_SOURCE =
            "{\"document\":{\"filters\":[\""
                    + ID
                    + "\"],\"integrations\":[]},"
                    + "\"space\":{\"name\":\"standard\",\"hash\":{\"sha256\":\"old\"}},"
                    + "\"hash\":{\"sha256\":\"policy\"}}";

    private Client client;
    private UserOverridesService userOverridesService;
    private TransportDeleteFilterAction action;
    private final List<DeleteRequest> deletes = new ArrayList<>();
    private final List<ActionListener<DeleteResponse>> deleteListeners = new ArrayList<>();
    private final List<String> engineReloads = new ArrayList<>();
    private final List<String> policySearchSpaces = new ArrayList<>();

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        clearPluginSettingsInstance();
        PluginSettings.getInstance(
                Settings.builder().put("plugins.content_manager.engine.mock", true).build());
        this.client = mock(Client.class);
        this.userOverridesService = mock(UserOverridesService.class);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Void>>getArgument(2).onResponse(null);
                            return null;
                        })
                .when(this.userOverridesService)
                .update(anyString(), any(), any());
        this.stubClient();
        this.action =
                new TransportDeleteFilterAction(
                        mock(TransportService.class),
                        mock(ActionFilters.class),
                        this.client,
                        this.userOverridesService);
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
    private void stubClient() {
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        when(this.client.threadPool()).thenReturn(threadPool);

        // Every policies search (draft-policy check, unlink, hash recalculation) finds the policy. The
        // space a search asks for with a term is recorded.
        doAnswer(
                        invocation -> {
                            SearchRequest request = invocation.getArgument(0);
                            if (request.source().query() instanceof TermQueryBuilder term
                                    && Constants.Q_SPACE_NAME.equals(term.fieldName())) {
                                this.policySearchSpaces.add(String.valueOf(term.value()));
                            }
                            SearchHit hit =
                                    new SearchHit(0, POLICY_ID, Collections.emptyMap(), Collections.emptyMap());
                            hit.sourceRef(new BytesArray(POLICY_SOURCE));
                            SearchResponse resp = mock(SearchResponse.class);
                            when(resp.getHits())
                                    .thenReturn(
                                            new SearchHits(
                                                    new SearchHit[] {hit},
                                                    new TotalHits(1, TotalHits.Relation.EQUAL_TO),
                                                    1.0f));
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(resp);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any(ActionListener.class));

        // The unlink reads the policy and writes it back without the filter.
        GetResponse policy = mock(GetResponse.class);
        when(policy.isExists()).thenReturn(true);
        when(policy.getId()).thenReturn(POLICY_ID);
        when(policy.getSourceAsString()).thenReturn(POLICY_SOURCE);
        when(policy.getSeqNo()).thenReturn(1L);
        when(policy.getPrimaryTerm()).thenReturn(1L);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<GetResponse>>getArgument(1).onResponse(policy);
                            return null;
                        })
                .when(this.client)
                .get(any(GetRequest.class), any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onResponse(mock(IndexResponse.class));
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any(ActionListener.class));

        // The filter exists, in the standard space.
        GetRequestBuilder exists = mock(GetRequestBuilder.class);
        GetResponse found = mock(GetResponse.class);
        when(found.isExists()).thenReturn(true);
        when(exists.setFetchSource(false)).thenReturn(exists);
        when(exists.get()).thenReturn(found);
        when(this.client.prepareGet(Constants.INDEX_FILTERS, ID)).thenReturn(exists);
        GetResponse inStandard = mock(GetResponse.class);
        when(inStandard.isExists()).thenReturn(true);
        when(inStandard.getSourceAsMap())
                .thenReturn(Map.of(Constants.KEY_SPACE, Map.of(Constants.KEY_NAME, "standard")));
        ActionFuture<GetResponse> inStandardFuture = mock(ActionFuture.class);
        when(inStandardFuture.actionGet()).thenReturn(inStandard);
        when(this.client.get(any(GetRequest.class))).thenReturn(inStandardFuture);

        // The hash recalculation stores a new standard hash, which triggers the Engine reload.
        doAnswer(
                        invocation -> {
                            BulkResponse bulk = mock(BulkResponse.class);
                            when(bulk.hasFailures()).thenReturn(false);
                            invocation.<ActionListener<BulkResponse>>getArgument(1).onResponse(bulk);
                            return null;
                        })
                .when(this.client)
                .bulk(any(BulkRequest.class), any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            this.engineReloads.add(invocation.<ActionType<?>>getArgument(0).name());
                            return null;
                        })
                .when(this.client)
                .execute(any(ActionType.class), any(), any(ActionListener.class));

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
        DeleteRequest sent = this.deletes.get(0);
        Assert.assertEquals(Constants.INDEX_FILTERS, sent.index());
        Assert.assertEquals(ID, sent.id());
        Assert.assertEquals(WriteRequest.RefreshPolicy.IMMEDIATE, sent.getRefreshPolicy());
        Assert.assertTrue("no answer before the delete completes", responses.isEmpty());
        return responses;
    }

    /** A completed delete: Engine reload, overrides updated, 200. */
    public void testDeletedFilterReloadsTheEngineAndUpdatesTheOverrides() {
        List<ContentResponse> responses = this.execute();

        this.deleteListeners.get(0).onResponse(mock(DeleteResponse.class));

        Assert.assertEquals(1, responses.size());
        Assert.assertEquals(RestStatus.OK, responses.get(0).getStatus());
        Assert.assertEquals(List.of(ReloadEngineContentAction.NAME), this.engineReloads);
        verify(this.userOverridesService, times(1)).update(anyString(), any(), any());
    }

    /**
     * A failed delete: the policy no longer lists the filter, so the hash and the Engine follow it;
     * the overrides are left alone and the request answers 500.
     */
    public void testFailedDeleteReloadsTheEngineButLeavesTheOverrides() {
        List<ContentResponse> responses = this.execute();

        this.deleteListeners.get(0).onFailure(new RuntimeException("index write blocked"));

        Assert.assertEquals(1, responses.size());
        Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, responses.get(0).getStatus());
        Assert.assertEquals(List.of(ReloadEngineContentAction.NAME), this.engineReloads);
        verify(this.userOverridesService, never()).update(anyString(), any(), any());
    }

    /**
     * A filter stored under the space name in upper case is deleted from its lowercase space: the
     * unlink, the hash recalculation and the overrides use the name the policy is stored with.
     */
    @SuppressWarnings("unchecked")
    public void testAFilterStoredUnderAnUpperCaseSpaceIsDeletedFromItsLowercaseSpace() {
        GetResponse inUpperCaseStandard = mock(GetResponse.class);
        when(inUpperCaseStandard.isExists()).thenReturn(true);
        when(inUpperCaseStandard.getSourceAsMap())
                .thenReturn(Map.of(Constants.KEY_SPACE, Map.of(Constants.KEY_NAME, "STANDARD")));
        ActionFuture<GetResponse> inUpperCaseStandardFuture = mock(ActionFuture.class);
        when(inUpperCaseStandardFuture.actionGet()).thenReturn(inUpperCaseStandard);
        when(this.client.get(any(GetRequest.class))).thenReturn(inUpperCaseStandardFuture);

        List<ContentResponse> responses = this.execute();

        this.deleteListeners.get(0).onResponse(mock(DeleteResponse.class));

        Assert.assertEquals(1, responses.size());
        Assert.assertEquals(RestStatus.OK, responses.get(0).getStatus());
        Assert.assertEquals(List.of("draft", "standard"), this.policySearchSpaces);
        Assert.assertEquals(List.of(ReloadEngineContentAction.NAME), this.engineReloads);
        verify(this.userOverridesService).update(eq("standard"), any(), any());
    }
}
