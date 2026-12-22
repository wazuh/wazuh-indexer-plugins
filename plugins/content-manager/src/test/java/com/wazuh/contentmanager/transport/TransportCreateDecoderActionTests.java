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
import org.opensearch.action.admin.indices.exists.indices.IndicesExistsResponse;
import org.opensearch.action.delete.DeleteRequest;
import org.opensearch.action.delete.DeleteResponse;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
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
import java.util.HashMap;
import java.util.Map;

import com.wazuh.contentmanager.action.ContentCreateRequest;
import com.wazuh.contentmanager.action.ContentResponse;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.*;
import static org.mockito.Mockito.doAnswer;

public class TransportCreateDecoderActionTests extends OpenSearchTestCase {
    private Client client;
    private EngineService engineService;
    private TransportCreateDecoderAction action;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        clearPluginSettingsInstance();
        Settings settings = Settings.builder().put("plugins.content_manager.engine.mock", true).build();
        PluginSettings.getInstance(settings);
        this.client = mock(Client.class);
        stubResourceLock(this.client);
        this.engineService = mock(EngineService.class);
        TransportService transportService = mock(TransportService.class);
        ThreadPool threadPool = mock(ThreadPool.class);
        // ResourceLockService stashes the caller's context around every lock operation.
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        doAnswer(
                        invocation -> {
                            ((Runnable) invocation.getArgument(0)).run();
                            return null;
                        })
                .when(threadPool)
                .schedule(any(Runnable.class), any(TimeValue.class), anyString());
        when(transportService.getThreadPool()).thenReturn(threadPool);
        this.action =
                new TransportCreateDecoderAction(
                        transportService, mock(ActionFilters.class), this.client, this.engineService);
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

    @SuppressWarnings("unchecked")
    private void mockDraftPolicyExists() {
        SearchResponse searchResponse = mock(SearchResponse.class);
        SearchHits searchHits =
                new SearchHits(
                        new org.opensearch.search.SearchHit[0],
                        new TotalHits(1, TotalHits.Relation.EQUAL_TO),
                        0.0f);
        when(searchResponse.getHits()).thenReturn(searchHits);
        doAnswer(
                        invocation -> {
                            ActionListener<SearchResponse> listener = invocation.getArgument(1);
                            listener.onResponse(searchResponse);
                            return null;
                        })
                .when(this.client)
                .search(any(), any(ActionListener.class));
    }

    @SuppressWarnings("unchecked")
    private void mockDraftPolicyMissing() {
        SearchResponse searchResponse = mock(SearchResponse.class);
        when(searchResponse.getHits()).thenReturn(SearchHits.empty());
        doAnswer(
                        invocation -> {
                            ActionListener<SearchResponse> listener = invocation.getArgument(1);
                            listener.onResponse(searchResponse);
                            return null;
                        })
                .when(this.client)
                .search(any(), any(ActionListener.class));
    }

    public void testDoExecute_EmptyBody() {
        mockDraftPolicyExists();
        ContentCreateRequest request =
                new ContentCreateRequest(RestRequest.Method.POST, new byte[0], "json");

        @SuppressWarnings("unchecked")
        ActionListener<ContentResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
                                    return true;
                                }));
    }

    public void testDoExecute_NullBody() {
        mockDraftPolicyExists();
        ContentCreateRequest request = new ContentCreateRequest(RestRequest.Method.POST, null, "json");

        @SuppressWarnings("unchecked")
        ActionListener<ContentResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
                                    return true;
                                }));
    }

    public void testDoExecute_InvalidJson() {
        mockDraftPolicyExists();
        ContentCreateRequest request =
                new ContentCreateRequest(
                        RestRequest.Method.POST,
                        "not valid json".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                        "json");

        @SuppressWarnings("unchecked")
        ActionListener<ContentResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
                                    return true;
                                }));
    }

    public void testDoExecute_DraftPolicyMissing() {
        mockDraftPolicyMissing();
        ContentCreateRequest request =
                new ContentCreateRequest(
                        RestRequest.Method.POST,
                        "{\"resource\":{\"name\":\"test\"},\"integration\":\"int-1\"}"
                                .getBytes(java.nio.charset.StandardCharsets.UTF_8),
                        "json");

        @SuppressWarnings("unchecked")
        ActionListener<ContentResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, response.getStatus());
                                    Assert.assertTrue(response.getMessage().contains("Draft policy"));
                                    return true;
                                }));
    }

    @SuppressWarnings("unchecked")
    public void testDoExecute_maxDecodersReached() {
        PluginSettings.getInstance().setMaxDecoders(0);
        try {
            // Draft policy exists (async search on the policies index).
            mockDraftPolicyExists();

            // Integration resource exists in the draft space (async get on the integrations index).
            GetResponse integResp = mock(GetResponse.class);
            when(integResp.isExists()).thenReturn(true);
            Map<String, Object> source = new HashMap<>();
            source.put(Constants.KEY_SPACE, Map.of(Constants.KEY_NAME, "draft"));
            when(integResp.getSourceAsMap()).thenReturn(source);
            doAnswer(
                            invocation -> {
                                invocation.<ActionListener<GetResponse>>getArgument(1).onResponse(integResp);
                                return null;
                            })
                    .when(this.client)
                    .get(any(), any(ActionListener.class));

            // Existing-decoder count for the limit check (blocking one-arg search on the decoders
            // index). With maxDecoders=0 any count trips the limit.
            SearchResponse countResp = mock(SearchResponse.class);
            when(countResp.getHits())
                    .thenReturn(
                            new SearchHits(
                                    new SearchHit[0], new TotalHits(0, TotalHits.Relation.EQUAL_TO), 0.0f));
            ActionFuture<SearchResponse> countFuture = mock(ActionFuture.class);
            when(countFuture.actionGet()).thenReturn(countResp);
            when(this.client.search(
                            argThat(
                                    r ->
                                            r != null
                                                    && r.indices().length > 0
                                                    && Constants.INDEX_DECODERS.equals(r.indices()[0]))))
                    .thenReturn(countFuture);

            ContentCreateRequest request =
                    new ContentCreateRequest(
                            RestRequest.Method.POST,
                            "{\"integration\":\"int-1\",\"resource\":{}}".getBytes(StandardCharsets.UTF_8),
                            "json");

            ActionListener<ContentResponse> listener = mock(ActionListener.class);
            this.action.doExecute(mock(Task.class), request, listener);

            verify(listener)
                    .onResponse(
                            argThat(
                                    response -> {
                                        Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
                                        Assert.assertTrue(response.getMessage().contains("allowed decoders [0]"));
                                        return true;
                                    }));
        } finally {
            PluginSettings.getInstance().setMaxDecoders(PluginSettings.DEFAULT_MAX_DECODERS);
        }
    }

    /**
     * A decoder is not created when the existing ones cannot be counted: without the count, the
     * configured limit cannot be checked.
     */
    @SuppressWarnings("unchecked")
    public void testDoExecute_limitCountFailureRejectsCreation() {
        when(this.engineService.validateResource(anyString(), any()))
                .thenReturn(new RestResponse("OK", RestStatus.OK.getStatus()));

        doAnswer(
                        invocation -> {
                            SearchRequest req = invocation.getArgument(0);
                            ActionListener<SearchResponse> l = invocation.getArgument(1);
                            if (Constants.INDEX_DECODERS.equals(req.indices()[0])) {
                                l.onFailure(
                                        new OpenSearchSecurityException("no permissions", RestStatus.FORBIDDEN));
                                return null;
                            }
                            SearchResponse resp = mock(SearchResponse.class);
                            when(resp.getHits())
                                    .thenReturn(
                                            new SearchHits(
                                                    new SearchHit[0], new TotalHits(1, TotalHits.Relation.EQUAL_TO), 0.0f));
                            l.onResponse(resp);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any(ActionListener.class));

        GetResponse integResp = mock(GetResponse.class);
        when(integResp.isExists()).thenReturn(true);
        when(integResp.getSourceAsMap())
                .thenReturn(Map.of(Constants.KEY_SPACE, Map.of(Constants.KEY_NAME, "draft")));
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<GetResponse>>getArgument(1).onResponse(integResp);
                            return null;
                        })
                .when(this.client)
                .get(any(), any(ActionListener.class));

        ContentCreateRequest request =
                new ContentCreateRequest(
                        RestRequest.Method.POST,
                        "{\"integration\":\"int-1\",\"resource\":{}}".getBytes(StandardCharsets.UTF_8),
                        "json");

        ActionListener<ContentResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.FORBIDDEN, response.getStatus());
                                    return true;
                                }));
        verify(this.client, never())
                .index(
                        argThat(r -> r != null && Constants.INDEX_DECODERS.equals(r.index())),
                        any(ActionListener.class));
    }

    @SuppressWarnings("unchecked")
    public void testDoExecute_DraftPolicyCheckException() {
        doAnswer(
                        invocation -> {
                            ActionListener<SearchResponse> listener = invocation.getArgument(1);
                            listener.onFailure(new RuntimeException("Search failed"));
                            return null;
                        })
                .when(this.client)
                .search(any(), any(ActionListener.class));

        ContentCreateRequest request =
                new ContentCreateRequest(
                        RestRequest.Method.POST,
                        "{\"resource\":{\"name\":\"test\"},\"integration\":\"int-1\"}"
                                .getBytes(java.nio.charset.StandardCharsets.UTF_8),
                        "json");

        ActionListener<ContentResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, response.getStatus());
                                    return true;
                                }));
    }
}
