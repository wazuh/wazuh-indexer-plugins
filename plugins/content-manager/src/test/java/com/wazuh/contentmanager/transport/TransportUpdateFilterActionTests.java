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

import com.fasterxml.jackson.databind.ObjectMapper;

import org.apache.lucene.search.TotalHits;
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

import com.wazuh.contentmanager.action.ContentResponse;
import com.wazuh.contentmanager.action.ContentUpdateRequest;
import com.wazuh.contentmanager.cti.catalog.service.UserOverridesService;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link TransportUpdateFilterAction}. */
public class TransportUpdateFilterActionTests extends OpenSearchTestCase {

    private static final String FILTER_ID = "3c9e7b1a-5d2f-4a8e-9b6c-1f0d2e4a7c58";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private Client client;
    private UserOverridesService overridesService;
    private TransportUpdateFilterAction action;
    private List<IndexRequest> filterWrites;

    @SuppressWarnings("unchecked")
    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        TransportUpdateFilterActionTests.clearPluginSettingsInstance();
        PluginSettings.getInstance(Settings.EMPTY);
        this.client = mock(Client.class);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        when(this.client.threadPool()).thenReturn(threadPool);
        TransportService transportService = mock(TransportService.class);
        when(transportService.getThreadPool()).thenReturn(threadPool);

        EngineService engine = mock(EngineService.class);
        when(engine.validateResource(anyString(), any()))
                .thenReturn(new RestResponse("OK", RestStatus.OK.getStatus()));

        this.overridesService = mock(UserOverridesService.class);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Void>>getArgument(2).onResponse(null);
                            return null;
                        })
                .when(this.overridesService)
                .update(any(), any(), any(ActionListener.class));

        this.filterWrites = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            IndexRequest request = invocation.getArgument(0);
                            if (Constants.INDEX_FILTERS.equals(request.index())) {
                                this.filterWrites.add(request);
                            }
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onResponse(mock(IndexResponse.class));
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any(ActionListener.class));

        this.action =
                new TransportUpdateFilterAction(
                        transportService,
                        mock(ActionFilters.class),
                        this.client,
                        engine,
                        this.overridesService);
    }

    @After
    @Override
    public void tearDown() throws Exception {
        TransportUpdateFilterActionTests.clearPluginSettingsInstance();
        super.tearDown();
    }

    @SuppressForbidden(reason = "Unit test reset")
    private static void clearPluginSettingsInstance() throws Exception {
        Field instance = PluginSettings.class.getDeclaredField("INSTANCE");
        instance.setAccessible(true);
        instance.set(null, null);
    }

    /**
     * Stubs what a filter update reads before it writes: the draft policy, which every search finds,
     * and the stored filter, which every read of it answers, stored in {@code storedSpace}.
     */
    @SuppressWarnings("unchecked")
    private void stubStoredFilter(String storedSpace) {
        SearchResponse draftPolicy = mock(SearchResponse.class);
        when(draftPolicy.getHits())
                .thenReturn(
                        new SearchHits(new SearchHit[0], new TotalHits(1, TotalHits.Relation.EQUAL_TO), 0.0f));
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(draftPolicy);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any(ActionListener.class));

        GetResponse stored = mock(GetResponse.class);
        when(stored.isExists()).thenReturn(true);
        when(stored.getSourceAsMap())
                .thenReturn(
                        Map.of(
                                Constants.KEY_SPACE,
                                Map.of(Constants.KEY_NAME, storedSpace),
                                Constants.KEY_DOCUMENT,
                                Map.of(Constants.KEY_ID, FILTER_ID)));
        when(stored.getSourceAsString())
                .thenReturn(
                        "{\"space\":{\"name\":\""
                                + storedSpace
                                + "\"},\"document\":{\"id\":\""
                                + FILTER_ID
                                + "\",\"metadata\":{\"title\":\"Stored filter\",\"author\":\"Tester\"}}}");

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

    /** Sends {@code PUT /filters/{id}} with the given space name in the body. */
    private ContentResponse update(String space) {
        String body =
                "{\"type\":\"filter\",\"space\":\""
                        + space
                        + "\",\"resource\":{\"name\":\"filter/test/0\",\"enabled\":true,"
                        + "\"metadata\":{\"title\":\"Updated filter\",\"author\":\"Tester\"}}}";
        AtomicReference<ContentResponse> response = new AtomicReference<>();
        this.action.doExecute(
                mock(Task.class),
                new ContentUpdateRequest(
                        RestRequest.Method.PUT, FILTER_ID, body.getBytes(StandardCharsets.UTF_8), "json"),
                ActionListener.wrap(response::set, e -> Assert.fail(e.getMessage())));
        Assert.assertNotNull("the update should have answered", response.get());
        return response.get();
    }

    /**
     * A space name in upper case that matches the stored one is accepted, and the filter is written
     * back under the lowercase name it is stored with, so it stays in its space.
     */
    public void testUpperCaseSpaceKeepsTheStoredLowercaseName() throws Exception {
        this.stubStoredFilter("draft");

        ContentResponse response = this.update("DRAFT");

        Assert.assertEquals(response.getMessage(), RestStatus.OK, response.getStatus());
        Assert.assertEquals(1, this.filterWrites.size());
        Assert.assertEquals(
                "draft",
                MAPPER
                        .readTree(this.filterWrites.get(0).source().utf8ToString())
                        .path(Constants.KEY_SPACE)
                        .path(Constants.KEY_NAME)
                        .asText());
    }

    /**
     * A standard filter updated with the space name in upper case records the user's change under the
     * key the replay after a CTI sync reads.
     */
    @SuppressWarnings("unchecked")
    public void testUpperCaseStandardSpaceRecordsTheOverrideUnderStandard() {
        this.stubStoredFilter("standard");

        ContentResponse response = this.update("STANDARD");

        Assert.assertEquals(response.getMessage(), RestStatus.OK, response.getStatus());
        verify(this.overridesService).update(eq("standard"), any(), any(ActionListener.class));
    }
}
