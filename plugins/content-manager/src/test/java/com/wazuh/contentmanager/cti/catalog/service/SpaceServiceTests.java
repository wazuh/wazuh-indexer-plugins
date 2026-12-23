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

import org.apache.logging.log4j.Level;
import org.apache.lucene.search.TotalHits;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.admin.indices.exists.indices.IndicesExistsRequest;
import org.opensearch.action.admin.indices.exists.indices.IndicesExistsRequestBuilder;
import org.opensearch.action.admin.indices.exists.indices.IndicesExistsResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.update.UpdateRequest;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.common.action.ActionFuture;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.node.NodeClosedException;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.NodeNotConnectedException;
import org.opensearch.transport.SendRequestTransportException;
import org.opensearch.transport.client.AdminClient;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.IndicesAdminClient;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.CapturingAppender;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.NodeShutdown;
import com.wazuh.contentmanager.utils.NodeShutdownTests;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import static com.wazuh.contentmanager.utils.TransientFailuresTests.allShardsFailed;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for the {@link PolicyHashService} class. This test suite verifies the calculation and
 * update of aggregate policy hashes based on their associated integrations, rules, decoders, and
 * key-value databases.
 *
 * <p>Tests cover scenarios including proper handling of missing indices, hash calculation for
 * policies with multiple integrations, and correct aggregation of hashes from related resources.
 * Mock objects simulate OpenSearch client interactions to test hash computation logic in isolation.
 */
public class SpaceServiceTests extends OpenSearchTestCase {

    private SpaceService policyHashService;
    private AutoCloseable closeable;
    private ThreadContext threadContext;

    /** Each client call and each listener notification, with the caller it ran as. */
    private final List<String> seen = new ArrayList<>();

    @Mock private Client client;
    @Mock private AdminClient adminClient;
    @Mock private IndicesAdminClient indicesAdminClient;
    @Mock private IndicesExistsRequestBuilder indicesExistsRequestBuilder;
    @Mock private IndicesExistsResponse indicesExistsResponse;
    @Mock private ActionFuture<SearchResponse> searchFuture;
    @Mock private SearchResponse searchResponse;

    private static final String POLICY_IDX = "wazuh-threatintel-policies";
    private static final String INTEGRATION_IDX = "wazuh-threatintel-integrations";
    private static final String DECODER_IDX = "wazuh-threatintel-decoders";
    private static final String KVDB_IDX = "wazuh-threatintel-kvdbs";
    private static final String RULE_IDX = "wazuh-threatintel-rules";
    private static final String CALLER = "caller";

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        PluginSettings.getInstance(Settings.EMPTY);
        this.closeable = MockitoAnnotations.openMocks(this);
        this.threadContext = new ThreadContext(Settings.EMPTY);
        this.stubThreadPool();
        this.policyHashService = new SpaceService(this.client);
    }

    private void stubThreadPool() {
        ThreadPool threadPool = org.mockito.Mockito.mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(this.threadContext);
        when(this.client.threadPool()).thenReturn(threadPool);
    }

    @After
    @Override
    public void tearDown() throws Exception {
        if (this.closeable != null) {
            this.closeable.close();
        }
        super.tearDown();
    }

    /**
     * The subset overload of deleteSpaceResources only searches (and therefore only deletes from) the
     * indices it is given, never the rest of RESOURCE_INDICES.
     */
    public void testDeleteSpaceResources_subsetOnlyTargetsGivenIndices() {
        when(this.client.admin()).thenReturn(this.adminClient);
        when(this.adminClient.indices()).thenReturn(this.indicesAdminClient);
        when(this.indicesExistsResponse.isExists()).thenReturn(true);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<IndicesExistsResponse>>getArgument(1)
                                    .onResponse(this.indicesExistsResponse);
                            return null;
                        })
                .when(this.indicesAdminClient)
                .exists(any(IndicesExistsRequest.class), any());
        when(this.searchResponse.getHits()).thenReturn(SearchHits.empty());
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onResponse(this.searchResponse);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());

        List<String> subset =
                List.of(Constants.INDEX_DECODERS, Constants.INDEX_KVDBS, Constants.INDEX_FILTERS);
        this.policyHashService.deleteSpaceResources(
                Space.DRAFT, subset, ActionListener.wrap(r -> {}, e -> fail(e.getMessage())));

        ArgumentCaptor<SearchRequest> captor = ArgumentCaptor.forClass(SearchRequest.class);
        verify(this.client, times(subset.size())).search(captor.capture(), any());
        Set<String> searched = new java.util.HashSet<>();
        for (SearchRequest req : captor.getAllValues()) {
            searched.addAll(List.of(req.indices()));
        }
        assertEquals(new java.util.HashSet<>(subset), searched);
        assertFalse(searched.contains(Constants.INDEX_RULES));
        assertFalse(searched.contains(Constants.INDEX_INTEGRATIONS));
    }

    /**
     * calculateAndUpdate no longer pre-checks the policies index with indices:admin/exists. A missing
     * or empty index (the lenient search returns no hits) yields an empty result and performs no
     * bulk, so the recompute needs only read on the index.
     */
    public void testCalculateAndUpdateNoExistsPrecheckOnEmptyIndex() {
        when(this.searchResponse.getHits()).thenReturn(SearchHits.empty());
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onResponse(this.searchResponse);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());

        this.policyHashService.calculateAndUpdate(
                List.of(Space.DRAFT.toString()), ActionListener.wrap(r -> {}, e -> fail(e.getMessage())));

        verify(this.client, never()).admin(); // no indices:admin/exists pre-check
        verify(this.client).search(any(SearchRequest.class), any());
        verify(this.client, never()).bulk(any(), any());
    }

    /**
     * Tests that calculateAndUpdate handles empty policy search results without performing bulk
     * updates.
     */
    public void testCalculateAndUpdateHandlesEmptyPolicies() {
        when(this.client.admin()).thenReturn(this.adminClient);
        when(this.adminClient.indices()).thenReturn(this.indicesAdminClient);
        when(this.indicesExistsResponse.isExists()).thenReturn(true);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<IndicesExistsResponse>>getArgument(1)
                                    .onResponse(this.indicesExistsResponse);
                            return null;
                        })
                .when(this.indicesAdminClient)
                .exists(any(IndicesExistsRequest.class), any());

        SearchHits emptyHits = SearchHits.empty();
        when(this.searchResponse.getHits()).thenReturn(emptyHits);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onResponse(this.searchResponse);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());

        // Should not throw any exception
        this.policyHashService.calculateAndUpdate(
                List.of(Space.DRAFT.toString()), ActionListener.wrap(r -> {}, e -> {}));

        verify(this.client).search(any(SearchRequest.class), any());
        // No bulk update should be performed when there are no policies
        verify(this.client, never()).bulk(any(), any());
    }

    /**
     * The policy scan must only pick up actual policies, which are the documents carrying {@code
     * space.name}.
     *
     * <p>The user-overrides registry also lives in the policies index and deliberately has no {@code
     * space.name}. Without this filter it fell through the space check in {@code processHitsAsync} --
     * which only skips a hit when {@code space} is present -- and had a meaningless {@code
     * space.hash} written into it on every recalculation.
     */
    public void testCalculateAndUpdateOnlyScansDocumentsThatAreActuallyPolicies() {
        when(this.client.admin()).thenReturn(this.adminClient);
        when(this.adminClient.indices()).thenReturn(this.indicesAdminClient);
        when(this.indicesExistsResponse.isExists()).thenReturn(true);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<IndicesExistsResponse>>getArgument(1)
                                    .onResponse(this.indicesExistsResponse);
                            return null;
                        })
                .when(this.indicesAdminClient)
                .exists(any(IndicesExistsRequest.class), any());

        when(this.searchResponse.getHits()).thenReturn(SearchHits.empty());
        ArgumentCaptor<SearchRequest> captor = ArgumentCaptor.forClass(SearchRequest.class);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onResponse(this.searchResponse);
                            return null;
                        })
                .when(this.client)
                .search(captor.capture(), any());

        this.policyHashService.calculateAndUpdate(
                List.of(Space.STANDARD.toString()), ActionListener.wrap(r -> {}, e -> {}));

        String query = captor.getValue().source().query().toString();
        assertTrue(
                "the scan must require space.name, or non-policy documents are processed as policies",
                query.contains(Constants.Q_SPACE_NAME) && query.contains("exists"));
    }

    /** Tests that calculateAndUpdate handles exceptions gracefully without propagating them. */
    public void testCalculateAndUpdateHandlesException() {
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onFailure(new RuntimeException("Test exception"));
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());

        AtomicReference<Boolean> gotResponse = new AtomicReference<>(false);
        // Should not propagate the exception - it should be handled and reported as an empty result.
        this.policyHashService.calculateAndUpdate(
                List.of(Space.DRAFT.toString()),
                ActionListener.wrap(r -> gotResponse.set(true), e -> gotResponse.set(false)));

        assertTrue("Failure should be handled gracefully via onResponse", gotResponse.get());
    }

    /**
     * Tests that a create conflict (another writer already initialized the space) refreshes the
     * policies index before responding, so the winner's document is searchable by the caller.
     */
    public void testInitializeSpace_ConflictRefreshesPoliciesIndexBeforeResponding() {
        when(this.client.admin()).thenReturn(this.adminClient);
        when(this.adminClient.indices()).thenReturn(this.indicesAdminClient);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onFailure(
                                            new org.opensearch.index.engine.VersionConflictEngineException(
                                                    new org.opensearch.core.index.shard.ShardId("idx", "uuid", 0),
                                                    "id",
                                                    "document already exists"));
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any());
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<org.opensearch.action.admin.indices.refresh.RefreshResponse>>
                                            getArgument(1)
                                    .onResponse(null);
                            return null;
                        })
                .when(this.indicesAdminClient)
                .refresh(any(org.opensearch.action.admin.indices.refresh.RefreshRequest.class), any());

        AtomicReference<Boolean> gotResponse = new AtomicReference<>(false);
        this.policyHashService.initializeSpace(
                "draft", "test-doc-id", ActionListener.wrap(r -> gotResponse.set(true), e -> {}));

        verify(this.indicesAdminClient)
                .refresh(any(org.opensearch.action.admin.indices.refresh.RefreshRequest.class), any());
        assertTrue(gotResponse.get());
    }

    /**
     * A default space that cannot be written is an error unless this node is stopping: the next start
     * writes it. A reset that keeps the metadata of the space is always an error, because the next
     * start does not have that metadata.
     */
    public void testInitializeSpaceFailureLevel() {
        RuntimeException closed = new NodeClosedException((DiscoveryNode) null);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<IndexResponse>>getArgument(1).onFailure(closed);
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any());
        assertEquals(1, this.errorsOfInitializeSpace(null));
        NodeShutdownTests.stopNode();
        try {
            assertEquals(0, this.errorsOfInitializeSpace(null));
            assertEquals(1, this.errorsOfInitializeSpace(Map.of("title", "My space")));

            // The request can also be refused before it is sent.
            org.mockito.Mockito.doThrow(closed).when(this.client).index(any(IndexRequest.class), any());
            assertEquals(0, this.errorsOfInitializeSpace(null));
            assertEquals(1, this.errorsOfInitializeSpace(Map.of("title", "My space")));
        } finally {
            NodeShutdown.watch(NodeShutdownTests.idleComponent());
        }
        assertEquals(1, this.errorsOfInitializeSpace(null));
    }

    /**
     * Initializes a space, checks that the caller is answered, and counts the errors and warnings.
     */
    private long errorsOfInitializeSpace(Map<String, Object> metadata) {
        AtomicReference<Boolean> answered = new AtomicReference<>(false);
        try (CapturingAppender appender = CapturingAppender.attach(SpaceService.class)) {
            this.policyHashService.initializeSpace(
                    "draft", "test-doc-id", metadata, ActionListener.wrap(r -> answered.set(true), e -> {}));
            assertTrue(answered.get());
            return appender.count(Level.ERROR) + appender.count(Level.WARN);
        }
    }

    /** Tests that initializeSpace sets enabled=true for the draft space. */
    public void testInitializeSpace_DraftPolicyEnabledTrue() {
        // Arrange
        org.mockito.ArgumentCaptor<IndexRequest> captor =
                org.mockito.ArgumentCaptor.forClass(IndexRequest.class);
        IndexResponse mockResponse = org.mockito.Mockito.mock(IndexResponse.class);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<IndexResponse>>getArgument(1).onResponse(mockResponse);
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any());

        // Act: Initialize draft space
        this.policyHashService.initializeSpace(
                "draft", "test-doc-id", ActionListener.wrap(r -> {}, e -> {}));

        // Verify the IndexRequest contains enabled=true for draft space
        verify(this.client).index(captor.capture(), any());
        IndexRequest request = captor.getValue();
        String sourceJson = request.source().utf8ToString();
        assertTrue(
                "Draft policy should contain enabled: true", sourceJson.contains("\"enabled\":true"));
    }

    /**
     * Tests that initializeSpace also sets enabled=true for non-draft spaces (test, custom,
     * standard), matching the draft space so the promote preview does not surface the "enabled"
     * mismatch as a false unpromoted change on a fresh installation.
     */
    public void testInitializeSpace_NonDraftPoliciesEnabledTrue() {
        // Test for all non-draft spaces
        for (String spaceName : new String[] {"test", "custom", "standard"}) {
            // Reinitialize mocks for each space
            org.mockito.Mockito.reset(this.client);
            this.stubThreadPool();

            org.mockito.ArgumentCaptor<IndexRequest> captor =
                    org.mockito.ArgumentCaptor.forClass(IndexRequest.class);
            IndexResponse mockResponse = org.mockito.Mockito.mock(IndexResponse.class);
            doAnswer(
                            invocation -> {
                                invocation.<ActionListener<IndexResponse>>getArgument(1).onResponse(mockResponse);
                                return null;
                            })
                    .when(this.client)
                    .index(any(IndexRequest.class), any());

            // Act: Initialize non-draft space
            this.policyHashService.initializeSpace(
                    spaceName, "test-doc-id", ActionListener.wrap(r -> {}, e -> {}));

            // Verify the IndexRequest contains enabled=true for non-draft spaces too
            verify(this.client).index(captor.capture(), any());
            IndexRequest request = captor.getValue();
            String sourceJson = request.source().utf8ToString();
            assertTrue(
                    "Policy for space '" + spaceName + "' should contain enabled: true",
                    sourceJson.contains("\"enabled\":true"));
        }
    }

    /** A full reset must keep the existing metadata: initializeSpace writes the provided block. */
    public void testInitializeSpace_PreservesProvidedMetadata() {
        org.mockito.ArgumentCaptor<IndexRequest> captor =
                org.mockito.ArgumentCaptor.forClass(IndexRequest.class);
        IndexResponse mockResponse = org.mockito.Mockito.mock(IndexResponse.class);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<IndexResponse>>getArgument(1).onResponse(mockResponse);
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any());

        java.util.Map<String, Object> preservedMetadata =
                java.util.Map.<String, Object>of("title", "keep-me", "author", "zeus");

        this.policyHashService.initializeSpace(
                "draft", "test-doc-id", preservedMetadata, ActionListener.wrap(r -> {}, e -> {}));

        verify(this.client).index(captor.capture(), any());
        String sourceJson = captor.getValue().source().utf8ToString();
        assertTrue("Should keep the provided title", sourceJson.contains("\"title\":\"keep-me\""));
        assertTrue("Should keep the provided author", sourceJson.contains("\"author\":\"zeus\""));
        assertFalse("Should not fall back to the default title", sourceJson.contains("Custom space"));
    }

    /**
     * Tests that recalculateSpaceHashIfMissing does nothing when the space has no policy document
     * yet, which is the state of a fresh cluster before the catalog has been synchronized.
     */
    public void testRecalculateSpaceHashIfMissingSkipsWhenPolicyIsAbsent() {
        mockPolicySearch(emptySearchResponse());

        AtomicReference<Set<String>> changed = new AtomicReference<>(null);
        this.policyHashService.recalculateSpaceHashIfMissing(
                Space.STANDARD.toString(), ActionListener.wrap(changed::set, e -> {}));

        assertNotNull("Listener should have been notified", changed.get());
        assertTrue("No space should be reported as changed", changed.get().isEmpty());
        verify(this.client, never()).admin();
        verify(this.client, never()).bulk(any(), any());
    }

    /** Tests that recalculateSpaceHashIfMissing leaves an already-calculated hash untouched. */
    public void testRecalculateSpaceHashIfMissingSkipsWhenHashIsPresent() {
        mockPolicySearch(
                searchResponse(
                        policyHit(
                                "{\"space\":{\"name\":\"standard\",\"hash\":{\"sha256\":\"abc123\"}},\"hash\":{\"sha256\":\"doc-hash\"}}")));

        AtomicReference<Set<String>> changed = new AtomicReference<>(null);
        this.policyHashService.recalculateSpaceHashIfMissing(
                Space.STANDARD.toString(), ActionListener.wrap(changed::set, e -> {}));

        assertNotNull("Listener should have been notified", changed.get());
        assertTrue("No space should be reported as changed", changed.get().isEmpty());
        verify(this.client, never()).admin();
        verify(this.client, never()).bulk(any(), any());
    }

    /**
     * Tests the recovery path: a policy whose aggregate hash was never persisted (a hash calculation
     * interrupted by a node restart) is recalculated, the resulting update carries a
     * space.hash.sha256, and the space is reported as changed so callers can trigger an Engine
     * reload.
     */
    public void testRecalculateSpaceHashIfMissingRecalculatesWhenHashIsAbsent() {
        SearchResponse policyResponse =
                searchResponse(
                        policyHit("{\"space\":{\"name\":\"standard\"},\"hash\":{\"sha256\":\"doc-hash\"}}"));
        // Both the hash check and the recalculation read the policies index.
        mockPolicySearch(policyResponse);
        mockPolicyIndexExists(true);

        org.mockito.ArgumentCaptor<BulkRequest> bulkCaptor =
                org.mockito.ArgumentCaptor.forClass(BulkRequest.class);
        BulkResponse bulkResponse = org.mockito.Mockito.mock(BulkResponse.class);
        when(bulkResponse.hasFailures()).thenReturn(false);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<BulkResponse>>getArgument(1).onResponse(bulkResponse);
                            return null;
                        })
                .when(this.client)
                .bulk(any(BulkRequest.class), any());

        AtomicReference<Set<String>> changed = new AtomicReference<>(null);
        this.policyHashService.recalculateSpaceHashIfMissing(
                Space.STANDARD.toString(), ActionListener.wrap(changed::set, e -> {}));

        assertNotNull("Listener should have been notified", changed.get());
        assertEquals(
                "The standard space should be reported as changed",
                Set.of(Space.STANDARD.toString()),
                changed.get());

        verify(this.client).bulk(bulkCaptor.capture(), any());
        UpdateRequest update = (UpdateRequest) bulkCaptor.getValue().requests().get(0);
        String updateJson = update.doc().source().utf8ToString();
        assertTrue(
                "The recalculated update should carry an aggregate hash, was: " + updateJson,
                updateJson.contains("\"sha256\":\""));
        assertEquals(POLICY_IDX, update.index());
    }

    /**
     * Tests that an unreadable policies index (an expected pre-initialization state at startup)
     * propagates the failure to the caller so it can decide whether to retry.
     */
    public void testRecalculateSpaceHashIfMissingPropagatesFailure() {
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onFailure(new RuntimeException("no such index"));
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());

        AtomicReference<Set<String>> changed = new AtomicReference<>(null);
        AtomicReference<Exception> failure = new AtomicReference<>(null);
        this.policyHashService.recalculateSpaceHashIfMissing(
                Space.STANDARD.toString(), ActionListener.wrap(changed::set, failure::set));

        assertNotNull("Failure should be propagated via onFailure", failure.get());
        assertNull("onResponse should not have been called", changed.get());
    }

    /**
     * A promotable resource document carrying a mutable space object, as promoteSpaceAsync mutates
     * it.
     */
    private Map<String, Map<String, Object>> promotableResource(String key) {
        Map<String, Object> doc = new HashMap<>();
        doc.put(Constants.KEY_DOCUMENT, Map.of(Constants.KEY_ID, "policy-doc-id"));
        doc.put(Constants.KEY_SPACE, new HashMap<>(Map.of(Constants.KEY_NAME, "draft")));
        Map<String, Map<String, Object>> resources = new HashMap<>();
        resources.put(key, doc);
        return resources;
    }

    private ArgumentCaptor<BulkRequest> mockSuccessfulBulk() {
        ArgumentCaptor<BulkRequest> bulkCaptor = ArgumentCaptor.forClass(BulkRequest.class);
        BulkResponse bulkResponse = org.mockito.Mockito.mock(BulkResponse.class);
        when(bulkResponse.hasFailures()).thenReturn(false);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<BulkResponse>>getArgument(1).onResponse(bulkResponse);
                            return null;
                        })
                .when(this.client)
                .bulk(bulkCaptor.capture(), any());
        return bulkCaptor;
    }

    /**
     * Consolidating into the policies index must resolve the target document by space alone: a space
     * holds exactly one policy. Resolving it by (space, document.id) instead left the write without
     * an _id whenever the promotion's policy id matched nothing, and the policy was then indexed as a
     * second policy document for the target space, breaking the managers' engine content sync for
     * that space on every cycle (wazuh-indexer#2006).
     */
    public void testPromoteSpaceAsyncResolvesThePolicyBySpaceAlone() {
        ArgumentCaptor<SearchRequest> searchCaptor = ArgumentCaptor.forClass(SearchRequest.class);
        SearchHit existingPolicy =
                new SearchHit(1, "existing-policy-id", Collections.emptyMap(), Collections.emptyMap());
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onResponse(searchResponse(existingPolicy));
                            return null;
                        })
                .when(this.client)
                .search(searchCaptor.capture(), any());
        ArgumentCaptor<BulkRequest> bulkCaptor = mockSuccessfulBulk();

        AtomicReference<Exception> failure = new AtomicReference<>();
        this.policyHashService.promoteSpaceAsync(
                POLICY_IDX,
                promotableResource("id-that-matches-no-policy"),
                "test",
                ActionListener.wrap(r -> {}, failure::set));

        assertNull("Promotion should succeed", failure.get());
        String query = searchCaptor.getValue().source().query().toString();
        assertTrue("The policy must be resolved by space", query.contains(Constants.Q_SPACE_NAME));
        assertFalse(
                "The policy resolution must not depend on the request's id",
                query.contains(Constants.Q_DOCUMENT_ID));
        IndexRequest write = (IndexRequest) bulkCaptor.getValue().requests().get(0);
        assertEquals(
                "The write must update the space's existing policy, never add a second one",
                "existing-policy-id",
                write.id());
    }

    /** Every other index keeps resolving the target document by (space, document.id). */
    public void testPromoteSpaceAsyncResolvesOtherResourcesByDocumentId() {
        ArgumentCaptor<SearchRequest> searchCaptor = ArgumentCaptor.forClass(SearchRequest.class);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onResponse(emptySearchResponse());
                            return null;
                        })
                .when(this.client)
                .search(searchCaptor.capture(), any());
        mockSuccessfulBulk();

        AtomicReference<Exception> failure = new AtomicReference<>();
        this.policyHashService.promoteSpaceAsync(
                RULE_IDX,
                promotableResource("rule-doc-id"),
                "test",
                ActionListener.wrap(r -> {}, failure::set));

        assertNull("Promotion should succeed", failure.get());
        String query = searchCaptor.getValue().source().query().toString();
        assertTrue(
                "Non-policy resources must still be resolved by document.id",
                query.contains(Constants.Q_DOCUMENT_ID));
    }

    // ── Promotion lookups refuse partial results (wazuh-indexer-plugins#1852) ──

    /** Answers every search with no hits, capturing the requests. */
    private ArgumentCaptor<SearchRequest> mockEmptySearches() {
        ArgumentCaptor<SearchRequest> searchCaptor = ArgumentCaptor.forClass(SearchRequest.class);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onResponse(emptySearchResponse());
                            return null;
                        })
                .when(this.client)
                .search(searchCaptor.capture(), any());
        return searchCaptor;
    }

    /**
     * The lookup by space the promotion checks every change with refuses partial results, so a {@code
     * null} answer means the space does not hold the document, not that its shard failed.
     */
    public void testDocumentLookupBySpaceRefusesPartialResults() {
        ArgumentCaptor<SearchRequest> searchCaptor = this.mockEmptySearches();

        AtomicReference<Map<String, Object>> found = new AtomicReference<>(Map.of());
        this.policyHashService.getDocumentAsync(
                RULE_IDX,
                "test",
                "rule-doc-id",
                ActionListener.wrap(found::set, e -> fail(e.getMessage())));

        assertNull(found.get());
        assertEquals(Boolean.FALSE, searchCaptor.getValue().allowPartialSearchResults());
    }

    /** The promotion writes resolve their target documents refusing partial results too. */
    public void testPromotionWritesResolveRefusingPartialResults() {
        ArgumentCaptor<SearchRequest> searchCaptor = this.mockEmptySearches();
        mockSuccessfulBulk();

        this.policyHashService.promoteSpaceAsync(
                RULE_IDX,
                promotableResource("rule-doc-id"),
                "test",
                ActionListener.wrap(r -> {}, e -> fail(e.getMessage())));

        assertEquals(Boolean.FALSE, searchCaptor.getValue().allowPartialSearchResults());
    }

    /** The promotion deletions resolve their target documents refusing partial results too. */
    public void testPromotionDeletesResolveRefusingPartialResults() {
        ArgumentCaptor<SearchRequest> searchCaptor = this.mockEmptySearches();

        this.policyHashService.deleteResourcesAsync(
                RULE_IDX,
                Set.of("rule-doc-id"),
                "test",
                ActionListener.wrap(r -> {}, e -> fail(e.getMessage())));

        assertEquals(Boolean.FALSE, searchCaptor.getValue().allowPartialSearchResults());
    }

    /**
     * The public lookup keeps the cluster default: its other callers (user overrides, policy update)
     * are outside the promotion and keep their behaviour.
     */
    public void testPublicDocumentIdLookupKeepsTheClusterDefault() {
        ArgumentCaptor<SearchRequest> searchCaptor = this.mockEmptySearches();

        this.policyHashService.findDocumentIdAsync(
                RULE_IDX, "test", "rule-doc-id", ActionListener.wrap(r -> {}, e -> fail(e.getMessage())));

        assertNull(searchCaptor.getValue().allowPartialSearchResults());
    }

    /** A failed search fails the lookup by space; it is never answered as "not found". */
    public void testFailedDocumentLookupBySpaceIsNotAnsweredAsNotFound() {
        Exception failure = allShardsFailed(new NodeClosedException((DiscoveryNode) null));
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onFailure(failure);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());

        AtomicReference<Exception> failed = new AtomicReference<>();
        this.policyHashService.getDocumentAsync(
                RULE_IDX,
                "test",
                "rule-doc-id",
                ActionListener.wrap(r -> fail("answered " + r), failed::set));

        assertSame(failure, failed.get());
    }

    // ── Engine payload (wazuh-indexer#2026) ──────────────────────────────────

    /**
     * Builds the payload of a promotion to {@code test} whose target indices are absent, so the
     * target space holds exactly what the promotion applies.
     */
    private JsonNode enginePayload(
            Map<String, Map<String, Object>> integrations,
            Map<String, Map<String, Object>> kvdbs,
            Map<String, Map<String, Object>> decoders,
            Set<String> decodersToDelete) {
        // The target indices hold nothing, as a lenient search of a missing index answers.
        List<SearchRequest> searches = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            searches.add(invocation.getArgument(0));
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onResponse(this.emptySearchResponse());
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());
        Map<String, Object> policy = new HashMap<>();
        policy.put(Constants.KEY_ID, "policy-id");
        policy.put("root_decoder", null);
        policy.put(Constants.KEY_INTEGRATIONS, List.of("int-a", "int-b"));
        policy.put(Constants.KEY_ENABLED, true);

        AtomicReference<JsonNode> payload = new AtomicReference<>();
        this.policyHashService.buildEnginePayload(
                Map.of(Constants.KEY_DOCUMENT, policy),
                Space.TEST.toString(),
                integrations,
                kvdbs,
                decoders,
                Map.of(),
                Set.of(),
                Set.of(),
                decodersToDelete,
                Set.of(),
                ActionListener.wrap(payload::set, e -> fail(e.getMessage())));
        assertNotNull("The payload should be built", payload.get());
        SpaceServiceTests.assertReadLenientlyWithoutExistsCheck(searches, this.client);
        return payload.get();
    }

    /**
     * The promotion reads the content indices with lenient options, so a missing index counts as
     * empty and a role needs only {@code read}: an {@code indices:admin/exists} pre-check through the
     * admin client would need that privilege too.
     */
    private static void assertReadLenientlyWithoutExistsCheck(
            List<SearchRequest> searches, Client client) {
        Assert.assertFalse("the content indices should be searched", searches.isEmpty());
        for (SearchRequest search : searches) {
            Assert.assertTrue(
                    "a missing index must count as empty: " + List.of(search.indices()),
                    search.indicesOptions().ignoreUnavailable());
        }
        verify(client, never()).admin();
    }

    // ── Promotion preview reads ───────────────────────────────────────────────

    /** A space whose content indices are missing previews as empty, with only read needed. */
    public void testSpaceResourcesOfMissingIndicesAreEmpty() {
        List<SearchRequest> searches = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            searches.add(invocation.getArgument(0));
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onResponse(this.emptySearchResponse());
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());

        AtomicReference<Map<String, Map<String, String>>> resources = new AtomicReference<>();
        this.policyHashService.getSpaceResourcesAsync(
                Space.DRAFT.toString(),
                ActionListener.wrap(resources::set, e -> Assert.fail(e.getMessage())));

        Assert.assertNotNull(resources.get());
        Assert.assertEquals(Constants.RESOURCE_INDICES.keySet(), resources.get().keySet());
        resources.get().values().forEach(items -> Assert.assertTrue(items.isEmpty()));
        SpaceServiceTests.assertReadLenientlyWithoutExistsCheck(searches, this.client);
    }

    /**
     * An index the caller cannot read fails the preview. Reported as empty, the preview would show
     * nothing to promote while the space holds changes.
     */
    public void testSpaceResourcesFailWhenAnIndexCannotBeRead() {
        OpenSearchSecurityException denied =
                new OpenSearchSecurityException(
                        "no permissions for [indices:data/read/search]", RestStatus.FORBIDDEN);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onFailure(denied);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());

        AtomicReference<Object> resources = new AtomicReference<>("not answered");
        AtomicReference<Exception> failure = new AtomicReference<>();
        this.policyHashService.getSpaceResourcesAsync(
                Space.DRAFT.toString(), ActionListener.wrap(resources::set, failure::set));

        Assert.assertSame(denied, failure.get());
        Assert.assertEquals("not answered", resources.get());
    }

    private static Map<String, Map<String, Object>> resources(String... ids) {
        Map<String, Map<String, Object>> resources = new HashMap<>();
        for (String id : ids) {
            resources.put(id, Map.of(Constants.KEY_DOCUMENT, Map.of(Constants.KEY_ID, id)));
        }
        return resources;
    }

    /**
     * A promotion that removes the space's last decoder, leaving an empty integration and one holding
     * only a rule, must send no integrations to the Engine, neither in the policy nor in the
     * resources. Sent with integrations, the Engine tries to build a testing session and rejects the
     * policy with "Missing root decoder", so the promotion could never go through
     * (wazuh-indexer#2026).
     */
    public void testEnginePayloadLeavesOutIntegrationsOfAnEngineEmptySpace() {
        JsonNode payload =
                enginePayload(resources("int-a", "int-b"), Map.of(), Map.of(), Set.of("dec-1"));

        assertTrue(payload.get(Constants.KEY_PROMOTE).asBoolean());
        JsonNode fullPolicy = payload.get(Constants.KEY_FULL_POLICY);
        JsonNode policy = fullPolicy.get(Constants.KEY_POLICY);
        assertEquals(0, policy.get(Constants.KEY_INTEGRATIONS).size());
        assertEquals(0, fullPolicy.get(Constants.KEY_RESOURCES).get(Constants.KEY_INTEGRATIONS).size());
        assertEquals(0, fullPolicy.get(Constants.KEY_RESOURCES).get(Constants.KEY_DECODERS).size());
        assertEquals("The rest of the policy is sent as is", "policy-id", policy.get("id").asText());
        assertTrue(policy.get(Constants.KEY_ENABLED).asBoolean());
    }

    /** A space that keeps a decoder is sent with all its integrations. */
    public void testEnginePayloadKeepsIntegrationsWhenTheSpaceHoldsADecoder() {
        JsonNode payload =
                enginePayload(resources("int-a", "int-b"), Map.of(), resources("dec-2"), Set.of("dec-1"));

        JsonNode fullPolicy = payload.get(Constants.KEY_FULL_POLICY);
        assertEquals(2, fullPolicy.get(Constants.KEY_POLICY).get(Constants.KEY_INTEGRATIONS).size());
        assertEquals(2, fullPolicy.get(Constants.KEY_RESOURCES).get(Constants.KEY_INTEGRATIONS).size());
    }

    /**
     * Kvdbs count as engine resources, as in {@link SpaceService#hasEngineResourcesAsync}, so a space
     * holding one keeps its integrations.
     */
    public void testEnginePayloadKeepsIntegrationsWhenTheSpaceHoldsAKvdb() {
        JsonNode payload =
                enginePayload(resources("int-a", "int-b"), resources("kvdb-1"), Map.of(), Set.of());

        JsonNode fullPolicy = payload.get(Constants.KEY_FULL_POLICY);
        assertEquals(2, fullPolicy.get(Constants.KEY_POLICY).get(Constants.KEY_INTEGRATIONS).size());
        assertEquals(2, fullPolicy.get(Constants.KEY_RESOURCES).get(Constants.KEY_INTEGRATIONS).size());
    }

    /**
     * The resource ids a space holds are returned sorted, read straight from the resource index with
     * no {@code indices:admin/exists} pre-check (only the {@code read} privilege is needed).
     */
    public void testGetSpaceResourceIdsAsync_returnsSortedIdsWithoutExistsCheck() {
        mockPolicySearch(searchResponse(resourceHit("d-b"), resourceHit("d-a")));

        AtomicReference<Map<String, List<String>>> result = new AtomicReference<>(null);
        this.policyHashService.getSpaceResourceIdsAsync(
                "test", List.of(Constants.KEY_DECODERS), ActionListener.wrap(result::set, e -> {}));

        assertNotNull("Listener should have been notified", result.get());
        assertEquals(List.of("d-a", "d-b"), result.get().get(Constants.KEY_DECODERS));
        verify(this.client, never()).admin();
    }

    /**
     * A failure reading a resource index must reach the caller. The earlier endpoint swallowed every
     * read failure into an empty map, so a permission or shard error looked identical to an empty
     * space (wazuh-indexer-plugins#1715).
     */
    public void testGetSpaceResourceIdsAsync_readFailureIsNotMaskedAsEmpty() {
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<SearchResponse>>getArgument(1)
                                    .onFailure(new RuntimeException("index read not permitted"));
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());

        AtomicReference<Map<String, List<String>>> result = new AtomicReference<>(null);
        AtomicReference<Exception> failure = new AtomicReference<>(null);
        this.policyHashService.getSpaceResourceIdsAsync(
                "test", List.of(Constants.KEY_DECODERS), ActionListener.wrap(result::set, failure::set));

        assertNotNull("A read failure must reach the caller, not be masked as empty", failure.get());
        assertNull("onResponse must not be called on a read failure", result.get());
    }

    private SearchHit resourceHit(String docId) {
        SearchHit hit = new SearchHit(1, docId, Collections.emptyMap(), Collections.emptyMap());
        hit.sourceRef(
                new BytesArray(
                        ("{\"document\":{\"id\":\"" + docId + "\"}}").getBytes(StandardCharsets.UTF_8)));
        return hit;
    }

    private SearchHit policyHit(String sourceJson) {
        SearchHit hit =
                new SearchHit(1, "standard-policy-id", Collections.emptyMap(), Collections.emptyMap());
        hit.sourceRef(new BytesArray(sourceJson.getBytes(StandardCharsets.UTF_8)));
        return hit;
    }

    private SearchResponse searchResponse(SearchHit... hits) {
        SearchResponse response = org.mockito.Mockito.mock(SearchResponse.class);
        when(response.getHits())
                .thenReturn(
                        new SearchHits(hits, new TotalHits(hits.length, TotalHits.Relation.EQUAL_TO), 1.0f));
        return response;
    }

    private SearchResponse emptySearchResponse() {
        return searchResponse(new SearchHit[0]);
    }

    private void mockPolicySearch(SearchResponse response) {
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(response);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());
    }

    private void mockPolicyIndexExists(boolean exists) {
        when(this.client.admin()).thenReturn(this.adminClient);
        when(this.adminClient.indices()).thenReturn(this.indicesAdminClient);
        when(this.indicesExistsResponse.isExists()).thenReturn(exists);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<IndicesExistsResponse>>getArgument(1)
                                    .onResponse(this.indicesExistsResponse);
                            return null;
                        })
                .when(this.indicesAdminClient)
                .exists(any(IndicesExistsRequest.class), any());
    }

    /** The search failure seen when the only copy of a shard sits on a peer that just left. */
    private static Exception departingPeer() {
        return allShardsFailed(new NodeNotConnectedException(null, "Node not connected"));
    }

    /** The failure seen by a read still in flight when the local node stops. */
    private static Exception localShutdown() {
        return new SendRequestTransportException(
                null, "indices:data/read/search", new NodeClosedException((DiscoveryNode) null));
    }

    /**
     * Fails the search {@code getResourcesBySpace} sends, or the existence check before it, with
     * {@code failure}, and returns how many ERROR lines the read logged.
     */
    private long errorsFetchingResources(Exception failure, boolean failExistenceCheck) {
        when(this.client.admin()).thenReturn(this.adminClient);
        when(this.adminClient.indices()).thenReturn(this.indicesAdminClient);
        when(this.indicesExistsResponse.isExists()).thenReturn(true);
        doAnswer(
                        invocation -> {
                            ActionListener<IndicesExistsResponse> l = invocation.getArgument(1);
                            if (failExistenceCheck) {
                                l.onFailure(failure);
                            } else {
                                l.onResponse(this.indicesExistsResponse);
                            }
                            return null;
                        })
                .when(this.indicesAdminClient)
                .exists(any(IndicesExistsRequest.class), any());
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onFailure(failure);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());

        AtomicReference<Exception> received = new AtomicReference<>();
        try (CapturingAppender appender = CapturingAppender.attach(SpaceService.class)) {
            this.policyHashService.getResourcesBySpace(
                    DECODER_IDX,
                    Space.STANDARD,
                    ActionListener.wrap(r -> fail("the read must fail"), received::set));
            assertNotNull("the caller still gets the failure", received.get());
            return appender.count(Level.ERROR);
        }
    }

    /**
     * A resource read cut by a peer leaving the cluster, or by this node stopping, is not an ERROR:
     * both clear on their own, and the caller still gets the failure to act on. A real failure is
     * still an ERROR, on both failure paths (wazuh-indexer#2118).
     */
    public void testGetResourcesBySpaceLogsOnlyRealFailuresAsErrors() {
        NodeShutdown.watch(NodeShutdownTests.idleComponent());

        assertEquals(0, this.errorsFetchingResources(departingPeer(), false));
        assertEquals(0, this.errorsFetchingResources(localShutdown(), false));
        assertEquals(0, this.errorsFetchingResources(localShutdown(), true));
        assertEquals(1, this.errorsFetchingResources(new IllegalStateException("boom"), false));
        assertEquals(1, this.errorsFetchingResources(new IllegalStateException("boom"), true));
    }

    /** Fails the policy search with {@code failure} and returns how many ERROR lines it logged. */
    private long errorsGettingPolicy(Exception failure) {
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onFailure(failure);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());

        AtomicReference<Exception> received = new AtomicReference<>();
        try (CapturingAppender appender = CapturingAppender.attach(SpaceService.class)) {
            this.policyHashService.getPolicy(
                    Space.TEST.toString(),
                    ActionListener.wrap(r -> fail("the read must fail"), received::set));
            assertNotNull("the caller still gets the failure", received.get());
            return appender.count(Level.ERROR);
        }
    }

    /** Same for the policy read, which every Engine content load starts with. */
    public void testGetPolicyLogsOnlyRealFailuresAsErrors() {
        NodeShutdown.watch(NodeShutdownTests.idleComponent());

        assertEquals(0, this.errorsGettingPolicy(departingPeer()));
        assertEquals(0, this.errorsGettingPolicy(localShutdown()));
        assertEquals(1, this.errorsGettingPolicy(new IllegalStateException("boom")));
    }

    private String caller() {
        return this.threadContext.getTransient(CALLER);
    }

    /**
     * Answers every search with {@code found}, every get with an integration that lists nothing, and
     * every bulk and index as written, recording each call with the caller it ran as.
     */
    @SuppressWarnings("unchecked")
    private void recordClientCalls(SearchResponse found) {
        doAnswer(
                        invocation -> {
                            this.seen.add("search:" + this.caller());
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(found);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());
        GetResponse integration = org.mockito.Mockito.mock(GetResponse.class);
        when(integration.isExists()).thenReturn(true);
        when(integration.getSourceAsMap())
                .thenReturn(
                        Map.of(
                                Constants.KEY_HASH,
                                Map.of(Constants.KEY_SHA256, "an-invented-hash"),
                                Constants.KEY_DOCUMENT,
                                Map.of()));
        doAnswer(
                        invocation -> {
                            this.seen.add("get:" + this.caller());
                            invocation.<ActionListener<GetResponse>>getArgument(1).onResponse(integration);
                            return null;
                        })
                .when(this.client)
                .get(any(GetRequest.class), any());
        BulkResponse bulkResponse = org.mockito.Mockito.mock(BulkResponse.class);
        when(bulkResponse.hasFailures()).thenReturn(false);
        doAnswer(
                        invocation -> {
                            this.seen.add("bulk:" + this.caller());
                            invocation.<ActionListener<BulkResponse>>getArgument(1).onResponse(bulkResponse);
                            return null;
                        })
                .when(this.client)
                .bulk(any(BulkRequest.class), any());
        doAnswer(
                        invocation -> {
                            this.seen.add("index:" + this.caller());
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onResponse(org.mockito.Mockito.mock(IndexResponse.class));
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any());
    }

    private <T> ActionListener<T> recordingListener() {
        return ActionListener.wrap(
                r -> this.seen.add("listener:" + this.caller()), e -> Assert.fail(e.getMessage()));
    }

    /**
     * The hash recompute reads the policies and their integrations as the caller and writes the space
     * hash as the plugin, and its answer reaches the caller in the caller's context.
     */
    public void testCalculateAndUpdate_readsAsTheCallerAndWritesTheHashAsThePlugin() {
        this.recordClientCalls(
                this.searchResponse(
                        this.policyHit(
                                "{\"space\":{\"name\":\"draft\"},\"hash\":{\"sha256\":\"doc-hash\"},"
                                        + "\"document\":{\"integrations\":[\"an-invented-integration\"]}}")));

        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "alice");
            this.policyHashService.calculateAndUpdate(
                    List.of(Space.DRAFT.toString()), this.recordingListener());
        }

        Assert.assertEquals(
                List.of("search:alice", "get:alice", "bulk:null", "listener:alice"), this.seen);
    }

    /** A promotion resolves its targets as the caller and writes them as the plugin. */
    public void testPromoteSpaceAsync_resolvesAsTheCallerAndWritesAsThePlugin() {
        this.recordClientCalls(this.emptySearchResponse());

        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "alice");
            this.policyHashService.promoteSpaceAsync(
                    RULE_IDX, this.promotableResource("rule-doc-id"), "test", this.recordingListener());
        }

        Assert.assertEquals(List.of("search:alice", "bulk:null", "listener:alice"), this.seen);
    }

    /** A promotion resolves the documents to remove as the caller and deletes them as the plugin. */
    public void testDeleteResourcesAsync_resolvesAsTheCallerAndDeletesAsThePlugin() {
        this.recordClientCalls(this.searchResponse(this.resourceHit("rule-doc-id")));

        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "alice");
            this.policyHashService.deleteResourcesAsync(
                    RULE_IDX, Set.of("rule-doc-id"), "test", this.recordingListener());
        }

        Assert.assertEquals(List.of("search:alice", "bulk:null", "listener:alice"), this.seen);
    }

    /** A space wipe finds the space's documents as the caller and deletes them as the plugin. */
    public void testDeleteSpaceResources_searchesAsTheCallerAndDeletesAsThePlugin() {
        this.recordClientCalls(this.searchResponse(this.resourceHit("an-invented-decoder")));

        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "alice");
            this.policyHashService.deleteSpaceResources(
                    Space.DRAFT, List.of(DECODER_IDX), this.recordingListener());
        }

        Assert.assertEquals(List.of("search:alice", "bulk:null", "listener:alice"), this.seen);
    }

    /** A space policy is created as the plugin, and the answer reaches the caller as the caller. */
    public void testInitializeSpace_writesAsThePlugin() {
        this.recordClientCalls(this.emptySearchResponse());

        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "alice");
            this.policyHashService.initializeSpace("draft", "test-doc-id", this.recordingListener());
        }

        Assert.assertEquals(List.of("index:null", "listener:alice"), this.seen);
    }

    /** Recalculates the hashes when the policies search fails; returns the ERROR lines logged. */
    private long errorsCalculatingHashes(Exception failure) {
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onFailure(failure);
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());
        try (CapturingAppender appender = CapturingAppender.attach(SpaceService.class)) {
            this.policyHashService.calculateAndUpdate(
                    List.of(Space.STANDARD.toString()),
                    ActionListener.wrap(r -> {}, e -> fail("the failure is answered as no change")));
            return appender.count(Level.ERROR) + appender.count(Level.WARN);
        }
    }

    /**
     * Only this node stopping makes a failed hash calculation expected. With a peer away the space
     * keeps its old hash and nothing recalculates it, so that is still an error (wazuh-indexer#2249).
     */
    public void testFailedHashCalculationIsAnErrorUnlessTheNodeStops() {
        Exception closed = localShutdown();
        assertEquals(1, this.errorsCalculatingHashes(closed));
        NodeShutdownTests.stopNode();
        try {
            assertEquals(0, this.errorsCalculatingHashes(closed));
        } finally {
            NodeShutdown.watch(NodeShutdownTests.idleComponent());
        }
    }

    /** The same for the bulk that writes the hashes, whose items a stop fails one by one. */
    @SuppressWarnings("unchecked")
    public void testHashesNotWrittenAreAnErrorUnlessTheNodeStops() {
        this.recordClientCalls(
                this.searchResponse(
                        this.policyHit(
                                "{\"space\":{\"name\":\"draft\"},\"hash\":{\"sha256\":\"doc-hash\"},"
                                        + "\"document\":{\"integrations\":[\"an-invented-integration\"]}}")));
        BulkResponse failed = org.mockito.Mockito.mock(BulkResponse.class);
        when(failed.hasFailures()).thenReturn(true);
        when(failed.buildFailureMessage()).thenReturn("node closed");
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<BulkResponse>>getArgument(1).onResponse(failed);
                            return null;
                        })
                .when(this.client)
                .bulk(any(BulkRequest.class), any());
        try (CapturingAppender appender = CapturingAppender.attach(SpaceService.class)) {
            this.policyHashService.calculateAndUpdate(
                    List.of(Space.DRAFT.toString()), this.recordingListener());
            assertEquals(1, appender.count(Level.ERROR));
            NodeShutdownTests.stopNode();
            this.policyHashService.calculateAndUpdate(
                    List.of(Space.DRAFT.toString()), this.recordingListener());
            assertEquals(1, appender.count(Level.ERROR));
            assertEquals(0, appender.count(Level.WARN));
        } finally {
            NodeShutdown.watch(NodeShutdownTests.idleComponent());
        }
    }
}
