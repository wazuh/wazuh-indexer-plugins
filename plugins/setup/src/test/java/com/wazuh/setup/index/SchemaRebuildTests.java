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
package com.wazuh.setup.index;

import org.apache.lucene.search.TotalHits;
import org.opensearch.OpenSearchException;
import org.opensearch.Version;
import org.opensearch.action.admin.indices.alias.IndicesAliasesRequest;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.admin.indices.create.CreateIndexResponse;
import org.opensearch.action.admin.indices.delete.DeleteIndexRequest;
import org.opensearch.action.admin.indices.mapping.put.PutMappingRequest;
import org.opensearch.action.admin.indices.readonly.AddIndexBlockAction;
import org.opensearch.action.admin.indices.readonly.AddIndexBlockRequest;
import org.opensearch.action.admin.indices.readonly.AddIndexBlockResponse;
import org.opensearch.action.admin.indices.refresh.RefreshRequest;
import org.opensearch.action.admin.indices.settings.put.UpdateSettingsRequest;
import org.opensearch.action.admin.indices.stats.IndicesStatsRequest;
import org.opensearch.action.admin.indices.stats.IndicesStatsResponse;
import org.opensearch.action.admin.indices.stats.ShardStats;
import org.opensearch.action.bulk.BulkItemResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.get.MultiGetItemResponse;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.get.MultiGetResponse;
import org.opensearch.action.search.ClearScrollRequest;
import org.opensearch.action.search.ClearScrollResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.search.SearchScrollRequest;
import org.opensearch.action.support.clustermanager.AcknowledgedResponse;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.block.ClusterBlock;
import org.opensearch.cluster.block.ClusterBlocks;
import org.opensearch.cluster.metadata.AliasMetadata;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.metadata.MetadataIndexStateService;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.cluster.routing.ShardRouting;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.action.ActionFuture;
import org.opensearch.common.settings.Settings;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.VersionType;
import org.opensearch.index.reindex.BulkByScrollResponse;
import org.opensearch.index.reindex.ReindexAction;
import org.opensearch.index.reindex.ReindexRequest;
import org.opensearch.index.reindex.ScrollableHitSource;
import org.opensearch.index.seqno.SeqNoStats;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.client.AdminClient;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.IndicesAdminClient;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.IntConsumer;

import com.wazuh.setup.model.IndexRecord;
import com.wazuh.setup.model.SchemaStatus;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for the blue/green rebuild {@link SchemaUpgrader} runs on a state index whose schema change
 * is breaking: the copy and flip sequence and its order, the tolerance to rejected documents, the
 * count verification, every failure point, and the resumes before and after the flip.
 *
 * <p>The shipped template under test is {@code templates/states/upgradable.json} from the test
 * resources: schema version 50300, compatible from 50200.
 */
public class SchemaRebuildTests extends OpenSearchTestCase {

    private static final String TEMPLATE = "templates/states/upgradable";
    private static final String ALIAS = "wazuh-states-sca";
    private static final String SLOT_A = ALIAS + AliasedIndex.SUFFIX_A;
    private static final String SLOT_B = ALIAS + AliasedIndex.SUFFIX_B;

    private static final String BLOCK = IndexMetadata.SETTING_BLOCKS_WRITE;
    private static final String HIDDEN = IndexMetadata.SETTING_INDEX_HIDDEN;

    private Client client;
    private IndicesAdminClient indicesAdminClient;
    private ClusterService clusterService;
    private SetupStatusIndex statusIndex;

    /** Document count returned for each index by the search stub. */
    private final Map<String, Long> counts = new HashMap<>();

    /** Every reindex request sent, in order. */
    private final List<ReindexRequest> reindexRequests = new ArrayList<>();

    /** Ids the spare holds, as the purge scroll reads them. */
    private final List<String> spareIds = new ArrayList<>();

    /** Ids the live index holds, as the purge looks them up. */
    private final List<String> liveIds = new ArrayList<>();

    /** Every bulk request sent, in order. */
    private final List<BulkRequest> bulkRequests = new ArrayList<>();

    /** The indices of the cluster state in place, and whether this node is the cluster manager. */
    private IndexMetadata[] clusterIndices = new IndexMetadata[0];

    private boolean clusterManager = true;

    /** Responses the reindex stub gives, in order; empty means a clean copy. */
    private final Deque<BulkByScrollResponse> reindexResponses = new ArrayDeque<>();

    /** Every add-block request sent, in order, and whether the stub acknowledges them. */
    private final List<AddIndexBlockRequest> blockRequests = new ArrayList<>();

    /**
     * Outcomes of the add-block requests, in order; empty means acknowledged. A failed one leaves its
     * temporary block, as OpenSearch does when the verification of the shards fails.
     */
    private final Deque<Boolean> blockOutcomes = new ArrayDeque<>();

    /** The index blocks of the cluster state, kept across the states the tests build. */
    private final Map<String, Set<ClusterBlock>> blocks = new HashMap<>();

    /** Called by the reindex stub with the number of reindex requests sent so far. */
    private IntConsumer onReindex = calls -> {};

    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.client = mock(Client.class);
        AdminClient adminClient = mock(AdminClient.class);
        this.indicesAdminClient = mock(IndicesAdminClient.class);
        this.clusterService = mock(ClusterService.class);
        this.statusIndex = mock(SetupStatusIndex.class);

        doReturn(adminClient).when(this.client).admin();
        doReturn(this.indicesAdminClient).when(adminClient).indices();
        doReturn(Settings.EMPTY).when(this.clusterService).getSettings();
        when(this.statusIndex.getIndexRecord(anyString())).thenReturn(Optional.empty());

        this.stubAcknowledged();
        this.stubStats();
        this.stubCount();
        this.stubReindex();
        this.stubAddBlock();
    }

    /**
     * Stubs the add-block action as OpenSearch behaves: an acknowledged request replaces every write
     * block of the index with the regular one; a failed one leaves its temporary block, with a UUID.
     */
    @SuppressWarnings("unchecked")
    private void stubAddBlock() {
        when(this.client.execute(eq(AddIndexBlockAction.INSTANCE), any(AddIndexBlockRequest.class)))
                .thenAnswer(
                        invocation -> {
                            AddIndexBlockRequest request = invocation.getArgument(1);
                            this.blockRequests.add(request);
                            boolean acknowledged = this.blockOutcomes.isEmpty() || this.blockOutcomes.pop();
                            Set<ClusterBlock> indexBlocks =
                                    this.blocks.computeIfAbsent(request.indices()[0], k -> new HashSet<>());
                            if (acknowledged) {
                                indexBlocks.removeIf(b -> b.id() == IndexMetadata.INDEX_WRITE_BLOCK.id());
                                indexBlocks.add(IndexMetadata.INDEX_WRITE_BLOCK);
                            } else {
                                indexBlocks.add(
                                        MetadataIndexStateService.createUUIDBasedBlock(
                                                IndexMetadata.INDEX_WRITE_BLOCK));
                            }
                            this.cluster(this.clusterManager, this.clusterIndices);
                            AddIndexBlockResponse response =
                                    new AddIndexBlockResponse(acknowledged, acknowledged, List.of());
                            ActionFuture<AddIndexBlockResponse> future = mock(ActionFuture.class);
                            doReturn(response).when(future).actionGet();
                            doReturn(response).when(future).actionGet(anyLong());
                            return future;
                        });
    }

    /**
     * Builds the metadata of a concrete slot carrying the given schema version, holding the public
     * alias as its write index when it is the live one.
     */
    private static IndexMetadata slot(String name, long schemaVersion, boolean live)
            throws IOException {
        IndexMetadata.Builder builder =
                IndexMetadata.builder(name)
                        .settings(
                                Settings.builder().put(IndexMetadata.SETTING_VERSION_CREATED, Version.CURRENT))
                        .numberOfShards(1)
                        .numberOfReplicas(0)
                        .putMapping(
                                "{\"properties\": {\"name\": {\"type\": \"keyword\"}}, \"_meta\": {\"schema_version\": "
                                        + schemaVersion
                                        + "}}");
        if (live) {
            builder.putAlias(AliasMetadata.builder(ALIAS).writeIndex(true).build());
        }
        return builder.build();
    }

    private void cluster(IndexMetadata... indices) {
        this.cluster(true, indices);
    }

    /** A cluster state with these indices, this node being the elected cluster manager or not. */
    private void cluster(boolean clusterManager, IndexMetadata... indices) {
        this.clusterIndices = indices;
        this.clusterManager = clusterManager;
        Metadata.Builder metadata = Metadata.builder();
        for (IndexMetadata index : indices) {
            metadata.put(index, false);
        }
        DiscoveryNode local =
                new DiscoveryNode("local", buildNewFakeTransportAddress(), Version.CURRENT);
        DiscoveryNode other =
                new DiscoveryNode("other", buildNewFakeTransportAddress(), Version.CURRENT);
        DiscoveryNodes nodes =
                DiscoveryNodes.builder()
                        .add(local)
                        .add(other)
                        .localNodeId(local.getId())
                        .clusterManagerNodeId(clusterManager ? local.getId() : other.getId())
                        .build();
        ClusterBlocks.Builder clusterBlocks = ClusterBlocks.builder();
        this.blocks.forEach(
                (index, set) -> set.forEach(block -> clusterBlocks.addIndexBlock(index, block)));
        ClusterState state =
                ClusterState.builder(ClusterName.DEFAULT)
                        .nodes(nodes)
                        .metadata(metadata)
                        .blocks(clusterBlocks)
                        .build();
        when(this.clusterService.state()).thenReturn(state);
    }

    /** Whether any write block, regular or temporary, is on the index in the current state. */
    private boolean writeBlocked(String index) {
        return this.clusterService
                        .state()
                        .blocks()
                        .getIndexBlockWithId(index, IndexMetadata.INDEX_WRITE_BLOCK.id())
                != null;
    }

    private StateIndex stateIndex() {
        StateIndex index = new StateIndex(ALIAS, TEMPLATE);
        index.setClient(this.client);
        index.setClusterService(this.clusterService);
        return index;
    }

    private static IndexRecord record(long installed, String step) {
        return IndexRecord.of(ALIAS, installed, 50300, 50200, step);
    }

    private IndexRecord upgradeOne(IndexRecord record) {
        List<IndexRecord> result =
                new SchemaUpgrader(List.of(this.stateIndex()), this.statusIndex).upgrade(List.of(record));
        assertEquals(1, result.size());
        return result.get(0);
    }

    private List<IndexRecord> written() {
        ArgumentCaptor<IndexRecord> captor = ArgumentCaptor.forClass(IndexRecord.class);
        verify(this.statusIndex, org.mockito.Mockito.atLeast(0)).putIndexRecord(captor.capture());
        return captor.getAllValues();
    }

    private List<UpdateSettingsRequest> settingsSent() {
        ArgumentCaptor<UpdateSettingsRequest> captor =
                ArgumentCaptor.forClass(UpdateSettingsRequest.class);
        verify(this.indicesAdminClient, org.mockito.Mockito.atLeast(0))
                .updateSettings(captor.capture());
        return captor.getAllValues();
    }

    private List<DeleteIndexRequest> deletesSent() {
        ArgumentCaptor<DeleteIndexRequest> captor = ArgumentCaptor.forClass(DeleteIndexRequest.class);
        verify(this.indicesAdminClient, org.mockito.Mockito.atLeast(0)).delete(captor.capture());
        return captor.getAllValues();
    }

    /**
     * The whole sequence in order: the spare is created hidden, copied into while writes flow, writes
     * are blocked only for the catch-up copy and the flip, the flip is one atomic request, and the
     * previous index is deleted last. Each step is recorded and the record ends up to date.
     */
    public void testRebuildCopiesCatchesUpFlipsAndDeletes() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 5L);
        this.counts.put(SLOT_B, 5L);

        IndexRecord result = this.upgradeOne(record(50100, null));

        // The spare is created hidden; the stored template supplies the rest.
        ArgumentCaptor<CreateIndexRequest> create = ArgumentCaptor.forClass(CreateIndexRequest.class);
        verify(this.indicesAdminClient).create(create.capture());
        assertEquals(SLOT_B, create.getValue().index());
        assertEquals("true", create.getValue().settings().get(HIDDEN));

        // Two copies, both incremental by version and tolerant to version conflicts; the catch-up
        // reads only what was written since the first copy started, from one past the global
        // checkpoint (1233), not past the local checkpoint of the primary (1236) nor the highest
        // sequence number assigned (1240).
        assertEquals(2, this.reindexRequests.size());
        assertNull(this.reindexRequests.get(0).getSearchRequest().source().query());
        String catchUp =
                String.valueOf(this.reindexRequests.get(1).getSearchRequest().source().query());
        assertTrue(catchUp, catchUp.contains("\"_seq_no\"") && catchUp.contains("1234"));
        for (ReindexRequest request : this.reindexRequests) {
            assertArrayEquals(new String[] {SLOT_A}, request.getSearchRequest().indices());
            assertEquals(SLOT_B, request.getDestination().index());
            assertEquals(VersionType.EXTERNAL, request.getDestination().versionType());
            assertFalse(request.isAbortOnVersionConflict());
            assertTrue(request.isRefresh());
        }

        // Writes blocked on the live index with the add-block API, which waits for the writes in
        // flight, then the spare made visible again.
        assertEquals(1, this.blockRequests.size());
        assertArrayEquals(new String[] {SLOT_A}, this.blockRequests.get(0).indices());
        assertEquals(IndexMetadata.APIBlock.WRITE, this.blockRequests.get(0).getBlock());
        List<UpdateSettingsRequest> settings = this.settingsSent();
        assertEquals(1, settings.size());
        assertArrayEquals(new String[] {SLOT_B}, settings.get(0).indices());
        assertTrue(settings.get(0).settings().keySet().contains(HIDDEN));
        assertNull(settings.get(0).settings().get(HIDDEN));

        // One atomic flip: the alias leaves the old index and lands on the new write index.
        ArgumentCaptor<IndicesAliasesRequest> aliases =
                ArgumentCaptor.forClass(IndicesAliasesRequest.class);
        verify(this.indicesAdminClient).aliases(aliases.capture());
        List<IndicesAliasesRequest.AliasActions> actions = aliases.getValue().getAliasActions();
        assertEquals(2, actions.size());
        assertEquals(IndicesAliasesRequest.AliasActions.Type.REMOVE, actions.get(0).actionType());
        assertArrayEquals(new String[] {SLOT_A}, actions.get(0).indices());
        assertArrayEquals(new String[] {ALIAS}, actions.get(0).aliases());
        assertEquals(IndicesAliasesRequest.AliasActions.Type.ADD, actions.get(1).actionType());
        assertArrayEquals(new String[] {SLOT_B}, actions.get(1).indices());
        assertEquals(Boolean.TRUE, actions.get(1).writeIndex());

        List<DeleteIndexRequest> deletes = this.deletesSent();
        assertEquals(1, deletes.size());
        assertArrayEquals(new String[] {SLOT_A}, deletes.get(0).indices());

        InOrder order = inOrder(this.client, this.indicesAdminClient);
        order.verify(this.indicesAdminClient).create(any(CreateIndexRequest.class));
        // The floor of the catch-up is read before the refresh (see AliasedIndex#refreshForFirstCopy).
        order.verify(this.indicesAdminClient).stats(any(IndicesStatsRequest.class));
        order.verify(this.indicesAdminClient).refresh(any(RefreshRequest.class));
        order.verify(this.client).execute(eq(ReindexAction.INSTANCE), any(ReindexRequest.class));
        order
                .verify(this.client)
                .execute(eq(AddIndexBlockAction.INSTANCE), any(AddIndexBlockRequest.class));
        // Writes acknowledged before the block become visible to the catch-up copy.
        ArgumentCaptor<RefreshRequest> refreshed = ArgumentCaptor.forClass(RefreshRequest.class);
        order.verify(this.indicesAdminClient).refresh(refreshed.capture());
        assertArrayEquals(new String[] {SLOT_A}, refreshed.getValue().indices());
        order.verify(this.client).execute(eq(ReindexAction.INSTANCE), any(ReindexRequest.class));
        order.verify(this.indicesAdminClient).updateSettings(any(UpdateSettingsRequest.class));
        order.verify(this.indicesAdminClient).aliases(any(IndicesAliasesRequest.class));
        order.verify(this.indicesAdminClient).delete(any(DeleteIndexRequest.class));

        List<IndexRecord> records = this.written();
        assertEquals(4, records.size());
        assertEquals(AliasedIndex.STEP_SPARE_CREATED, records.get(0).step());
        assertEquals(AliasedIndex.STEP_SPARE_COPIED, records.get(1).step());
        assertEquals(AliasedIndex.STEP_ALIAS_FLIPPED, records.get(2).step());
        assertNull(records.get(3).step());
        assertEquals(SchemaStatus.UP_TO_DATE, records.get(3).status());
        assertEquals(50300, records.get(3).installed());
        assertEquals(records.get(3).toMap(), result.toMap());
    }

    /**
     * A mapping conflict found by an upgrade in place does not wait for another boot: the settings
     * are applied, the rejected mappings record the index as rebuild required, and the rebuild
     * follows at once, ending up to date.
     */
    public void testMappingConflictIsRebuiltInTheSameBoot() throws Exception {
        this.cluster(slot(SLOT_A, 50200, true));
        this.counts.put(SLOT_A, 5L);
        this.counts.put(SLOT_B, 5L);
        ActionFuture<AcknowledgedResponse> rejected = mock(ActionFuture.class);
        doThrow(
                        new IllegalArgumentException(
                                "mapper [name] cannot be changed from type [keyword] to [text]"))
                .when(rejected)
                .actionGet(anyLong());
        doReturn(rejected).when(this.indicesAdminClient).putMapping(any(PutMappingRequest.class));

        IndexRecord result = this.upgradeOne(record(50200, null));

        // The settings went to the alias before the mappings were tried once.
        List<UpdateSettingsRequest> settings = this.settingsSent();
        assertArrayEquals(new String[] {ALIAS}, settings.get(0).indices());
        verify(this.indicesAdminClient, times(1)).putMapping(any(PutMappingRequest.class));

        // Then the rebuild: spare created, copied, flipped, old slot deleted.
        verify(this.indicesAdminClient).create(any(CreateIndexRequest.class));
        assertEquals(2, this.reindexRequests.size());
        verify(this.indicesAdminClient).aliases(any(IndicesAliasesRequest.class));
        assertArrayEquals(new String[] {SLOT_A}, this.deletesSent().get(0).indices());

        List<IndexRecord> records = this.written();
        assertEquals(Index.STEP_SETTINGS_UPDATED, records.get(0).step());
        assertEquals(SchemaStatus.REBUILD_REQUIRED, records.get(1).status());
        assertNull(records.get(1).step());
        assertEquals(AliasedIndex.STEP_SPARE_CREATED, records.get(2).step());
        assertEquals(AliasedIndex.STEP_SPARE_COPIED, records.get(3).step());
        assertEquals(AliasedIndex.STEP_ALIAS_FLIPPED, records.get(4).step());
        assertEquals(SchemaStatus.UP_TO_DATE, result.status());
        assertEquals(50300, result.installed());
    }

    /**
     * A document rejected for a reason the copy cannot answer is excluded from it and kept: the
     * rebuild flips, but the previous index is not deleted and no step is left that would delete it
     * on a later boot.
     */
    public void testUnexplainedRejectionKeepsTheDocumentInThePreviousIndex() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 10L);
        this.counts.put(SLOT_B, 9L);
        this.reindexResponses.add(copyResponse(this.rejection("bad1")));

        IndexRecord result = this.upgradeOne(record(50100, null));

        // The failing pass, the pass excluding the rejected id, and the catch-up.
        assertEquals(3, this.reindexRequests.size());
        assertNull(this.reindexRequests.get(0).getSearchRequest().source().query());
        for (ReindexRequest request : this.reindexRequests.subList(1, 3)) {
            assertTrue(
                    String.valueOf(request.getSearchRequest().source()),
                    request.getSearchRequest().source().query().toString().contains("bad1"));
        }
        verify(this.indicesAdminClient).aliases(any(IndicesAliasesRequest.class));
        verify(this.indicesAdminClient, never()).delete(any(DeleteIndexRequest.class));
        assertEquals(SchemaStatus.UP_TO_DATE, result.status());
        assertNull(result.step());

        // The step that keeps the previous index is recorded before the flip; no step that would
        // delete it is ever recorded.
        List<IndexRecord> records = this.written();
        List<String> steps = records.stream().map(IndexRecord::step).toList();
        assertFalse(steps.toString(), steps.contains(AliasedIndex.STEP_ALIAS_FLIPPED));
        assertEquals(AliasedIndex.STEP_PREVIOUS_KEPT, records.get(records.size() - 2).step());

        // The kept index is hidden after the flip, keeping its write block.
        List<UpdateSettingsRequest> settings = this.settingsSent();
        UpdateSettingsRequest last = settings.get(settings.size() - 1);
        assertArrayEquals(new String[] {SLOT_A}, last.indices());
        assertEquals("true", last.settings().get(HIDDEN));
        assertFalse(last.settings().keySet().contains(BLOCK));
        InOrder order = inOrder(this.statusIndex, this.indicesAdminClient);
        order
                .verify(this.statusIndex)
                .putIndexRecord(argThat(r -> AliasedIndex.STEP_PREVIOUS_KEPT.equals(r.step())));
        order.verify(this.indicesAdminClient).aliases(any(IndicesAliasesRequest.class));
        order.verify(this.indicesAdminClient).updateSettings(any(UpdateSettingsRequest.class));
    }

    /**
     * A rebuild that kept the previous index and stopped after the flip, before its last record: the
     * next cluster manager completes it by hiding that index, never by deleting it.
     */
    public void testCompletingARebuildThatKeptThePreviousIndexHidesIt() throws Exception {
        this.cluster(slot(SLOT_A, 50100, false), slot(SLOT_B, 50300, true));

        IndexRecord result = this.upgradeOne(record(50300, AliasedIndex.STEP_PREVIOUS_KEPT));

        verify(this.indicesAdminClient, never()).delete(any(DeleteIndexRequest.class));
        verify(this.client, never()).execute(eq(ReindexAction.INSTANCE), any(ReindexRequest.class));
        List<UpdateSettingsRequest> settings = this.settingsSent();
        assertEquals(2, settings.size());
        assertArrayEquals(new String[] {SLOT_A}, settings.get(0).indices());
        assertEquals("true", settings.get(0).settings().get(HIDDEN));
        assertArrayEquals(new String[] {SLOT_B}, settings.get(1).indices());
        assertNull(settings.get(1).settings().get(BLOCK));
        assertEquals(SchemaStatus.UP_TO_DATE, result.status());
        assertNull(result.step());
    }

    /**
     * A node demoted before it completes the cleanup of a flipped rebuild stops the whole upgrade: it
     * neither hides nor deletes the previous index, nor writes the record, and does not go on to the
     * next index or to the readiness marker.
     */
    public void testCompletionOnADemotedNodeStopsTheUpgrade() throws Exception {
        this.cluster(false, slot(SLOT_A, 50100, false), slot(SLOT_B, 50300, true));

        expectThrows(
                ClusterManagerChangedException.class,
                () -> this.upgradeOne(record(50300, AliasedIndex.STEP_PREVIOUS_KEPT)));

        verify(this.indicesAdminClient, never()).updateSettings(any(UpdateSettingsRequest.class));
        verify(this.indicesAdminClient, never()).delete(any(DeleteIndexRequest.class));
        verify(this.statusIndex, never()).putIndexRecord(any());
    }

    /**
     * Every step that changes the cluster refuses to run on a node that is no longer the elected
     * cluster manager, before sending anything: the requests would otherwise be forwarded to the new
     * cluster manager and executed there.
     */
    public void testEveryClusterChangingStepRefusesOnADemotedNode() throws Exception {
        this.cluster(false, slot(SLOT_A, 50100, true), slot(SLOT_B, 50300, false));
        StateIndex index = this.stateIndex();

        expectThrows(
                ClusterManagerChangedException.class,
                () -> index.copyDocuments(SLOT_A, SLOT_B, new AliasedIndex.CopyPlan(), null));
        expectThrows(ClusterManagerChangedException.class, () -> index.setWriteBlock(SLOT_A, true));
        expectThrows(ClusterManagerChangedException.class, () -> index.restoreVisibility(SLOT_B));
        expectThrows(ClusterManagerChangedException.class, () -> index.hidePrevious(SLOT_A));
        expectThrows(ClusterManagerChangedException.class, () -> index.flipAlias(SLOT_A, SLOT_B));
        expectThrows(ClusterManagerChangedException.class, () -> index.deleteIndexIfExists(SLOT_B));

        assertTrue(this.reindexRequests.isEmpty());
        assertTrue(this.blockRequests.isEmpty());
        verify(this.indicesAdminClient, never()).updateSettings(any(UpdateSettingsRequest.class));
        verify(this.indicesAdminClient, never()).aliases(any(IndicesAliasesRequest.class));
        verify(this.indicesAdminClient, never()).delete(any(DeleteIndexRequest.class));
    }

    /**
     * A node demoted while writes are blocked does not purge the spare: the new cluster manager may
     * have flipped the alias onto it already. Nor does it flip or delete anything. The block stays
     * for the node that completes the rebuild.
     */
    public void testDemotedNodeUnderTheBlockDoesNotPurge() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 5L);
        this.counts.put(SLOT_B, 5L);
        this.spareIds.addAll(List.of("1", "2"));
        // Another node is elected while the catch-up copy runs.
        IndexMetadata live = slot(SLOT_A, 50100, true);
        IndexMetadata spare = slot(SLOT_B, 50300, false);
        this.onReindex =
                calls -> {
                    if (calls == 2) {
                        this.cluster(false, live, spare);
                    }
                };

        expectThrows(ClusterManagerChangedException.class, () -> this.upgradeOne(record(50100, null)));

        assertEquals(1, this.blockRequests.size());
        assertArrayEquals(new String[] {SLOT_A}, this.blockRequests.get(0).indices());
        verify(this.indicesAdminClient, never()).updateSettings(any(UpdateSettingsRequest.class));
        verify(this.client, never()).bulk(any(BulkRequest.class));
        verify(this.indicesAdminClient, never()).aliases(any(IndicesAliasesRequest.class));
        verify(this.indicesAdminClient, never()).delete(any(DeleteIndexRequest.class));
    }

    /**
     * A node demoted while writes are blocked, past a purge with nothing to remove, does not make the
     * spare visible: before the flip, wildcard readers would see every document twice. Nor does it
     * flip or delete anything.
     */
    public void testDemotedNodeUnderTheBlockLeavesTheSpareHidden() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 5L);
        this.counts.put(SLOT_B, 5L);
        // Another node is elected while the catch-up copy runs; the purge then finds no page.
        IndexMetadata live = slot(SLOT_A, 50100, true);
        IndexMetadata spare = slot(SLOT_B, 50300, false);
        this.onReindex =
                calls -> {
                    if (calls == 2) {
                        this.cluster(false, live, spare);
                    }
                };

        expectThrows(ClusterManagerChangedException.class, () -> this.upgradeOne(record(50100, null)));

        verify(this.indicesAdminClient, never()).updateSettings(any(UpdateSettingsRequest.class));
        verify(this.indicesAdminClient, never()).aliases(any(IndicesAliasesRequest.class));
        verify(this.indicesAdminClient, never()).delete(any(DeleteIndexRequest.class));
    }

    /**
     * A field the strict mappings of the spare do not declare is stripped from every document by the
     * passes that follow the rejection, nested paths included, and nothing is left behind.
     */
    public void testAFieldTheMappingsDoNotDeclareIsStrippedFromTheCopy() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 10L);
        this.counts.put(SLOT_B, 10L);
        this.reindexResponses.add(
                copyResponse(strictRejection("d1", "legacy", "_doc"), strictRejection("d2", "x", "a.b")));

        IndexRecord result = this.upgradeOne(record(50100, null));

        assertEquals(3, this.reindexRequests.size());
        assertNull(this.reindexRequests.get(0).getScript());
        for (ReindexRequest request : this.reindexRequests.subList(1, 3)) {
            assertNotNull(request.getScript());
            assertEquals(AliasedIndex.STRIP_SCRIPT, request.getScript().getIdOrCode());
            assertEquals(List.of("legacy", "a.b.x"), request.getScript().getParams().get("paths"));
            assertFalse(String.valueOf(request.getSearchRequest().source().query()).contains("ids"));
        }
        assertArrayEquals(new String[] {SLOT_A}, this.deletesSent().get(0).indices());
        assertEquals(SchemaStatus.UP_TO_DATE, result.status());
    }

    /**
     * A stored value the new type of a field does not fit makes the field lenient on the spare for
     * the rest of the copy, so the document is copied with the value kept, and the shipped mapping is
     * put back before the flip.
     */
    public void testAValueTheNewTypeDoesNotFitMakesTheFieldLenientUntilTheFlip() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 10L);
        this.counts.put(SLOT_B, 10L);
        this.reindexResponses.add(
                copyResponse(
                        new BulkItemResponse.Failure(
                                SLOT_B,
                                "d3",
                                new IllegalArgumentException(
                                        "failed to parse field [count] of type [long] in document with id 'd3'"))));

        IndexRecord result = this.upgradeOne(record(50100, null));

        ArgumentCaptor<PutMappingRequest> mappings = ArgumentCaptor.forClass(PutMappingRequest.class);
        verify(this.indicesAdminClient, times(2)).putMapping(mappings.capture());
        for (PutMappingRequest request : mappings.getAllValues()) {
            assertArrayEquals(new String[] {SLOT_B}, request.indices());
        }
        String lenient = mappings.getAllValues().get(0).source();
        assertTrue(lenient, lenient.contains("\"count\""));
        assertTrue(lenient, lenient.contains("\"ignore_malformed\":true"));
        assertTrue(lenient, lenient.contains("\"type\":\"long\""));
        String strict = mappings.getAllValues().get(1).source();
        assertFalse(strict, strict.contains("ignore_malformed"));
        assertTrue(strict, strict.contains("\"type\":\"long\""));

        InOrder order = inOrder(this.client, this.indicesAdminClient);
        order.verify(this.indicesAdminClient).putMapping(any(PutMappingRequest.class));
        order
                .verify(this.client, times(2))
                .execute(eq(ReindexAction.INSTANCE), any(ReindexRequest.class));
        order.verify(this.indicesAdminClient).putMapping(any(PutMappingRequest.class));
        order.verify(this.indicesAdminClient).aliases(any(IndicesAliasesRequest.class));
        assertEquals(3, this.reindexRequests.size());
        assertFalse(
                String.valueOf(this.reindexRequests.get(2).getSearchRequest().source().query())
                        .contains("ids"));
        assertArrayEquals(new String[] {SLOT_A}, this.deletesSent().get(0).indices());
        assertEquals(SchemaStatus.UP_TO_DATE, result.status());
    }

    /** A rebuild where every document is rejected fails, before anything was blocked. */
    public void testAllDocumentsRejectedFailTheRebuild() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 1L);
        this.reindexResponses.add(copyResponse(this.rejection("the-only-one")));

        IndexRecord result = this.upgradeOne(record(50100, null));

        assertEquals(SchemaStatus.REBUILD_REQUIRED, result.status());
        verify(this.indicesAdminClient, never()).updateSettings(any(UpdateSettingsRequest.class));
        verify(this.indicesAdminClient, never()).aliases(any(IndicesAliasesRequest.class));
        // The spare of the failed rebuild is discarded.
        assertEquals(1, this.deletesSent().size());
        assertArrayEquals(new String[] {SLOT_B}, this.deletesSent().get(0).indices());
    }

    /**
     * A spare holding fewer documents than the live index minus the rejected ones is wrong: the flip
     * does not happen, the spare is discarded and writes are unblocked.
     */
    public void testCountVerificationFailureAbortsBeforeTheFlip() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 10L);
        this.counts.put(SLOT_B, 5L);

        IndexRecord result = this.upgradeOne(record(50100, null));

        assertEquals(SchemaStatus.REBUILD_REQUIRED, result.status());
        verify(this.indicesAdminClient, never()).aliases(any(IndicesAliasesRequest.class));
        assertEquals(1, this.blockRequests.size());
        List<UpdateSettingsRequest> settings = this.settingsSent();
        assertEquals(1, settings.size());
        assertArrayEquals(new String[] {SLOT_A}, settings.get(0).indices());
        assertTrue(settings.get(0).settings().keySet().contains(BLOCK));
        assertNull(settings.get(0).settings().get(BLOCK));
        assertEquals(1, this.deletesSent().size());
        assertArrayEquals(new String[] {SLOT_B}, this.deletesSent().get(0).indices());
    }

    /** A catch-up copy that fails unblocks the writes and discards the spare; nothing is flipped. */
    public void testCatchUpFailureUnblocksAndDiscardsTheSpare() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 5L);
        this.reindexResponses.add(copyResponse());
        BulkByScrollResponse failed = copyResponse();
        when(failed.getSearchFailures())
                .thenReturn(List.of(mock(ScrollableHitSource.SearchFailure.class)));
        this.reindexResponses.add(failed);

        IndexRecord result = this.upgradeOne(record(50100, null));

        assertEquals(SchemaStatus.REBUILD_REQUIRED, result.status());
        verify(this.indicesAdminClient, never()).aliases(any(IndicesAliasesRequest.class));
        assertEquals(1, this.blockRequests.size());
        List<UpdateSettingsRequest> settings = this.settingsSent();
        assertEquals(1, settings.size());
        assertNull(settings.get(0).settings().get(BLOCK));
        assertArrayEquals(new String[] {SLOT_B}, this.deletesSent().get(0).indices());
    }

    /**
     * A write block the add-block API could not add on every shard fails the rebuild before the
     * catch-up copy, and its temporary block survives the settings update that removes the regular
     * one. The unblock notices it, adds the block again, which replaces the temporary block with the
     * regular one, and removes that: the live index ends with no write block. The spare is discarded
     * and nothing is flipped.
     */
    public void testFailedAddBlockLeavesNoWriteBlockBehind() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 5L);
        this.counts.put(SLOT_B, 5L);
        this.blockOutcomes.add(false);

        IndexRecord result = this.upgradeOne(record(50100, null));

        assertEquals(SchemaStatus.REBUILD_REQUIRED, result.status());
        assertEquals(1, this.reindexRequests.size());
        verify(this.indicesAdminClient, never()).aliases(any(IndicesAliasesRequest.class));
        assertEquals(2, this.blockRequests.size());
        List<UpdateSettingsRequest> settings = this.settingsSent();
        assertEquals(2, settings.size());
        for (UpdateSettingsRequest request : settings) {
            assertArrayEquals(new String[] {SLOT_A}, request.indices());
            assertNull(request.settings().get(BLOCK));
        }
        assertFalse(this.writeBlocked(SLOT_A));
        assertArrayEquals(new String[] {SLOT_B}, this.deletesSent().get(0).indices());
    }

    /**
     * When the add-block keeps failing, the temporary block cannot be cleared: the unblock reports it
     * instead of claiming the writes are unblocked, the rebuild still fails cleanly (spare discarded,
     * nothing flipped), and the next attempt's block will replace it.
     */
    public void testWriteBlockThatCannotBeClearedIsReported() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 5L);
        this.counts.put(SLOT_B, 5L);
        this.blockOutcomes.add(false);
        this.blockOutcomes.add(false);

        IndexRecord result = this.upgradeOne(record(50100, null));

        assertEquals(SchemaStatus.REBUILD_REQUIRED, result.status());
        assertEquals(2, this.blockRequests.size());
        assertTrue(this.writeBlocked(SLOT_A));
        verify(this.indicesAdminClient, never()).aliases(any(IndicesAliasesRequest.class));
        assertArrayEquals(new String[] {SLOT_B}, this.deletesSent().get(0).indices());
    }

    /**
     * The unblock after a successful rebuild step is a plain settings update: with no temporary block
     * left, it adds no block again.
     */
    public void testUnblockWithNoTemporaryBlockAddsNoBlock() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 10L);
        this.counts.put(SLOT_B, 5L);

        this.upgradeOne(record(50100, null));

        assertEquals(1, this.blockRequests.size());
        assertFalse(this.writeBlocked(SLOT_A));
    }

    /**
     * A rebuild interrupted after the first copy resumes with the kept spare: no new index, a single
     * catch-up copy, then the flip and the deletion.
     */
    public void testResumeAfterTheCopyOnlyCatchesUp() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true), slot(SLOT_B, 50300, false));
        this.counts.put(SLOT_A, 5L);
        this.counts.put(SLOT_B, 5L);

        IndexRecord result = this.upgradeOne(record(50100, AliasedIndex.STEP_SPARE_COPIED));

        verify(this.indicesAdminClient, never()).create(any(CreateIndexRequest.class));
        assertEquals(1, this.reindexRequests.size());
        verify(this.indicesAdminClient).aliases(any(IndicesAliasesRequest.class));
        assertArrayEquals(new String[] {SLOT_A}, this.deletesSent().get(0).indices());
        assertEquals(SchemaStatus.UP_TO_DATE, result.status());
        List<IndexRecord> records = this.written();
        assertEquals(2, records.size());
        assertEquals(AliasedIndex.STEP_ALIAS_FLIPPED, records.get(0).step());
    }

    /**
     * A spare left at another schema version — by the interrupted rebuild of an older package — is
     * replaced, and the copy starts over although the record says it was done.
     */
    public void testStaleSpareIsReplaced() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true), slot(SLOT_B, 50200, false));
        this.counts.put(SLOT_A, 5L);
        this.counts.put(SLOT_B, 5L);

        IndexRecord result = this.upgradeOne(record(50100, AliasedIndex.STEP_SPARE_COPIED));

        List<DeleteIndexRequest> deletes = this.deletesSent();
        assertEquals(2, deletes.size());
        assertArrayEquals(new String[] {SLOT_B}, deletes.get(0).indices());
        assertArrayEquals(new String[] {SLOT_A}, deletes.get(1).indices());
        verify(this.indicesAdminClient).create(any(CreateIndexRequest.class));
        assertEquals(2, this.reindexRequests.size());
        assertEquals(SchemaStatus.UP_TO_DATE, result.status());
    }

    /**
     * A rebuild interrupted after the flip has its data in place: the next boot only deletes the
     * retired index and clears the block a crash may have left.
     */
    public void testResumeAfterTheFlipOnlyDeletesTheRetiredIndex() throws Exception {
        this.cluster(slot(SLOT_A, 50100, false), slot(SLOT_B, 50300, true));

        IndexRecord result = this.upgradeOne(record(50100, AliasedIndex.STEP_ALIAS_FLIPPED));

        verify(this.indicesAdminClient, never()).create(any(CreateIndexRequest.class));
        verify(this.client, never()).execute(eq(ReindexAction.INSTANCE), any(ReindexRequest.class));
        verify(this.indicesAdminClient, never()).aliases(any(IndicesAliasesRequest.class));
        assertEquals(1, this.deletesSent().size());
        assertArrayEquals(new String[] {SLOT_A}, this.deletesSent().get(0).indices());
        List<UpdateSettingsRequest> settings = this.settingsSent();
        assertEquals(1, settings.size());
        assertArrayEquals(new String[] {SLOT_B}, settings.get(0).indices());
        assertNull(settings.get(0).settings().get(BLOCK));
        assertEquals(SchemaStatus.UP_TO_DATE, result.status());
        assertEquals(50300, result.installed());
        assertNull(result.step());
    }

    /**
     * An up-to-date record that still carries a rebuild step means the flip happened right before a
     * crash or a failed record write: the upgrader completes the cleanup although the index needs no
     * upgrade.
     */
    public void testUpToDateRecordWithARebuildStepIsCompleted() throws Exception {
        this.cluster(slot(SLOT_A, 50100, false), slot(SLOT_B, 50300, true));

        IndexRecord result = this.upgradeOne(record(50300, AliasedIndex.STEP_SPARE_COPIED));

        verify(this.client, never()).execute(eq(ReindexAction.INSTANCE), any(ReindexRequest.class));
        assertEquals(1, this.deletesSent().size());
        assertArrayEquals(new String[] {SLOT_A}, this.deletesSent().get(0).indices());
        assertEquals(SchemaStatus.UP_TO_DATE, result.status());
        assertNull(result.step());
        verify(this.statusIndex, times(1)).putIndexRecord(any());
    }

    /** A record that cannot be written fails the initialization naming the index. */
    public void testRecordWriteFailureFailsTheInitialization() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 5L);
        doThrow(new OpenSearchException("status index down"))
                .when(this.statusIndex)
                .putIndexRecord(any());

        IllegalStateException e =
                expectThrows(IllegalStateException.class, () -> this.upgradeOne(record(50100, null)));

        assertTrue(e.getMessage(), e.getMessage().contains("[" + ALIAS + "]"));
        assertTrue(e.getMessage(), e.getMessage().contains("status index down"));
    }

    /**
     * A document deleted from the live index while the first copy ran is removed from the spare under
     * the write block, after the catch-up copy and before the flip, so it does not come back.
     */
    public void testDocumentsDeletedDuringTheCopyArePurgedFromTheSpare() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 2L);
        this.counts.put(SLOT_B, 2L);
        this.spareIds.addAll(List.of("1", "2", "3"));
        this.liveIds.addAll(List.of("1", "3"));

        IndexRecord result = this.upgradeOne(record(50100, null));

        assertEquals(1, this.bulkRequests.size());
        BulkRequest deletions = this.bulkRequests.get(0);
        assertEquals(1, deletions.numberOfActions());
        assertEquals(SLOT_B, deletions.requests().get(0).index());
        assertEquals("2", deletions.requests().get(0).id());

        InOrder order = inOrder(this.client, this.indicesAdminClient);
        order
                .verify(this.client, times(2))
                .execute(eq(ReindexAction.INSTANCE), any(ReindexRequest.class));
        order.verify(this.client).bulk(any(BulkRequest.class));
        order.verify(this.indicesAdminClient).aliases(any(IndicesAliasesRequest.class));
        verify(this.client).clearScroll(any(ClearScrollRequest.class));
        assertEquals(SchemaStatus.UP_TO_DATE, result.status());
    }

    /**
     * A node that stops being the cluster manager during the copy goes no further: it neither blocks
     * writes, nor flips, nor deletes anything, and leaves the spare for the new cluster manager to
     * reuse. The initialization ends with the dedicated exception.
     */
    public void testDemotedNodeStopsBeforeTouchingTheCluster() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 5L);
        this.counts.put(SLOT_B, 5L);
        // Another node is elected while the first copy runs.
        this.reindexResponses.push(copyResponse());
        when(this.client.execute(eq(ReindexAction.INSTANCE), any(ReindexRequest.class)))
                .thenAnswer(
                        invocation -> {
                            this.cluster(false, slot(SLOT_A, 50100, true), slot(SLOT_B, 50300, false));
                            ActionFuture<BulkByScrollResponse> future = mock(ActionFuture.class);
                            doReturn(copyResponse()).when(future).actionGet();
                            return future;
                        });

        expectThrows(ClusterManagerChangedException.class, () -> this.upgradeOne(record(50100, null)));

        verify(this.indicesAdminClient, never()).updateSettings(any(UpdateSettingsRequest.class));
        verify(this.indicesAdminClient, never()).aliases(any(IndicesAliasesRequest.class));
        verify(this.indicesAdminClient, never()).delete(any(DeleteIndexRequest.class));
    }

    /**
     * The index the alias points at is never deleted, whatever the rebuild believes: when another
     * cluster manager flipped the alias onto the spare meanwhile, the failed catch-up keeps it.
     */
    public void testTheIndexTheAliasPointsAtIsNeverDeleted() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 5L);
        this.counts.put(SLOT_B, 5L);
        // The catch-up fails after another node flipped the alias onto the spare.
        when(this.client.execute(eq(ReindexAction.INSTANCE), any(ReindexRequest.class)))
                .thenAnswer(
                        invocation -> {
                            this.reindexRequests.add(invocation.getArgument(1));
                            ActionFuture<BulkByScrollResponse> future = mock(ActionFuture.class);
                            if (this.reindexRequests.size() == 1) {
                                doReturn(copyResponse()).when(future).actionGet();
                            } else {
                                this.cluster(slot(SLOT_B, 50300, true));
                                doThrow(new IndexNotFoundException(SLOT_A)).when(future).actionGet();
                            }
                            return future;
                        });

        IndexRecord result = this.upgradeOne(record(50100, null));

        verify(this.indicesAdminClient, never()).delete(any(DeleteIndexRequest.class));
        assertTrue(result.isPending());
    }

    /**
     * Every document of a batch rejected on the same field is answered by the one leniency that pass
     * adds; none of them is excluded. A rejection the plan already answered before the pass means the
     * answer did not work and stops the copy.
     */
    public void testABatchRejectedOnOneFieldIsAnsweredByOneLeniency() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 10L);
        this.counts.put(SLOT_B, 10L);
        this.reindexResponses.add(
                copyResponse(parseRejection("d1"), parseRejection("d2"), parseRejection("d3")));

        IndexRecord result = this.upgradeOne(record(50100, null));

        verify(this.indicesAdminClient, times(2)).putMapping(any(PutMappingRequest.class));
        assertEquals(3, this.reindexRequests.size());
        assertNull(this.reindexRequests.get(1).getSearchRequest().source().query());
        assertArrayEquals(new String[] {SLOT_A}, this.deletesSent().get(0).indices());
        assertEquals(SchemaStatus.UP_TO_DATE, result.status());
    }

    /** The leniency added by a previous pass did not stop the rejection: the copy fails. */
    public void testARejectionTheLeniencyDidNotStopFailsTheCopy() throws Exception {
        this.cluster(slot(SLOT_A, 50100, true));
        this.counts.put(SLOT_A, 10L);
        this.reindexResponses.add(copyResponse(parseRejection("d1")));
        this.reindexResponses.add(copyResponse(parseRejection("d1")));

        IndexRecord result = this.upgradeOne(record(50100, null));

        assertEquals(SchemaStatus.REBUILD_REQUIRED, result.status());
        verify(this.indicesAdminClient, never()).aliases(any(IndicesAliasesRequest.class));
    }

    /** Builds the rejection of a value the new long type of {@code count} does not fit. */
    private static BulkItemResponse.Failure parseRejection(String id) {
        return new BulkItemResponse.Failure(
                SLOT_B,
                id,
                new IllegalArgumentException(
                        "failed to parse field [count] of type [long] in document with id '" + id + "'"));
    }

    /** Builds the rejection of a document carrying a field the strict mappings do not declare. */
    private static BulkItemResponse.Failure strictRejection(String id, String field, String within) {
        return new BulkItemResponse.Failure(
                SLOT_B,
                id,
                new IllegalArgumentException(
                        "mapping set to strict, dynamic introduction of ["
                                + field
                                + "] within ["
                                + within
                                + "] is not allowed"));
    }

    /** Builds a rejection of one document, as the destination mappings produce it. */
    private BulkItemResponse.Failure rejection(String id) {
        return new BulkItemResponse.Failure(
                SLOT_B,
                id,
                new IllegalArgumentException(
                        "mapper [name] cannot be changed from type [keyword] to [long]"));
    }

    /** Builds a reindex response, clean unless failures are given. */
    private static BulkByScrollResponse copyResponse(BulkItemResponse.Failure... failures) {
        BulkByScrollResponse response = mock(BulkByScrollResponse.class);
        when(response.getBulkFailures()).thenReturn(List.of(failures));
        when(response.getSearchFailures()).thenReturn(List.of());
        when(response.isTimedOut()).thenReturn(false);
        when(response.getCreated()).thenReturn(0L);
        when(response.getUpdated()).thenReturn(0L);
        when(response.getVersionConflicts()).thenReturn(0L);
        return response;
    }

    /**
     * Stubs the reindex action: requests are recorded, {@link #onReindex} is told, responses come
     * from the queue.
     */
    @SuppressWarnings("unchecked")
    private void stubReindex() {
        when(this.client.execute(eq(ReindexAction.INSTANCE), any(ReindexRequest.class)))
                .thenAnswer(
                        invocation -> {
                            this.reindexRequests.add(invocation.getArgument(1));
                            this.onReindex.accept(this.reindexRequests.size());
                            BulkByScrollResponse response =
                                    this.reindexResponses.isEmpty() ? copyResponse() : this.reindexResponses.pop();
                            ActionFuture<BulkByScrollResponse> future = mock(ActionFuture.class);
                            doReturn(response).when(future).actionGet();
                            return future;
                        });
    }

    /**
     * Stubs the shard stats of the live index: one primary whose global checkpoint is 1233, whose
     * local checkpoint is 1236 (processed on the primary, not yet on every replica) and with
     * operations up to 1240 assigned. The catch-up starts at 1234.
     */
    @SuppressWarnings("unchecked")
    private void stubStats() {
        ShardRouting routing = mock(ShardRouting.class);
        doReturn(true).when(routing).primary();
        ShardStats shard = mock(ShardStats.class);
        doReturn(routing).when(shard).getShardRouting();
        doReturn(new SeqNoStats(1240, 1236, 1233)).when(shard).getSeqNoStats();
        IndicesStatsResponse stats = mock(IndicesStatsResponse.class);
        doReturn(new ShardStats[] {shard}).when(stats).getShards();
        ActionFuture<IndicesStatsResponse> future = mock(ActionFuture.class);
        doReturn(stats).when(future).actionGet(anyLong());
        doReturn(future).when(this.indicesAdminClient).stats(any(IndicesStatsRequest.class));
    }

    /** Stubs acknowledged create, delete, settings, alias and refresh calls. */
    @SuppressWarnings("unchecked")
    private void stubAcknowledged() {
        AcknowledgedResponse acknowledged = new AcknowledgedResponse(true);
        ActionFuture<AcknowledgedResponse> future = mock(ActionFuture.class);
        doReturn(acknowledged).when(future).actionGet(anyLong());
        // A settings update on index.blocks.write adds or removes the regular block only, as
        // OpenSearch compares blocks with their UUID: a temporary block survives it.
        when(this.indicesAdminClient.updateSettings(any(UpdateSettingsRequest.class)))
                .thenAnswer(
                        invocation -> {
                            UpdateSettingsRequest request = invocation.getArgument(0);
                            if (request.settings().keySet().contains(BLOCK)) {
                                for (String index : request.indices()) {
                                    Set<ClusterBlock> indexBlocks =
                                            this.blocks.computeIfAbsent(index, k -> new HashSet<>());
                                    if ("true".equals(request.settings().get(BLOCK))) {
                                        indexBlocks.add(IndexMetadata.INDEX_WRITE_BLOCK);
                                    } else {
                                        indexBlocks.remove(IndexMetadata.INDEX_WRITE_BLOCK);
                                    }
                                }
                                this.cluster(this.clusterManager, this.clusterIndices);
                            }
                            return future;
                        });
        doReturn(future).when(this.indicesAdminClient).refresh(any(RefreshRequest.class));
        doReturn(future).when(this.indicesAdminClient).putMapping(any(PutMappingRequest.class));
        // A flip moves the alias in the cluster state, as OpenSearch does before answering.
        when(this.indicesAdminClient.aliases(any(IndicesAliasesRequest.class)))
                .thenAnswer(
                        invocation -> {
                            String to = null;
                            for (IndicesAliasesRequest.AliasActions action :
                                    ((IndicesAliasesRequest) invocation.getArgument(0)).getAliasActions()) {
                                if (action.actionType() == IndicesAliasesRequest.AliasActions.Type.ADD) {
                                    to = action.indices()[0];
                                }
                            }
                            IndexMetadata[] flipped = new IndexMetadata[this.clusterIndices.length];
                            for (int i = 0; i < flipped.length; i++) {
                                String name = this.clusterIndices[i].getIndex().getName();
                                flipped[i] =
                                        slot(name, Index.schemaVersionOf(this.clusterIndices[i]), name.equals(to));
                            }
                            this.cluster(this.clusterManager, flipped);
                            return future;
                        });

        CreateIndexResponse created = mock(CreateIndexResponse.class);
        doReturn(SLOT_B).when(created).index();
        ActionFuture<CreateIndexResponse> createFuture = mock(ActionFuture.class);
        doReturn(created).when(createFuture).actionGet(anyLong());
        doReturn(createFuture).when(this.indicesAdminClient).create(any(CreateIndexRequest.class));

        ActionFuture<?> deleted = mock(ActionFuture.class);
        doReturn(deleted).when(this.indicesAdminClient).delete(any(DeleteIndexRequest.class));
    }

    /**
     * Stubs the searches: the count of an index from {@link #counts}, the purge scroll over the spare
     * from {@link #spareIds} (one page), and the lookup of ids in the live index from {@link
     * #liveIds}. Also the scroll continuation, its clearing, and the bulk deletions, recorded in
     * {@link #bulkRequests}.
     */
    @SuppressWarnings("unchecked")
    private void stubCount() {
        when(this.client.search(any(SearchRequest.class)))
                .thenAnswer(
                        invocation -> {
                            SearchRequest request = invocation.getArgument(0);
                            String index = request.indices()[0];
                            List<String> ids;
                            String scrollId = null;
                            if (request.scroll() != null) {
                                ids = this.spareIds;
                                scrollId = "scroll-1";
                            } else {
                                ids = List.of();
                            }
                            SearchHit[] hits = new SearchHit[ids.size()];
                            for (int i = 0; i < hits.length; i++) {
                                hits[i] = new SearchHit(i, ids.get(i), Map.of(), Map.of());
                            }
                            SearchResponse response = mock(SearchResponse.class);
                            when(response.getHits())
                                    .thenReturn(
                                            new SearchHits(
                                                    hits,
                                                    new TotalHits(
                                                            request.scroll() != null || !ids.isEmpty()
                                                                    ? ids.size()
                                                                    : this.counts.getOrDefault(index, 0L),
                                                            TotalHits.Relation.EQUAL_TO),
                                                    0f));
                            when(response.getScrollId()).thenReturn(scrollId);
                            ActionFuture<SearchResponse> future = mock(ActionFuture.class);
                            doReturn(response).when(future).actionGet(anyLong());
                            return future;
                        });
        when(this.client.searchScroll(any(SearchScrollRequest.class)))
                .thenAnswer(
                        invocation -> {
                            SearchResponse response = mock(SearchResponse.class);
                            when(response.getHits())
                                    .thenReturn(
                                            new SearchHits(
                                                    new SearchHit[0], new TotalHits(0, TotalHits.Relation.EQUAL_TO), 0f));
                            when(response.getScrollId()).thenReturn("scroll-1");
                            ActionFuture<SearchResponse> future = mock(ActionFuture.class);
                            doReturn(response).when(future).actionGet(anyLong());
                            return future;
                        });
        when(this.client.multiGet(any(MultiGetRequest.class)))
                .thenAnswer(
                        invocation -> {
                            MultiGetRequest request = invocation.getArgument(0);
                            MultiGetItemResponse[] items = new MultiGetItemResponse[request.getItems().size()];
                            for (int i = 0; i < items.length; i++) {
                                String id = request.getItems().get(i).id();
                                GetResponse got = mock(GetResponse.class);
                                doReturn(this.liveIds.contains(id)).when(got).isExists();
                                doReturn(id).when(got).getId();
                                items[i] = new MultiGetItemResponse(got, null);
                            }
                            ActionFuture<MultiGetResponse> future = mock(ActionFuture.class);
                            doReturn(new MultiGetResponse(items)).when(future).actionGet(anyLong());
                            return future;
                        });
        ActionFuture<ClearScrollResponse> cleared = mock(ActionFuture.class);
        doReturn(new ClearScrollResponse(true, 1)).when(cleared).actionGet(anyLong());
        doReturn(cleared).when(this.client).clearScroll(any(ClearScrollRequest.class));
        when(this.client.bulk(any(BulkRequest.class)))
                .thenAnswer(
                        invocation -> {
                            this.bulkRequests.add(invocation.getArgument(0));
                            ActionFuture<BulkResponse> future = mock(ActionFuture.class);
                            doReturn(new BulkResponse(new BulkItemResponse[0], 0))
                                    .when(future)
                                    .actionGet(anyLong());
                            return future;
                        });
    }
}
