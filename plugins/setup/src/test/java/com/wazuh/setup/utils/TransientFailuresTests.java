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
package com.wazuh.setup.utils;

import org.opensearch.OpenSearchTimeoutException;
import org.opensearch.ResourceAlreadyExistsException;
import org.opensearch.action.NoShardAvailableActionException;
import org.opensearch.action.UnavailableShardsException;
import org.opensearch.cluster.NotClusterManagerException;
import org.opensearch.cluster.block.ClusterBlock;
import org.opensearch.cluster.block.ClusterBlockException;
import org.opensearch.cluster.block.ClusterBlockLevel;
import org.opensearch.cluster.block.ClusterBlocks;
import org.opensearch.cluster.coordination.NoClusterManagerBlockService;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.ProcessClusterEventTimeoutException;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException;
import org.opensearch.discovery.ClusterManagerNotDiscoveredException;
import org.opensearch.gateway.GatewayService;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.mapper.MapperParsingException;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.ConnectTransportException;
import org.opensearch.transport.RemoteTransportException;

import java.util.List;
import java.util.Set;

import com.wazuh.setup.config.SetupConfigException;

/** Tests which failures of the initialization {@link TransientFailures} takes as temporary. */
public class TransientFailuresTests extends OpenSearchTestCase {

    private static final String INDEX = ".wazuh-setup-status";

    private static ClusterBlockException indexBlock(ClusterBlock block) {
        ClusterBlocks blocks = ClusterBlocks.builder().addIndexBlock(INDEX, block).build();
        return blocks.indexBlockedException(ClusterBlockLevel.WRITE, INDEX);
    }

    /** Conditions that clear on their own. */
    public void testTemporaryConditions() {
        List<Exception> failures =
                List.of(
                        new NoShardAvailableActionException(null, "No shard available"),
                        new UnavailableShardsException(INDEX, 0, "primary shard is not active"),
                        new ClusterBlockException(
                                Set.of(NoClusterManagerBlockService.NO_CLUSTER_MANAGER_BLOCK_WRITES)),
                        new ClusterBlockException(Set.of(GatewayService.STATE_NOT_RECOVERED_BLOCK)),
                        indexBlock(IndexMetadata.INDEX_READ_ONLY_ALLOW_DELETE_BLOCK),
                        new ProcessClusterEventTimeoutException(TimeValue.timeValueSeconds(30), "put-mapping"),
                        new ClusterManagerNotDiscoveredException(),
                        new NotClusterManagerException("no longer cluster-manager"),
                        new OpenSearchTimeoutException("Timeout waiting for task."),
                        new OpenSearchRejectedExecutionException("queue is full"),
                        new ConnectTransportException(null, "connection refused"));

        for (Exception failure : failures) {
            assertTrue(failure.toString(), TransientFailures.isTransient(failure));
        }
    }

    /** Errors that give the same result however many times the initialization runs. */
    public void testPermanentErrors() {
        List<Exception> failures =
                List.of(
                        new SetupConfigException("invalid value"),
                        new IllegalArgumentException("this action would add [30] shards"),
                        new MapperParsingException("mapping set to strict"),
                        new ResourceAlreadyExistsException("exists"),
                        new IndexNotFoundException(INDEX),
                        indexBlock(IndexMetadata.INDEX_READ_ONLY_BLOCK),
                        new RemoteTransportException("node-2", new IllegalArgumentException("rejected")),
                        new NullPointerException());

        for (Exception failure : failures) {
            assertFalse(failure.toString(), TransientFailures.isTransient(failure));
        }
    }

    /** The initialization and the transport layer wrap the error: the original cause decides. */
    public void testTheCauseChainIsInspected() {
        Exception cause = new NoShardAvailableActionException(null, "No shard available");

        assertTrue(
                TransientFailures.isTransient(
                        new IllegalStateException("Schema drift detection failed", cause)));
        assertTrue(
                TransientFailures.isTransient(
                        new IllegalStateException("overrides", new RemoteTransportException("node-2", cause))));
    }

    /** A chain that loops ends. */
    public void testCauseChainWithACycle() {
        Exception first = new IllegalStateException("first");
        Exception second = new IllegalStateException("second", first);
        first.initCause(second);

        assertFalse(TransientFailures.isTransient(first));
    }
}
