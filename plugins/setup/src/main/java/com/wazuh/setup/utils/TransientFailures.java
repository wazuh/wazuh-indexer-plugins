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

import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchTimeoutException;
import org.opensearch.cluster.NotClusterManagerException;
import org.opensearch.cluster.coordination.FailedToCommitClusterStateException;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.node.NodeClosedException;
import org.opensearch.transport.ConnectTransportException;
import org.opensearch.transport.ReceiveTimeoutTransportException;

/**
 * Tells the failures of the initialization that clear on their own from the ones that need a
 * person.
 *
 * <p>While the nodes of a cluster are restarted one at a time, an index can have no active shard
 * until the node that holds its only valid copy is back. The same request succeeds later, so the
 * initialization is run again instead of being marked as failed. An invalid configuration file or a
 * value the cluster refuses gives the same error however many times it is run.
 */
public final class TransientFailures {

    /** Causes inspected at most, so a cause chain with a cycle ends. */
    private static final int MAX_DEPTH = 10;

    private TransientFailures() {}

    /**
     * Returns whether a failure is a temporary condition of the cluster.
     *
     * <p>The whole cause chain is inspected, since the initialization wraps the errors to name the
     * index that failed. A cause is temporary when:
     *
     * <ul>
     *   <li>its status is {@code 503}: no active shard, no elected cluster manager, the cluster state
     *       is not recovered yet, or the cluster manager did not process the request in time;
     *   <li>its status is {@code 429}: the cluster is shedding load, or the disk is over the flood
     *       stage watermark, a block OpenSearch removes when there is space again;
     *   <li>it is a timeout, an unreachable node, or a change of cluster manager. OpenSearch gives
     *       these the generic status {@code 500}, so they are listed by type.
     * </ul>
     *
     * @param failure the failure to classify.
     * @return {@code true} if running the initialization again later can succeed with nothing else
     *     done.
     */
    public static boolean isTransient(Throwable failure) {
        Throwable cause = failure;
        for (int depth = 0; cause != null && depth < MAX_DEPTH; depth++) {
            RestStatus status = ExceptionsHelper.status(cause);
            if (status == RestStatus.SERVICE_UNAVAILABLE
                    || status == RestStatus.TOO_MANY_REQUESTS
                    || cause instanceof OpenSearchTimeoutException
                    || cause instanceof ReceiveTimeoutTransportException
                    || cause instanceof ConnectTransportException
                    || cause instanceof NodeClosedException
                    || cause instanceof NotClusterManagerException
                    || cause instanceof FailedToCommitClusterStateException) {
                return true;
            }
            cause = cause.getCause();
        }
        return false;
    }
}
