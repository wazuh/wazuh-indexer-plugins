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
package com.wazuh.contentmanager.utils;

import org.apache.logging.log4j.Level;
import org.opensearch.ExceptionsHelper;
import org.opensearch.action.NoShardAvailableActionException;
import org.opensearch.action.UnavailableShardsException;
import org.opensearch.action.search.SearchPhaseExecutionException;
import org.opensearch.action.search.ShardSearchFailure;
import org.opensearch.cluster.block.ClusterBlock;
import org.opensearch.cluster.block.ClusterBlockException;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.node.NodeClosedException;
import org.opensearch.transport.ConnectTransportException;

import java.util.Arrays;

/**
 * Classifies index failures that clear on their own: a node starting up, or a peer node that holds
 * the only active copy of a shard leaving the cluster.
 *
 * <p>Shared by every read path that hits these conditions so they agree on what counts as noise:
 * the reader that hits the condition first (e.g. {@code SpaceService.getPolicy}) and the caller
 * that decides what to do about it (e.g. {@code EngineContentLoader}) must not classify the same
 * failure differently, or one of them logs an ERROR for a condition the other already knows is
 * transient.
 */
public final class TransientFailures {

    private TransientFailures() {}

    /**
     * Classifies a read failure as an expected, self-healing condition rather than a real error.
     *
     * <p>During startup (especially on a multi-node cluster) the index shards may not be allocated
     * yet: the index is briefly absent ({@link IndexNotFoundException}), the cluster state is not
     * recovered ({@link ClusterBlockException}), or a search reaches the coordinating node before any
     * shard copy is active. The last case surfaces as a {@link SearchPhaseExecutionException} ("all
     * shards failed") whose shard-level cause is a {@link NoShardAvailableActionException} or {@link
     * UnavailableShardsException}.
     *
     * <p>A peer node that restarts or stops causes the same "all shards failed" while it holds the
     * only active copy of a shard. Until this node applies the cluster state that removes the peer,
     * the search is still sent there and fails with a {@link ConnectTransportException} ({@code
     * NodeNotConnectedException}, {@code NodeDisconnectedException}, or a refused connection). Once
     * the peer is removed, the shard is unassigned and the search fails with a 503, as on startup.
     *
     * <p>A get or a write is sent to a single node, so the same departing peer fails it with the
     * {@link ConnectTransportException} itself. It only counts outside a search, whose shard failures
     * are judged as a whole.
     *
     * <p>A {@link ClusterBlockException} counts only when every block in it is a {@code 503}: the
     * state is not recovered, or there is no cluster manager. An index made read-only, by a user or
     * by the flood-stage disk watermark, needs someone to act, so it is a real failure.
     *
     * <p>Only these specific cases are transient. A generic {@link SearchPhaseExecutionException} — a
     * malformed query, an aggregation error — is a real failure and must not be swallowed, since that
     * class covers <em>all</em> search failures. Two kinds are accepted. One has status {@code 503
     * SERVICE_UNAVAILABLE} and no shard-level cause attached (empty {@code shardFailures}): "all
     * shards failed" as an availability problem and not a query problem. The other is one whose every
     * shard failure is a shard copy that was not available, so a single query error among them keeps
     * it a real failure. The status is not enough there, since it is that of one of the shards.
     *
     * <p>The whole cause chain is inspected, so a failure already wrapped by an intermediate reader
     * (as {@code SpaceService.getPolicy} wraps it in an {@link java.io.IOException}) is still
     * classified on its original cause.
     *
     * @param e the failure to classify.
     * @return {@code true} if the failure is an expected condition that will self-heal once the
     *     cluster finishes recovering or the peer's shards are reassigned.
     */
    public static boolean isTransientReadFailure(Exception e) {
        // Before any check of the cause chain: a search takes its first shard failure as its cause.
        SearchPhaseExecutionException searchFailure =
                (SearchPhaseExecutionException)
                        ExceptionsHelper.unwrap(e, SearchPhaseExecutionException.class);
        if (hasShardFailures(searchFailure)) {
            return Arrays.stream(searchFailure.shardFailures())
                    .allMatch(TransientFailures::isUnavailableShard);
        }
        ClusterBlockException blocked =
                (ClusterBlockException) ExceptionsHelper.unwrap(e, ClusterBlockException.class);
        if (blocked != null) {
            return blocked.blocks().stream()
                    .map(ClusterBlock::status)
                    .allMatch(RestStatus.SERVICE_UNAVAILABLE::equals);
        }
        if (ExceptionsHelper.unwrap(e, IndexNotFoundException.class) != null
                || ExceptionsHelper.unwrap(e, NoShardAvailableActionException.class) != null
                || ExceptionsHelper.unwrap(e, UnavailableShardsException.class) != null) {
            return true;
        }
        if (searchFailure != null) {
            return searchFailure.status() == RestStatus.SERVICE_UNAVAILABLE;
        }
        return ExceptionsHelper.unwrap(e, ConnectTransportException.class) != null;
    }

    /**
     * Returns whether a failure clears on its own, because a node is shutting down ({@link
     * NodeShutdown#isShutdownFailure}) or the failure is transient ({@link #isTransientReadFailure}).
     *
     * <p>While this node runs, a search that failed on several shards is judged on all of them. Its
     * cause is only the first one, so a shard on a closing node would hide the real failure of
     * another.
     *
     * @param e the failure to classify.
     * @return {@code true} if the failure is expected and not a fault.
     */
    public static boolean clearsOnItsOwn(Exception e) {
        if (NodeShutdown.isStopping() || isTransientReadFailure(e)) {
            return true;
        }
        SearchPhaseExecutionException searchFailure =
                (SearchPhaseExecutionException)
                        ExceptionsHelper.unwrap(e, SearchPhaseExecutionException.class);
        return !hasShardFailures(searchFailure) && NodeShutdown.isShutdownFailure(e);
    }

    private static boolean hasShardFailures(SearchPhaseExecutionException searchFailure) {
        return searchFailure != null && searchFailure.shardFailures().length > 0;
    }

    /**
     * Returns the level to log a failed content read at: debug when the failure clears on its own
     * ({@link #clearsOnItsOwn}), the given level otherwise.
     *
     * @param e the failure to log.
     * @param level the level for a real failure.
     * @return the level to log the failure at.
     */
    public static Level levelFor(Exception e, Level level) {
        return clearsOnItsOwn(e) ? Level.DEBUG : level;
    }

    /**
     * Returns whether a shard failed a search because no copy of it could be reached: its node could
     * not be connected to or is closing, its index is gone, or the failure is a {@code 503}.
     *
     * @param failure the failure of the shard.
     * @return {@code true} if the failure says nothing against the search itself.
     */
    private static boolean isUnavailableShard(ShardSearchFailure failure) {
        Throwable cause = ExceptionsHelper.unwrapCause(failure.getCause());
        return cause instanceof ConnectTransportException
                || cause instanceof NodeClosedException
                || cause instanceof IndexNotFoundException
                || ExceptionsHelper.status(cause) == RestStatus.SERVICE_UNAVAILABLE;
    }
}
