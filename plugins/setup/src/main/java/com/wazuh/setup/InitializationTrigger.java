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
package com.wazuh.setup;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.cluster.LocalNodeClusterManagerListener;

import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Supplier;

import com.wazuh.setup.index.SetupStatusIndex;

/**
 * Decides when this node runs the setup initialization: each time it is elected cluster manager,
 * and again after a delay when a temporary condition of the cluster interrupted it.
 *
 * <p>The first election of the node runs it, as on every boot. A later election runs it again only
 * when the cluster was left without a complete initialization: the readiness marker does not say
 * {@value SetupStatusIndex#SETUP_STATUS_READY}, or cannot be read. A cluster manager leaves {@value
 * SetupStatusIndex#SETUP_STATUS_RUNNING} behind when it loses the election in the middle of the
 * initialization, for instance while a state index is being rebuilt: it stops at its next step, and
 * the node elected next has to resume from the records, even if it already ran its own
 * initialization earlier. Otherwise the rebuild would stay unfinished, possibly with writes blocked
 * on the live index, until a restart. It leaves {@value SetupStatusIndex#SETUP_STATUS_FAILED} when
 * the initialization could not complete on that node, for instance because its configuration file
 * is invalid, which the node elected next may not share.
 *
 * <p>An initialization interrupted by a temporary condition, such as an index with no active shard
 * while the nodes are restarted one at a time, or by the loss of the election, does not count as
 * run. It is scheduled again for as long as the node is the elected cluster manager, since nothing
 * else would run it: no election has to follow the recovery of the shard. If the node is no longer
 * the elected cluster manager, its next election runs it whatever the marker says, because the
 * marker may still hold the status of an earlier initialization.
 *
 * <p>One initialization at a time runs on this node. An election that arrives while one is running
 * is not lost: once the running one ends, the request is served if the node is still the elected
 * cluster manager.
 */
final class InitializationTrigger implements LocalNodeClusterManagerListener {
    private static final Logger log = LogManager.getLogger(InitializationTrigger.class);

    private final Executor executor;
    private final BooleanSupplier clusterManager;
    private final Supplier<Optional<String>> marker;
    private final BooleanSupplier initialization;
    private final Consumer<Runnable> retryScheduler;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean requested = new AtomicBoolean(false);
    private final AtomicBoolean retryScheduled = new AtomicBoolean(false);
    private volatile boolean initialized = false;

    /**
     * Constructor.
     *
     * @param executor runs the initialization off the cluster state applier thread.
     * @param clusterManager answers whether this node is the elected cluster manager right now.
     * @param marker reads the readiness marker of the cluster; empty when there is none.
     * @param initialization the setup initialization. Returns false when it was interrupted and has
     *     to run again.
     * @param retryScheduler runs the task it is given once, after a delay.
     */
    InitializationTrigger(
            Executor executor,
            BooleanSupplier clusterManager,
            Supplier<Optional<String>> marker,
            BooleanSupplier initialization,
            Consumer<Runnable> retryScheduler) {
        this.executor = executor;
        this.clusterManager = clusterManager;
        this.marker = marker;
        this.initialization = initialization;
        this.retryScheduler = retryScheduler;
    }

    /** Called when this node is elected cluster manager. */
    @Override
    public void onClusterManager() {
        this.requested.set(true);
        if (!this.running.compareAndSet(false, true)) {
            // The initialization running now serves the request when it ends.
            return;
        }
        this.executor.execute(this::serve);
    }

    /** Nothing to do: a run in progress stops at its next step once this node is not the manager. */
    @Override
    public void offClusterManager() {}

    private void serve() {
        boolean interrupted = false;
        try {
            while (this.requested.getAndSet(false)) {
                if (!this.clusterManager.getAsBoolean()) {
                    // A later election requests it again.
                    continue;
                }
                if (this.initialized) {
                    if (!this.leftUnfinished()) {
                        log.debug("Setup initialization already completed on this cluster; nothing to resume.");
                        continue;
                    }
                    log.info(
                            "The setup initialization of a previous cluster manager did not complete. Running it again from the records.");
                }
                this.initialized = this.initialization.getAsBoolean();
                interrupted = !this.initialized;
            }
        } finally {
            this.running.set(false);
        }
        if (!this.clusterManager.getAsBoolean()) {
            return;
        }
        if (this.requested.get()) {
            // A request that arrived after the last check above and before the release.
            this.onClusterManager();
        } else if (interrupted && this.retryScheduled.compareAndSet(false, true)) {
            this.retryScheduler.accept(this::retry);
        }
    }

    /**
     * Runs again an initialization that was interrupted, unless an election did it meanwhile. One
     * that is running now schedules its own retry if it needs it.
     */
    private void retry() {
        this.retryScheduled.set(false);
        if (!this.initialized && !this.running.get()) {
            this.onClusterManager();
        }
    }

    /**
     * Returns whether the marker shows an initialization that never completed. A marker that cannot
     * be read counts as one: running the initialization again from the records is harmless.
     */
    private boolean leftUnfinished() {
        try {
            return !SetupStatusIndex.SETUP_STATUS_READY.equals(this.marker.get().orElse(null));
        } catch (Exception e) {
            log.debug("Could not read the setup status marker: {}", e.getMessage());
            return true;
        }
    }
}
