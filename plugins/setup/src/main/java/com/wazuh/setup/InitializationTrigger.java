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
import java.util.function.Supplier;

import com.wazuh.setup.index.SetupStatusIndex;

/**
 * Decides when this node runs the setup initialization, each time it is elected cluster manager.
 *
 * <p>The first election of the node runs it, as on every boot. A later election runs it again only
 * when the cluster was left with an initialization that never finished: the readiness marker still
 * says {@value SetupStatusIndex#SETUP_STATUS_RUNNING}, or cannot be read. That is what a cluster
 * manager leaves behind when it loses the election in the middle of the initialization, for
 * instance while a state index is being rebuilt: it stops at its next step, and the node elected
 * next has to resume from the records, even if it already ran its own initialization earlier.
 * Otherwise the rebuild would stay unfinished, possibly with writes blocked on the live index,
 * until a restart.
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
    private final Runnable initialization;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean requested = new AtomicBoolean(false);
    private volatile boolean initializedOnce = false;

    /**
     * Constructor.
     *
     * @param executor runs the initialization off the cluster state applier thread.
     * @param clusterManager answers whether this node is the elected cluster manager right now.
     * @param marker reads the readiness marker of the cluster; empty when there is none.
     * @param initialization the setup initialization.
     */
    InitializationTrigger(
            Executor executor,
            BooleanSupplier clusterManager,
            Supplier<Optional<String>> marker,
            Runnable initialization) {
        this.executor = executor;
        this.clusterManager = clusterManager;
        this.marker = marker;
        this.initialization = initialization;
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
        try {
            while (this.requested.getAndSet(false)) {
                if (!this.clusterManager.getAsBoolean()) {
                    // A later election requests it again.
                    continue;
                }
                if (this.initializedOnce) {
                    if (!this.leftUnfinished()) {
                        log.debug("Setup initialization already completed on this cluster; nothing to resume.");
                        continue;
                    }
                    log.info(
                            "The setup initialization of a previous cluster manager did not finish. Running it again from the records.");
                }
                this.initializedOnce = true;
                this.initialization.run();
            }
        } finally {
            this.running.set(false);
        }
        // A request that arrived after the last check above and before the release.
        if (this.requested.get() && this.clusterManager.getAsBoolean()) {
            this.onClusterManager();
        }
    }

    /**
     * Returns whether the marker shows an initialization that never finished. A marker that cannot be
     * read counts as one: running the initialization again from the records is harmless.
     */
    private boolean leftUnfinished() {
        try {
            Optional<String> status = this.marker.get();
            return status.isEmpty() || SetupStatusIndex.SETUP_STATUS_RUNNING.equals(status.get());
        } catch (Exception e) {
            log.debug("Could not read the setup status marker: {}", e.getMessage());
            return true;
        }
    }
}
