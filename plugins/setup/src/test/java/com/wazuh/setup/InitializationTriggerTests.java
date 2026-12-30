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

import org.opensearch.index.IndexNotFoundException;
import org.opensearch.test.OpenSearchTestCase;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Optional;
import java.util.function.Supplier;

import com.wazuh.setup.index.SetupStatusIndex;

/**
 * Tests when {@link InitializationTrigger} runs the setup initialization: on the first election of
 * the node, on a later one only when an initialization was left unfinished, and again after a delay
 * when a temporary condition interrupted it. The executor and the scheduler are queues the test
 * drains, so every interleaving is explicit.
 */
public class InitializationTriggerTests extends OpenSearchTestCase {

    /** Tasks submitted to the executor, run by {@link #drain()}. */
    private final Deque<Runnable> tasks = new ArrayDeque<>();

    /** Retries submitted to the scheduler, run by {@link #elapseBackoff()}. */
    private final Deque<Runnable> retries = new ArrayDeque<>();

    private boolean clusterManager = true;
    private Supplier<Optional<String>> marker = marker(SetupStatusIndex.SETUP_STATUS_READY);
    private int runs;
    private Runnable duringRun = () -> {};

    /** Runs that a temporary condition still has to interrupt. */
    private int interruptions;

    private InitializationTrigger trigger;

    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.trigger =
                new InitializationTrigger(
                        this.tasks::add,
                        () -> this.clusterManager,
                        () -> this.marker.get(),
                        () -> {
                            this.runs++;
                            this.duringRun.run();
                            return this.interruptions-- <= 0;
                        },
                        this.retries::add);
    }

    private static Supplier<Optional<String>> marker(String status) {
        return () -> Optional.of(status);
    }

    private void drain() {
        while (!this.tasks.isEmpty()) {
            this.tasks.poll().run();
        }
    }

    /** Runs the retry that is scheduled, and what it submits. */
    private void elapseBackoff() {
        assertEquals("One retry must be scheduled", 1, this.retries.size());
        this.retries.poll().run();
        this.drain();
    }

    /** The first election of the node runs the initialization, whatever the marker says. */
    public void testFirstElectionRunsTheInitialization() {
        this.trigger.onClusterManager();
        this.drain();

        assertEquals(1, this.runs);
    }

    /**
     * A later election after a complete initialization does nothing, as when the node ran it once per
     * boot.
     */
    public void testLaterElectionAfterACompleteInitializationDoesNothing() {
        this.trigger.onClusterManager();
        this.drain();
        this.marker = marker(SetupStatusIndex.SETUP_STATUS_READY);
        this.trigger.onClusterManager();
        this.drain();

        assertEquals(1, this.runs);
        assertTrue("A complete initialization is not retried", this.retries.isEmpty());
    }

    /**
     * A later election finds the marker failed: the initialization could not complete on the cluster
     * manager in between. This node runs it, although it already ran its own.
     */
    public void testLaterElectionResumesAFailedInitialization() {
        this.trigger.onClusterManager();
        this.drain();
        this.marker = marker(SetupStatusIndex.SETUP_STATUS_FAILED);
        this.trigger.onClusterManager();
        this.drain();

        assertEquals(2, this.runs);
    }

    /**
     * An initialization interrupted by a temporary condition runs again with no new election, as many
     * times as it takes, and not once more after it completes.
     */
    public void testInterruptedInitializationIsRetriedUntilItCompletes() {
        this.interruptions = 3;

        this.trigger.onClusterManager();
        this.drain();
        assertEquals("It must wait before the retry", 1, this.runs);

        this.elapseBackoff();
        this.elapseBackoff();
        this.elapseBackoff();

        assertEquals(4, this.runs);
        assertTrue(this.retries.isEmpty());
    }

    /** The retry of a node that lost the election does nothing: the node elected next runs it. */
    public void testInterruptedInitializationIsNotRetriedAfterLosingTheElection() {
        this.interruptions = 1;

        this.trigger.onClusterManager();
        this.drain();
        this.clusterManager = false;
        this.elapseBackoff();

        assertEquals(1, this.runs);
        assertTrue(this.retries.isEmpty());
    }

    /** A node that lost the election during the interrupted run schedules nothing. */
    public void testInterruptedInitializationOfADemotedNodeSchedulesNothing() {
        this.interruptions = 1;
        this.duringRun = () -> this.clusterManager = false;

        this.trigger.onClusterManager();
        this.drain();

        assertEquals(1, this.runs);
        assertTrue(this.retries.isEmpty());
    }

    /**
     * The first run was interrupted before it could write the marker, which still says ready from an
     * earlier initialization. The next election of the node must not take it for its own.
     */
    public void testElectionAfterAnInterruptedInitializationIgnoresAReadyMarker() {
        this.interruptions = 1;
        this.marker = marker(SetupStatusIndex.SETUP_STATUS_READY);

        this.trigger.onClusterManager();
        this.drain();
        this.clusterManager = false;
        this.elapseBackoff();
        this.clusterManager = true;
        this.trigger.onClusterManager();
        this.drain();

        assertEquals(2, this.runs);
    }

    /**
     * An election completes the initialization before the retry is due, which then does nothing, even
     * if the marker stays running because an index is pending of an upgrade.
     */
    public void testRetryDoesNothingWhenAnElectionCompletedTheInitialization() {
        this.interruptions = 1;
        this.marker = marker(SetupStatusIndex.SETUP_STATUS_RUNNING);

        this.trigger.onClusterManager();
        this.drain();
        this.trigger.onClusterManager();
        this.drain();
        assertEquals(2, this.runs);
        this.elapseBackoff();

        assertEquals(2, this.runs);
    }

    /** Elections while a retry is scheduled do not add more retries. */
    public void testOnlyOneRetryIsScheduledAtATime() {
        this.interruptions = 3;

        this.trigger.onClusterManager();
        this.drain();
        this.trigger.onClusterManager();
        this.drain();

        assertEquals(2, this.runs);
        assertEquals(1, this.retries.size());

        this.elapseBackoff();
        assertEquals(3, this.runs);
        assertEquals("The retry that was interrupted schedules the next one", 1, this.retries.size());
    }

    /**
     * A later election finds the marker still running: the cluster manager in between lost the
     * election in the middle of its initialization. This node runs it again from the records,
     * although it already ran its own.
     */
    public void testLaterElectionResumesAnInitializationLeftUnfinished() {
        this.trigger.onClusterManager();
        this.drain();
        this.marker = marker(SetupStatusIndex.SETUP_STATUS_RUNNING);
        this.trigger.onClusterManager();
        this.drain();

        assertEquals(2, this.runs);
    }

    /** A marker that does not exist or cannot be read counts as an unfinished initialization. */
    public void testMissingOrUnreadableMarkerCountsAsUnfinished() {
        this.trigger.onClusterManager();
        this.drain();
        this.marker = Optional::empty;
        this.trigger.onClusterManager();
        this.drain();
        this.marker =
                () -> {
                    throw new IndexNotFoundException(SetupStatusIndex.INDEX_NAME);
                };
        this.trigger.onClusterManager();
        this.drain();

        assertEquals(3, this.runs);
    }

    /**
     * The node loses the election and wins it back while its initialization runs, which then stops at
     * its next step: the election is not lost, and the initialization runs again once the stopped one
     * ends. Only one runs at a time.
     */
    public void testElectionDuringTheInitializationIsServedWhenItEnds() {
        this.duringRun =
                () -> {
                    if (this.runs == 1) {
                        this.marker = marker(SetupStatusIndex.SETUP_STATUS_RUNNING);
                        this.trigger.onClusterManager();
                        // Nothing new was submitted: the running one serves the request.
                        assertTrue(this.tasks.isEmpty());
                    }
                };

        this.trigger.onClusterManager();
        this.drain();

        assertEquals(2, this.runs);
    }

    /** An election served while the initialization runs is not repeated if it finished meanwhile. */
    public void testElectionDuringACompletedInitializationIsNotRepeated() {
        this.duringRun =
                () -> {
                    if (this.runs == 1) {
                        this.trigger.onClusterManager();
                    }
                };

        this.trigger.onClusterManager();
        this.drain();

        assertEquals(1, this.runs);
    }

    /** A node that is no longer the elected cluster manager when the task runs does not run it. */
    public void testNodeNoLongerElectedDoesNotRunIt() {
        this.trigger.onClusterManager();
        this.clusterManager = false;
        this.drain();

        assertEquals(0, this.runs);

        // Its next election does.
        this.clusterManager = true;
        this.trigger.onClusterManager();
        this.drain();

        assertEquals(1, this.runs);
    }
}
