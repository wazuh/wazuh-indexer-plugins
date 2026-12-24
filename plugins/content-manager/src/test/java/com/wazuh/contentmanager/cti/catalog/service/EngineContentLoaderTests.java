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
package com.wazuh.contentmanager.cti.catalog.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.apache.logging.log4j.Level;
import org.opensearch.action.search.SearchPhaseExecutionException;
import org.opensearch.action.search.ShardSearchFailure;
import org.opensearch.cluster.block.ClusterBlockException;
import org.opensearch.cluster.coordination.NoClusterManagerBlockService;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.OpenSearchExecutors;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.gateway.GatewayService;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.node.NodeClosedException;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.test.junit.annotations.TestLogging;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.NodeNotConnectedException;
import org.opensearch.transport.SendRequestTransportException;
import org.junit.After;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import com.wazuh.contentmanager.cti.catalog.model.EngineLoadFailure;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.CapturingAppender;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.NodeShutdown;
import com.wazuh.contentmanager.utils.NodeShutdownTests;

import static com.wazuh.contentmanager.utils.TransientFailuresTests.allShardsFailed;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link EngineContentLoader}. The reload is fully asynchronous, so the tests stub
 * the {@link SpaceService} reads to respond synchronously and back the generic pool with a
 * same-thread executor: {@link EngineContentLoader#reloadIfChanged()} then completes before it
 * returns, and the assertions need no waiting.
 *
 * <p>The loader tracks the shared spaces {@code standard}, {@code test} and {@code custom}. By
 * default {@link #setUp()} stubs every space to have no policy (so it is skipped), and each test
 * opts specific spaces in via {@link #stubPolicy}.
 */
public class EngineContentLoaderTests extends OpenSearchTestCase {

    private static final String STANDARD = "standard";
    private static final String TEST = "test";
    private static final String CUSTOM = "custom";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private EngineService engine;
    private SpaceService spaceService;
    private ThreadPool threadPool;
    private EngineLoadReporter reporter;
    private EngineContentLoader loader;

    @Override
    public void setUp() throws Exception {
        super.setUp();
        // The loader reads its reload timeout and not-ready grace period from the plugin settings.
        PluginSettings.resetForTesting();
        PluginSettings.getInstance(Settings.EMPTY);
        this.engine = mock(EngineService.class);
        this.spaceService = mock(SpaceService.class);
        this.threadPool = mock(ThreadPool.class);
        this.reporter = mock(EngineLoadReporter.class);
        // Run the (normally forked) blocking Engine call on the calling thread so each
        // reloadIfChanged() finishes synchronously; schedule() is left returning null, which the
        // loader treats as "watchdog could not be armed".
        when(this.threadPool.generic()).thenReturn(OpenSearchExecutors.newDirectExecutorService());
        this.loader =
                new EngineContentLoader(this.engine, this.spaceService, this.threadPool, this.reporter);

        // Default: every space has no policy (skipped). Individual tests override per space so an
        // untouched tracked space is a fast no-op.
        doAnswer(
                        inv -> {
                            ActionListener<Map<String, Object>> l = inv.getArgument(1);
                            l.onResponse(null);
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(anyString(), any());
        // Default payload for any space (only reached when a space's hash actually changed).
        doAnswer(
                        inv -> {
                            ActionListener<JsonNode> l = inv.getArgument(1);
                            l.onResponse(MAPPER.createObjectNode());
                            return null;
                        })
                .when(this.spaceService)
                .buildEnginePayload(anyString(), any());
    }

    /** The shutdown flag is JVM-wide: leave a running node behind for the tests that follow. */
    @After
    public void resetNodeShutdown() {
        NodeShutdown.watch(NodeShutdownTests.idleComponent());
    }

    /** Builds a policy source map carrying the aggregate space hash at {@code space.hash.sha256}. */
    private static Map<String, Object> policyWithHash(String spaceName, String sha256) {
        Map<String, Object> hash = new HashMap<>();
        hash.put(Constants.KEY_SHA256, sha256);
        Map<String, Object> space = new HashMap<>();
        space.put(Constants.KEY_NAME, spaceName);
        space.put(Constants.KEY_HASH, hash);
        Map<String, Object> policy = new HashMap<>();
        policy.put(Constants.KEY_SPACE, space);
        return policy;
    }

    /**
     * Stubs {@link SpaceService#getPolicy} for one space to synchronously return the given source.
     */
    private void stubPolicy(String spaceName, Map<String, Object> policy) {
        doAnswer(
                        inv -> {
                            ActionListener<Map<String, Object>> l = inv.getArgument(1);
                            l.onResponse(policy);
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(eq(spaceName), any());
    }

    @SuppressWarnings("unchecked")
    private void okPromote() {
        doAnswer(
                        inv -> {
                            ActionListener<RestResponse> l = inv.getArgument(1);
                            l.onResponse(new RestResponse("ok", RestStatus.OK.getStatus()));
                            return null;
                        })
                .when(this.engine)
                .promoteAsync(any(), any());
    }

    /** A changed (first-seen) hash triggers a promote and the hash is recorded. */
    public void testChangedHashPromotes() {
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "hash-1"));
        this.okPromote();

        this.loader.reloadIfChanged();

        verify(this.engine, times(1)).promoteAsync(any(), any());
    }

    /** A second reload with the same hash after a successful load is a no-op. */
    public void testUnchangedHashSkips() {
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "hash-1"));
        this.okPromote();

        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();

        verify(this.engine, times(1)).promoteAsync(any(), any());
    }

    /** A different hash after a successful load triggers another promote. */
    public void testNewHashReloads() {
        this.okPromote();

        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "hash-1"));
        this.loader.reloadIfChanged();

        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "hash-2"));
        this.loader.reloadIfChanged();

        verify(this.engine, times(2)).promoteAsync(any(), any());
    }

    /**
     * An Engine that could not be reached or failed (5xx) records no hash and is not a refusal, so
     * the next reload sends the space again: an Engine that comes up late loads on the next event.
     */
    @SuppressWarnings("unchecked")
    public void testNonOkResponseIsRetried() {
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "hash-1"));
        doAnswer(
                        inv -> {
                            ActionListener<RestResponse> l = inv.getArgument(1);
                            l.onResponse(new RestResponse("busy", RestStatus.INTERNAL_SERVER_ERROR.getStatus()));
                            return null;
                        })
                .when(this.engine)
                .promoteAsync(any(), any());

        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();

        verify(this.engine, times(2)).promoteAsync(any(), any());
    }

    /** No policy yet: nothing is loaded. */
    public void testNullPolicySkips() {
        this.stubPolicy(STANDARD, null);

        this.loader.reloadIfChanged();

        verify(this.engine, never()).promoteAsync(any(), any());
    }

    /** A policy without an aggregate hash is skipped. */
    public void testMissingHashSkips() {
        Map<String, Object> policy = new HashMap<>();
        policy.put(Constants.KEY_SPACE, new HashMap<>()); // space present but no hash
        this.stubPolicy(STANDARD, policy);

        this.loader.reloadIfChanged();

        verify(this.engine, never()).promoteAsync(any(), any());
    }

    /** All three tracked spaces (standard, test, custom) with changed hashes each load once. */
    public void testAllTrackedSpacesLoad() {
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.stubPolicy(TEST, policyWithHash(TEST, "test-1"));
        this.stubPolicy(CUSTOM, policyWithHash(CUSTOM, "cust-1"));
        this.okPromote();

        this.loader.reloadIfChanged();

        verify(this.engine, times(3)).promoteAsync(any(), any());
    }

    /** Only the space whose hash changed reloads; the unchanged ones are skipped. */
    public void testOnlyChangedSpaceReloads() {
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.stubPolicy(TEST, policyWithHash(TEST, "test-1"));
        this.stubPolicy(CUSTOM, policyWithHash(CUSTOM, "cust-1"));
        this.okPromote();

        this.loader.reloadIfChanged(); // loads all three (3 promotes)

        this.stubPolicy(TEST, policyWithHash(TEST, "test-2")); // only TEST changes
        this.loader.reloadIfChanged(); // one more promote (TEST)

        verify(this.engine, times(4)).promoteAsync(any(), any());
    }

    /** A promoted TEST space alone loads even when standard/custom are unchanged/absent. */
    public void testTestSpaceLoadsIndependently() {
        this.stubPolicy(TEST, policyWithHash(TEST, "test-1"));
        this.okPromote();

        this.loader.reloadIfChanged();

        verify(this.engine, times(1)).promoteAsync(any(), any());
    }

    /**
     * Nothing to load means no pool thread is borrowed at all: the hash reads run on the caller's
     * callbacks and the engine call is delegated to {@code promoteAsync}.
     */
    public void testNoThreadIsBorrowedWhenNothingChanged() {
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.okPromote();

        this.loader.reloadIfChanged(); // loads STANDARD via promoteAsync (no generic dispatch)
        verify(this.threadPool, never()).generic();

        this.loader.reloadIfChanged(); // everything up to date now
        verify(this.threadPool, never()).generic();
    }

    /** A read failure is logged per space and still lets the remaining spaces load. */
    public void testFailedSpaceDoesNotBlockOthers() {
        doAnswer(
                        inv -> {
                            ActionListener<Map<String, Object>> l = inv.getArgument(1);
                            l.onFailure(new IllegalStateException("index read failed"));
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(eq(STANDARD), any());
        this.stubPolicy(TEST, policyWithHash(TEST, "test-1"));
        this.stubPolicy(CUSTOM, policyWithHash(CUSTOM, "cust-1"));
        this.okPromote();

        this.loader.reloadIfChanged();

        verify(this.engine, times(2)).promoteAsync(any(), any());
    }

    /** The single-flight guard is released once the async chain finishes, so later triggers run. */
    public void testGuardIsReleasedAfterFailure() {
        doAnswer(
                        inv -> {
                            ActionListener<JsonNode> l = inv.getArgument(1);
                            l.onFailure(new IllegalStateException("payload build failed"));
                            return null;
                        })
                .when(this.spaceService)
                .buildEnginePayload(eq(STANDARD), any());
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.okPromote();

        this.loader.reloadIfChanged(); // fails before promoting
        verify(this.engine, never()).promoteAsync(any(), any());

        // Guard released: a later trigger retries and this time the payload builds.
        doAnswer(
                        inv -> {
                            ActionListener<JsonNode> l = inv.getArgument(1);
                            l.onResponse(MAPPER.createObjectNode());
                            return null;
                        })
                .when(this.spaceService)
                .buildEnginePayload(eq(STANDARD), any());

        this.loader.reloadIfChanged();

        verify(this.engine, times(1)).promoteAsync(any(), any());
    }

    /** The listener overload is notified when the run finishes, after the spaces were loaded. */
    public void testListenerIsNotifiedOnCompletion() {
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.okPromote();

        AtomicReference<Boolean> completed = new AtomicReference<>();
        this.loader.reloadIfChanged(
                ActionListener.wrap(v -> completed.set(true), e -> completed.set(false)));

        assertEquals(Boolean.TRUE, completed.get());
        verify(this.engine, times(1)).promoteAsync(any(), any());
    }

    /**
     * Holds every {@code getPolicy} read of the standard space open, so a test can keep a pass in
     * flight while triggers arrive and answer each read when it chooses.
     *
     * @return the pending reads, oldest first.
     */
    private List<ActionListener<Map<String, Object>>> holdStandardReads() {
        List<ActionListener<Map<String, Object>>> reads = new ArrayList<>();
        doAnswer(
                        inv -> {
                            reads.add(inv.getArgument(1));
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(eq(STANDARD), any());
        return reads;
    }

    /**
     * A trigger arriving while a reload is in flight does not start a second run: it is folded into
     * the run, which checks the spaces once more before it ends, and its listener is notified when
     * that repeat finishes.
     */
    public void testFoldedTriggerIsNotifiedWithTheRunItJoined() {
        List<ActionListener<Map<String, Object>>> reads = this.holdStandardReads();
        this.okPromote();

        AtomicReference<Boolean> first = new AtomicReference<>();
        AtomicReference<Boolean> second = new AtomicReference<>();
        this.loader.reloadIfChanged(ActionListener.wrap(v -> first.set(true), e -> first.set(false)));
        this.loader.reloadIfChanged(ActionListener.wrap(v -> second.set(true), e -> second.set(false)));

        // Still in flight: neither listener has been notified, and only one run was started.
        assertNull(first.get());
        assertNull(second.get());
        assertEquals(1, reads.size());

        reads.get(0).onResponse(policyWithHash(STANDARD, "std-1"));

        // The pass is repeated for the folded trigger; the run is still in flight.
        assertEquals(2, reads.size());
        assertNull(first.get());
        assertNull(second.get());

        reads.get(1).onResponse(policyWithHash(STANDARD, "std-1"));

        assertEquals(Boolean.TRUE, first.get());
        assertEquals(Boolean.TRUE, second.get());
        verify(this.engine, times(1)).promoteAsync(any(), any());
    }

    /**
     * A change that lands while a pass is running, after the pass read the hashes, is loaded by the
     * repeat. Content changes fire no cluster-state event, so without the repeat it stayed out of the
     * Engine until another run started (wazuh-indexer#2032).
     */
    public void testChangeLandingDuringAPassIsLoadedByTheRepeat() {
        List<ActionListener<Map<String, Object>>> reads = this.holdStandardReads();
        this.okPromote();

        this.loader.reloadIfChanged();
        // The pass has read std-1; the change to std-2 lands and triggers a reload.
        this.loader.reloadIfChanged();
        reads.get(0).onResponse(policyWithHash(STANDARD, "std-1"));
        reads.get(1).onResponse(policyWithHash(STANDARD, "std-2"));

        verify(this.engine, times(2)).promoteAsync(any(), any());

        // std-2 is recorded as loaded: a later trigger with no new change does not load it again.
        this.loader.reloadIfChanged();
        reads.get(2).onResponse(policyWithHash(STANDARD, "std-2"));
        verify(this.engine, times(2)).promoteAsync(any(), any());
    }

    /** However many triggers arrive during a pass, the run repeats it once. */
    public void testTriggersDuringAPassCollapseIntoOneRepeat() {
        List<ActionListener<Map<String, Object>>> reads = this.holdStandardReads();
        this.okPromote();

        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();
        reads.get(0).onResponse(policyWithHash(STANDARD, "std-1"));
        reads.get(1).onResponse(policyWithHash(STANDARD, "std-1"));

        assertEquals(2, reads.size());
        verify(this.engine, times(1)).promoteAsync(any(), any());
    }

    /**
     * A missing policies index ends the run after the first space: every space reads the same index,
     * so the remaining ones are not attempted (and the caller is not told this is a failure).
     */
    public void testMissingPoliciesIndexEndsTheRunQuietly() {
        this.stubPolicyFailure(new IndexNotFoundException(Constants.INDEX_POLICIES));
        this.assertRunDeferredThenRecovers();
    }

    /**
     * Same for a cluster block: before the cluster state is recovered every read is rejected with
     * {@code state not recovered / initialized}, which is a startup condition, not a load failure.
     */
    public void testClusterBlockEndsTheRunQuietly() {
        this.stubPolicyFailure(
                new ClusterBlockException(Set.of(GatewayService.STATE_NOT_RECOVERED_BLOCK)));
        this.assertRunDeferredThenRecovers();
    }

    /**
     * Same for shards that are not allocated yet: the search reaches the coordinating node before any
     * shard copy is active and fails with {@code all shards failed}. This is the condition seen on a
     * clean boot (issue #38793) — it used to be logged as an ERROR once per tracked space on every
     * cluster-state update, because only the two conditions above were recognised as startup noise.
     */
    public void testAllShardsFailedEndsTheRunQuietly() {
        this.stubPolicyFailure(
                new SearchPhaseExecutionException(
                        "query", "all shards failed", ShardSearchFailure.EMPTY_ARRAY));
        this.assertRunDeferredThenRecovers();
    }

    /**
     * Same for a peer that holds the only copy of the policies shard and is restarting: until this
     * node removes it from the cluster state, the search is still sent there and fails with {@code
     * all shards failed} over a connection error (wazuh-indexer#2118).
     */
    public void testDepartingPeerEndsTheRunQuietly() {
        this.stubPolicyFailure(
                allShardsFailed(new NodeNotConnectedException(null, "Node not connected")));
        this.assertRunDeferredThenRecovers();
    }

    /**
     * Stubs the payload build of every space to fail with {@code cause}, wrapped as the resource
     * fetch does.
     */
    private void stubPayloadFailure(Exception cause) {
        doAnswer(
                        inv -> {
                            ActionListener<JsonNode> l = inv.getArgument(1);
                            l.onFailure(
                                    new IOException("Failed to fetch resources: " + cause.getMessage(), cause));
                            return null;
                        })
                .when(this.spaceService)
                .buildEnginePayload(anyString(), any());
    }

    /**
     * Runs one reload in which the standard space changed and its resource fetch fails with {@code
     * cause}, and asserts the run ended at that space: quietly, with no promote and no retry.
     */
    private void assertRunEndedAtTheResourceFetch(Exception cause) {
        List<TimeValue> delays = new ArrayList<>();
        this.captureRetries(delays);
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.stubPolicy(TEST, policyWithHash(TEST, "test-1"));
        this.stubPolicy(CUSTOM, policyWithHash(CUSTOM, "cust-1"));
        this.stubPayloadFailure(cause);

        AtomicReference<Boolean> completed = new AtomicReference<>();
        try (CapturingAppender appender = CapturingAppender.attach(EngineContentLoader.class)) {
            this.loader.reloadIfChanged(
                    ActionListener.wrap(v -> completed.set(true), e -> completed.set(false)));
            assertEquals(0, appender.count(Level.ERROR));
        }

        assertEquals(Boolean.TRUE, completed.get());
        // The run ended at the standard space: test and custom were not attempted.
        verify(this.spaceService, times(1)).getPolicy(anyString(), any());
        verify(this.engine, never()).promoteAsync(any(), any());
        assertTrue("no retry is scheduled", delays.isEmpty());
    }

    /**
     * A peer leaving while the standard space's resources are fetched ends the run the same way: this
     * is where the restart in wazuh-indexer#2118 cut the load.
     */
    public void testDepartingPeerDuringTheResourceFetchEndsTheRunQuietly() {
        this.assertRunEndedAtTheResourceFetch(
                allShardsFailed(new NodeNotConnectedException(null, "Node not connected")));
    }

    /**
     * The local node stopping during a load ends the run at debug, with no retry: every remaining
     * read fails the same way, and the next start loads every space anyway (wazuh-indexer#2118).
     */
    public void testShutdownDuringALoadEndsTheRunWithoutRetry() {
        NodeShutdown.watch(NodeShutdownTests.idleComponent());
        this.assertRunEndedAtTheResourceFetch(
                new SendRequestTransportException(
                        null, "indices:data/read/search", new NodeClosedException((DiscoveryNode) null)));
    }

    /**
     * A genuine search failure — a bad query, reported as 400 — is still a per-space error: it is
     * logged and the run carries on to the remaining spaces rather than being treated as a
     * not-ready-yet precondition.
     */
    public void testRealSearchFailureIsPerSpaceAndDoesNotEndTheRun() {
        this.stubPolicyFailure(
                new SearchPhaseExecutionException(
                        "query",
                        "parse error",
                        new IllegalArgumentException("bad query"),
                        ShardSearchFailure.EMPTY_ARRAY));

        AtomicReference<Boolean> completed = new AtomicReference<>();
        this.loader.reloadIfChanged(
                ActionListener.wrap(v -> completed.set(true), e -> completed.set(false)));

        assertEquals(Boolean.TRUE, completed.get());
        // Every tracked space was attempted, unlike a startup condition which stops after the first.
        verify(this.spaceService, times(3)).getPolicy(anyString(), any());
        verify(this.engine, never()).promoteAsync(any(), any());
    }

    /**
     * A not-ready condition that never clears is escalated from debug to a single warning. Silencing
     * the startup burst must not also silence a node whose Engine never receives any content — that
     * is a functional outage (no findings in the shared spaces), not boot noise.
     */
    public void testPersistentNotReadyIsEscalatedToASingleWarning() throws Exception {
        AtomicLong clock = new AtomicLong(0L);
        when(this.threadPool.relativeTimeInMillis()).thenAnswer(inv -> clock.get());
        this.stubPolicyFailure(
                new SearchPhaseExecutionException(
                        "query", "all shards failed", ShardSearchFailure.EMPTY_ARRAY));

        try (CapturingAppender appender = CapturingAppender.attach(EngineContentLoader.class)) {
            // Inside the grace period every trigger stays at debug, however many arrive.
            this.loader.reloadIfChanged();
            clock.set(TimeValue.timeValueMinutes(4).millis());
            this.loader.reloadIfChanged();
            assertEquals(
                    "no warning while the condition may still be a boot state",
                    0,
                    appender.count(Level.WARN));

            // Past it, exactly one warning — the escalation must not become a new log flood.
            clock.set(TimeValue.timeValueMinutes(6).millis());
            this.loader.reloadIfChanged();
            this.loader.reloadIfChanged();
            assertEquals("the escalation is logged once per streak", 1, appender.count(Level.WARN));

            // A run whose reads are served clears the streak, so a later outage warns again.
            this.stubPolicy(STANDARD, null);
            this.stubPolicy(TEST, null);
            this.stubPolicy(CUSTOM, null);
            this.loader.reloadIfChanged();

            this.stubPolicyFailure(
                    new SearchPhaseExecutionException(
                            "query", "all shards failed", ShardSearchFailure.EMPTY_ARRAY));
            this.loader.reloadIfChanged();
            assertEquals("a fresh streak starts at debug again", 1, appender.count(Level.WARN));
            clock.set(TimeValue.timeValueMinutes(12).millis());
            this.loader.reloadIfChanged();
            assertEquals("the new streak escalates on its own clock", 2, appender.count(Level.WARN));
        }
    }

    /**
     * Stubs every space's policy read to fail with {@code cause}, wrapped as {@code getPolicy} does.
     */
    private void stubPolicyFailure(Exception cause) {
        doAnswer(
                        inv -> {
                            ActionListener<Map<String, Object>> l = inv.getArgument(1);
                            l.onFailure(
                                    new IOException("Failed to retrieve policy: " + cause.getMessage(), cause));
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(anyString(), any());
    }

    /**
     * Asserts the run stopped after the first space without reporting a failure, and that a later
     * trigger loads normally once the reads succeed.
     */
    private void assertRunDeferredThenRecovers() {
        AtomicReference<Boolean> completed = new AtomicReference<>();
        this.loader.reloadIfChanged(
                ActionListener.wrap(v -> completed.set(true), e -> completed.set(false)));

        assertEquals(Boolean.TRUE, completed.get());
        verify(this.spaceService, times(1)).getPolicy(anyString(), any());
        verify(this.engine, never()).promoteAsync(any(), any());

        // Once the reads succeed the next trigger loads normally.
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.stubPolicy(TEST, null);
        this.stubPolicy(CUSTOM, null);
        this.okPromote();

        this.loader.reloadIfChanged();

        verify(this.engine, times(1)).promoteAsync(any(), any());
    }

    /** An unavailable Engine is reported to the listener and does not wedge the guard. */
    public void testListenerFailsWhenEngineUnavailable() {
        EngineContentLoader nullEngineLoader =
                new EngineContentLoader(null, this.spaceService, this.threadPool, this.reporter);

        AtomicReference<Exception> failure = new AtomicReference<>();
        nullEngineLoader.reloadIfChanged(ActionListener.wrap(v -> {}, failure::set));

        assertNotNull(failure.get());
        // Guard released: a second call reaches the same check rather than being folded in.
        AtomicReference<Exception> secondFailure = new AtomicReference<>();
        nullEngineLoader.reloadIfChanged(ActionListener.wrap(v -> {}, secondFailure::set));
        assertNotNull(secondFailure.get());
    }

    /**
     * Captures the retries the loader schedules after a failed load, leaving out the in-flight
     * watchdog, which is scheduled with the reload timeout.
     */
    private List<Runnable> captureRetries(List<TimeValue> delays) {
        List<Runnable> retries = new ArrayList<>();
        long watchdogMs =
                TimeValue.timeValueMinutes(PluginSettings.getInstance().getEngineReloadTimeoutMinutes())
                        .millis();
        when(this.threadPool.schedule(any(Runnable.class), any(TimeValue.class), anyString()))
                .thenAnswer(
                        inv -> {
                            TimeValue delay = inv.getArgument(1);
                            if (delay.millis() != watchdogMs) {
                                delays.add(delay);
                                retries.add(inv.getArgument(0));
                            }
                            return null;
                        });
        return retries;
    }

    /** Answers every promote with the given status. */
    private void promoteAnswers(int status) {
        doAnswer(
                        inv -> {
                            ActionListener<RestResponse> l = inv.getArgument(1);
                            l.onResponse(new RestResponse("engine says " + status, status));
                            return null;
                        })
                .when(this.engine)
                .promoteAsync(any(), any());
    }

    /** Answers every promote by failing the Engine call with {@code failure}. */
    private void promoteFails(Exception failure) {
        doAnswer(
                        inv -> {
                            ActionListener<RestResponse> l = inv.getArgument(1);
                            l.onFailure(failure);
                            return null;
                        })
                .when(this.engine)
                .promoteAsync(any(), any());
    }

    /** A space the Engine accepts is reported as loaded. */
    public void testLoadIsReported() {
        this.stubPolicy(STANDARD, EngineContentLoaderTests.policyWithHash(STANDARD, "std-1"));
        this.okPromote();

        this.loader.reloadIfChanged();

        verify(this.reporter).loaded(STANDARD);
        verify(this.reporter, never()).failed(any(), any(), any());
    }

    /** A 4xx is reported as refused, with the Engine's message. */
    public void testRefusedLoadIsReported() {
        this.captureRetries(new ArrayList<>());
        this.stubPolicy(STANDARD, EngineContentLoaderTests.policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(400);

        this.loader.reloadIfChanged();

        verify(this.reporter).failed(STANDARD, EngineLoadFailure.REASON_REFUSED, "engine says 400");
        verify(this.reporter, never()).loaded(any());
    }

    /**
     * A 5xx, which the Engine client also uses for a socket it cannot reach, is reported as
     * unreachable.
     */
    public void testUnreachableEngineIsReported() {
        this.captureRetries(new ArrayList<>());
        this.stubPolicy(STANDARD, EngineContentLoaderTests.policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(500);

        this.loader.reloadIfChanged();

        verify(this.reporter).failed(STANDARD, EngineLoadFailure.REASON_UNREACHABLE, "engine says 500");
    }

    /**
     * An Engine call that fails with an exception is reported as unreachable, with a fixed message
     * rather than the exception's text.
     */
    public void testFailedEngineCallIsReportedWithAFixedMessage() {
        this.captureRetries(new ArrayList<>());
        this.stubPolicy(STANDARD, EngineContentLoaderTests.policyWithHash(STANDARD, "std-1"));
        this.promoteFails(new IllegalStateException("rejected execution of task on /internal/path"));

        this.loader.reloadIfChanged();

        verify(this.reporter)
                .failed(
                        STANDARD,
                        EngineLoadFailure.REASON_UNREACHABLE,
                        Constants.ENGINE_LOAD_CALL_FAILED_MESSAGE);
    }

    /** A call cut by this node stopping is not an Engine failure, and is not reported. */
    public void testCallCutByShutdownIsNotReported() {
        this.captureRetries(new ArrayList<>());
        this.stubPolicy(STANDARD, EngineContentLoaderTests.policyWithHash(STANDARD, "std-1"));
        this.promoteFails(new NodeClosedException((DiscoveryNode) null));

        this.loader.reloadIfChanged();

        verify(this.reporter, never()).failed(any(), any(), any());
        verify(this.reporter, never()).loaded(any());
    }

    /** Passes that find the space unchanged make no Engine call and report nothing more. */
    public void testUnchangedSpaceIsNotReportedAgain() {
        this.stubPolicy(STANDARD, EngineContentLoaderTests.policyWithHash(STANDARD, "std-1"));
        this.okPromote();

        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();

        verify(this.reporter, times(1)).loaded(STANDARD);
    }

    /** A refused space skipped until its retry makes no Engine call and reports nothing more. */
    public void testSkippedRefusedSpaceIsNotReportedAgain() {
        this.captureRetries(new ArrayList<>());
        this.stubPolicy(STANDARD, EngineContentLoaderTests.policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(400);

        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();

        verify(this.engine, times(1)).promoteAsync(any(), any());
        verify(this.reporter, times(1)).failed(any(), any(), any());
    }

    /**
     * A space that goes back to the hash already loaded after a failed load, for example because a
     * refused change was reverted, is sent again rather than skipped as unchanged: its recorded
     * failure is cleared by the Engine's answer. Once loaded, it is skipped again.
     */
    public void testRevertToTheLoadedHashIsSentAgain() {
        this.captureRetries(new ArrayList<>());
        this.stubPolicy(STANDARD, EngineContentLoaderTests.policyWithHash(STANDARD, "std-1"));
        this.okPromote();
        this.loader.reloadIfChanged();
        this.stubPolicy(STANDARD, EngineContentLoaderTests.policyWithHash(STANDARD, "std-2"));
        this.promoteAnswers(400);
        this.loader.reloadIfChanged();
        verify(this.reporter).failed(STANDARD, EngineLoadFailure.REASON_REFUSED, "engine says 400");

        this.stubPolicy(STANDARD, EngineContentLoaderTests.policyWithHash(STANDARD, "std-1"));
        this.okPromote();
        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();

        verify(this.engine, times(3)).promoteAsync(any(), any());
        verify(this.reporter, times(2)).loaded(STANDARD);
    }

    /**
     * A load the Engine refuses is retried on its own: without the retry, the Engine kept the
     * previous content until some unrelated trigger, since a content change fires no cluster-state
     * event (wazuh-indexer#2032).
     */
    public void testFailedLoadIsRetried() {
        List<TimeValue> delays = new ArrayList<>();
        List<Runnable> retries = this.captureRetries(delays);
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(400);

        this.loader.reloadIfChanged();

        assertEquals(List.of(EngineContentLoader.RETRY_INITIAL_DELAY), delays);

        this.okPromote();
        retries.get(0).run();

        verify(this.engine, times(2)).promoteAsync(any(), any());
        // Loaded: nothing more to retry.
        assertEquals(1, retries.size());
    }

    /** The retry delay doubles with each consecutive failed run, up to the maximum. */
    public void testRetryDelayBacksOffUpToTheMaximum() {
        List<TimeValue> delays = new ArrayList<>();
        List<Runnable> retries = this.captureRetries(delays);
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(500);

        this.loader.reloadIfChanged();
        for (int i = 0; i < 8; i++) {
            retries.get(retries.size() - 1).run();
        }

        List<Long> seconds = delays.stream().map(TimeValue::seconds).toList();
        assertEquals(List.of(5L, 10L, 20L, 40L, 80L, 160L, 300L, 300L, 300L), seconds);
    }

    /** A run in which every space loads resets the backoff. */
    public void testSuccessfulRunResetsTheBackoff() {
        List<TimeValue> delays = new ArrayList<>();
        List<Runnable> retries = this.captureRetries(delays);
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(500);
        this.loader.reloadIfChanged();
        retries.get(0).run();

        this.okPromote();
        retries.get(1).run();

        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-2"));
        this.promoteAnswers(500);
        this.loader.reloadIfChanged();

        List<Long> seconds = delays.stream().map(TimeValue::seconds).toList();
        assertEquals(List.of(5L, 10L, 5L), seconds);
    }

    /** Failed runs before the scheduled retry fires do not stack more retries. */
    public void testOnlyOneRetryIsScheduledAtATime() {
        List<TimeValue> delays = new ArrayList<>();
        this.captureRetries(delays);
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(500);

        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();

        assertEquals(1, delays.size());
    }

    /**
     * Content indices that cannot serve reads yet are not a failed load: the cluster-state listener
     * retries those runs, so no retry is scheduled.
     */
    public void testDeferredRunSchedulesNoRetry() {
        List<TimeValue> delays = new ArrayList<>();
        this.captureRetries(delays);
        doAnswer(
                        inv -> {
                            ActionListener<Map<String, Object>> l = inv.getArgument(1);
                            l.onFailure(new IndexNotFoundException(Constants.INDEX_POLICIES));
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(anyString(), any());

        this.loader.reloadIfChanged();

        assertTrue(delays.isEmpty());
    }

    /** The retry delays scheduled so far, in seconds. */
    private static List<Long> seconds(List<TimeValue> delays) {
        return delays.stream().map(TimeValue::seconds).toList();
    }

    /**
     * A space the Engine refused is not sent again at the same hash while the retry is scheduled.
     * Every cluster-state update used to rebuild and send it, and a starting node fires many
     * (wazuh-indexer#2124).
     */
    public void testRefusedSpaceIsNotResentBeforeTheRetry() {
        List<TimeValue> delays = new ArrayList<>();
        this.captureRetries(delays);
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(400);

        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();

        verify(this.spaceService, times(4)).getPolicy(eq(STANDARD), any());
        verify(this.spaceService, times(1)).buildEnginePayload(eq(STANDARD), any());
        verify(this.engine, times(1)).promoteAsync(any(), any());
        assertEquals(List.of(5L), seconds(delays));
    }

    /** The scheduled retry sends the refused space again, and another refusal backs off further. */
    public void testScheduledRetryResendsTheRefusedSpace() {
        List<TimeValue> delays = new ArrayList<>();
        List<Runnable> retries = this.captureRetries(delays);
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(400);

        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();
        retries.get(0).run();

        verify(this.engine, times(2)).promoteAsync(any(), any());
        assertEquals(List.of(5L, 10L), seconds(delays));
    }

    /** New content is sent at once: only the refused hash waits for the retry. */
    public void testNewHashIsSentAfterARefusal() {
        this.captureRetries(new ArrayList<>());
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(400);
        this.loader.reloadIfChanged();

        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-2"));
        this.okPromote();
        this.loader.reloadIfChanged();

        verify(this.engine, times(2)).promoteAsync(any(), any());
    }

    /**
     * A skipped space is still out of date, so the passes that skip it neither reset the backoff nor
     * schedule another retry.
     */
    public void testSkippingARefusedSpaceKeepsTheBackoff() {
        List<TimeValue> delays = new ArrayList<>();
        List<Runnable> retries = this.captureRetries(delays);
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(400);

        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();
        retries.get(0).run();
        this.loader.reloadIfChanged();
        retries.get(1).run();
        this.loader.reloadIfChanged();

        verify(this.engine, times(3)).promoteAsync(any(), any());
        assertEquals(List.of(5L, 10L, 20L), seconds(delays));
    }

    /**
     * A run that repeats its pass while triggers keep arriving, as on a node start, sends a refused
     * space once: the retry is scheduled when the Engine refuses the space, not when the run ends.
     */
    public void testRepeatedPassDoesNotResendTheRefusedSpace() {
        List<TimeValue> delays = new ArrayList<>();
        this.captureRetries(delays);
        List<ActionListener<Map<String, Object>>> reads = this.holdStandardReads();
        this.promoteAnswers(400);

        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();
        reads.get(0).onResponse(policyWithHash(STANDARD, "std-1"));
        // The repeat pass reads the same hash while another trigger arrives.
        this.loader.reloadIfChanged();
        reads.get(1).onResponse(policyWithHash(STANDARD, "std-1"));
        reads.get(2).onResponse(policyWithHash(STANDARD, "std-1"));

        assertEquals(3, reads.size());
        verify(this.engine, times(1)).promoteAsync(any(), any());
        assertEquals(List.of(5L), seconds(delays));
    }

    /**
     * The retry firing while a pass is in flight is folded into the run. The pass sends the refused
     * space once, because it checks the space after the retry fired, and the repeat skips it.
     */
    public void testRetryFiringDuringAPassSendsTheRefusedSpaceOnce() {
        List<TimeValue> delays = new ArrayList<>();
        List<Runnable> retries = this.captureRetries(delays);
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(400);
        this.loader.reloadIfChanged();

        List<ActionListener<Map<String, Object>>> reads = this.holdStandardReads();
        this.loader.reloadIfChanged();
        retries.get(0).run();
        reads.get(0).onResponse(policyWithHash(STANDARD, "std-1"));
        reads.get(1).onResponse(policyWithHash(STANDARD, "std-1"));

        assertEquals(2, reads.size());
        verify(this.engine, times(2)).promoteAsync(any(), any());
        assertEquals(List.of(5L, 10L), seconds(delays));
    }

    /** A successful load forgets the refusal, so content that goes back to that hash is sent. */
    public void testLoadClearsTheRefusal() {
        this.captureRetries(new ArrayList<>());
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(400);
        this.loader.reloadIfChanged();

        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-2"));
        this.okPromote();
        this.loader.reloadIfChanged();

        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.loader.reloadIfChanged();

        verify(this.engine, times(3)).promoteAsync(any(), any());
    }

    /**
     * A refused space whose retry could not be scheduled is sent on the next trigger, as before:
     * nothing else would send it again.
     */
    public void testRefusedSpaceIsResentWhenNoRetryIsScheduled() {
        when(this.threadPool.schedule(any(Runnable.class), any(TimeValue.class), anyString()))
                .thenThrow(new IllegalStateException("thread pool is shut down"));
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(400);

        this.loader.reloadIfChanged();
        this.loader.reloadIfChanged();

        verify(this.engine, times(2)).promoteAsync(any(), any());
    }

    /** Each send the Engine refuses logs one warning; the passes that skip the space log at debug. */
    @TestLogging(
            value = "com.wazuh.contentmanager.cti.catalog.service.EngineContentLoader:DEBUG",
            reason = "Asserts that the skipped passes log at DEBUG")
    public void testRefusalIsWarnedOncePerSend() {
        this.captureRetries(new ArrayList<>());
        this.stubPolicy(STANDARD, policyWithHash(STANDARD, "std-1"));
        this.promoteAnswers(400);

        try (CapturingAppender appender = CapturingAppender.attach(EngineContentLoader.class)) {
            this.loader.reloadIfChanged();
            this.loader.reloadIfChanged();
            this.loader.reloadIfChanged();

            assertEquals(1, appender.count(Level.WARN));
            assertEquals(
                    2,
                    appender.messages(Level.DEBUG).stream()
                            .filter(m -> m.startsWith("Engine refused the standard space"))
                            .count());
        }
    }

    /** A cluster without a cluster manager defers the run like a state that is not recovered. */
    public void testNoClusterManagerBlockEndsTheRunQuietly() {
        this.stubPolicyFailure(
                new ClusterBlockException(
                        Set.of(NoClusterManagerBlockService.NO_CLUSTER_MANAGER_BLOCK_ALL)));
        this.assertRunDeferredThenRecovers();
    }

    /** A read sent straight to a peer that left defers the run like a search that met it. */
    public void testBareDisconnectionEndsTheRunQuietly() {
        this.stubPolicyFailure(new NodeNotConnectedException(null, "Node not connected"));
        this.assertRunDeferredThenRecovers();
    }

    /**
     * A block someone set on the index does not clear on its own: it is an error of each space, not a
     * condition to wait for in silence.
     */
    public void testIndexBlockIsAPerSpaceError() {
        this.stubPolicyFailure(
                new ClusterBlockException(
                        Map.of(Constants.INDEX_POLICIES, Set.of(IndexMetadata.INDEX_READ_BLOCK))));

        try (CapturingAppender appender = CapturingAppender.attach(EngineContentLoader.class)) {
            this.loader.reloadIfChanged();
            assertEquals(3, appender.count(Level.ERROR));
        }
        verify(this.spaceService, times(3)).getPolicy(anyString(), any());
    }
}
