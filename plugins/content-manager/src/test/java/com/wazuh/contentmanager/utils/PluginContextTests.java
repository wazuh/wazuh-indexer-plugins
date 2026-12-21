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

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.index.engine.VersionConflictEngineException;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;
import org.junit.Assert;
import org.junit.Before;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link PluginContext}: only the request runs without the caller's context, and the
 * caller's context is back on the calling thread and around the listener.
 */
public class PluginContextTests extends OpenSearchTestCase {
    private static final String CALLER = "caller";

    private ThreadContext threadContext;
    private Client client;
    private final List<String> seen = new ArrayList<>();

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.threadContext = new ThreadContext(Settings.EMPTY);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(this.threadContext);
        this.client = mock(Client.class);
        when(this.client.threadPool()).thenReturn(threadPool);
    }

    /**
     * The request runs without the caller, the listener gets the response with it, and the calling
     * thread has it back once the method returns.
     */
    public void testRequestRunsAsThePluginAndTheResponseAsTheCaller() {
        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "alice");

            PluginContext.<String>run(
                    this.client,
                    listener -> {
                        this.seen.add("request:" + this.caller());
                        listener.onResponse("written");
                    },
                    ActionListener.wrap(
                            response -> this.seen.add("response:" + this.caller() + ":" + response),
                            e -> Assert.fail(e.getMessage())));
            this.seen.add("returned:" + this.caller());
        }

        Assert.assertEquals(
                List.of("request:null", "response:alice:written", "returned:alice"), this.seen);
    }

    /** A failure reaches the listener with the caller's context. */
    public void testFailureReachesTheListenerAsTheCaller() {
        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "alice");

            PluginContext.<String>run(
                    this.client,
                    listener -> {
                        this.seen.add("request:" + this.caller());
                        listener.onFailure(new IllegalStateException("refused"));
                    },
                    ActionListener.wrap(
                            response -> Assert.fail("unexpected response " + response),
                            e -> this.seen.add("failure:" + this.caller() + ":" + e.getMessage())));
            this.seen.add("returned:" + this.caller());
        }

        Assert.assertEquals(
                List.of("request:null", "failure:alice:refused", "returned:alice"), this.seen);
    }

    /**
     * A listener answered later, from a thread whose context is another one, runs with the caller's
     * context and leaves that other context in place afterwards.
     */
    public void testLaterAnswerRunsAsTheCallerAndRestoresTheAnsweringContext() {
        AtomicReference<ActionListener<String>> pending = new AtomicReference<>();
        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "alice");

            PluginContext.<String>run(
                    this.client,
                    pending::set,
                    ActionListener.wrap(
                            response -> this.seen.add("response:" + this.caller() + ":" + response),
                            e -> Assert.fail(e.getMessage())));
        }

        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "bob");
            pending.get().onResponse("written");
            this.seen.add("after:" + this.caller());
        }

        Assert.assertEquals(List.of("response:alice:written", "after:bob"), this.seen);
    }

    /**
     * The blocking form returns the request's result, runs the request without the caller, and gives
     * the calling thread its context back.
     */
    public void testBlockingRequestRunsAsThePluginAndReturnsItsResult() {
        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "alice");

            String result =
                    PluginContext.call(
                            this.client,
                            () -> {
                                this.seen.add("request:" + this.caller());
                                return "written";
                            });
            this.seen.add("returned:" + this.caller());

            Assert.assertEquals("written", result);
        }

        Assert.assertEquals(List.of("request:null", "returned:alice"), this.seen);
    }

    /**
     * When the blocking request throws, the exception reaches the caller unchanged and with the
     * caller's context restored, so a conflict can be retried as the same user.
     */
    public void testBlockingRequestThatThrowsRestoresTheCaller() {
        VersionConflictEngineException conflict =
                new VersionConflictEngineException(
                        new ShardId(Constants.INDEX_INTEGRATIONS, "_na_", 0), "an-invented-id", "conflict");
        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "alice");

            VersionConflictEngineException thrown =
                    OpenSearchTestCase.expectThrows(
                            VersionConflictEngineException.class,
                            () ->
                                    PluginContext.call(
                                            this.client,
                                            () -> {
                                                this.seen.add("request:" + this.caller());
                                                throw conflict;
                                            }));
            this.seen.add("thrown:" + this.caller());

            Assert.assertSame(conflict, thrown);
        }

        Assert.assertEquals(List.of("request:null", "thrown:alice"), this.seen);
    }

    private String caller() {
        return this.threadContext.getTransient(CALLER);
    }
}
