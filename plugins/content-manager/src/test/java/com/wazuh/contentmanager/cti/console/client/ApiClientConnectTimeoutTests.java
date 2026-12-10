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
package com.wazuh.contentmanager.cti.console.client;

import org.apache.hc.client5.http.async.methods.SimpleHttpResponse;
import org.opensearch.common.SuppressForbidden;
import org.opensearch.common.network.NetworkAddress;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.action.ActionListener;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.Assert;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.settings.PluginSettingsTests;

/**
 * The async Console calls have no deadline of their own, so the client must limit how long opening
 * a connection takes. The tests reach a host that drops the connection attempt instead of refusing
 * it, as a network without Internet access may do.
 */
public class ApiClientConnectTimeoutTests extends OpenSearchTestCase {

    /** Longest wait for the call to end. HttpClient's own limit for the connect is three minutes. */
    private static final long CALL_WAIT_SECONDS = 30;

    private final List<Socket> queuedConnections = new CopyOnWriteArrayList<>();
    private ServerSocket server;

    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        String host =
                NetworkAddress.format(
                        new InetSocketAddress(this.server.getInetAddress(), this.server.getLocalPort()));
        PluginSettingsTests.clearInstance();
        PluginSettings.getInstance(
                Settings.builder()
                        .put("plugins.content_manager.cti.api", "https://" + host + "/api/v1")
                        .put("plugins.content_manager.cti.console.timeout", 1)
                        .build());
    }

    @Override
    public void tearDown() throws Exception {
        // Closing the listener resets the connection attempts still waiting on it.
        for (Socket socket : this.queuedConnections) {
            socket.close();
        }
        this.server.close();
        PluginSettingsTests.clearInstance();
        super.tearDown();
    }

    /**
     * The public plan lookup that {@code GET /subscription} sends for an unregistered instance fails
     * after the Console timeout, with a connect timeout, instead of waiting for HttpClient's three
     * minutes.
     */
    public void testAsyncCallToUnreachableHostFailsWithinTheConsoleTimeout() throws Exception {
        this.fillAcceptQueue();
        ApiClient client = new ApiClient();
        CountDownLatch done = new CountDownLatch(1);
        AtomicReference<SimpleHttpResponse> response = new AtomicReference<>();
        AtomicReference<Exception> failure = new AtomicReference<>();
        long start = System.nanoTime();
        try {
            client.getCatalogPlans(
                    ActionListener.wrap(
                            r -> {
                                response.set(r);
                                done.countDown();
                            },
                            e -> {
                                failure.set(e);
                                done.countDown();
                            }));

            Assert.assertTrue(
                    "The call was still pending after " + CALL_WAIT_SECONDS + " s",
                    done.await(CALL_WAIT_SECONDS, TimeUnit.SECONDS));
        } finally {
            this.server.close();
            client.close();
        }
        long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

        Assert.assertNull("unexpected response", response.get());
        Assert.assertTrue(
                String.valueOf(failure.get()), failure.get() instanceof InterruptedIOException);
        Assert.assertTrue("The call took " + elapsedMillis + " ms", elapsedMillis < 10_000);
    }

    /**
     * More calls than the five pooled connections per host also end within a few Console timeouts:
     * the calls that wait for a pooled connection neither queue behind connection attempts that take
     * three minutes nor wait three minutes for their turn.
     */
    public void testCallsBeyondThePoolSizeFailWithinTheConsoleTimeout() throws Exception {
        this.fillAcceptQueue();
        int calls = 8;
        ApiClient client = new ApiClient();
        CountDownLatch done = new CountDownLatch(calls);
        List<Object> outcomes = new CopyOnWriteArrayList<>();
        long start = System.nanoTime();
        try {
            for (int i = 0; i < calls; i++) {
                client.getCatalogPlans(
                        ActionListener.wrap(
                                r -> {
                                    outcomes.add(r);
                                    done.countDown();
                                },
                                e -> {
                                    outcomes.add(e);
                                    done.countDown();
                                }));
            }

            Assert.assertTrue(
                    done.getCount() + " calls were still pending after " + CALL_WAIT_SECONDS + " s",
                    done.await(CALL_WAIT_SECONDS, TimeUnit.SECONDS));
        } finally {
            this.server.close();
            client.close();
        }
        long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);

        for (Object outcome : outcomes) {
            Assert.assertTrue(String.valueOf(outcome), outcome instanceof Exception);
        }
        Assert.assertTrue("The calls took " + elapsedMillis + " ms", elapsedMillis < 10_000);
    }

    /**
     * Fills the listener's accept queue, which it never drains. Linux then drops further connection
     * attempts instead of refusing them, as a firewall that drops the packets does. The test is
     * skipped where the kernel refuses them or accepts more instead.
     *
     * <p>The connections are opened on a thread of their own: the test framework's frames on the test
     * thread have no permission to connect.
     */
    private void fillAcceptQueue() throws Exception {
        InetSocketAddress address =
                new InetSocketAddress(this.server.getInetAddress(), this.server.getLocalPort());
        AtomicReference<Boolean> dropped = new AtomicReference<>(false);
        Thread filler =
                new Thread(
                        () -> {
                            for (int i = 0; i < 16; i++) {
                                Socket socket = new Socket();
                                try {
                                    ApiClientConnectTimeoutTests.connect(socket, address);
                                    this.queuedConnections.add(socket);
                                } catch (SocketTimeoutException e) {
                                    ApiClientConnectTimeoutTests.closeQuietly(socket);
                                    dropped.set(true);
                                    return;
                                } catch (IOException e) {
                                    ApiClientConnectTimeoutTests.closeQuietly(socket);
                                    return;
                                }
                            }
                        });
        filler.start();
        filler.join();
        OpenSearchTestCase.assumeTrue(
                "The kernel does not drop connection attempts to a full accept queue", dropped.get());
    }

    /** Opens a connection that waits at most half a second for the listener to take it. */
    @SuppressForbidden(reason = "Fills the accept queue of the test's own loopback listener")
    private static void connect(Socket socket, InetSocketAddress address) throws IOException {
        socket.connect(address, 500);
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException e) {
            // Nothing was sent on it.
        }
    }
}
