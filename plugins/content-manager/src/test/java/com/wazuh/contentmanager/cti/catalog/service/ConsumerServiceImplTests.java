/*
 * Copyright (C) 2024-2026, Wazuh Inc.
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

import org.apache.hc.client5.http.async.methods.SimpleHttpResponse;
import org.apache.logging.log4j.Level;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.node.NodeClosedException;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.NodeDisconnectedException;

import java.util.List;
import java.util.concurrent.ExecutionException;

import com.wazuh.contentmanager.cti.catalog.client.ApiClient;
import com.wazuh.contentmanager.cti.catalog.index.ConsumersIndex;
import com.wazuh.contentmanager.cti.catalog.model.LocalConsumer;
import com.wazuh.contentmanager.utils.CapturingAppender;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Tests the remote consumer lookup of {@link ConsumerServiceImpl}. */
public class ConsumerServiceImplTests extends OpenSearchTestCase {

    private static final String RESOURCE =
            "https://cti.example.invalid/api/v1/catalog/contexts/c/consumers/k";

    /**
     * A status other than 200 is logged with its code. Behind a proxy it can be the proxy's own
     * answer, such as a 407 for missing credentials, which otherwise reads as an unreachable feed.
     */
    public void testNon200ConsumerResponseIsLogged() throws Exception {
        ApiClient client = mock(ApiClient.class);
        when(client.getConsumer(RESOURCE)).thenReturn(SimpleHttpResponse.create(407));
        ConsumerServiceImpl service =
                new ConsumerServiceImpl(
                        "c", "k", "cti:catalog:consumer:ruleset", RESOURCE, mock(ConsumersIndex.class), client);

        try (CapturingAppender appender = CapturingAppender.attach(ConsumerServiceImpl.class)) {
            assertNull(service.getRemoteConsumer());
            assertEquals(
                    List.of("Couldn't obtain consumer from CTI: HTTP 407"), appender.messages(Level.ERROR));
        }
    }

    /** Asks for the local consumer when the read of its document fails with {@code failure}. */
    private static LocalConsumer localConsumerAfter(Exception failure) throws Exception {
        ConsumersIndex index = mock(ConsumersIndex.class);
        when(index.getConsumer("cti:catalog:consumer:iocs")).thenThrow(failure);
        return new ConsumerServiceImpl(
                        "c", "k", "cti:catalog:consumer:iocs", RESOURCE, index, mock(ApiClient.class))
                .getLocalConsumer();
    }

    /**
     * A read cut by a peer leaving, or by this node stopping, is not answered as "no consumer", which
     * would make the caller load the whole snapshot again. Nor is it an error.
     */
    public void testUnavailableLocalConsumerIsNotAnsweredAsAbsent() {
        try (CapturingAppender appender = CapturingAppender.attach(ConsumerServiceImpl.class)) {
            for (Exception cause :
                    List.of(
                            new NodeDisconnectedException(null, "indices:data/read/get[s]"),
                            new NodeClosedException((DiscoveryNode) null))) {
                LocalConsumerUnavailableException e =
                        expectThrows(
                                LocalConsumerUnavailableException.class,
                                () -> localConsumerAfter(new ExecutionException(cause)));
                assertSame(cause, e.getCause().getCause());
            }
            assertEquals(0, appender.count(Level.ERROR));
        }
    }

    /** Any other read failure is still an error answered as null. */
    public void testFailedLocalConsumerReadIsStillAnError() throws Exception {
        try (CapturingAppender appender = CapturingAppender.attach(ConsumerServiceImpl.class)) {
            assertNull(localConsumerAfter(new ExecutionException(new IllegalStateException("boom"))));
            assertEquals(1, appender.count(Level.ERROR));
        }
    }
}
