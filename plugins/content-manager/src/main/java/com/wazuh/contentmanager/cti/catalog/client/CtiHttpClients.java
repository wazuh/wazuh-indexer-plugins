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
package com.wazuh.contentmanager.cti.catalog.client;

import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.async.HttpAsyncClientBuilder;
import org.apache.hc.client5.http.impl.async.HttpAsyncClients;
import org.apache.hc.client5.http.impl.classic.HttpClientBuilder;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.impl.nio.PoolingAsyncClientConnectionManagerBuilder;
import org.apache.hc.client5.http.ssl.ClientTlsStrategyBuilder;
import org.apache.hc.client5.http.ssl.HttpsSupport;
import org.apache.hc.core5.http.ssl.TLS;
import org.apache.hc.core5.reactor.IOReactorConfig;
import org.apache.hc.core5.ssl.SSLContexts;
import org.apache.hc.core5.util.Timeout;

import javax.net.ssl.SSLContext;

import com.wazuh.contentmanager.settings.PluginSettings;

/**
 * Builds the HTTP clients that connect to Wazuh CTI, so that all of them handle the proxy, TLS and
 * User-Agent the same way.
 *
 * <p>The clients honour the JVM networking properties, set in {@code jvm.options.d/} or {@code
 * OPENSEARCH_JAVA_OPTS}: {@code https.proxyHost}, {@code https.proxyPort}, {@code
 * http.nonProxyHosts}, and {@code https.proxyUser} / {@code https.proxyPassword} for a proxy that
 * asks for credentials.
 */
public final class CtiHttpClients {

    private CtiHttpClients() {}

    /**
     * Returns a builder for an asynchronous CTI client.
     *
     * <p>Opening a connection keeps HttpClient's limits, three minutes for the TCP connect and the
     * TLS handshake, and three minutes for the wait for a pooled connection. Use it for a caller that
     * waits on every exchange with a deadline of its own and cancels the exchange when the deadline
     * passes.
     *
     * @param socketTimeout socket timeout of the client's I/O reactor.
     * @return the builder, to which the caller may add its own strategies before building it.
     */
    public static HttpAsyncClientBuilder asyncBuilder(Timeout socketTimeout) {
        return CtiHttpClients.asyncBuilder(socketTimeout, null);
    }

    /**
     * Returns a builder for an asynchronous CTI client that also limits how long opening a connection
     * takes.
     *
     * <p>{@code connectTimeout} applies to the TCP connect, to each address the host resolves to in
     * turn, to the TLS handshake, and to the wait for a pooled connection. A caller that does not
     * wait on its exchanges with a deadline of its own needs it. When the network drops the packets
     * instead of refusing the connection, as an installation without Internet access may do,
     * HttpClient would otherwise wait three minutes for each address, and the exchange would hold its
     * pooled connection all that time.
     *
     * @param socketTimeout socket timeout of the client's I/O reactor.
     * @param connectTimeout limit for opening a connection, or {@code null} to keep HttpClient's.
     * @return the builder, to which the caller may add its own strategies before building it.
     */
    public static HttpAsyncClientBuilder asyncBuilder(Timeout socketTimeout, Timeout connectTimeout) {
        PoolingAsyncClientConnectionManagerBuilder connectionManager =
                PoolingAsyncClientConnectionManagerBuilder.create()
                        .setTlsStrategy(CtiHttpClients.tlsStrategy().buildAsync());
        HttpAsyncClientBuilder builder =
                HttpAsyncClients.custom()
                        .useSystemProperties()
                        .setUserAgent(PluginSettings.getInstance().getUserAgent())
                        .setIOReactorConfig(IOReactorConfig.custom().setSoTimeout(socketTimeout).build());
        if (connectTimeout != null) {
            connectionManager.setDefaultConnectionConfig(
                    ConnectionConfig.custom().setConnectTimeout(connectTimeout).build());
            builder.setDefaultRequestConfig(
                    RequestConfig.custom().setConnectionRequestTimeout(connectTimeout).build());
        }
        return builder.setConnectionManager(connectionManager.build());
    }

    /**
     * Returns a builder for a blocking CTI client.
     *
     * @return the builder.
     */
    public static HttpClientBuilder classicBuilder() {
        return HttpClients.custom()
                .useSystemProperties()
                .setUserAgent(PluginSettings.getInstance().getUserAgent())
                .setConnectionManager(
                        PoolingHttpClientConnectionManagerBuilder.create()
                                .setTlsSocketStrategy(tlsStrategy().buildClassic())
                                .build());
    }

    /**
     * JDK truststore and hostname verification. Honours {@code javax.net.ssl.trustStore*}, so an
     * operator behind a TLS-intercepting proxy adds its CA instead of disabling checks.
     */
    private static ClientTlsStrategyBuilder tlsStrategy() {
        return tlsStrategy(SSLContexts.createSystemDefault());
    }

    /**
     * The TLS strategy of every CTI client, on the given {@link SSLContext}. Package-private so the
     * tests can trust a certificate of their own.
     *
     * <p>The hostname verifier is set explicitly, which makes HttpClient check the hostname itself on
     * top of the JDK's own check. Without it, HttpClient leaves the check to the JDK, and versions
     * 5.4 to 5.6.3 never enable it on the asynchronous client (CVE-2026-71290): the catalog and
     * Console clients would accept a trusted certificate issued for another host.
     *
     * @param sslContext trust material and TLS settings of the clients.
     * @return the builder, for {@code buildAsync()} or {@code buildClassic()}.
     */
    static ClientTlsStrategyBuilder tlsStrategy(SSLContext sslContext) {
        return ClientTlsStrategyBuilder.create()
                .setSslContext(sslContext)
                .setTlsVersions(TLS.V_1_2, TLS.V_1_3)
                .setHostnameVerifier(HttpsSupport.getDefaultHostnameVerifier());
    }
}
