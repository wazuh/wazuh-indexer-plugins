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

import com.fasterxml.jackson.databind.JsonNode;

import org.apache.hc.client5.http.async.methods.SimpleHttpResponse;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.core.rest.RestStatus;

import java.io.IOException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;

import com.wazuh.contentmanager.cti.catalog.client.ApiClient;
import com.wazuh.contentmanager.cti.catalog.index.ConsumersIndex;
import com.wazuh.contentmanager.cti.catalog.model.LocalConsumer;
import com.wazuh.contentmanager.cti.catalog.model.RemoteConsumer;
import com.wazuh.contentmanager.cti.console.service.CtiConsoleUnavailableException;
import com.wazuh.contentmanager.utils.TransientFailures;

/**
 * Implementation of the ConsumerService. Manages the retrieval and persistence of Local and Remote
 * consumer states using internal indices and the CTI API client.
 */
public class ConsumerServiceImpl extends AbstractService implements ConsumerService {
    private static final Logger log = LogManager.getLogger(ConsumerServiceImpl.class);

    private final String context;
    private final String consumer;
    private final String consumerType;
    private final String resource;
    private final ConsumersIndex consumerIndex;

    /**
     * Constructs a ConsumerServiceImpl.
     *
     * @param context The context identifier.
     * @param consumer The consumer identifier.
     * @param consumerType The consumer type identifier used as local document id.
     * @param resource The full catalog consumer URL used for remote requests.
     * @param consumerIndex The index service for storing consumer metadata.
     * @param client The API client to use for remote requests.
     */
    public ConsumerServiceImpl(
            String context,
            String consumer,
            String consumerType,
            String resource,
            ConsumersIndex consumerIndex,
            ApiClient client) {
        super(client);
        this.context = context;
        this.consumer = consumer;
        this.consumerType = consumerType;
        this.resource = resource;
        this.consumerIndex = consumerIndex;
    }

    /**
     * Retrieves the local consumer state from the internal index. If the consumer does not exist
     * locally, it attempts to initialize it.
     *
     * <p>A null result makes the caller load the whole snapshot again, so a read that failed only
     * because a node or shard is away is thrown instead: the consumer is still there.
     *
     * @return The {@link LocalConsumer} object, or null if retrieval/parsing fails.
     * @throws LocalConsumerUnavailableException if the read failed for a reason that clears on its
     *     own.
     */
    @Override
    public LocalConsumer getLocalConsumer() {
        try {
            GetResponse response = this.consumerIndex.getConsumer(this.consumerType);

            return response.isExists()
                    ? this.mapper.readValue(response.getSourceAsString(), LocalConsumer.class)
                    : this.setConsumer();
        } catch (ExecutionException | InterruptedException | TimeoutException e) {
            if (TransientFailures.clearsOnItsOwn(e)) {
                throw new LocalConsumerUnavailableException(this.consumerType, e);
            }
            log.error("Couldn't obtain consumer from internal index: {}", e.getMessage());
        } catch (IOException e) {
            log.error("Failed to parse local consumer: {}", e.getMessage());
        }
        return null;
    }

    /**
     * Retrieves the remote consumer state from the CTI API.
     *
     * @return The {@link RemoteConsumer} object, or null if the API call fails.
     */
    @Override
    public RemoteConsumer getRemoteConsumer() {
        try {
            // Perform request
            SimpleHttpResponse response = this.client.getConsumer(this.resource);

            if (response.getCode() == 200) {
                // The API response wraps the consumer payload in a "data" object and does not
                // include the consumer type or its resource URL — those are caller-side identities.
                JsonNode root = this.mapper.readTree(response.getBodyText());
                return new RemoteConsumer(root.get("data"), this.consumerType, this.resource);
            }
            // Behind an HTTP proxy, the status can be the proxy's answer (403, 407, 502)
            log.error("Couldn't obtain consumer from CTI: HTTP {}", response.getCode());
        } catch (ExecutionException | InterruptedException | TimeoutException e) {
            log.error("Couldn't obtain consumer from CTI: {}", e.getMessage());
        } catch (CtiConsoleUnavailableException e) {
            // The signed URL could not be obtained; the token is kept and the feed reads as
            // unreachable, so the caller retries.
            log.error(
                    "Couldn't obtain a signed URL for consumer [{}]: {}", this.resource, e.getMessage());
        } catch (IOException e) {
            log.error("Failed to parse remote consumer: {}", e.getMessage());
        } catch (IllegalArgumentException e) {
            // Thrown by ApiClient.buildConsumerURI when the resource URL is malformed or its host
            // does not match the configured CTI base. Returning null lets the caller fall back to
            // the local snapshot.
            log.error("Invalid CTI consumer URI [{}]: {}", this.resource, e.getMessage());
        }
        return null;
    }

    /**
     * Creates or updates the default local consumer state in the internal index. The placeholder is
     * persisted as {@link LocalConsumer.Status#RUNNING}: it is created on the path that immediately
     * precedes a sync attempt, so it must never read as {@link LocalConsumer.Status#READY} — that
     * would falsely report unsynced content (offset 0, no resource) as up-to-date and safe to read.
     *
     * @return The initialized {@link LocalConsumer}, or null if persistence fails.
     */
    public LocalConsumer setConsumer() {
        LocalConsumer consumer =
                new LocalConsumer(
                        this.context,
                        this.consumer,
                        this.consumerType,
                        this.resource,
                        true,
                        LocalConsumer.Status.RUNNING,
                        0,
                        0);

        try {
            IndexResponse response = this.consumerIndex.setConsumer(consumer);

            if (response.status() == RestStatus.CREATED || response.status() == RestStatus.OK) {
                log.info("Local consumer with id [{}] created or updated", response.getId());
                return consumer;
            }
        } catch (ExecutionException | InterruptedException | TimeoutException e) {
            log.error("Couldn't save consumer to internal index: {}", e.getMessage());
        } catch (IOException e) {
            log.error("Attempt to save invalid local consumer: {}", e.getMessage());
        }
        return null;
    }
}
