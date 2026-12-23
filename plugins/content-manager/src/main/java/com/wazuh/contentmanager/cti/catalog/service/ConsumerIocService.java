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
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.search.CreatePitAction;
import org.opensearch.action.search.CreatePitRequest;
import org.opensearch.action.search.CreatePitResponse;
import org.opensearch.action.search.DeletePitAction;
import org.opensearch.action.search.DeletePitRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.env.Environment;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.PointInTimeBuilder;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.sort.SortBuilders;
import org.opensearch.search.sort.SortOrder;
import org.opensearch.secure_sm.AccessController;
import org.opensearch.transport.client.Client;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.wazuh.contentmanager.cti.catalog.index.ConsumersIndex;
import com.wazuh.contentmanager.cti.catalog.model.Resource;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.NodeShutdown;
import com.wazuh.contentmanager.utils.TransientFailures;

/**
 * Handles synchronization logic for the IOC consumer. Processes IOCs and handles post-sync
 * operations including per-type SHA-256 hash computation.
 */
public class ConsumerIocService extends AbstractConsumerService {
    private static final Logger log = LogManager.getLogger(ConsumerIocService.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** Post-sync phase that stores the IOC type hashes and loads the IOCs into the Engine. */
    static final String PHASE_IOC_LOAD = "ioc_load";

    /** The engine service for notifying the Engine about IOC updates. */
    private final EngineService engineService;

    /**
     * Constructs a new ConsumerIocService.
     *
     * @param client The OpenSearch client.
     * @param consumersIndex The consumers index wrapper.
     * @param environment The OpenSearch environment settings.
     * @param engineService The engine service for IOC load notifications.
     */
    public ConsumerIocService(
            Client client,
            ConsumersIndex consumersIndex,
            Environment environment,
            EngineService engineService) {
        super(client, consumersIndex, environment);
        this.engineService = engineService;
    }

    @Override
    protected String getConsumerType() {
        return Constants.CONSUMER_TYPE_IOCS;
    }

    @Override
    protected String getCustomCatalogUri() {
        return PluginSettings.getInstance().getCatalogIocs();
    }

    @Override
    protected String getSnapshotFilename() {
        return Constants.IOC_SNAPSHOT_FILENAME;
    }

    @Override
    protected Map<String, String> getMappings() {
        Map<String, String> mappings = new HashMap<>();
        mappings.put(Constants.KEY_IOCS, "/mappings/cti-ioc-mappings.json");
        return mappings;
    }

    @Override
    protected List<String> phasesOwedByContentChange() {
        return List.of(PHASE_IOC_LOAD);
    }

    /**
     * Stores the IOC type hashes and loads the IOCs into the Engine when the content changed, or when
     * a previous pass changed it but was cut before finishing this. The content change recorded
     * {@link #PHASE_IOC_LOAD} as pending, so a failure leaves it there for the next pass, and only a
     * completed load clears it.
     *
     * <p>A failure that clears on its own, such as a peer node restarting, is logged at debug and
     * retried after a delay: an immediate retry would meet the same peer still away.
     *
     * @param isUpdated True if the content changed in this pass.
     */
    @Override
    public void onSyncComplete(boolean isUpdated) {
        List<String> pendingPhases = this.readPendingSyncPhases();
        if (!isUpdated && !pendingPhases.contains(PHASE_IOC_LOAD)) {
            return;
        }
        try {
            this.loadIocs();
        } catch (Exception e) {
            log.log(
                    TransientFailures.levelFor(e, Level.ERROR),
                    Constants.E_LOG_IOC_LOAD_FAILED,
                    e.getMessage(),
                    e);
            if (TransientFailures.clearsOnItsOwn(e)) {
                this.requestDeferredRetry(e.toString());
            } else {
                this.requestImmediateRetry();
            }
            return;
        }
        if (pendingPhases.contains(PHASE_IOC_LOAD)) {
            this.setPendingSyncPhases(
                    pendingPhases.stream().filter(phase -> !PHASE_IOC_LOAD.equals(phase)).toList());
        }
    }

    /**
     * Stores the IOC type hashes, exports the IOCs to NDJSON and asks the Engine to load them. The
     * Engine's answer is logged, not thrown: the node running the sync may have no Engine, and the
     * load would otherwise stay pending forever.
     *
     * @throws Exception if the hashes cannot be stored or the IOCs cannot be exported.
     */
    private void loadIocs() throws Exception {
        this.refreshIndices(Constants.INDEX_IOCS);
        Map<String, String> typeHashes = this.computeAndStoreTypeHashes();
        String combinedHash = Resource.computeSha256(String.join("", typeHashes.values()));

        if ("true".equals(System.getProperty("INDEXER_TEST_ENV"))) {
            log.debug(Constants.D_LOG_IOC_EXPORT_SKIPPED_TEST_ENV);
            return;
        }
        Path exportPath = this.export();
        this.notifyEngine(exportPath.toString(), combinedHash);
    }

    /**
     * Computes per-type SHA-256 checksums for all IOC documents and stores them as a summary
     * document. Uses PIT (Point-in-Time) with search_after for deterministic, paginated iteration
     * over potentially millions of documents. Types are discovered dynamically by scanning all
     * documents sorted by {@code document.type}.
     *
     * @return A map of IOC type names to their computed SHA-256 hashes.
     */
    private Map<String, String> computeAndStoreTypeHashes() {
        long keepaliveSeconds = PluginSettings.getInstance().getPitKeepalive();
        TimeValue keepalive = TimeValue.timeValueSeconds(keepaliveSeconds);

        CreatePitRequest createPitRequest =
                new CreatePitRequest(keepalive, false, Constants.INDEX_IOCS);
        CreatePitResponse pitResponse =
                this.client.execute(CreatePitAction.INSTANCE, createPitRequest).actionGet();
        String pitId = pitResponse.getId();

        try {
            Map<String, String> typeHashes = this.computeAllTypeHashes(pitId, keepalive);

            ObjectNode typeHashesNode = MAPPER.createObjectNode();
            for (Map.Entry<String, String> entry : typeHashes.entrySet()) {
                ObjectNode typeNode = MAPPER.createObjectNode();
                ObjectNode typeHashNode = MAPPER.createObjectNode();
                typeHashNode.put(Constants.KEY_SHA256, entry.getValue());
                typeNode.set(Constants.KEY_HASH, typeHashNode);
                typeHashesNode.set(entry.getKey(), typeNode);
            }

            ObjectNode hashDocument = MAPPER.createObjectNode();
            hashDocument.set(Constants.KEY_TYPE_HASHES, typeHashesNode);

            IndexRequest indexRequest =
                    new IndexRequest(Constants.INDEX_IOCS)
                            .id(Constants.IOC_TYPE_HASHES_ID)
                            .source(hashDocument.toString(), XContentType.JSON);
            this.client.index(indexRequest).actionGet();

            log.debug(Constants.D_LOG_IOC_TYPE_HASHES_STORED);
            return typeHashes;
        } finally {
            this.releasePit(pitId);
        }
    }

    /**
     * Releases a point-in-time context on a best-effort basis.
     *
     * <p>Both PIT users call this from a {@code finally} block, so it must never throw: a failure to
     * release is not a failure of the work the PIT was opened for. Letting it propagate would either
     * mask the exception that is already unwinding or turn a completed load into a failed one, which
     * would skip the Engine IOC update and keep the load pending.
     *
     * <p>Nothing is leaked by giving up: the context expires on its own after {@code
     * plugins.content_manager.pit_keepalive}, and contexts held by a node that has left the cluster
     * died with it. The most likely cause is exactly that — a node stopping or restarting while the
     * IOC sync runs — so this is logged at debug.
     *
     * <p>While the local node is stopping the release is skipped: its contexts close with it, and the
     * request could only fail, with core logging {@code PitService} "Delete PITs failed" at error.
     *
     * @param pitId The identifier of the PIT to release.
     */
    private void releasePit(String pitId) {
        if (NodeShutdown.isStopping()) {
            return;
        }
        try {
            DeletePitRequest deletePitRequest = new DeletePitRequest(pitId);
            this.client.execute(DeletePitAction.INSTANCE, deletePitRequest).actionGet();
        } catch (Exception e) {
            log.debug(Constants.D_LOG_IOC_PIT_RELEASE_FAILED, pitId, e.getMessage());
        }
    }

    /**
     * Computes SHA-256 hashes for all IOC types in a single paginated pass. Iterates over all
     * documents (excluding the hash summary document) sorted by {@code document.type} and {@code
     * document.id}, concatenating per-document SHA-256 values grouped by type. Each group's
     * concatenation is then hashed to produce the final per-type SHA-256.
     *
     * <p>{@code document.id} is the document's {@code _id}, so the order, and the hashes, are the
     * same as sorting on {@code _id}. Sorting on {@code _id} has no doc values to read from and costs
     * hundreds of megabytes per page, enough for search backpressure to cancel the page on a busy
     * node (wazuh-indexer#2007). The {@code _shard_doc} tiebreaker keeps {@code search_after}
     * unambiguous within the PIT.
     *
     * @param pitId The PIT identifier for consistent reads.
     * @param keepalive The PIT keepalive duration.
     * @return A map of IOC type names to their computed SHA-256 hashes.
     */
    private Map<String, String> computeAllTypeHashes(String pitId, TimeValue keepalive) {
        Map<String, MessageDigest> digestsByType = new LinkedHashMap<>();
        Object[] searchAfter = null;

        while (true) {
            SearchSourceBuilder source =
                    new SearchSourceBuilder()
                            .query(
                                    QueryBuilders.boolQuery()
                                            .mustNot(QueryBuilders.idsQuery().addIds(Constants.IOC_TYPE_HASHES_ID)))
                            .sort(Constants.Q_DOCUMENT_TYPE, SortOrder.ASC)
                            .sort(Constants.Q_DOCUMENT_ID, SortOrder.ASC)
                            .sort(SortBuilders.shardDocSort())
                            .size(PluginSettings.getInstance().getSearchPageSize())
                            .fetchSource(new String[] {Constants.Q_DOCUMENT_TYPE, Constants.Q_HASH}, null)
                            .pointInTimeBuilder(new PointInTimeBuilder(pitId).setKeepAlive(keepalive));
            if (searchAfter != null) {
                source.searchAfter(searchAfter);
            }

            SearchRequest searchRequest = new SearchRequest();
            searchRequest.source(source);
            SearchResponse response = this.client.search(searchRequest).actionGet();
            SearchHit[] hits = response.getHits().getHits();
            if (hits.length == 0) {
                break;
            }

            for (SearchHit hit : hits) {
                Map<String, Object> sourceMap = hit.getSourceAsMap();
                @SuppressWarnings("unchecked")
                Map<String, Object> docMap = (Map<String, Object>) sourceMap.get(Constants.KEY_DOCUMENT);
                if (docMap == null) {
                    continue;
                }
                String type = (String) docMap.get(Constants.KEY_TYPE);

                @SuppressWarnings("unchecked")
                Map<String, Object> hashMap = (Map<String, Object>) sourceMap.get(Constants.KEY_HASH);
                if (hashMap != null) {
                    Object sha256 = hashMap.get(Constants.KEY_SHA256);
                    if (sha256 != null) {
                        digestsByType
                                .computeIfAbsent(type, k -> newSha256Digest())
                                .update(sha256.toString().getBytes(StandardCharsets.UTF_8));
                    }
                }
            }
            searchAfter = hits[hits.length - 1].getSortValues();
        }

        Map<String, String> result = new LinkedHashMap<>();
        for (Map.Entry<String, MessageDigest> entry : digestsByType.entrySet()) {
            result.put(entry.getKey(), hexEncode(entry.getValue().digest()));
        }
        return result;
    }

    private static MessageDigest newSha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError("SHA-256 must be available in every JVM", e);
        }
    }

    private static String hexEncode(byte[] hash) {
        StringBuilder hex = new StringBuilder(2 * hash.length);
        for (byte b : hash) {
            String h = Integer.toHexString(0xff & b);
            if (h.length() == 1) {
                hex.append('0');
            }
            hex.append(h);
        }
        return hex.toString();
    }

    /**
     * Exports all IOC documents (excluding the type-hashes summary document) to an NDJSON file. Uses
     * PIT with search_after pagination to iterate over all documents. Each line contains the JSON
     * serialization of the {@code document} field only.
     *
     * @return The path to the written NDJSON file.
     * @throws IOException If an I/O error occurs while writing the file.
     */
    private Path export() throws IOException {
        String pathHome = this.environment.settings().get("path.home");
        Path outputPath =
                Path.of(pathHome, "engine", "data", Constants.IOC_EXPORT_FILENAME)
                        .toAbsolutePath()
                        .normalize();

        long keepaliveSeconds = PluginSettings.getInstance().getPitKeepalive();
        TimeValue keepalive = TimeValue.timeValueSeconds(keepaliveSeconds);

        CreatePitRequest createPitRequest =
                new CreatePitRequest(keepalive, false, Constants.INDEX_IOCS);
        CreatePitResponse pitResponse =
                this.client.execute(CreatePitAction.INSTANCE, createPitRequest).actionGet();
        String pitId = pitResponse.getId();

        try {
            AccessController.doPrivilegedChecked(
                    () -> {
                        try (BufferedWriter writer =
                                Files.newBufferedWriter(outputPath, StandardCharsets.UTF_8)) {
                            Object[] searchAfter = null;

                            while (true) {
                                SearchSourceBuilder source =
                                        new SearchSourceBuilder()
                                                .query(
                                                        QueryBuilders.boolQuery()
                                                                .mustNot(
                                                                        QueryBuilders.idsQuery().addIds(Constants.IOC_TYPE_HASHES_ID)))
                                                .sort(Constants.Q_DOCUMENT_ID, SortOrder.ASC)
                                                .sort(SortBuilders.shardDocSort())
                                                .size(PluginSettings.getInstance().getSearchPageSize())
                                                .fetchSource(new String[] {Constants.KEY_DOCUMENT}, null)
                                                .pointInTimeBuilder(new PointInTimeBuilder(pitId).setKeepAlive(keepalive));
                                if (searchAfter != null) {
                                    source.searchAfter(searchAfter);
                                }

                                SearchRequest searchRequest = new SearchRequest();
                                searchRequest.source(source);
                                SearchResponse response = this.client.search(searchRequest).actionGet();
                                SearchHit[] hits = response.getHits().getHits();
                                if (hits.length == 0) {
                                    break;
                                }

                                for (SearchHit hit : hits) {
                                    Map<String, Object> sourceMap = hit.getSourceAsMap();
                                    Object document = sourceMap.get(Constants.KEY_DOCUMENT);
                                    if (document != null) {
                                        writer.write(MAPPER.writeValueAsString(document));
                                        writer.newLine();
                                    }
                                }
                                searchAfter = hits[hits.length - 1].getSortValues();
                            }
                        }
                    });
        } finally {
            this.releasePit(pitId);
        }

        log.debug(Constants.D_LOG_IOC_EXPORT_COMPLETE, outputPath);
        return outputPath;
    }

    /**
     * Notifies the Engine to load IOC data from the given file path. Before sending the update, it
     * checks the Engine's IOC state. If the Engine is already processing a previous update or the
     * state check fails, the notification is skipped (fail-closed).
     *
     * @param filePath The absolute path to the NDJSON file.
     * @param hash The combined SHA-256 hash of all IOC type hashes.
     */
    private void notifyEngine(String filePath, String hash) {
        if (this.isEngineUpdating()) {
            return;
        }

        RestResponse response = this.engineService.updateIoc(filePath, hash);
        if (response.getStatus() >= 200 && response.getStatus() < 300) {
            log.info(Constants.I_LOG_IOC_ENGINE_NOTIFIED);
            log.debug(Constants.D_LOG_IOC_ENGINE_REPLY, response.getMessage());
        } else {
            log.error(Constants.E_LOG_IOC_ENGINE_NOTIFY_FAILED, response.getMessage());
        }
    }

    /**
     * Checks whether the Engine is currently processing an IOC update. Returns {@code true} if the
     * Engine is busy or if the state check fails (fail-closed).
     *
     * @return {@code true} if the Engine is updating or the state could not be determined.
     */
    private boolean isEngineUpdating() {
        try {
            RestResponse stateResponse = this.engineService.getIocState();
            if (stateResponse.getStatus() < 200 || stateResponse.getStatus() >= 300) {
                log.warn(Constants.W_LOG_IOC_STATE_CHECK_FAILED, stateResponse.getMessage());
                return true;
            }

            JsonNode stateNode = MAPPER.readTree(stateResponse.getMessage());
            if (stateNode.path(Constants.KEY_UPDATING).asBoolean(false)) {
                log.warn(Constants.W_LOG_IOC_ENGINE_BUSY);
                return true;
            }
            return false;
        } catch (Exception e) {
            log.warn(Constants.W_LOG_IOC_STATE_CHECK_FAILED, e.getMessage(), e);
            return true;
        }
    }
}
