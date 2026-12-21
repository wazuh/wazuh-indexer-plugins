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
package com.wazuh.contentmanager.cti.catalog.index;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.NoShardAvailableActionException;
import org.opensearch.action.UnavailableShardsException;
import org.opensearch.action.admin.indices.alias.IndicesAliasesRequest;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.admin.indices.create.CreateIndexResponse;
import org.opensearch.action.bulk.BulkItemResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.delete.DeleteRequest;
import org.opensearch.action.delete.DeleteResponse;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.get.MultiGetItemResponse;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.get.MultiGetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.common.action.ActionFuture;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.breaker.CircuitBreakingException;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.node.NodeClosedException;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.fetch.subphase.FetchSourceContext;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.NodeDisconnectedException;
import org.opensearch.transport.NodeNotConnectedException;
import org.opensearch.transport.client.Client;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;

import com.wazuh.contentmanager.cti.catalog.model.*;
import com.wazuh.contentmanager.cti.catalog.utils.JsonPatch;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.NodeShutdown;
import com.wazuh.contentmanager.utils.PluginContext;
import com.wazuh.contentmanager.utils.YamlUtils;

/**
 * Manages the index for CTI content, providing methods for index creation, document indexing,
 * updating, deletion, and bulk operations.
 */
public class ContentIndex {
    private static final Logger log = LogManager.getLogger(ContentIndex.class);

    /** The first physical suffix used when creating alias-backed indices. */
    public static final String SUFFIX_A = "-a";

    /** The second physical suffix, used as the shadow slot during blue/green swaps. */
    public static final String SUFFIX_B = "-b";

    /** How persistently a failed operation is worth re-submitting, and on what schedule */
    private enum RetryPolicy {
        /**
         * The cluster shed the operation under load: a circuit breaker trip, an indexing-pressure
         * rejection, or a 429/503. Pressure clears in seconds, so a short budget is enough.
         */
        SHED("shed", "the cluster was still shedding"),

        /**
         * A transient cluster-topology change: an index recreated mid-load, a shard left unavailable,
         * or the node holding it leaving. A rolling restart takes tens of seconds per node, so this
         * budget has to outlast one full cluster restart.
         */
        TOPOLOGY("deferred", "the cluster had not settled");

        private final String verb;
        private final String unsettledPhrase;

        RetryPolicy(String verb, String unsettledPhrase) {
            this.verb = verb;
            this.unsettledPhrase = unsettledPhrase;
        }

        /**
         * The retry budget for this policy. Read per decision rather than captured once, so that
         * widening the budget on a cluster whose restarts outlast the default takes effect on the sync
         * already in progress.
         *
         * @param settings The plugin settings to read the budget from.
         * @return The maximum number of re-submissions.
         */
        int maxRetries(PluginSettings settings) {
            return this == SHED ? settings.getBulkShedMaxRetries() : settings.getBulkTopologyMaxRetries();
        }

        /**
         * The delay before the retry that follows the given zero-based attempt.
         *
         * @param attempt The zero-based attempt that just failed.
         * @param settings The plugin settings to read the backoff schedule from.
         * @return The delay, in milliseconds.
         */
        long backoffMs(int attempt, PluginSettings settings) {
            long backoff =
                    this == SHED
                            ? settings.getBulkShedInitialBackoffMillis()
                            : settings.getBulkTopologyInitialBackoffMillis();
            long ceiling =
                    this == SHED
                            ? settings.getBulkShedMaxBackoffMillis()
                            : settings.getBulkTopologyMaxBackoffMillis();
            // A ceiling configured below the initial delay clamps it, rather than letting the first
            // retry ignore the ceiling that every later one honors.
            backoff = Math.min(backoff, ceiling);
            for (int i = 0; i < attempt; i++) {
                backoff = Math.min(backoff * 2, ceiling);
            }
            return backoff;
        }

        /**
         * The more persistent of two policies. A batch holding both kinds of failure is retried on the
         * schedule that outlasts both.
         */
        static RetryPolicy mostPersistent(RetryPolicy a, RetryPolicy b) {
            if (a == null) {
                return b;
            }
            if (b == null) {
                return a;
            }
            return a == TOPOLOGY || b == TOPOLOGY ? TOPOLOGY : SHED;
        }
    }

    /** Describes a single document update: the document ID, patch operations, and CTI offset. */
    public record UpdateTask(String id, List<Operation> operations, long offset) {}

    /**
     * Thrown when a CTI change cannot be applied to the stored content: its operations do not fit the
     * stored document, typically because the document does not match the version the change was
     * computed against, or the document does not exist. Carries the change that failed, so callers
     * can report it rather than the change that was being processed when a batch was flushed, and can
     * tell it from a transient failure: retrying the change fails the same way.
     */
    public static class PatchException extends Exception {
        private final String id;
        private final Long offset;

        /**
         * Constructs a new PatchException.
         *
         * @param id The ID of the document the change targets.
         * @param offset The CTI offset of the change, or null if unknown.
         * @param message Why the change could not be applied.
         * @param cause The underlying failure, or null.
         */
        public PatchException(String id, Long offset, String message, Throwable cause) {
            super(message, cause);
            this.id = id;
            this.offset = offset;
        }

        /**
         * Gets the ID of the document the change targets.
         *
         * @return The document ID.
         */
        public String getId() {
            return this.id;
        }

        /**
         * Gets the CTI offset of the change.
         *
         * @return The offset, or null if unknown.
         */
        public Long getOffset() {
            return this.offset;
        }
    }

    /** A synchronous call to the cluster that may fail with a checked exception. */
    @FunctionalInterface
    private interface ClusterCall<T> {
        /**
         * Runs the call.
         *
         * @return The call's result.
         * @throws Exception If the call fails.
         */
        T run() throws Exception;
    }

    private final Client client;
    private final PluginSettings pluginSettings;
    private final Semaphore semaphore;

    /**
     * Documents this instance failed to index and gave up on, either because the failure was not
     * retryable or because the retry budget was exhausted. Callers loading a full snapshot must check
     * this before advancing the consumer offset, otherwise the dropped documents are never
     * backfilled.
     */
    private final AtomicLong droppedDocuments = new AtomicLong();

    /**
     * The public alias name (e.g., {@code "wazuh-threatintel-rules"}). All read operations use this
     * name so they transparently resolve through the alias.
     */
    private final String indexName;

    /**
     * The physical index name targeted by write operations (e.g., {@code
     * "wazuh-threatintel-rules-a"}). For normal (non-shadow) instances this is {@code indexName +
     * SUFFIX_A}; for shadow instances it is the alternate suffix.
     */
    private final String physicalName;

    private final String mappingsPath;
    private static final ObjectMapper MAPPER =
            new ObjectMapper().enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS);

    /**
     * Whether this instance targets a shadow physical index during a blue/green swap. Normal
     * instances write through the alias; shadow instances write directly to the physical name because
     * the alias still points at the old live index until the atomic swap completes.
     */
    private final boolean isShadow;

    /**
     * Constructor for existing indices where mapping path isn't immediately required. Reads and
     * writes go through the alias name.
     *
     * @param client The OpenSearch client.
     * @param indexName The public alias name of the index.
     */
    public ContentIndex(Client client, String indexName) {
        this(client, indexName, indexName + SUFFIX_A, null, false);
    }

    /**
     * Constructs a new ContentIndex manager. The physical index defaults to {@code indexName +
     * SUFFIX_A}.
     *
     * @param client The OpenSearch client used to communicate with the cluster.
     * @param indexName The public alias name of the index.
     * @param mappingsPath The classpath resource path to the JSON mapping file.
     */
    public ContentIndex(Client client, String indexName, String mappingsPath) {
        this(client, indexName, indexName + SUFFIX_A, mappingsPath, false);
    }

    /**
     * Constructs a ContentIndex targeting a specific physical index name. Used during blue/green
     * swaps to write into shadow indices.
     *
     * @param client The OpenSearch client.
     * @param indexName The public alias name (used for reads and payload processing).
     * @param physicalName The concrete physical index name (used for writes and index creation).
     * @param mappingsPath The classpath resource path to the JSON mapping file.
     */
    public ContentIndex(Client client, String indexName, String physicalName, String mappingsPath) {
        this(client, indexName, physicalName, mappingsPath, true);
    }

    private ContentIndex(
            Client client, String indexName, String physicalName, String mappingsPath, boolean isShadow) {
        this.pluginSettings = PluginSettings.getInstance();
        this.semaphore = new Semaphore(this.pluginSettings.getMaximumConcurrentBulks());
        this.client = client;
        this.indexName = indexName;
        this.physicalName = physicalName;
        this.mappingsPath = mappingsPath;
        this.isShadow = isShadow;
    }

    /**
     * Returns the public alias name of the index managed by this instance.
     *
     * @return The alias name.
     */
    public String getIndexName() {
        return this.indexName;
    }

    /**
     * Returns the physical index name targeted by write operations.
     *
     * @return The physical index name (e.g., {@code "wazuh-threatintel-rules-a"}).
     */
    public String getPhysicalName() {
        return this.physicalName;
    }

    /**
     * Returns the index name to use for write operations (create, update, delete, bulk). For normal
     * instances this is the alias name (writes through the alias resolve to the live physical index).
     * For shadow instances (where the alias still points at the old live index) this is the physical
     * name, so writes go directly to the shadow index.
     *
     * @return The index name to target for writes.
     */
    public String getWriteIndex() {
        return this.isShadow ? this.physicalName : this.indexName;
    }

    /**
     * Creates the index in OpenSearch using the configured mappings and settings.
     *
     * <p>Applies specific settings (replicas=0) and registers an alias if one is defined.
     *
     * @return The response from the create index operation, or null if mappings could not be read.
     * @throws ExecutionException If the client execution fails.
     * @throws InterruptedException If the thread is interrupted while waiting.
     * @throws TimeoutException If the operation exceeds the client timeout setting.
     */
    /**
     * Creates the physical index in OpenSearch with the configured mappings and settings, and assigns
     * the public alias to it.
     *
     * <p>The physical index is created using {@link #physicalName} (e.g., {@code
     * "wazuh-threatintel-rules-a"}) and the alias {@link #indexName} (e.g., {@code
     * "wazuh-threatintel-rules"}) is pointed at it with {@code is_write_index: true}.
     *
     * @return The response from the create index operation, or null if mappings could not be read.
     * @throws ExecutionException If the client execution fails.
     * @throws InterruptedException If the thread is interrupted while waiting.
     * @throws TimeoutException If the operation exceeds the client timeout setting.
     */
    public CreateIndexResponse createIndex()
            throws ExecutionException, InterruptedException, TimeoutException {
        return this.createIndex(this.physicalName);
    }

    /**
     * Creates the given physical index with the configured mappings and settings, and assigns the
     * public alias to it.
     *
     * @param physicalName The physical index to create.
     * @return The response from the create index operation, or null if mappings could not be read.
     * @throws ExecutionException If the client execution fails.
     * @throws InterruptedException If the thread is interrupted while waiting.
     * @throws TimeoutException If the operation exceeds the client timeout setting.
     */
    private CreateIndexResponse createIndex(String physicalName)
            throws ExecutionException, InterruptedException, TimeoutException {
        if (this.mappingsPath == null) {
            log.error(Constants.E_LOG_CREATE_INDEX_NO_MAPPINGS, this.indexName);
            return null;
        }

        Settings.Builder settingsBuilder =
                Settings.builder()
                        .put("index.number_of_replicas", 0)
                        .put("index.auto_expand_replicas", "0-1")
                        .put(Constants.KEY_INDEX_CODEC, this.codec());
        if (Constants.INDEX_CVES.equals(this.indexName)) {
            settingsBuilder.put("index.hidden", true);
        }
        Settings settings = settingsBuilder.build();

        String mappings = this.readMappings();
        if (mappings == null) {
            return null;
        }

        CreateIndexRequest request =
                new CreateIndexRequest().index(physicalName).mapping(mappings).settings(settings);

        CreateIndexResponse response =
                this.client
                        .admin()
                        .indices()
                        .create(request)
                        .get(this.pluginSettings.getClientTimeout(), TimeUnit.SECONDS);

        // Assign the public alias to the newly created physical index.
        if (response.isAcknowledged()) {
            IndicesAliasesRequest aliasRequest =
                    new IndicesAliasesRequest()
                            .addAliasAction(
                                    IndicesAliasesRequest.AliasActions.add()
                                            .index(physicalName)
                                            .alias(this.indexName)
                                            .writeIndex(true));
            this.client
                    .admin()
                    .indices()
                    .aliases(aliasRequest)
                    .get(this.pluginSettings.getClientTimeout(), TimeUnit.SECONDS);
            log.debug(Constants.D_LOG_INDEX_CREATED_WITH_ALIAS, physicalName, this.indexName);
        }

        return response;
    }

    /**
     * Returns the codec of the physical indices of this content index.
     *
     * <p>Content indices use {@code zstd}, except the vulnerabilities index. Its documents reach 17
     * MB, and the {@code zstd} stored-fields writer copies every chunk it compresses, about 480 KB of
     * documents, into a new array. A chunk closed by a document of 32 KB or more is over half a G1
     * region of a 2 GB heap, so loading the vulnerabilities snapshot allocated gigabytes of those
     * copies straight into the old generation, enough to push the heap over the parent circuit
     * breaker. {@code best_compression} reuses its buffers and stores this content in about the same
     * space.
     *
     * @return The value of {@code index.codec}.
     */
    private String codec() {
        return Constants.INDEX_CVES.equals(this.indexName)
                ? Constants.CODEC_BEST_COMPRESSION
                : Constants.CODEC_ZSTD;
    }

    /**
     * Creates a hidden shadow physical index without an alias. Used during blue/green swaps to
     * prepare the staging slot. The index is hidden so its partial contents are not exposed via
     * {@code _cat/indices}, Dashboards, or wildcard queries during the rebuild window.
     *
     * @return The response from the create index operation, or null if mappings could not be read.
     * @throws ExecutionException If the client execution fails.
     * @throws InterruptedException If the thread is interrupted while waiting.
     * @throws TimeoutException If the operation exceeds the client timeout setting.
     */
    public CreateIndexResponse createShadowIndex()
            throws ExecutionException, InterruptedException, TimeoutException {
        if (this.mappingsPath == null) {
            log.error(Constants.E_LOG_CREATE_SHADOW_INDEX_NO_MAPPINGS, this.physicalName);
            return null;
        }

        Settings settings =
                Settings.builder()
                        .put("index.number_of_replicas", 0)
                        .put("index.auto_expand_replicas", "0-1")
                        .put("index.hidden", true)
                        .put(Constants.KEY_INDEX_CODEC, this.codec())
                        .build();

        String mappings = this.readMappings();
        if (mappings == null) {
            return null;
        }

        CreateIndexRequest request =
                new CreateIndexRequest().index(this.physicalName).mapping(mappings).settings(settings);

        CreateIndexResponse response =
                this.client
                        .admin()
                        .indices()
                        .create(request)
                        .get(this.pluginSettings.getClientTimeout(), TimeUnit.SECONDS);

        if (response.isAcknowledged()) {
            log.debug(Constants.D_LOG_SHADOW_INDEX_CREATED, this.physicalName);
        }

        return response;
    }

    /**
     * Reads the JSON mappings from the classpath resource.
     *
     * @return The mappings string, or null if the file could not be read.
     */
    private String readMappings() {
        try (InputStream is = this.getClass().getResourceAsStream(this.mappingsPath)) {
            if (is == null) {
                log.error(Constants.E_LOG_MAPPINGS_FILE_NOT_FOUND, this.mappingsPath, this.indexName);
                return null;
            }
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            log.error(Constants.E_LOG_READ_MAPPINGS_FAILED, this.indexName, e.getMessage());
            return null;
        }
    }

    /**
     * Checks if a document with the specified ID exists in the index.
     *
     * @param id The ID of the document to check.
     * @return true if the document exists, false otherwise.
     */
    public boolean exists(String id) {
        return this.client.prepareGet(this.indexName, id).setFetchSource(false).get().isExists();
    }

    /**
     * Retrieves a document by ID and returns it as a Jackson JsonNode.
     *
     * @param id The document ID.
     * @return The document source as JsonNode, or null if not found.
     */
    public JsonNode getDocument(String id) {
        try {
            GetResponse response = this.client.prepareGet(this.indexName, id).get();
            if (response.isExists() && response.getSourceAsString() != null) {
                return MAPPER.readTree(response.getSourceAsString());
            }
        } catch (Exception e) {
            log.error(Constants.E_LOG_GET_DOCUMENT_FAILED, id, this.indexName, e.getMessage());
        }
        return null;
    }

    /**
     * Indexes a new document or overwrites an existing one with {@link
     * WriteRequest.RefreshPolicy#IMMEDIATE}.
     *
     * @param id The unique identifier for the document.
     * @param payload The JSON object representing the document content.
     * @param listener The listener to notify on completion.
     */
    public void create(String id, JsonNode payload, ActionListener<IndexResponse> listener) {
        this.create(id, payload, listener, WriteRequest.RefreshPolicy.IMMEDIATE);
    }

    /**
     * Indexes a new document or overwrites an existing one with the given refresh policy.
     *
     * @param id The unique identifier for the document.
     * @param payload The JSON object representing the document content.
     * @param listener The listener to notify on completion.
     * @param refreshPolicy The refresh policy to apply after indexing.
     */
    public void create(
            String id,
            JsonNode payload,
            ActionListener<IndexResponse> listener,
            WriteRequest.RefreshPolicy refreshPolicy) {
        final IndexRequest request;
        try {
            request =
                    new IndexRequest(this.getWriteIndex())
                            .id(id)
                            .source(this.createSource(payload), XContentType.JSON)
                            .setRefreshPolicy(refreshPolicy);
        } catch (JsonProcessingException e) {
            listener.onFailure(e);
            return;
        }
        PluginContext.run(this.client, l -> this.client.index(request, l), listener);
    }

    /**
     * Indexes a new document or overwrites an existing one with {@link
     * WriteRequest.RefreshPolicy#NONE}, and waits for the result. A write the cluster shed or
     * deferred is re-submitted, as an update is.
     *
     * <p>Used by the catalog sync.
     *
     * @param id The unique identifier for the document.
     * @param payload The JSON object representing the document content.
     * @throws Exception If the payload cannot be serialized, or if indexing fails.
     */
    public void create(String id, JsonNode payload) throws Exception {
        byte[] source = this.createSource(payload);
        String description = "creation of document [" + id + "]";
        this.retryTransient(
                description,
                () ->
                        ContentIndex.awaitResponse(
                                description,
                                this.client.index(
                                        new IndexRequest(this.getWriteIndex())
                                                .id(id)
                                                .source(source, XContentType.JSON)
                                                .setRefreshPolicy(WriteRequest.RefreshPolicy.NONE))));
    }

    /**
     * Processes the payload of a document to create and serializes it for indexing.
     *
     * @param payload The JSON object representing the document content.
     * @return The processed document, serialized as UTF-8 JSON.
     * @throws JsonProcessingException If the processed document cannot be serialized.
     */
    private byte[] createSource(JsonNode payload) throws JsonProcessingException {
        ObjectNode processedPayload;
        if (payload.isObject()
                && payload.has(Constants.KEY_DOCUMENT)
                && payload.has(Constants.KEY_SPACE)
                && payload.has(Constants.KEY_HASH)) {
            processedPayload = payload.deepCopy();
        } else {
            processedPayload = this.processPayload(payload);
        }

        if (processedPayload.has(Constants.KEY_DOCUMENT)) {
            YamlUtils.fixDecimalScale(processedPayload.get(Constants.KEY_DOCUMENT));
        }

        return MAPPER.writeValueAsBytes(processedPayload);
    }

    /**
     * Updates an existing document by applying a list of patch operations.
     *
     * @param id The ID of the document to update.
     * @param operations The list of operations to apply to the document.
     * @throws Exception If the document does not exist, or if patching/indexing fails.
     */
    public void update(String id, List<Operation> operations) throws Exception {
        this.update(id, operations, null);
    }

    /**
     * Updates an existing document by applying a list of patch operations and optionally setting the
     * CTI offset.
     *
     * @param id The ID of the document to update.
     * @param operations The list of operations to apply to the document.
     * @param offset The CTI offset value to store on the document, or null to leave unchanged.
     * @throws Exception If the document does not exist, or if patching/indexing fails.
     */
    public void update(String id, List<Operation> operations, Long offset) throws Exception {
        this.retryTransient(
                "update of document [" + id + "]",
                () -> {
                    this.doUpdate(id, operations, offset);
                    return null;
                });
    }

    private void doUpdate(String id, List<Operation> operations, Long offset) throws Exception {
        // 1. Fetch, excluding the derived yaml field to reduce allocation
        FetchSourceContext excludeYaml =
                new FetchSourceContext(true, new String[0], new String[] {Constants.KEY_YAML});
        GetResponse response =
                ContentIndex.awaitResponse(
                        "read of document [" + id + "]",
                        this.client.get(new GetRequest(this.indexName, id).fetchSourceContext(excludeYaml)));
        if (!response.isExists()) {
            throw new PatchException(id, offset, "the document was not found", null);
        }

        // 2. Patch and process
        ObjectNode currentDoc = (ObjectNode) readSource(id, response.getSourceAsBytesRef());
        byte[] processedJson = this.patch(id, currentDoc, operations, offset);

        // 3. Index
        IndexRequest request =
                new IndexRequest(this.getWriteIndex()).id(id).source(processedJson, XContentType.JSON);
        ContentIndex.awaitResponse("write of document [" + id + "]", this.client.index(request));
    }

    /**
     * Applies the operations of one CTI change to a stored document.
     *
     * <p>CVE changes are relative to the CTI content, which the index keeps under {@code document},
     * so they patch that node, and the {@code type} kept next to it is carried over.
     *
     * <p>The change is applied in place, so {@code stored} must be a tree parsed for this call: if an
     * operation fails it is left partially patched and must be discarded, which callers do by
     * propagating the exception before anything is indexed.
     *
     * @param id The ID of the document.
     * @param stored The document as stored in the index, parsed for this call. Modified in place.
     * @param operations The operations of the change.
     * @param offset The CTI offset to store on the document, or null to leave it out.
     * @return The patched document, processed and serialized for indexing as UTF-8 JSON.
     * @throws PatchException If the operations cannot be applied to the document.
     * @throws IOException If a CVE document has no {@code document} field.
     */
    private byte[] patch(String id, ObjectNode stored, List<Operation> operations, Long offset)
            throws PatchException, IOException {
        boolean isCve = this.indexName.equals(Constants.INDEX_CVES);
        JsonNode content = isCve ? stored.get(Constants.KEY_DOCUMENT) : stored;
        if (content == null || !content.isObject()) {
            throw new IOException(
                    "Document [" + id + "] is missing the '" + Constants.KEY_DOCUMENT + "' field.");
        }

        try {
            JsonPatch.apply(content, operations);
        } catch (JsonPatch.InvalidPatchException e) {
            throw new PatchException(id, offset, e.getMessage(), e);
        }

        ObjectNode patched = (ObjectNode) content;
        if (offset != null) {
            patched.put(Constants.KEY_OFFSET, offset);
        }
        // Cve.fromPayload moves both back to the root, as it does for the CTI payloads. A document
        // that lost its type to an earlier update gets it back from its ID.
        if (isCve) {
            String type =
                    stored.hasNonNull(Constants.KEY_TYPE)
                            ? stored.get(Constants.KEY_TYPE).asText()
                            : Cve.deriveType(id);
            if (type != null) {
                patched.put(Constants.KEY_TYPE, type);
            }
        }
        return this.processPayloadToBytes(patched);
    }

    /**
     * Applies a batch of update tasks using a single MultiGet + BulkRequest round-trip pair.
     *
     * <p>A batch can hold several changes of the same document, since CTI publishes successive
     * versions of a resource back to back. Each document is fetched and indexed once, and each of its
     * changes is applied on top of the previous one, not on the version fetched before the batch.
     * Changes a document already holds, because its stored offset is at or past theirs, are skipped
     * (idempotency guard for partial-failure retries).
     *
     * @param tasks The update tasks to apply. Must not be empty.
     * @return The offset of the last successfully applied task.
     * @throws PatchException If a task's document does not exist or its operations cannot be applied
     *     to it. Nothing from the batch is indexed, unless the size limit already flushed part of it.
     * @throws Exception If fetching or indexing fails.
     */
    public long batchUpdate(List<UpdateTask> tasks) throws Exception {
        long maxBytes = this.pluginSettings.getMaxBulkBytes();

        // The position of each document's last change, keyed in first-seen order.
        Map<String, Integer> lastTaskOf = new LinkedHashMap<>();
        for (int i = 0; i < tasks.size(); i++) {
            lastTaskOf.put(tasks.get(i).id(), i);
        }
        List<String> ids = new ArrayList<>(lastTaskOf.keySet());

        // 1. MultiGet each document once, excluding the derived yaml field to reduce allocation
        FetchSourceContext excludeYaml =
                new FetchSourceContext(true, new String[0], new String[] {Constants.KEY_YAML});
        MultiGetRequest mgetRequest = new MultiGetRequest();
        for (String id : ids) {
            mgetRequest.add(new MultiGetRequest.Item(this.indexName, id).fetchSourceContext(excludeYaml));
        }
        String mgetDescription = "multi-get of " + ids.size() + " document(s)";
        MultiGetResponse mgetResponse =
                this.retryTransient(
                        mgetDescription,
                        () -> ContentIndex.awaitResponse(mgetDescription, this.client.multiGet(mgetRequest)));
        MultiGetItemResponse[] responses = mgetResponse.getResponses();

        // The current version of each document: as fetched, then as patched by the batch so far. Kept
        // as bytes: decoding the sources into strings copied every document twice and sized its
        // re-encoding for indexing at three bytes per character.
        Map<String, BytesReference> sources = new HashMap<>();
        for (int i = 0; i < ids.size(); i++) {
            String id = ids.get(i);
            MultiGetItemResponse item = responses[i];
            if (item.isFailed()) {
                // Keep the item's failure as the cause: a node that stops fails it with a
                // NodeClosedException, which tells the caller to log it at debug.
                throw new IOException(
                        "MultiGet failed for document [" + id + "]: " + item.getFailure().getMessage(),
                        item.getFailure().getFailure());
            }
            GetResponse getResp = item.getResponse();
            if (!getResp.isExists()) {
                long offset =
                        tasks.stream().filter(t -> t.id().equals(id)).findFirst().orElseThrow().offset();
                throw new PatchException(id, offset, "the document was not found", null);
            }
            sources.put(id, getResp.getSourceAsBytesRef());
        }

        // 2. Stream: patch each document, index it after its last change, and flush when the size
        // limit is reached
        Set<String> patched = new HashSet<>();
        BulkRequest bulkRequest = new BulkRequest();
        for (int i = 0; i < tasks.size(); i++) {
            UpdateTask task = tasks.get(i);
            ObjectNode currentDoc = (ObjectNode) readSource(task.id(), sources.get(task.id()));

            // Idempotency guard: skip changes the document already holds, e.g. when a sub-batch that
            // failed after a size-limit flush is retried. Document offsets are comparable with the
            // consumer's because every snapshot load replaces the whole index.
            long storedOffset =
                    currentDoc.has(Constants.KEY_OFFSET) ? currentDoc.get(Constants.KEY_OFFSET).asLong() : -1;
            if (storedOffset < task.offset()) {
                sources.put(
                        task.id(),
                        new BytesArray(this.patch(task.id(), currentDoc, task.operations(), task.offset())));
                patched.add(task.id());
            } else {
                log.debug(
                        Constants.D_LOG_UPDATE_CHANGE_ALREADY_APPLIED, task.offset(), task.id(), storedOffset);
            }

            if (lastTaskOf.get(task.id()) == i && patched.contains(task.id())) {
                bulkRequest.add(
                        new IndexRequest(this.getWriteIndex())
                                .id(task.id())
                                .source(sources.remove(task.id()), XContentType.JSON));

                if (bulkRequest.estimatedSizeInBytes() >= maxBytes) {
                    this.executeBulkUpdate(bulkRequest);
                    bulkRequest = new BulkRequest();
                }
            }
        }

        if (bulkRequest.numberOfActions() > 0) {
            this.executeBulkUpdate(bulkRequest);
        }

        return tasks.get(tasks.size() - 1).offset();
    }

    /**
     * Submits one accumulated bulk of update operations, re-submitting the items the cluster shed
     * until they are applied or the retry budget is exhausted.
     *
     * @param bulkRequest The operations to apply.
     * @throws Exception If an item fails permanently, or if the cluster is still shedding once the
     *     retry budget is exhausted.
     */
    private void executeBulkUpdate(BulkRequest bulkRequest) throws Exception {
        BulkRequest pending = bulkRequest;

        for (int attempt = 0; ; attempt++) {
            BulkRequest retryRequest;
            String lastRetryableFailure;
            RetryPolicy policy;
            // Captured before submission: see submitBulk.
            List<DocWriteRequest<?>> operations = new ArrayList<>(pending.requests());

            try {
                BulkResponse bulkResponse =
                        ContentIndex.awaitResponse(
                                "bulk update of " + operations.size() + " document(s)", this.client.bulk(pending));
                if (!bulkResponse.hasFailures()) {
                    return;
                }

                retryRequest = new BulkRequest();
                lastRetryableFailure = null;
                policy = null;
                for (BulkItemResponse item : bulkResponse.getItems()) {
                    if (!item.isFailed()) {
                        continue;
                    }
                    RetryPolicy itemPolicy = retryPolicyFor(item.getFailure());
                    if (itemPolicy == null) {
                        throw new IOException(
                                "Bulk update failed for document ["
                                        + item.getId()
                                        + "]: "
                                        + item.getFailureMessage());
                    }
                    retryRequest.add(operations.get(item.getItemId()));
                    lastRetryableFailure = item.getFailureMessage();
                    policy = RetryPolicy.mostPersistent(policy, itemPolicy);
                }
            } catch (ExecutionException e) {
                // The whole request was rejected before any item was evaluated.
                policy = retryPolicyFor(e);
                if (policy == null) {
                    throw e;
                }
                retryRequest = bulkOf(operations);
                lastRetryableFailure = e.getMessage();
            }

            int deferred = retryRequest.numberOfActions();
            int maxRetries = policy.maxRetries(this.pluginSettings);
            if (attempt >= maxRetries) {
                throw new IOException(
                        "Bulk update "
                                + policy.verb
                                + " "
                                + deferred
                                + " document(s) and "
                                + policy.unsettledPhrase
                                + " after "
                                + maxRetries
                                + " retries. Last failure: "
                                + lastRetryableFailure);
            }

            long backoffMs = policy.backoffMs(attempt, this.pluginSettings);
            log.warn(
                    policy == RetryPolicy.SHED
                            ? Constants.W_LOG_BULK_UPDATE_RETRY_SCHEDULED
                            : Constants.W_LOG_BULK_UPDATE_RETRY_TOPOLOGY,
                    deferred,
                    attempt + 1,
                    maxRetries,
                    backoffMs);
            Thread.sleep(backoffMs);
            pending = retryRequest;
        }
    }

    /**
     * Processes a payload and returns an IndexRequest ready to be added to a BulkRequest.
     *
     * @param id The document ID.
     * @param payload The JSON payload to process and index.
     * @param refreshPolicy The refresh policy for the request.
     * @return An IndexRequest with the processed payload.
     */
    public IndexRequest prepareCreateRequest(
            String id, JsonNode payload, WriteRequest.RefreshPolicy refreshPolicy) {
        ObjectNode processedPayload;
        if (payload.isObject()
                && payload.has(Constants.KEY_DOCUMENT)
                && payload.has(Constants.KEY_SPACE)
                && payload.has(Constants.KEY_HASH)) {
            processedPayload = payload.deepCopy();
        } else {
            processedPayload = this.processPayload(payload);
        }

        if (processedPayload.has(Constants.KEY_DOCUMENT)) {
            YamlUtils.fixDecimalScale(processedPayload.get(Constants.KEY_DOCUMENT));
        }

        return new IndexRequest(this.getWriteIndex())
                .id(id)
                .source(processedPayload.toString(), XContentType.JSON)
                .setRefreshPolicy(refreshPolicy);
    }

    /**
     * Asynchronously deletes a document from the index with {@link WriteRequest.RefreshPolicy#NONE},
     * without waiting for the result: a failure is only logged.
     *
     * <p>Used by the catalog sync. A request that answers once the document is gone, and no longer
     * found by searches, uses {@link #delete(String, ActionListener, WriteRequest.RefreshPolicy)}.
     *
     * @param id The ID of the document to delete.
     */
    public void delete(String id) {
        this.delete(
                id,
                new ActionListener<>() {
                    @Override
                    public void onResponse(DeleteResponse response) {
                        log.debug(Constants.D_LOG_DELETED_FROM_INDEX, id, ContentIndex.this.indexName);
                    }

                    @Override
                    public void onFailure(Exception e) {
                        log.error(Constants.E_LOG_DELETE_DOCUMENT_FAILED, id, e.getMessage());
                    }
                },
                WriteRequest.RefreshPolicy.NONE);
    }

    /**
     * Deletes a document from the index with the given refresh policy and notifies the listener once
     * the delete has completed or failed.
     *
     * <p>With {@link WriteRequest.RefreshPolicy#IMMEDIATE} the listener is called once the delete is
     * visible to searches on every copy of the shard, so a search right afterwards, such as the
     * duplicate-title check of a create, no longer finds the document. A document that was already
     * gone is not a failure: the response carries {@code NOT_FOUND}.
     *
     * @param id The ID of the document to delete.
     * @param listener Notified with the delete response, or with the failure.
     * @param refreshPolicy The refresh policy to apply after deleting.
     */
    public void delete(
            String id,
            ActionListener<DeleteResponse> listener,
            WriteRequest.RefreshPolicy refreshPolicy) {
        DeleteRequest request =
                new DeleteRequest(this.getWriteIndex(), id).setRefreshPolicy(refreshPolicy);
        PluginContext.run(this.client, l -> this.client.delete(request, l), listener);
    }

    /**
     * Reads the Security Analytics log type a rule belongs to from its {@code logsource.product}.
     *
     * <p>The value is a routing key, not a description: it selects the {@code
     * .opensearch-sap-{product}-detectors-queries} index the compiled Sigma query is filed under, and
     * therefore which integration's detector evaluates the rule. It must equal the owning
     * integration's {@code metadata.title}, which {@code TransportCreateRuleAction} enforces for
     * user-created rules.
     *
     * <p>No value is substituted when the field is absent. Any substitute -- a fallback to {@code
     * logsource.category}, or a default such as "linux" -- files the rule under a log type that is
     * not its integration's, where no detector reads it, while the sync still reports success.
     * Callers must treat {@code null} as a rule that cannot be routed.
     *
     * @param ruleNode The rule Jackson JsonNode.
     * @return The declared product, or {@code null} if the rule declares none.
     */
    public static String extractProduct(JsonNode ruleNode) {
        // TODO: Move this method to a dedicated CTI Resource logic class.
        String product = ruleNode.path(Constants.KEY_LOGSOURCE).path(Constants.KEY_PRODUCT).asText("");
        return product.isBlank() ? null : product;
    }

    /**
     * Searches for documents by a query.
     *
     * @param queryBuilder The query to execute.
     * @param listener The listener to notify with the results, or null if none found.
     */
    public void searchByQuery(QueryBuilder queryBuilder, ActionListener<ObjectNode> listener) {
        SearchSourceBuilder searchSourceBuilder = new SearchSourceBuilder().query(queryBuilder);
        SearchRequest searchRequest = new SearchRequest(this.indexName).source(searchSourceBuilder);

        this.client.search(
                searchRequest,
                ActionListener.wrap(
                        searchResponse -> {
                            if (searchResponse == null
                                    || searchResponse.getHits() == null
                                    || searchResponse.getHits().getTotalHits() == null
                                    || searchResponse.getHits().getTotalHits().value() == 0L) {
                                log.debug(
                                        Constants.D_LOG_NO_DOCUMENT_FOUND_QUERY,
                                        this.indexName,
                                        queryBuilder.toString());
                                listener.onResponse(null);
                                return;
                            }
                            try {
                                ArrayNode hitsArray = MAPPER.createArrayNode();
                                for (SearchHit hit : searchResponse.getHits().getHits()) {
                                    ObjectNode hitObject = (ObjectNode) MAPPER.readTree(hit.getSourceAsString());
                                    hitObject.put(Constants.KEY_ID, hit.getId());
                                    hitsArray.add(hitObject);
                                }
                                ObjectNode result = MAPPER.createObjectNode();
                                result.set(Constants.Q_HITS, hitsArray);
                                result.put("total", searchResponse.getHits().getTotalHits().value());
                                listener.onResponse(result);
                            } catch (IOException e) {
                                listener.onFailure(e);
                            }
                        },
                        listener::onFailure));
    }

    /**
     * Executes a bulk request asynchronously, retrying the items the cluster sheds under load.
     *
     * <p>The indexer is deliberately configured to shed writes rather than exhaust the heap (see
     * {@code indices.breaker.total.limit} in {@code opensearch.prod.yml}), so a rejected bulk is an
     * expected, transient outcome that the client is responsible for re-submitting. Only the failed
     * items are retried, with exponential backoff, for as many attempts as their {@link RetryPolicy}
     * allows.
     *
     * <p>Items that fail for a non-retryable reason, and items still failing once the retry budget is
     * exhausted, are counted in {@link #getDroppedDocuments()} so callers can avoid committing
     * progress over an incomplete load.
     *
     * <p>The concurrency permit is held for the whole retry chain, so {@link
     * #waitForPendingUpdates()} also waits for outstanding retries.
     *
     * @param bulkRequest The BulkRequest containing multiple index/delete operations.
     */
    public void executeBulk(BulkRequest bulkRequest) {
        try {
            this.semaphore.acquire();
        } catch (InterruptedException e) {
            log.error(Constants.E_LOG_SEMAPHORE_INTERRUPTED, e.getMessage());
            Thread.currentThread().interrupt();
            return;
        }
        this.submitBulk(bulkRequest, 0, RetryPolicy.SHED);
    }

    /**
     * Submits one attempt of a bulk request. Releases the concurrency permit acquired by {@link
     * #executeBulk(BulkRequest)} once the request settles for good; a scheduled retry keeps holding
     * it.
     *
     * @param bulkRequest The operations to submit on this attempt.
     * @param attempt The zero-based attempt number.
     * @param policy The policy that scheduled this attempt. A later attempt may escalate it.
     */
    private void submitBulk(BulkRequest bulkRequest, int attempt, RetryPolicy policy) {
        List<DocWriteRequest<?>> operations = new ArrayList<>(bulkRequest.requests());

        this.client.bulk(
                bulkRequest,
                new ActionListener<>() {
                    @Override
                    public void onResponse(BulkResponse bulkResponse) {
                        if (!bulkResponse.hasFailures()) {
                            ContentIndex.this.semaphore.release();
                            return;
                        }

                        BulkRequest retryRequest = new BulkRequest();
                        int permanent = 0;
                        boolean permanentOnlyFromShutdown = true;
                        String lastPermanentFailure = null;
                        String lastRetryableFailure = null;
                        RetryPolicy retryPolicy = null;

                        for (BulkItemResponse item : bulkResponse.getItems()) {
                            if (!item.isFailed()) {
                                continue;
                            }
                            BulkItemResponse.Failure failure = item.getFailure();
                            RetryPolicy itemPolicy = retryPolicyFor(failure);
                            if (itemPolicy != null) {
                                retryRequest.add(operations.get(item.getItemId()));
                                lastRetryableFailure = item.getFailureMessage();
                                retryPolicy = RetryPolicy.mostPersistent(retryPolicy, itemPolicy);
                            } else {
                                permanent++;
                                permanentOnlyFromShutdown &= NodeShutdown.isShutdownFailure(failure.getCause());
                                lastPermanentFailure = item.getFailureMessage();
                            }
                        }

                        if (permanent > 0) {
                            ContentIndex.this.droppedDocuments.addAndGet(permanent);
                            log.log(
                                    permanentOnlyFromShutdown ? Level.DEBUG : Level.ERROR,
                                    Constants.E_LOG_BULK_ITEMS_NOT_RETRYABLE,
                                    permanent,
                                    lastPermanentFailure);
                        }

                        if (retryRequest.numberOfActions() == 0) {
                            ContentIndex.this.semaphore.release();
                            return;
                        }
                        ContentIndex.this.retryOrDrop(retryRequest, attempt, retryPolicy, lastRetryableFailure);
                    }

                    @Override
                    public void onFailure(Exception e) {
                        RetryPolicy failurePolicy = retryPolicyFor(e);
                        if (failurePolicy != null) {
                            ContentIndex.this.retryOrDrop(
                                    bulkOf(operations), attempt, failurePolicy, e.getMessage());
                            return;
                        }
                        ContentIndex.this.droppedDocuments.addAndGet(operations.size());
                        log.log(
                                NodeShutdown.levelFor(e, Level.ERROR),
                                Constants.E_LOG_BULK_INDEX_OPERATION_FAILED,
                                e.getMessage());
                        ContentIndex.this.semaphore.release();
                    }
                });
    }

    /**
     * Schedules another attempt for the shed operations, or gives up and counts them as dropped once
     * the retry budget is exhausted. Releases the concurrency permit on every terminal path.
     *
     * @param retryRequest The operations still pending.
     * @param attempt The zero-based attempt number that just failed.
     * @param policy The policy to retry under, chosen from the failures this attempt reported.
     * @param backoffMs The delay to apply before this retry.
     * @param failureMessage The failure reported by the last attempt, for logging.
     */
    private void retryOrDrop(
            BulkRequest retryRequest, int attempt, RetryPolicy policy, String failureMessage) {
        int pending = retryRequest.numberOfActions();
        int maxRetries = policy.maxRetries(this.pluginSettings);

        if (NodeShutdown.isStopping()) {
            this.droppedDocuments.addAndGet(pending);
            log.debug(Constants.D_LOG_BULK_RETRY_SKIPPED_NODE_STOPPING, pending, failureMessage);
            this.semaphore.release();
            return;
        }

        if (attempt >= maxRetries) {
            this.droppedDocuments.addAndGet(pending);
            log.error(Constants.E_LOG_BULK_RETRIES_EXHAUSTED, pending, maxRetries, failureMessage);
            this.semaphore.release();
            return;
        }

        long backoffMs = policy.backoffMs(attempt, this.pluginSettings);
        log.warn(
                policy == RetryPolicy.SHED
                        ? Constants.W_LOG_BULK_RETRY_SCHEDULED
                        : Constants.W_LOG_BULK_RETRY_TOPOLOGY,
                pending,
                attempt + 1,
                maxRetries,
                backoffMs);

        try {
            this.client
                    .threadPool()
                    .schedule(
                            () -> this.submitBulk(retryRequest, attempt + 1, policy),
                            TimeValue.timeValueMillis(backoffMs),
                            ThreadPool.Names.GENERIC);
        } catch (Exception e) {
            // The node is shutting down, or the scheduler refused the task: the permit must not leak.
            this.droppedDocuments.addAndGet(pending);
            log.log(
                    NodeShutdown.levelFor(e, Level.ERROR),
                    Constants.E_LOG_BULK_RETRY_SCHEDULE_FAILED,
                    pending,
                    e.getMessage());
            this.semaphore.release();
        }
    }

    /**
     * Runs a synchronous cluster call, re-submitting it while the failure is a transient condition
     * the cluster is expected to clear on its own rather than a rejection of the request itself.
     *
     * <p>This is the blocking sibling of {@link #retryOrDrop(BulkRequest, int, RetryPolicy, String)}:
     * a deferred call is logged at {@code WARN} and retried on the schedule its {@link RetryPolicy}
     * prescribes, and the failure only propagates once the retry budget is exhausted. Nothing is
     * dropped, because the callers on this path commit a consumer offset on return.
     *
     * @param description What is being retried, for logging.
     * @param call The call to run.
     * @param <T> The call's result type.
     * @return The call's result.
     * @throws Exception The failure, once it is permanent or the retry budget is exhausted.
     */
    private <T> T retryTransient(String description, ClusterCall<T> call) throws Exception {
        for (int attempt = 0; ; attempt++) {
            try {
                return call.run();
            } catch (Exception e) {
                RetryPolicy policy = retryPolicyFor(e);
                // Read the budget once per attempt, so the guard and the line that reports it cannot
                // disagree if the setting is updated between them.
                int maxRetries = policy == null ? 0 : policy.maxRetries(this.pluginSettings);
                if (policy == null || attempt >= maxRetries) {
                    throw e;
                }
                long backoffMs = policy.backoffMs(attempt, this.pluginSettings);
                log.warn(
                        policy == RetryPolicy.SHED
                                ? Constants.W_LOG_SHED_CALL_RETRY_SCHEDULED
                                : Constants.W_LOG_TRANSIENT_CALL_RETRY_SCHEDULED,
                        description,
                        attempt + 1,
                        maxRetries,
                        backoffMs);
                Thread.sleep(backoffMs);
            }
        }
    }

    /**
     * Waits for the response of a request sent to the cluster, waiting the client timeout again each
     * time it runs out, up to the shed retry budget.
     *
     * <p>A wait that runs out does not cancel the request: it is still in flight and its response
     * still completes the same future. So the request is waited for again and not sent twice, which
     * would only queue a copy behind it on a node that is already slow to answer.
     *
     * @param description What is being waited for, for logging.
     * @param future The future of the request.
     * @param <T> The response type.
     * @return The response.
     * @throws InterruptedException If the thread is interrupted while waiting.
     * @throws ExecutionException If the request failed.
     * @throws TimeoutException If the request has not answered once every wait has run out.
     */
    static <T> T awaitResponse(String description, ActionFuture<T> future)
            throws InterruptedException, ExecutionException, TimeoutException {
        long timeout = PluginSettings.getInstance().getClientTimeout();
        for (int attempt = 0; ; attempt++) {
            try {
                return future.get(timeout, TimeUnit.SECONDS);
            } catch (TimeoutException e) {
                // Read the budget once per wait, so a change of the setting reaches a pass in progress.
                int maxWaits = PluginSettings.getInstance().getBulkShedMaxRetries();
                if (attempt >= maxWaits) {
                    throw e;
                }
                log.warn(
                        Constants.W_LOG_CALL_NOT_ANSWERED_WAITING_AGAIN,
                        description,
                        timeout,
                        attempt + 1,
                        maxWaits);
            }
        }
    }

    /**
     * Returns the number of documents this instance failed to index and gave up on since the last
     * {@link #resetDroppedDocuments()}.
     *
     * @return The dropped document count.
     */
    public long getDroppedDocuments() {
        return this.droppedDocuments.get();
    }

    /** Resets the dropped document counter. Call before starting a full snapshot load. */
    public void resetDroppedDocuments() {
        this.droppedDocuments.set(0);
    }

    /**
     * Builds a request from operations captured before an earlier submission.
     *
     * @param operations The operations to re-submit.
     * @return A new request carrying them.
     */
    private static BulkRequest bulkOf(List<DocWriteRequest<?>> operations) {
        BulkRequest request = new BulkRequest();
        for (DocWriteRequest<?> operation : operations) {
            request.add(operation);
        }
        return request;
    }

    /** Returns true if any cause in the chain is an instance of the given type. */
    private static boolean hasCause(Throwable throwable, Class<? extends Throwable> type) {
        Throwable cause = throwable;
        while (cause != null) {
            if (type.isInstance(cause)) {
                return true;
            }
            cause = cause.getCause();
        }
        return false;
    }

    /**
     * The policy a failed operation is worth re-submitting under, or {@code null} when the failure is
     * the cluster rejecting the operation itself and retrying cannot help.
     */
    private static RetryPolicy retryPolicyFor(Exception e) {
        if (isPermanent(e)) {
            return null;
        }
        if (hasCause(e, CircuitBreakingException.class)
                || hasCause(e, OpenSearchRejectedExecutionException.class)) {
            return RetryPolicy.SHED;
        }
        if (hasCause(e, IndexNotFoundException.class)
                || hasCause(e, UnavailableShardsException.class)
                || hasCause(e, NoShardAvailableActionException.class)
                || hasCause(e, NodeDisconnectedException.class)
                || hasCause(e, NodeNotConnectedException.class)) {
            return RetryPolicy.TOPOLOGY;
        }
        return null;
    }

    /**
     * Failures that are never worth re-submitting, whatever status they report. The local node going
     * away is expected restart noise: retrying only burns the budget while it shuts down.
     */
    private static boolean isPermanent(Throwable t) {
        return hasCause(t, NodeClosedException.class);
    }

    /**
     * Per-item variant of {@link #retryPolicyFor(Exception)}, which falls back to the REST status.
     */
    private static RetryPolicy retryPolicyFor(BulkItemResponse.Failure failure) {
        Exception cause = failure.getCause();
        if (isPermanent(cause)) {
            return null;
        }
        RetryPolicy byCause = retryPolicyFor(cause);
        if (byCause != null) {
            return byCause;
        }
        RestStatus status = failure.getStatus();
        return status == RestStatus.TOO_MANY_REQUESTS || status == RestStatus.SERVICE_UNAVAILABLE
                ? RetryPolicy.SHED
                : null;
    }

    /**
     * Waits until all pending bulk requests have completed. Use this to ensure all async indexing
     * operations are finished.
     *
     * @throws InterruptedException If the thread is interrupted while waiting.
     */
    public void waitForPendingUpdates() throws InterruptedException {
        int permits = this.pluginSettings.getMaximumConcurrentBulks();
        this.semaphore.acquire(permits);
        this.semaphore.release(permits);
    }

    /**
     * Deletes all documents in the index by deleting the physical index the alias points at and
     * recreating it, under the same name, with the alias.
     */
    public void clear() {
        if (this.mappingsPath == null) {
            log.error(Constants.E_LOG_CLEAR_INDEX_NO_MAPPINGS, this.indexName);
            return;
        }
        try {
            String target = this.isShadow ? this.physicalName : this.livePhysicalName();
            boolean exists = this.client.admin().indices().prepareExists(target).get().isExists();
            if (exists) {
                this.client.admin().indices().prepareDelete(target).get();
            }
            this.createIndex(target);
            log.debug(Constants.D_LOG_INDEX_WIPED_RECREATED, this.indexName, target);
        } catch (Exception e) {
            log.error(Constants.E_LOG_CLEAR_INDEX_FAILED, this.indexName, e.getMessage());
        }
    }

    /**
     * Returns the physical index the public alias points at. After a blue/green swap that is the
     * other slot, not the default one this instance was built with, and recreating the default one
     * instead would leave the alias with two write indices.
     *
     * @return The live physical index, or the default one if the alias does not resolve to exactly
     *     one other index.
     */
    private String livePhysicalName() {
        try {
            String live = IndexSwapHelper.resolveLivePhysicalName(this.client, this.indexName);
            return live.equals(this.indexName) ? this.physicalName : live;
        } catch (Exception e) {
            return this.physicalName;
        }
    }

    /**
     * Flushes the index, committing the translog to Lucene and triggering segment merges. Use between
     * batches during long-running ingestion to free heap held by translog buffers and small segments.
     */
    public void flush() {
        try {
            this.client.admin().indices().prepareFlush(this.indexName).get();
        } catch (Exception e) {
            log.warn("Failed to flush index [{}]: {}", this.indexName, e.getMessage());
        }
    }

    /**
     * Orchestrates the enrichment and sanitization of a payload using Domain Models.
     *
     * @param payload The JSON payload to process.
     * @return A new JsonObject containing the processed payload.
     */
    public ObjectNode processPayload(JsonNode payload) {
        try {
            // Delegate parsing logic to the appropriate Model
            Resource resource;
            switch (this.indexName) {
                case Constants.INDEX_IOCS:
                    Ioc ioc = Ioc.fromPayload(payload);
                    return MAPPER.valueToTree(ioc);
                case Constants.INDEX_DECODERS:
                    resource = Decoder.fromPayload(payload);
                    break;
                case Constants.INDEX_KVDBS:
                    resource = Kvdb.fromPayload(payload);
                    break;
                case Constants.INDEX_FILTERS:
                    resource = Filter.fromPayload(payload);
                    break;
                case Constants.INDEX_POLICIES:
                    resource = Resource.fromPayload(payload);
                    if (payload.has(Constants.KEY_DOCUMENT)) {
                        // Re-parse the document through the Policy model so optional fields
                        // (enabled, index_unclassified_events, index_discarded_events) are
                        // always present in the indexed document, and recompute the document
                        // hash to match the normalized payload.
                        Policy policy = Policy.fromPayload(payload.get(Constants.KEY_DOCUMENT));
                        ObjectNode policyNode = MAPPER.valueToTree(policy);
                        Resource.nestMetadataFields(policyNode);
                        resource.setDocument(policyNode);
                        java.util.Map<String, String> hashMap = new java.util.HashMap<>();
                        hashMap.put(Constants.KEY_SHA256, Resource.computeSha256(policyNode.toString()));
                        resource.setHash(hashMap);
                    }
                    break;
                case Constants.INDEX_CVES:
                    Cve cve = Cve.fromPayload(payload);
                    return MAPPER.valueToTree(cve);
                default:
                    resource = Resource.fromPayload(payload);
                    break;
            }

            return MAPPER.valueToTree(resource);
        } catch (Exception e) {
            log.error(Constants.E_LOG_PROCESS_PAYLOAD_FAILED, e.getMessage(), e);
            return MAPPER.createObjectNode();
        }
    }

    /**
     * Same transformation as {@link #processPayload} but serializes directly to UTF-8 JSON, avoiding
     * the intermediate {@link ObjectNode} tree. The bytes go to the index request as they are: a
     * string would have to be re-encoded, into an array sized at three bytes per character.
     *
     * @param payload The JSON payload to process.
     * @return The processed payload as UTF-8 JSON, or an empty JSON object on failure.
     */
    public byte[] processPayloadToBytes(JsonNode payload) {
        try {
            Resource resource;
            switch (this.indexName) {
                case Constants.INDEX_IOCS:
                    Ioc ioc = Ioc.fromPayload(payload);
                    return MAPPER.writeValueAsBytes(ioc);
                case Constants.INDEX_DECODERS:
                    resource = Decoder.fromPayload(payload);
                    break;
                case Constants.INDEX_KVDBS:
                    resource = Kvdb.fromPayload(payload);
                    break;
                case Constants.INDEX_FILTERS:
                    resource = Filter.fromPayload(payload);
                    break;
                case Constants.INDEX_POLICIES:
                    resource = Resource.fromPayload(payload);
                    if (payload.has(Constants.KEY_DOCUMENT)) {
                        Policy policy = Policy.fromPayload(payload.get(Constants.KEY_DOCUMENT));
                        ObjectNode policyNode = MAPPER.valueToTree(policy);
                        Resource.nestMetadataFields(policyNode);
                        resource.setDocument(policyNode);
                        java.util.Map<String, String> hashMap = new java.util.HashMap<>();
                        hashMap.put(Constants.KEY_SHA256, Resource.computeSha256(policyNode.toString()));
                        resource.setHash(hashMap);
                    }
                    break;
                case Constants.INDEX_CVES:
                    Cve cve = Cve.fromPayload(payload);
                    return MAPPER.writeValueAsBytes(cve);
                default:
                    resource = Resource.fromPayload(payload);
                    break;
            }

            return MAPPER.writeValueAsBytes(resource);
        } catch (JsonProcessingException e) {
            log.error(Constants.E_LOG_PROCESS_PAYLOAD_FAILED, e.getMessage(), e);
            return "{}".getBytes(StandardCharsets.UTF_8);
        } catch (Exception e) {
            log.error(Constants.E_LOG_PROCESS_PAYLOAD_FAILED, e.getMessage(), e);
            return "{}".getBytes(StandardCharsets.UTF_8);
        }
    }

    /**
     * Parses a stored source straight from its bytes, without decoding it into a string first.
     *
     * @param id The ID of the document, for the error message.
     * @param source The source of the document, as returned by a get.
     * @return The parsed source.
     * @throws IOException If the document has no source or it is not valid JSON.
     */
    private static JsonNode readSource(String id, BytesReference source) throws IOException {
        if (source == null) {
            throw new IOException("Document [" + id + "] has no source.");
        }
        try (InputStream in = source.streamInput()) {
            return MAPPER.readTree(in);
        }
    }
}
