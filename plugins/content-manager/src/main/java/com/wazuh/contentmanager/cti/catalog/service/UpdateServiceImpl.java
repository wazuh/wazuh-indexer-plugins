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
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.apache.hc.client5.http.async.methods.SimpleHttpResponse;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.ResourceNotFoundException;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.core.action.ActionListener;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import com.wazuh.contentmanager.cti.catalog.client.ApiClient;
import com.wazuh.contentmanager.cti.catalog.index.ConsumersIndex;
import com.wazuh.contentmanager.cti.catalog.index.ContentIndex;
import com.wazuh.contentmanager.cti.catalog.model.Changes;
import com.wazuh.contentmanager.cti.catalog.model.Cve;
import com.wazuh.contentmanager.cti.catalog.model.LocalConsumer;
import com.wazuh.contentmanager.cti.catalog.model.Offset;
import com.wazuh.contentmanager.cti.catalog.model.SkippedChanges;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.NodeShutdown;

/** Service responsible for keeping the catalog content up-to-date. */
public class UpdateServiceImpl extends AbstractService implements UpdateService {
    private static final Logger log = LogManager.getLogger(UpdateServiceImpl.class);

    private final ConsumersIndex consumersIndex;
    private final Map<String, ContentIndex> indices;
    private final String context;
    private final String consumer;
    private final String consumerType;
    private final String consumerUri;
    private final ContentIndex singleIndex;
    private final boolean cveCatalog;
    private final boolean skipMissingUpdateTargets;

    /**
     * The changes skipped since the content was last loaded from a snapshot: those recorded in the
     * consumer document when the update started, plus the ones this update skips.
     */
    private SkippedChanges skippedChanges = SkippedChanges.NONE;

    /** How many changes this update skipped. */
    private long skippedThisUpdate;

    /**
     * Constructs a new UpdateServiceImpl.
     *
     * @param context The context string (e.g., catalog ID) for the consumer.
     * @param consumer The name of the consumer entity.
     * @param consumerType The consumer type identifier used as local document id.
     * @param consumerUri The full CTI consumer URL used to fetch remote changes.
     * @param client The API client used to fetch changes.
     * @param consumersIndex The index responsible for storing consumer state (offsets).
     * @param indices A map of content type to {@link ContentIndex} managers.
     */
    public UpdateServiceImpl(
            String context,
            String consumer,
            String consumerType,
            String consumerUri,
            ApiClient client,
            ConsumersIndex consumersIndex,
            Map<String, ContentIndex> indices) {
        this(context, consumer, consumerType, consumerUri, client, consumersIndex, indices, false);
    }

    /**
     * Constructs a new UpdateServiceImpl.
     *
     * @param context The context string (e.g., catalog ID) for the consumer.
     * @param consumer The name of the consumer entity.
     * @param consumerType The consumer type identifier used as local document id.
     * @param consumerUri The full CTI consumer URL used to fetch remote changes.
     * @param client The API client used to fetch changes.
     * @param consumersIndex The index responsible for storing consumer state (offsets).
     * @param indices A map of content type to {@link ContentIndex} managers.
     * @param skipMissingUpdateTargets Whether an {@code update} change whose document does not exist
     *     is skipped, logged and recorded in the consumer document instead of failing the update.
     *     Applies to single-index consumers, whose updates are applied in batches.
     */
    public UpdateServiceImpl(
            String context,
            String consumer,
            String consumerType,
            String consumerUri,
            ApiClient client,
            ConsumersIndex consumersIndex,
            Map<String, ContentIndex> indices,
            boolean skipMissingUpdateTargets) {
        super(client);
        this.consumersIndex = consumersIndex;
        this.indices = indices;
        this.context = context;
        this.consumer = consumer;
        this.consumerType = consumerType;
        this.consumerUri = consumerUri;
        this.singleIndex = indices.size() == 1 ? indices.values().iterator().next() : null;
        this.cveCatalog = this.singleIndex != null && indices.containsKey(Constants.KEY_CVES);
        this.skipMissingUpdateTargets = skipMissingUpdateTargets;
    }

    /**
     * Performs a content update within the specified offset range.
     *
     * <p>Implementation details: 1. Fetches the changes JSON from the API for the given range. 2.
     * Parses the response into {@link Changes} and {@link Offset} objects. 3. Iterates through
     * offsets. 4. Delegates specific operations to {@link #applyOffset(Offset)}. 5. Persists a
     * checkpoint to the {@link LocalConsumer} record after each successful batch so that progress
     * survives failures.
     *
     * <p>When the service skips the updates of missing documents, such a change is logged and
     * recorded in the {@code skipped_changes} of the consumer document with every checkpoint, and the
     * rest of the changes are applied.
     *
     * <p>On failure the exception propagates to the caller without resetting the consumer offset,
     * allowing the next sync cycle to resume from the last checkpoint. A failure caused by this node
     * shutting down is logged at debug ({@link NodeShutdown}): the update resumes from that
     * checkpoint after the restart.
     */
    @Override
    public boolean update(long fromOffset, long toOffset) {
        log.debug(Constants.D_LOG_UPDATE_START, this.consumer, fromOffset, toOffset);
        try {
            GetResponse getResponse = this.consumersIndex.getConsumer(this.consumerType);
            LocalConsumer current =
                    (getResponse != null && getResponse.isExists())
                            ? this.mapper.readValue(getResponse.getSourceAsString(), LocalConsumer.class)
                            : new LocalConsumer(
                                    this.context, this.consumer, this.consumerType, this.consumerUri, true);

            String effectiveContext = this.firstNonBlank(current.getContext(), this.context);
            String effectiveName = this.firstNonBlank(current.getName(), this.consumer);
            String effectiveType = this.firstNonBlank(current.getType(), this.consumerType);
            String effectiveResource = this.firstNonBlank(current.getResource(), this.consumerUri);
            boolean effectiveIsPublic = current.isPublic();
            List<String> effectivePendingSyncPhases = current.getPendingSyncPhases();
            String effectiveUpdatedAt = current.getUpdatedAt();
            this.skippedChanges = current.getSkippedChanges();
            this.skippedThisUpdate = 0;

            long currentFromOffset = fromOffset;
            long lastAppliedOffset = fromOffset;
            int batchCount = 0;

            while (currentFromOffset < toOffset) {
                long currentToOffset =
                        Math.min(
                                currentFromOffset + PluginSettings.getInstance().getMaxItemsPerBulk(), toOffset);

                SimpleHttpResponse response =
                        this.client.getChanges(this.consumerUri, currentFromOffset, currentToOffset);
                if (response.getCode() != 200) {
                    log.error(
                            "Failed to fetch changes from offset [{}] to [{}] with error code [{}]",
                            currentFromOffset,
                            currentToOffset,
                            response.getCode());
                    throw new RuntimeException(
                            "Failed to fetch changes for consumer ["
                                    + this.consumerType
                                    + "] (HTTP "
                                    + response.getCode()
                                    + ")");
                }

                Changes changes = this.mapper.readValue(response.getBodyBytes(), Changes.class);
                List<ContentIndex.UpdateTask> updateBatch = new ArrayList<>();

                for (Offset offset : changes.get()) {
                    try {
                        if (offset.getType() != Offset.Type.UPDATE && !updateBatch.isEmpty()) {
                            lastAppliedOffset = this.applyUpdateBatch(updateBatch);
                            updateBatch.clear();
                        }

                        if (offset.getType() == Offset.Type.UPDATE && this.singleIndex != null) {
                            updateBatch.add(
                                    new ContentIndex.UpdateTask(
                                            offset.getResource(), offset.getOperations(), offset.getOffset()));
                            if (updateBatch.size() >= PluginSettings.getInstance().getUpdateSubBatchSize()) {
                                lastAppliedOffset = this.applyUpdateBatch(updateBatch);
                                updateBatch.clear();
                            }
                        } else {
                            this.applyOffset(offset);
                            lastAppliedOffset = offset.getOffset();
                        }
                    } catch (Exception e) {
                        this.logApplyFailure(e, offset.getOffset(), offset.getType(), offset.getResource());
                        this.persistCheckpoint(
                                lastAppliedOffset,
                                fromOffset,
                                toOffset,
                                effectiveContext,
                                effectiveName,
                                effectiveType,
                                effectiveResource,
                                effectiveIsPublic,
                                effectivePendingSyncPhases,
                                effectiveUpdatedAt);
                        throw e;
                    }
                }

                if (!updateBatch.isEmpty()) {
                    try {
                        lastAppliedOffset = this.applyUpdateBatch(updateBatch);
                    } catch (Exception e) {
                        ContentIndex.UpdateTask last = updateBatch.get(updateBatch.size() - 1);
                        this.logApplyFailure(e, last.offset(), Offset.Type.UPDATE, last.id());
                        this.persistCheckpoint(
                                lastAppliedOffset,
                                fromOffset,
                                toOffset,
                                effectiveContext,
                                effectiveName,
                                effectiveType,
                                effectiveResource,
                                effectiveIsPublic,
                                effectivePendingSyncPhases,
                                effectiveUpdatedAt);
                        throw e;
                    }
                }

                lastAppliedOffset = currentToOffset;
                currentFromOffset = currentToOffset;

                this.consumersIndex.setConsumer(
                        new LocalConsumer(
                                        effectiveContext,
                                        effectiveName,
                                        effectiveType,
                                        effectiveResource,
                                        effectiveIsPublic,
                                        LocalConsumer.Status.RUNNING,
                                        lastAppliedOffset,
                                        toOffset,
                                        effectivePendingSyncPhases)
                                .withUpdatedAt(effectiveUpdatedAt)
                                .withSkippedChanges(this.skippedChanges),
                        true);

                batchCount++;
                if (batchCount % PluginSettings.getInstance().getOffsetFlushInterval() == 0) {
                    for (ContentIndex idx : this.indices.values()) {
                        idx.flush();
                    }
                }
            }

            for (ContentIndex idx : this.indices.values()) {
                idx.flush();
            }

            if (this.skippedThisUpdate > 0) {
                log.warn(
                        Constants.W_LOG_UPDATE_SKIPPED_MISSING_DOCUMENTS_SUMMARY,
                        this.skippedThisUpdate,
                        this.consumerType,
                        this.skippedChanges.getCount());
            }
            log.info(Constants.I_LOG_UPDATE_CONSUMER_SUCCESS, this.consumerType, lastAppliedOffset);
            return true;
        } catch (Exception e) {
            log.log(NodeShutdown.levelFor(e, Level.ERROR), Constants.E_LOG_UPDATE_FAILED, e.getMessage());
            throw new RuntimeException("Update failed for consumer [" + this.consumerType + "]", e);
        }
    }

    /**
     * Applies a batch of {@code update} changes to the single content index. When the service skips
     * the updates of missing documents, the changes of a document that does not exist are logged and
     * added to {@link #skippedChanges}, and the rest of the batch is applied.
     *
     * @param batch The update changes, in offset order. Must not be empty.
     * @return The offset of the last change of the batch.
     * @throws Exception If the batch cannot be applied.
     */
    private long applyUpdateBatch(List<ContentIndex.UpdateTask> batch) throws Exception {
        if (!this.skipMissingUpdateTargets) {
            return this.singleIndex.batchUpdate(batch);
        }
        List<ContentIndex.UpdateTask> skipped = new ArrayList<>();
        long last = this.singleIndex.batchUpdate(batch, skipped);
        if (!skipped.isEmpty()) {
            for (ContentIndex.UpdateTask task : skipped) {
                log.warn(
                        Constants.W_LOG_UPDATE_SKIPPED_MISSING_DOCUMENT,
                        task.offset(),
                        this.consumerType,
                        Offset.Type.UPDATE,
                        task.id());
            }
            SkippedChanges before = this.skippedChanges;
            this.skippedChanges =
                    before.add(skipped.stream().map(ContentIndex.UpdateTask::offset).toList());
            this.skippedThisUpdate += this.skippedChanges.getCount() - before.getCount();
        }
        return last;
    }

    /**
     * Applies a specific change offset to the appropriate content index.
     *
     * @param offset The {@link Offset} containing the type of change and data.
     * @throws Exception If the indexing operation fails.
     */
    private void applyOffset(Offset offset) throws Exception {
        String id = offset.getResource();
        ContentIndex index;

        switch (offset.getType()) {
            case CREATE:
                if (offset.getPayload() != null) {
                    JsonNode payload = this.mapper.valueToTree(offset.getPayload());
                    String cveType = Cve.deriveType(id);
                    // Inject the CTI offset value into the payload, so it is persisted
                    if (payload.isObject()) {
                        ((ObjectNode) payload).put(Constants.KEY_OFFSET, offset.getOffset());
                    }
                    String type = null;

                    if (cveType != null) {
                        type = Constants.KEY_CVES;
                    } else if (payload.has(Constants.KEY_TYPE)) {
                        type = payload.get(Constants.KEY_TYPE).asText();
                        if (Constants.TYPE_IOC.equalsIgnoreCase(type)) {
                            type = Constants.KEY_IOCS;
                        }
                    }

                    if (Constants.KEY_CVES.equals(type) && payload.isObject() && cveType != null) {
                        ((ObjectNode) payload).put(Constants.KEY_TYPE, cveType);
                    }

                    if (type != null) {
                        index = this.indices.get(type);
                        if (index != null) {
                            CompletableFuture<Void> future = new CompletableFuture<>();
                            index.create(
                                    id,
                                    payload,
                                    ActionListener.wrap(r -> future.complete(null), future::completeExceptionally),
                                    WriteRequest.RefreshPolicy.NONE);
                            try {
                                future.get(PluginSettings.getInstance().getClientTimeout(), TimeUnit.SECONDS);
                            } catch (ExecutionException e) {
                                Throwable cause = e.getCause();
                                throw (cause instanceof Exception ex) ? ex : e;
                            }
                        } else {
                            log.warn(Constants.W_LOG_UPDATE_NO_INDEX_FOR_TYPE, type);
                        }
                    }
                }
                break;
            case UPDATE:
                index = this.findIndexForId(id);
                index.update(id, offset.getOperations(), offset.getOffset());
                break;
            case DELETE:
                if (this.shouldSkipDelete(id)) {
                    log.debug(Constants.D_LOG_UPDATE_SKIP_CVE_DELETE, id);
                    break;
                }
                index = this.findIndexForId(id);
                this.rejectIntegrationDeleteWithResources(index, id);
                index.delete(id);
                break;
            default:
                log.warn(Constants.W_LOG_UPDATE_UNSUPPORTED_OPERATION, offset.getType());
                break;
        }
    }

    /**
     * Refuses to delete an integration that still lists decoders, rules or KVDBs.
     *
     * <p>Same rule the REST API enforces in {@code TransportDeleteIntegrationAction.validateDelete}:
     * an integration owns those resources, so deleting it first orphans them with nothing left to say
     * who owned them. Throwing stops the pass at this offset rather than skipping the change, so the
     * consumer resumes here once CTI publishes the unlink; skipping would move it past a change it
     * never applied.
     *
     * @param index the content index the id was resolved to.
     * @param id the resource being deleted.
     * @throws IllegalStateException if the integration still lists resources, or if whether it does
     *     could not be read.
     */
    private void rejectIntegrationDeleteWithResources(ContentIndex index, String id) {
        if (!Constants.INDEX_INTEGRATIONS.equals(index.getIndexName())) {
            return;
        }
        JsonNode source = index.getDocument(id);
        if (source == null) {
            // exists() resolved the id to this index, so a null here is a failed read, already
            // logged by ContentIndex.getDocument. Not knowing whether the integration owns anything
            // is no reason to delete it: the pass stops and the next one reads again.
            throw new IllegalStateException(
                    String.format(Locale.ROOT, Constants.E_INTEGRATION_DELETE_UNREADABLE, id));
        }
        JsonNode document = source.path(Constants.KEY_DOCUMENT);
        for (String key : List.of(Constants.KEY_DECODERS, Constants.KEY_RULES, Constants.KEY_KVDBS)) {
            JsonNode list = document.get(key);
            if (list != null && list.isArray() && !list.isEmpty()) {
                throw new IllegalStateException(
                        String.format(
                                Locale.ROOT,
                                Constants.E_INTEGRATION_DELETE_STILL_HAS_RESOURCES,
                                id,
                                list.size(),
                                key));
            }
        }
    }

    /**
     * CVE removals from CTI are intentionally ignored.
     *
     * <p>We skip delete operations when processing the CVE consumer or when the resource ID follows
     * the CVE identifier pattern.
     */
    private boolean shouldSkipDelete(String id) {
        if (Cve.deriveType(id) != null) {
            return true;
        }
        return this.cveCatalog;
    }

    /**
     * Locates the {@link ContentIndex} that contains the document with the specified ID.
     *
     * @param id The document ID to search for.
     * @return The matching {@link ContentIndex}.
     * @throws ResourceNotFoundException If no {@link ContentIndex} contains the document with the
     *     specified ID.
     */
    private ContentIndex findIndexForId(String id) throws ResourceNotFoundException {
        if (Constants.KEY_POLICY.equals(id)) {
            ContentIndex policyIndex = this.indices.get(Constants.KEY_POLICY);
            if (policyIndex != null) {
                return policyIndex;
            }
            throw new ResourceNotFoundException("Policy index not found.");
        }

        if (this.singleIndex != null) {
            return this.singleIndex;
        }

        for (ContentIndex index : this.indices.values()) {
            if (index.exists(id)) {
                return index;
            }
        }
        throw new ResourceNotFoundException(
                "Document with ID '" + id + "' could not be found in any ContentIndex.");
    }

    /**
     * Logs a change that could not be applied. Updates are applied in batches, so the change being
     * processed when a batch fails is not necessarily the one that failed: a patch failure names its
     * own change, and any other failure is reported against the change being processed. A failure
     * caused by this node shutting down is logged at debug.
     *
     * @param e The failure.
     * @param offset The offset of the change being processed.
     * @param type The type of the change being processed.
     * @param resource The resource of the change being processed.
     */
    private void logApplyFailure(Exception e, long offset, Offset.Type type, String resource) {
        Level level = NodeShutdown.levelFor(e, Level.ERROR);
        if (e instanceof ContentIndex.PatchException patchException
                && patchException.getOffset() != null) {
            log.log(
                    level,
                    Constants.E_LOG_UPDATE_APPLY_OFFSET_FAILED,
                    patchException.getOffset(),
                    Offset.Type.UPDATE,
                    patchException.getId(),
                    e.getMessage());
        } else {
            log.log(
                    level,
                    Constants.E_LOG_UPDATE_APPLY_OFFSET_FAILED,
                    offset,
                    type,
                    resource,
                    e.getMessage());
        }
    }

    private void persistCheckpoint(
            long lastAppliedOffset,
            long fromOffset,
            long toOffset,
            String effectiveContext,
            String effectiveName,
            String effectiveType,
            String effectiveResource,
            boolean effectiveIsPublic,
            List<String> effectivePendingSyncPhases,
            String effectiveUpdatedAt) {
        if (lastAppliedOffset > fromOffset) {
            try {
                this.consumersIndex.setConsumer(
                        new LocalConsumer(
                                        effectiveContext,
                                        effectiveName,
                                        effectiveType,
                                        effectiveResource,
                                        effectiveIsPublic,
                                        LocalConsumer.Status.RUNNING,
                                        lastAppliedOffset,
                                        toOffset,
                                        effectivePendingSyncPhases)
                                .withUpdatedAt(effectiveUpdatedAt)
                                .withSkippedChanges(this.skippedChanges),
                        true);
            } catch (Exception ce) {
                // Attempted even while the node stops. If it fails, the next update resumes from
                // the checkpoint of the last complete batch instead.
                log.log(
                        NodeShutdown.levelFor(ce, Level.ERROR),
                        "Failed to persist failure checkpoint at offset [{}]: {}",
                        lastAppliedOffset,
                        ce.getMessage());
            }
        }
    }

    private String firstNonBlank(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value;
    }
}
