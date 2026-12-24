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

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.action.admin.indices.resolve.ResolveIndexAction;
import org.opensearch.core.action.ActionListener;
import org.opensearch.env.Environment;
import org.opensearch.rest.RestRequest;
import org.opensearch.transport.client.Client;

import java.io.IOException;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import com.wazuh.contentmanager.action.ReloadEngineContentAction;
import com.wazuh.contentmanager.action.ReloadEngineContentRequest;
import com.wazuh.contentmanager.cti.catalog.index.ConsumersIndex;
import com.wazuh.contentmanager.cti.catalog.index.ContentIndex;
import com.wazuh.contentmanager.cti.catalog.model.Policy;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.model.UserOverrides;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.NodeShutdown;

/**
 * Handles synchronization logic for the unified content consumer. Processes rules, decoders, kvdbs,
 * integrations, and policies. It also handles post-sync operations like creating detectors and
 * calculating policy hashes.
 */
public class ConsumerRulesetService extends AbstractConsumerService {

    private static final Logger log = LogManager.getLogger(ConsumerRulesetService.class);
    private static final String[] DOCUMENT_ONLY_SOURCE = new String[] {Constants.KEY_DOCUMENT};

    // Names of the SAP sync sub-phases that can independently fail and be retried on a later pass.
    // These are a persisted contract: they are stored in the pending_sync_phases field of the
    // .wazuh-cti-consumers document, so they are kept separate from the identically-spelled
    // Constants.KEY_* resource keys, which name REST payload fields and may evolve on their own.
    private static final String PHASE_INTEGRATIONS = "integrations";
    private static final String PHASE_RULES = "rules";
    private static final String PHASE_DETECTORS = "detectors";

    /**
     * How long, past the sync timeout, to keep waiting for detector upserts that are still running
     * before ending the pass anyway. See {@link #awaitInFlightDetectors(CountDownLatch)}.
     */
    private static final long DETECTOR_IN_FLIGHT_CAP_SECONDS = 300;

    private final ObjectMapper mapper;

    private final SecurityAnalyticsService securityAnalyticsService;
    private final SpaceService spaceService;
    private final UserOverridesService userOverridesService;
    private DetectorLookupService detectorLookupService;

    private StandardSpaceReconciler reconciler;

    /**
     * The ids the last reconciliation could not delete. Kept so a failure that repeats every pass is
     * reported once rather than every hour: see {@link #reconcileStandardSpace()}.
     */
    private volatile Set<String> reportedReconcileFailures = Collections.emptySet();

    /**
     * Constructs a new UnifiedConsumerSynchronizer.
     *
     * @param client The OpenSearch client.
     * @param consumersIndex The consumers index wrapper.
     * @param environment The OpenSearch environment settings.
     * @param spaceService The shared space service.
     * @param securityAnalyticsService The shared SAP service.
     * @param userOverridesService The shared user overrides registry.
     */
    public ConsumerRulesetService(
            Client client,
            ConsumersIndex consumersIndex,
            Environment environment,
            SpaceService spaceService,
            SecurityAnalyticsService securityAnalyticsService,
            UserOverridesService userOverridesService) {
        super(client, consumersIndex, environment);
        this.securityAnalyticsService = securityAnalyticsService;
        this.spaceService = spaceService;
        this.userOverridesService = userOverridesService;
        this.detectorLookupService = new DetectorLookupService(client);
        this.reconciler = new StandardSpaceReconciler(client, securityAnalyticsService);

        this.mapper = new ObjectMapper();
        this.mapper.setDefaultPropertyInclusion(JsonInclude.Include.ALWAYS);
        this.mapper
                .configOverride(Policy.class)
                .setInclude(
                        JsonInclude.Value.construct(JsonInclude.Include.ALWAYS, JsonInclude.Include.ALWAYS));
    }

    /** Injects a {@link DetectorLookupService} instance, used by tests to provide a mock. */
    void setDetectorLookupService(DetectorLookupService detectorLookupService) {
        this.detectorLookupService = detectorLookupService;
    }

    /** Injects a {@link StandardSpaceReconciler} instance, used by tests to provide a mock. */
    void setStandardSpaceReconciler(StandardSpaceReconciler reconciler) {
        this.reconciler = reconciler;
    }

    @Override
    protected String getConsumerType() {
        return Constants.CONSUMER_TYPE_RULESET;
    }

    @Override
    protected String getCustomCatalogUri() {
        return PluginSettings.getInstance().getCatalogRuleset();
    }

    /**
     * The ruleset indices also hold the Draft, Test and Custom spaces and the user overrides
     * registry, none of which come from CTI, so a snapshot replaces the Standard space alone. It goes
     * through the services this consumer already holds, which is what makes a deployment running
     * Security Analytics in mock mode wipe through that same mock.
     */
    @Override
    protected ContentWiper contentWiper(Map<String, ContentIndex> indices) {
        return new StandardSpaceWiper(
                this.securityAnalyticsService, this.spaceService, this.getConsumerType());
    }

    @Override
    protected boolean hasUserContent() {
        return true;
    }

    /**
     * New ruleset content owes Security Analytics every phase built from it: the integrations, the
     * rules, and the detectors when detector creation is enabled.
     */
    @Override
    protected List<String> phasesOwedByContentChange() {
        if (PluginSettings.getInstance().getCreateDetectors()) {
            return List.of(PHASE_INTEGRATIONS, PHASE_RULES, PHASE_DETECTORS);
        }
        return List.of(PHASE_INTEGRATIONS, PHASE_RULES);
    }

    @Override
    protected String getSnapshotFilename() {
        return Constants.CONTENT_SNAPSHOT_FILENAME;
    }

    /**
     * Returns the mappings configuration for the indices handled by this synchronizer.
     *
     * @return A map where keys are resource types and values are mapping file paths.
     */
    @Override
    protected Map<String, String> getMappings() {
        Map<String, String> mappings = new HashMap<>();
        mappings.put(Constants.KEY_RULE, Constants.MAPPING_RULES);
        mappings.put(Constants.KEY_DECODER, Constants.MAPPING_DECODERS);
        mappings.put(Constants.KEY_KVDB, Constants.MAPPING_KVDBS);
        mappings.put(Constants.KEY_INTEGRATION, Constants.MAPPING_INTEGRATIONS);
        mappings.put(Constants.KEY_POLICY, Constants.MAPPING_POLICIES);
        mappings.put(Constants.KEY_FILTER, Constants.MAPPING_FILTERS);
        return mappings;
    }

    /**
     * Triggered when the primary synchronization is finished. Refreshes indices, initializes spaces,
     * and synchronizes SAP resources.
     *
     * @param isUpdated Indicates if the content was updated during sync.
     */
    @Override
    public void onSyncComplete(boolean isUpdated) {
        this.initializeSpaces();

        List<String> pendingPhases = this.readPendingSyncPhases();
        boolean createDetectors = PluginSettings.getInstance().getCreateDetectors();

        // A pass with nothing to sync and nothing pending still checks that the detectors exist. The
        // pending phases only record what a pass knew it had left undone, so detectors lost any other
        // way would never be created again. Reading the integrations for the check also serves the
        // phases it makes due.
        Set<String> duePhases = new HashSet<>(pendingPhases);
        IntegrationDocsResult integrationRead = null;
        if (!isUpdated
                && createDetectors
                && !pendingPhases.contains(PHASE_DETECTORS)
                && this.securityAnalyticsService instanceof SecurityAnalyticsServiceImpl sapService) {
            integrationRead = this.readIntegrationDocs();
            if (integrationRead.ok() && this.detectorsMissing(sapService, integrationRead.docs())) {
                // A detector needs its integration and rules in Security Analytics, which may be gone
                // with it.
                duePhases.addAll(this.phasesOwedByContentChange());
            }
        }

        boolean shouldSyncIntegrations = isUpdated || duePhases.contains(PHASE_INTEGRATIONS);
        boolean shouldSyncRules = isUpdated || duePhases.contains(PHASE_RULES);
        boolean shouldSyncDetectors =
                createDetectors && (isUpdated || duePhases.contains(PHASE_DETECTORS));

        // The content work around the Security Analytics sync (refresh, user overrides, space hash,
        // engine reload) is owed by a content change just like the phases, and runs whenever the
        // integrations are. They are recorded as pending before the content changes, so a pass cut
        // before this work finished leaves them pending, and the missing-detectors recovery queues
        // them too. A consumer whose detectors alone keep failing does not redo the work on every
        // pass. The work is idempotent, so redoing it after a failed integrations push only costs the
        // reads.
        boolean contentWorkDue = shouldSyncIntegrations;

        if (!shouldSyncIntegrations && !shouldSyncRules && !shouldSyncDetectors) {
            // Reaching this point with "detectors" still pending means detector creation is disabled,
            // so the phase can never be retried: drop it rather than re-reading it on every pass
            // forever. Every other path rebuilds the pending list from scratch below.
            if (pendingPhases.contains(PHASE_DETECTORS)) {
                this.setPendingSyncPhases(
                        pendingPhases.stream().filter(phase -> !PHASE_DETECTORS.equals(phase)).toList());
            }
            // Reconcile even on a pass with nothing to sync: a failed deletion changes neither
            // isUpdated nor the pending phases, so gating on either would never retry it.
            this.reconcileStandardSpace();
            return;
        }

        if (contentWorkDue) {
            this.refreshIndices(
                    Constants.INDEX_RULES,
                    Constants.INDEX_DECODERS,
                    Constants.INDEX_KVDBS,
                    Constants.INDEX_INTEGRATIONS,
                    Constants.INDEX_POLICIES);

            // Re-apply the user's overrides before anything reads the rebuilt content. The Security
            // Analytics sync below, the space hash and the engine payload must all see the merged
            // values, not the ones CTI just wrote. This one hook covers every path that gets here --
            // full resync, rollback to a snapshot, incremental patches, a plan change, and a pass that
            // resumes one of them after it was cut.
            //
            // A failure must not abort the sync: the registry is a durable document, so the worst case
            // is that the overrides are re-applied one synchronization later. Unlike the integrations'
            // pre-snapshot capture, there is nothing here that is about to be destroyed.
            try {
                this.<Void>awaitResult(l -> this.userOverridesService.apply(Space.STANDARD.toString(), l));
            } catch (IOException e) {
                log.log(
                        NodeShutdown.levelFor(Level.ERROR),
                        Constants.E_LOG_USER_OVERRIDES_REGISTRY_READ_FAILED,
                        e.getMessage());
            }
        }

        List<String> stillPending = new ArrayList<>();

        // Integrations, rules and detectors are all built from or validated against the integration
        // documents, so read them once for whichever of the three phases is due this pass.
        Map<String, JsonNode> integrationDocs = Collections.emptyMap();
        boolean integrationDocsRead = false;
        if (shouldSyncIntegrations || shouldSyncRules || shouldSyncDetectors) {
            IntegrationDocsResult read =
                    integrationRead != null ? integrationRead : this.readIntegrationDocs();
            integrationDocs = read.docs();
            integrationDocsRead = read.ok();
        }

        // Sync Integrations
        if (shouldSyncIntegrations) {
            try {
                if (!integrationDocsRead || !this.pushIntegrations(integrationDocs)) {
                    stillPending.add(PHASE_INTEGRATIONS);
                }
            } catch (Exception e) {
                log.log(
                        NodeShutdown.levelFor(Level.ERROR),
                        Constants.E_LOG_SAP_SYNC_FAILED,
                        PHASE_INTEGRATIONS,
                        e.getMessage(),
                        e);
                stillPending.add(PHASE_INTEGRATIONS);
            }
        }

        // Sync Rules
        if (shouldSyncRules) {
            try {
                if (!this.syncRules(integrationDocs)) {
                    stillPending.add(PHASE_RULES);
                }
            } catch (Exception e) {
                log.log(
                        NodeShutdown.levelFor(Level.ERROR),
                        Constants.E_LOG_SAP_SYNC_FAILED,
                        PHASE_RULES,
                        e.getMessage(),
                        e);
                stillPending.add(PHASE_RULES);
            }
        }

        // Sync Detectors (reuses the integration docs already read above)
        if (shouldSyncDetectors) {
            if (!integrationDocsRead) {
                // syncDetectors() cannot tell an empty map apart from "no detectors to create", so
                // it would report success and this phase would be cleared without having created
                // anything. readIntegrationDocs() already logged why the read failed.
                log.debug(Constants.D_LOG_SAP_DETECTORS_NO_INTEGRATIONS);
                stillPending.add(PHASE_DETECTORS);
            } else {
                try {
                    if (!this.syncDetectors(integrationDocs)) {
                        stillPending.add(PHASE_DETECTORS);
                    }
                } catch (Exception e) {
                    log.log(
                            NodeShutdown.levelFor(Level.ERROR),
                            Constants.E_LOG_SAP_SYNC_FAILED,
                            PHASE_DETECTORS,
                            e.getMessage(),
                            e);
                    stillPending.add(PHASE_DETECTORS);
                }
            }
        }

        // After the upserts, so a resource that is both pushed and reconciled is replaced rather
        // than missing in between. On every pass, not only after a swap: an incremental deletion
        // performs no swap and leaves the same resources behind.
        this.reconcileStandardSpace();

        if (contentWorkDue) {
            // Reload STANDARD space, as it was updated.
            try {
                this.<Set<String>>awaitResult(
                        l -> this.spaceService.calculateAndUpdate(List.of(Space.STANDARD.toString()), l));
            } catch (IOException e) {
                log.log(
                        NodeShutdown.levelFor(Level.ERROR),
                        Constants.E_LOG_CALCULATE_HASHES_FAILED,
                        e.getMessage(),
                        e);
            }
            // Broadcast a reload trigger to every node so each one loads the updated STANDARD space
            // into its own local Engine. A routine incremental update changes only index documents
            // (no cluster-state event), so peer nodes would otherwise not react until some unrelated
            // cluster-state event happened to fire their listener. The broadcast targets all nodes
            // including this one, and the per-node loader is hash-gated, so the call is idempotent
            // and a node that is down simply converges later via the cluster-state listener.
            this.client.execute(
                    ReloadEngineContentAction.INSTANCE,
                    new ReloadEngineContentRequest(),
                    ActionListener.wrap(
                            r -> log.debug(Constants.D_LOG_ENGINE_RELOAD_BROADCAST_SENT),
                            e ->
                                    log.log(
                                            NodeShutdown.levelFor(Level.WARN),
                                            Constants.W_LOG_ENGINE_RELOAD_BROADCAST_FAILED,
                                            e.getMessage())));
        }

        if (NodeShutdown.isStopping()) {
            // The stop cut this pass, so what it reports as done or failed is not reliable. The
            // phases were recorded as pending before the content changed: leaving them as they are
            // makes the next start redo them.
            log.debug(Constants.D_LOG_SAP_SYNC_NODE_STOPPING, this.getConsumerType(), stillPending);
            return;
        }

        // Last, so that a pass cut before the space hash and the engine reload keeps its phases
        // pending, and the next pass redoes the content work with them.
        //
        // Only write when the set of pending phases actually changed. Persisting it costs a cluster
        // health check plus an immediate-refresh index request, and both the healthy case (nothing
        // pending before or after) and a permanently degraded one (the same phases failing every
        // pass) would otherwise pay that on every scheduled sync.
        if (!stillPending.equals(pendingPhases)) {
            this.setPendingSyncPhases(stillPending);
        }
        if (!stillPending.isEmpty()) {
            log.error(Constants.E_LOG_SAP_SYNC_DEGRADED, this.getConsumerType(), stillPending);
            this.requestImmediateRetry();
        }
    }

    /**
     * Bridges an asynchronous {@link ActionListener}-based operation into a blocking call. Used only
     * on the background/generic sync thread, where blocking is permitted.
     *
     * @param <T> the result type
     * @param op consumer that starts the async operation with the supplied listener
     * @return the operation result
     * @throws IOException if the operation fails or times out
     */
    private <T> T awaitResult(Consumer<ActionListener<T>> op) throws IOException {
        CompletableFuture<T> future = new CompletableFuture<>();
        op.accept(ActionListener.wrap(future::complete, future::completeExceptionally));
        try {
            return future.get(60, TimeUnit.SECONDS);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException io) {
                throw io;
            }
            throw new IOException(cause != null ? cause : e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        } catch (TimeoutException e) {
            throw new IOException(e);
        }
    }

    /**
     * Result of {@link #readIntegrationDocs()}.
     *
     * @param docs the extracted document nodes keyed by document ID, for use by {@link
     *     #pushIntegrations(Map)} and {@link #syncDetectors(Map)}.
     * @param ok {@code true} if the read completed, including when it legitimately found nothing to
     *     sync; {@code false} if the source index is missing or the read itself failed. Callers must
     *     not treat an empty {@code docs} as "nothing to sync" without checking this flag, or a
     *     failed read would mark the phase as done without anything having been sent.
     */
    private record IntegrationDocsResult(Map<String, JsonNode> docs, boolean ok) {}

    /**
     * Reads the Integrations from the internal index, without sending anything to Security Analytics.
     * Both the integrations phase and the detectors phase are built from these documents, so {@link
     * #onSyncComplete(boolean)} reads them once per pass.
     *
     * @return the extracted document nodes and whether the read completed.
     */
    private IntegrationDocsResult readIntegrationDocs() {
        Map<String, JsonNode> docs = new LinkedHashMap<>();

        if (this.indexIsMissing(Constants.INDEX_INTEGRATIONS)) {
            log.log(
                    NodeShutdown.levelFor(Level.ERROR),
                    Constants.E_LOG_SAP_INDEX_MISSING,
                    "Integrations",
                    "integrations");
            return new IntegrationDocsResult(docs, false);
        }

        try {
            Map<String, Map<String, Object>> integrations =
                    this.awaitResult(
                            l ->
                                    this.spaceService.getResourcesBySpace(
                                            Constants.INDEX_INTEGRATIONS, Space.STANDARD, DOCUMENT_ONLY_SOURCE, l));
            if (integrations.isEmpty()) {
                log.debug(Constants.D_LOG_SAP_NOTHING_TO_SYNC, "integrations");
                return new IntegrationDocsResult(docs, true);
            }

            integrations.forEach(
                    (id, sourceMap) -> {
                        JsonNode doc = this.extractDocumentFromMap(sourceMap, id);
                        if (doc != null) {
                            docs.put(id, doc);
                        }
                    });
        } catch (Exception e) {
            log.log(
                    NodeShutdown.levelFor(Level.ERROR),
                    Constants.E_LOG_SAP_SYNC_UNEXPECTED,
                    "integrations",
                    e.getMessage());
            return new IntegrationDocsResult(docs, false);
        }
        return new IntegrationDocsResult(docs, true);
    }

    /**
     * Sends already-read Integrations to the Security Analytics Plugin. Uses parallel execution with
     * a CountDownLatch to ensure all async requests complete.
     *
     * @param docs the integration document nodes to send, keyed by document ID, as read by {@link
     *     #readIntegrationDocs()}.
     * @return {@code true} if every integration was sent successfully, or there was nothing to send;
     *     {@code false} if at least one item failed, the wait timed out or the thread was
     *     interrupted.
     */
    private boolean pushIntegrations(Map<String, JsonNode> docs) {
        if (docs.isEmpty()) {
            return true;
        }

        boolean success = true;
        try {
            CountDownLatch latch = new CountDownLatch(docs.size());
            AtomicInteger sent = new AtomicInteger();
            List<String> failed = Collections.synchronizedList(new ArrayList<>());

            docs.forEach(
                    (id, doc) -> {
                        this.securityAnalyticsService.upsertIntegration(
                                doc,
                                Space.STANDARD,
                                RestRequest.Method.POST,
                                ActionListener.wrap(
                                        response -> {
                                            sent.incrementAndGet();
                                            latch.countDown();
                                        },
                                        e -> {
                                            failed.add(id);
                                            log.debug(Constants.D_LOG_SAP_ITEM_FAILED, "Integration", id, e.getMessage());
                                            latch.countDown();
                                        }));
                    });

            if (!latch.await(PluginSettings.getInstance().getSaSyncTimeoutSeconds(), TimeUnit.SECONDS)) {
                log.log(
                        NodeShutdown.levelFor(Level.WARN), Constants.W_LOG_SAP_SYNC_TIMEOUT, "integrations");
                success = false;
            }
            if (sent.get() > 0) {
                log.info(
                        Constants.I_LOG_SAP_SUMMARY, sent.get(), docs.size(), "integrations", Space.STANDARD);
            }
            if (!failed.isEmpty()) {
                log.log(
                        NodeShutdown.levelFor(Level.ERROR),
                        Constants.E_LOG_SAP_PARTIAL,
                        failed.size(),
                        "integrations",
                        Space.STANDARD,
                        failed);
                success = false;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.log(
                    NodeShutdown.levelFor(Level.ERROR),
                    Constants.E_LOG_SAP_SYNC_INTERRUPTED,
                    "integrations",
                    e.getMessage());
            success = false;
        } catch (Exception e) {
            log.log(
                    NodeShutdown.levelFor(Level.ERROR),
                    Constants.E_LOG_SAP_SYNC_UNEXPECTED,
                    "integrations",
                    e.getMessage());
            success = false;
        }
        return success;
    }

    /**
     * Maps every rule ID an integration lists to that integration's {@code metadata.title}.
     *
     * <p>The title is the Security Analytics log type a rule must declare as its {@code
     * logsource.product}; see {@link ContentIndex#extractProduct(JsonNode)}.
     *
     * @param integrationDocs the integration documents read for this pass, keyed by document ID. May
     *     be empty or partial when the integrations read did not complete, in which case the rules it
     *     does not cover are sent without an ownership check rather than being held back.
     * @return rule ID to owning integration title.
     */
    private Map<String, String> ruleOwnersByIntegration(Map<String, JsonNode> integrationDocs) {
        Map<String, String> owners = new HashMap<>();
        integrationDocs
                .values()
                .forEach(
                        doc -> {
                            String title = doc.path(Constants.KEY_METADATA).path(Constants.KEY_TITLE).asText("");
                            if (title.isBlank()) {
                                return;
                            }
                            doc.path(Constants.KEY_RULES).forEach(rule -> owners.put(rule.asText(), title));
                        });
        return owners;
    }

    /**
     * Synchronizes Rules from the internal index to the Security Analytics Plugin. Supports both
     * Standard and Custom rules.
     *
     * <p>A rule whose {@code logsource.product} does not name the integration that lists it is held
     * back rather than sent, because Security Analytics would file its compiled query under a log
     * type that integration's detector does not read, and the sync would still report success. This
     * is the same invariant {@code TransportCreateRuleAction} enforces for user-created rules; CTI
     * content had nothing checking it.
     *
     * @param integrationDocs the integration document nodes already extracted by {@link
     *     #readIntegrationDocs()}, keyed by document ID, used to resolve which integration owns each
     *     rule. An empty map skips the ownership check.
     * @return {@code true} if every rule was sent successfully (or there was nothing to sync); {@code
     *     false} if the source index is missing or at least one item failed or was held back.
     */
    private boolean syncRules(Map<String, JsonNode> integrationDocs) {
        if (this.indexIsMissing(Constants.INDEX_RULES)) {
            log.log(
                    NodeShutdown.levelFor(Level.ERROR), Constants.E_LOG_SAP_INDEX_MISSING, "Rules", "rules");
            return false;
        }

        try {
            Map<String, Map<String, Object>> rules =
                    this.awaitResult(
                            l ->
                                    this.spaceService.getResourcesBySpace(
                                            Constants.INDEX_RULES, Space.STANDARD, DOCUMENT_ONLY_SOURCE, l));
            if (rules.isEmpty()) {
                log.debug(Constants.D_LOG_SAP_NOTHING_TO_SYNC, "rules");
                return true;
            }

            List<String> failed = Collections.synchronizedList(new ArrayList<>());
            Map<String, String> ruleOwners = this.ruleOwnersByIntegration(integrationDocs);
            Map<String, JsonNode> docs = new LinkedHashMap<>();
            rules.forEach(
                    (id, sourceMap) -> {
                        JsonNode doc = this.extractDocumentFromMap(sourceMap, id);
                        if (doc == null) {
                            return;
                        }
                        String owner = ruleOwners.get(id);
                        String product = ContentIndex.extractProduct(doc);
                        if (owner != null && !owner.equals(product)) {
                            log.error(Constants.E_LOG_RULE_PRODUCT_MISMATCH, id, product, owner);
                            failed.add(id);
                            return;
                        }
                        docs.put(id, doc);
                    });

            if (docs.isEmpty()) {
                if (!failed.isEmpty()) {
                    log.log(
                            NodeShutdown.levelFor(Level.ERROR),
                            Constants.E_LOG_SAP_PARTIAL,
                            failed.size(),
                            "rules",
                            Space.STANDARD,
                            failed);
                }
                return failed.isEmpty();
            }

            CountDownLatch latch = new CountDownLatch(docs.size());
            AtomicInteger sent = new AtomicInteger();

            docs.forEach(
                    (id, doc) -> {
                        this.securityAnalyticsService.upsertRule(
                                doc,
                                Space.STANDARD,
                                RestRequest.Method.POST,
                                ActionListener.wrap(
                                        response -> {
                                            sent.incrementAndGet();
                                            latch.countDown();
                                        },
                                        e -> {
                                            failed.add(id);
                                            log.debug(Constants.D_LOG_SAP_ITEM_FAILED, "Rule", id, e.getMessage());
                                            latch.countDown();
                                        }));
                    });

            boolean success = true;
            if (!latch.await(PluginSettings.getInstance().getSaSyncTimeoutSeconds(), TimeUnit.SECONDS)) {
                log.log(NodeShutdown.levelFor(Level.WARN), Constants.W_LOG_SAP_SYNC_TIMEOUT, "rules");
                success = false;
            }
            if (sent.get() > 0) {
                log.info(Constants.I_LOG_SAP_SUMMARY, sent.get(), docs.size(), "rules", Space.STANDARD);
            }
            if (!failed.isEmpty()) {
                log.log(
                        NodeShutdown.levelFor(Level.ERROR),
                        Constants.E_LOG_SAP_PARTIAL,
                        failed.size(),
                        "rules",
                        Space.STANDARD,
                        failed);
                success = false;
            }
            return success;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.log(
                    NodeShutdown.levelFor(Level.ERROR),
                    Constants.E_LOG_SAP_SYNC_INTERRUPTED,
                    "rules",
                    e.getMessage());
            return false;
        } catch (Exception e) {
            log.log(
                    NodeShutdown.levelFor(Level.ERROR),
                    Constants.E_LOG_SAP_SYNC_UNEXPECTED,
                    "rules",
                    e.getMessage());
            return false;
        }
    }

    /**
     * Synchronizes Threat Detectors to the Security Analytics Plugin. The first detector is created
     * sequentially to ensure the SAP detectors config index exists, then the remaining detectors are
     * created in parallel.
     *
     * @param integrationDocs the integration document nodes already extracted by {@link
     *     #readIntegrationDocs()}, keyed by document ID. Callers must only pass the documents of a
     *     read that completed: an empty map is reported as success ("no detectors to create"), so a
     *     failed read would silently look like a successful sync.
     * @return {@code true} if every detector was sent successfully (or there was nothing to sync);
     *     {@code false} if required source indices are missing or at least one item failed.
     */
    private boolean syncDetectors(Map<String, JsonNode> integrationDocs) {
        if (!(this.securityAnalyticsService instanceof SecurityAnalyticsServiceImpl sapService)) {
            return true;
        }
        // One read for every detector: the user's decisions live in a single registry document.
        Map<String, Boolean> detectorOverrides = new HashMap<>();
        try {
            UserOverrides overrides =
                    this.<UserOverrides>awaitResult(
                            l -> this.userOverridesService.read(Space.STANDARD.toString(), l));
            overrides
                    .getIntegrations()
                    .forEach(
                            override -> {
                                if (override.getDetectorEnabled() != null) {
                                    detectorOverrides.put(override.getId(), override.getDetectorEnabled());
                                }
                            });
        } catch (IOException e) {
            // Without the overrides every detector falls back to CTI's default, which is the state the
            // next sync will correct. Aborting here would leave the space without detectors instead.
            log.log(
                    NodeShutdown.levelFor(Level.ERROR),
                    Constants.E_LOG_USER_OVERRIDES_REGISTRY_READ_FAILED,
                    e.getMessage());
        }

        List<JsonNode> docs = new ArrayList<>();
        integrationDocs.forEach(
                (id, doc) -> {
                    if (sapService.buildDetectorRequest(doc, true, detectorOverrides.get(id)) != null) {
                        docs.add(doc);
                    }
                });

        if (docs.isEmpty()) {
            return true;
        }

        // detectors reference the wazuh-events-v5-* data streams as source indices, and Security
        // Analytics rejects detectors whose source indices do not exist.
        List<String> missingIndices = this.missingSourceIndices(docs);
        if (!missingIndices.isEmpty()) {
            log.log(
                    NodeShutdown.levelFor(Level.ERROR),
                    "Skipping detectors sync. Required source indices not found: {}",
                    String.join(", ", missingIndices));
            return false;
        }

        log.debug(Constants.D_LOG_SAP_DETECTORS_SYNCING, docs.size(), 1, docs.size() - 1);

        AtomicInteger sent = new AtomicInteger();
        List<String> failed = Collections.synchronizedList(new ArrayList<>());

        // Process the first detector sequentially to ensure the config index is created
        CountDownLatch firstLatch = new CountDownLatch(1);
        JsonNode firstDoc = docs.getFirst();
        String firstName = this.detectorTitle(firstDoc);
        this.securityAnalyticsService.upsertDetectorAsync(
                firstDoc,
                true,
                RestRequest.Method.POST,
                detectorOverrides.get(firstDoc.path(Constants.KEY_ID).asText()),
                ActionListener.wrap(
                        response -> {
                            sent.incrementAndGet();
                            firstLatch.countDown();
                        },
                        e -> {
                            failed.add(firstName);
                            log.debug(
                                    Constants.D_LOG_SAP_ITEM_FAILED,
                                    "Detector for integration",
                                    firstName,
                                    e.getMessage());
                            firstLatch.countDown();
                        }));

        try {
            if (!firstLatch.await(
                    PluginSettings.getInstance().getSaDetectorTimeoutSeconds(), TimeUnit.SECONDS)) {
                log.log(NodeShutdown.levelFor(Level.WARN), Constants.W_LOG_SAP_SYNC_TIMEOUT, "detectors");
                this.awaitInFlightDetectors(firstLatch);
                return false;
            }
        } catch (InterruptedException e) {
            log.log(NodeShutdown.levelFor(Level.ERROR), Constants.E_LOG_DETECTOR_WAIT_INTERRUPTED, e);
            Thread.currentThread().interrupt();
            return false;
        }

        // Process remaining detectors in parallel
        boolean timedOut = false;
        if (docs.size() > 1) {
            CountDownLatch parallelLatch = new CountDownLatch(docs.size() - 1);
            for (int i = 1; i < docs.size(); i++) {
                JsonNode doc = docs.get(i);
                String name = this.detectorTitle(doc);
                this.securityAnalyticsService.upsertDetectorAsync(
                        doc,
                        true,
                        RestRequest.Method.POST,
                        detectorOverrides.get(doc.path(Constants.KEY_ID).asText()),
                        ActionListener.wrap(
                                response -> {
                                    sent.incrementAndGet();
                                    parallelLatch.countDown();
                                },
                                e -> {
                                    failed.add(name);
                                    log.debug(
                                            Constants.D_LOG_SAP_ITEM_FAILED,
                                            "Detector for integration",
                                            name,
                                            e.getMessage());
                                    parallelLatch.countDown();
                                }));
            }

            try {
                if (!parallelLatch.await(60, TimeUnit.SECONDS)) {
                    log.log(NodeShutdown.levelFor(Level.WARN), Constants.W_LOG_SAP_SYNC_TIMEOUT, "detectors");
                    timedOut = true;
                    this.awaitInFlightDetectors(parallelLatch);
                }
            } catch (InterruptedException e) {
                log.log(NodeShutdown.levelFor(Level.ERROR), Constants.E_LOG_DETECTOR_WAIT_INTERRUPTED, e);
                Thread.currentThread().interrupt();
                timedOut = true;
            }
        }

        // One INFO summary instead of one line per item (per-item sends are at
        // DEBUG); skipped entirely when nothing was sent to keep no-op syncs quiet.
        if (sent.get() > 0) {
            log.info(Constants.I_LOG_SAP_SUMMARY, sent.get(), docs.size(), "detectors", Space.STANDARD);
        }
        if (!failed.isEmpty()) {
            log.log(
                    NodeShutdown.levelFor(Level.ERROR),
                    Constants.E_LOG_SAP_PARTIAL,
                    failed.size(),
                    "detectors",
                    Space.STANDARD,
                    failed);
        }
        return !timedOut && failed.isEmpty();
    }

    /**
     * Returns whether an integration that should have a detector has none in Security Analytics.
     * Detectors are looked up by id, which is their integration's id. Only the integrations that list
     * rules are looked up, and of those found missing, only one that would actually build a detector
     * counts: one whose rules are all disabled has none to begin with.
     *
     * <p>A failure to check is logged and reported as nothing missing, so the pass falls back to the
     * pending phases alone.
     *
     * @param sapService The Security Analytics service that builds the detector requests.
     * @param integrationDocs The integration documents, keyed by document ID.
     * @return {@code true} if at least one detector is missing.
     */
    private boolean detectorsMissing(
            SecurityAnalyticsServiceImpl sapService, Map<String, JsonNode> integrationDocs) {
        try {
            Map<String, JsonNode> candidates = new HashMap<>();
            integrationDocs
                    .values()
                    .forEach(
                            doc -> {
                                String id = doc.path(Constants.KEY_ID).asText("");
                                if (!id.isBlank() && !doc.path(Constants.KEY_RULES).isEmpty()) {
                                    candidates.put(id, doc);
                                }
                            });
            if (candidates.isEmpty()) {
                return false;
            }
            Set<String> absent =
                    this.<Set<String>>awaitResult(
                            l -> this.detectorLookupService.findMissingDetectors(candidates.keySet(), l));
            List<String> missing =
                    absent.stream()
                            .filter(id -> sapService.buildDetectorRequest(candidates.get(id), true, null) != null)
                            .sorted()
                            .toList();
            if (missing.isEmpty()) {
                return false;
            }
            log.warn(Constants.W_LOG_SAP_DETECTORS_MISSING, missing.size(), missing);
            return true;
        } catch (Exception e) {
            log.log(
                    NodeShutdown.levelFor(Level.WARN),
                    Constants.W_LOG_SAP_DETECTORS_CHECK_FAILED,
                    e.getMessage());
            return false;
        }
    }

    /**
     * Waits, up to {@link #DETECTOR_IN_FLIGHT_CAP_SECONDS}, for detector upserts that outlived the
     * sync timeout. The pass reports the timeout either way and asks for an immediate retry, but it
     * must not end while those upserts still run: ending it releases the catalog sync lock, and the
     * retry, or another node's pass, would upsert the same detectors concurrently. On a cluster with
     * no detectors yet, both upserts would take the create path and each create its own query index,
     * leaving one orphaned.
     *
     * @param latch The latch counting the upserts still running.
     */
    private void awaitInFlightDetectors(CountDownLatch latch) {
        try {
            if (!latch.await(DETECTOR_IN_FLIGHT_CAP_SECONDS, TimeUnit.SECONDS)) {
                log.log(
                        NodeShutdown.levelFor(Level.ERROR),
                        Constants.E_LOG_SAP_DETECTORS_STILL_IN_FLIGHT,
                        latch.getCount(),
                        DETECTOR_IN_FLIGHT_CAP_SECONDS);
            }
        } catch (InterruptedException e) {
            log.log(NodeShutdown.levelFor(Level.ERROR), Constants.E_LOG_DETECTOR_WAIT_INTERRUPTED, e);
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Deletes from Security Analytics the standard content CTI no longer publishes, and reports what
     * could not be deleted.
     *
     * <p>A failure that repeats would otherwise write one error line on every scheduled pass, by
     * default hourly, so it is reported in full the first time, the repeats stay at debug, and the
     * immediate retry is asked for only when the set of failures changes.
     */
    private void reconcileStandardSpace() {
        StandardSpaceReconciler.Result result;
        try {
            result = this.reconciler.reconcile();
        } catch (Exception e) {
            // Like the three sync phases, which each catch their own: the space hash, the engine
            // reload and the pending phases are written after this, and a pass that dies here would
            // skip them and report itself as failed although the content sync went through.
            log.log(
                    NodeShutdown.levelFor(Level.ERROR),
                    Constants.E_LOG_SAP_RECONCILE_UNEXPECTED,
                    e.getMessage(),
                    e);
            return;
        }

        if (result.isUnavailable()) {
            this.requestDeferredRetry(
                    "could not read what Security Analytics and the content hold: "
                            + result.unavailableCause());
        }
        if (result.deletedAnything()) {
            log.info(
                    Constants.I_LOG_SAP_RECONCILE_DELETED,
                    result.deletedDetectors(),
                    result.deletedRules(),
                    result.deletedIntegrations());
        }

        Set<String> pending = result.pending();
        if (pending.isEmpty()) {
            if (result.compared()) {
                this.reportedReconcileFailures = Collections.emptySet();
            }
            // A pass that abstained compared nothing, so it knows of no failure either way. Keeping
            // what was already reported is what stops an intermittent read from re-reporting the
            // same resources, and asking for an immediate retry, on every other pass.
            return;
        }
        if (pending.equals(this.reportedReconcileFailures)) {
            log.debug(Constants.D_LOG_SAP_RECONCILE_STILL_PENDING, pending.size());
            return;
        }
        log.log(
                NodeShutdown.levelFor(Level.ERROR),
                Constants.E_LOG_SAP_RECONCILE_PENDING,
                pending.size(),
                pending);
        this.reportedReconcileFailures = Set.copyOf(pending);
        this.requestImmediateRetry();
    }

    /**
     * Extracts the detector title from a document's metadata.
     *
     * @param doc The detector document.
     * @return The detector title, or "unknown" if it is not present.
     */
    private String detectorTitle(JsonNode doc) {
        return doc.has(Constants.KEY_METADATA)
                        && doc.get(Constants.KEY_METADATA).has(Constants.KEY_TITLE)
                ? doc.get(Constants.KEY_METADATA).get(Constants.KEY_TITLE).asText()
                : "unknown";
    }

    /**
     * Creates default policy documents for user spaces (draft, testing, custom) if they don't exist.
     */
    private void initializeSpaces() {
        try {
            this.<Void>awaitResult(l -> this.spaceService.initializeDefaultSpaces(l));
        } catch (IOException e) {
            log.log(
                    NodeShutdown.levelFor(Level.ERROR),
                    Constants.E_LOG_INITIALIZE_SPACE_FAILED,
                    "spaces",
                    e.getMessage());
        }
    }

    /**
     * Collects the detector source indices declared in the given integration documents and returns
     * those that do not exist in the cluster.
     *
     * @param docs integration documents potentially holding a {@code detector.source} array.
     * @return sorted list of missing source indices; empty if all exist.
     */
    List<String> missingSourceIndices(List<JsonNode> docs) {
        Set<String> sourceIndices = new TreeSet<>();
        for (JsonNode doc : docs) {
            JsonNode detector = doc.path(Constants.KEY_DETECTOR);
            if (detector.has(Constants.KEY_SOURCE) && detector.get(Constants.KEY_SOURCE).isArray()) {
                detector.get(Constants.KEY_SOURCE).forEach(source -> sourceIndices.add(source.asText()));
            }
        }

        List<String> missing = new ArrayList<>();
        for (String index : sourceIndices) {
            if (this.indexIsMissing(index)) {
                missing.add(index);
            }
        }
        return missing;
    }

    /**
     * Checks if the specified index exists in the cluster. Uses the resolve index API so the name may
     * be a plain index, an alias or a data stream (the indices exists API does not resolve data
     * streams, which would report the wazuh-events-v5-* streams as missing). Resolution failures are
     * treated as missing.
     *
     * @param indexName The name of the index, alias or data stream to check.
     * @return true if the name does not resolve to anything, false otherwise.
     */
    private boolean indexIsMissing(String indexName) {
        try {
            ResolveIndexAction.Request request = new ResolveIndexAction.Request(new String[] {indexName});
            ResolveIndexAction.Response response =
                    this.client.admin().indices().resolveIndex(request).actionGet();
            return response.getIndices().isEmpty()
                    && response.getAliases().isEmpty()
                    && response.getDataStreams().isEmpty();
        } catch (Exception e) {
            log.debug("Could not resolve index [{}]: {}", indexName, e.getMessage());
            return true;
        }
    }

    /**
     * Extracts the inner "document" object from the source wrapper.
     *
     * @param source The source JSON object (the wrapper containing metadata and the document).
     * @param hitId The ID of the hit, used for logging if the document field is missing.
     * @return The inner "document" {@link JsonNode}, or null if the key is missing.
     */
    private JsonNode extractDocument(JsonNode source, String hitId) {
        if (!source.has(Constants.KEY_DOCUMENT)) {
            log.warn(Constants.W_LOG_HIT_MISSING_DOCUMENT, hitId);
            return null;
        }
        return source.get(Constants.KEY_DOCUMENT);
    }

    /**
     * Extracts the inner "document" sub-map from a source map and converts only that sub-map to a
     * {@link JsonNode}, avoiding a full-source {@code valueToTree()} conversion.
     *
     * @param sourceMap The source map from the search hit.
     * @param hitId The ID of the hit, used for logging if the document field is missing.
     * @return The inner "document" as a {@link JsonNode}, or null if the key is missing.
     */
    private JsonNode extractDocumentFromMap(Map<String, Object> sourceMap, String hitId) {
        Object docObj = sourceMap.get(Constants.KEY_DOCUMENT);
        if (docObj == null) {
            log.warn(Constants.W_LOG_HIT_MISSING_DOCUMENT, hitId);
            return null;
        }
        return this.mapper.valueToTree(docObj);
    }
}
