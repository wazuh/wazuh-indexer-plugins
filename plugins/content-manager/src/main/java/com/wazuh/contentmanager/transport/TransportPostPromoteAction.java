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
package com.wazuh.contentmanager.transport;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.exc.ValueInstantiationException;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.ContextPreservingActionListener;
import org.opensearch.action.support.GroupedActionListener;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.rest.RestRequest;
import org.opensearch.tasks.Task;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import com.wazuh.contentmanager.action.MessageStatusResponse;
import com.wazuh.contentmanager.action.PostPromoteAction;
import com.wazuh.contentmanager.action.PostPromoteRequest;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.service.DetectorLookupService;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsService;
import com.wazuh.contentmanager.cti.catalog.service.SigmaFilterService;
import com.wazuh.contentmanager.cti.catalog.service.SpaceService;
import com.wazuh.contentmanager.cti.catalog.utils.DetectorRuleGuard;
import com.wazuh.contentmanager.cti.catalog.utils.SigmaFilterComposer;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.rest.model.SpaceDiff;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.securityanalytics.action.WRefreshDetectorsResponse;

/**
 * Transport action for POST /promote. Executes the full promotion process: validation, engine
 * check, consolidation to target space with rollback support.
 */
public class TransportPostPromoteAction
        extends HandledTransportAction<PostPromoteRequest, MessageStatusResponse> {

    private static final Logger log = LogManager.getLogger(TransportPostPromoteAction.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** All resource types in the order they should be processed during consolidation. */
    private static final List<String> APPLY_RESOURCE_TYPES =
            List.of(
                    Constants.KEY_POLICY,
                    Constants.KEY_INTEGRATIONS,
                    Constants.KEY_KVDBS,
                    Constants.KEY_DECODERS,
                    Constants.KEY_FILTERS,
                    Constants.KEY_RULES,
                    Constants.KEY_SIGMA_FILTERS);

    /** Resource types that support DELETE operations (policy cannot be deleted). */
    private static final List<String> DELETE_RESOURCE_TYPES =
            List.of(
                    Constants.KEY_INTEGRATIONS,
                    Constants.KEY_KVDBS,
                    Constants.KEY_DECODERS,
                    Constants.KEY_FILTERS,
                    Constants.KEY_RULES,
                    Constants.KEY_SIGMA_FILTERS);

    private final SpaceService spaceService;
    private final EngineService engine;
    private final SecurityAnalyticsService securityAnalyticsService;
    private final Client client;
    private final DetectorLookupService detectorLookupService;
    private SigmaFilterService sigmaFilterService;

    @Inject
    public TransportPostPromoteAction(
            TransportService transportService,
            ActionFilters actionFilters,
            SpaceService spaceService,
            EngineService engine,
            SecurityAnalyticsService securityAnalyticsService,
            Client client) {
        this(
                transportService,
                actionFilters,
                spaceService,
                engine,
                securityAnalyticsService,
                client,
                new DetectorLookupService(client));
    }

    /** Constructor with the detector lookup to use, for tests. */
    TransportPostPromoteAction(
            TransportService transportService,
            ActionFilters actionFilters,
            SpaceService spaceService,
            EngineService engine,
            SecurityAnalyticsService securityAnalyticsService,
            Client client,
            DetectorLookupService detectorLookupService) {
        super(PostPromoteAction.NAME, transportService, actionFilters, PostPromoteRequest::new);
        this.spaceService = spaceService;
        this.engine = engine;
        this.securityAnalyticsService = securityAnalyticsService;
        this.client = client;
        this.detectorLookupService = detectorLookupService;
        this.sigmaFilterService = new SigmaFilterService(client);
    }

    /** Injects a {@link SigmaFilterService} instance, used by tests to provide a mock. */
    void setSigmaFilterService(SigmaFilterService sigmaFilterService) {
        this.sigmaFilterService = sigmaFilterService;
    }

    // ── Entry point ──────────────────────────────────────────────────────────

    @Override
    protected void doExecute(
            Task task, PostPromoteRequest request, ActionListener<MessageStatusResponse> listener) {
        if (this.engine == null) {
            log.error(Constants.E_LOG_ENGINE_IS_NULL);
            listener.onResponse(
                    new MessageStatusResponse(
                            Constants.E_500_INTERNAL_SERVER_ERROR, RestStatus.INTERNAL_SERVER_ERROR));
            return;
        }

        String body = request.getBody();
        if (body == null || body.isBlank()) {
            listener.onResponse(
                    new MessageStatusResponse(Constants.E_400_INVALID_REQUEST_BODY, RestStatus.BAD_REQUEST));
            return;
        }

        try {
            SpaceDiff spaceDiff = MAPPER.readValue(body, SpaceDiff.class);
            this.validatePromoteRequest(spaceDiff);

            this.validateNoDetectorLeftEmptyAsync(
                    spaceDiff,
                    ActionListener.wrap(
                            rejection -> {
                                if (rejection != null) {
                                    log.warn(Constants.W_LOG_VALIDATION_FAILED, rejection);
                                    listener.onResponse(new MessageStatusResponse(rejection, RestStatus.BAD_REQUEST));
                                    return;
                                }
                                this.gatherPromotionDataAsync(spaceDiff, listener);
                            },
                            e -> respondWithDetectorGuardError(listener, e)));
        } catch (IllegalArgumentException e) {
            log.warn(Constants.W_LOG_VALIDATION_FAILED, e.getMessage());
            listener.onResponse(new MessageStatusResponse(e.getMessage(), RestStatus.BAD_REQUEST));
        } catch (ValueInstantiationException e) {
            log.warn(Constants.W_LOG_VALIDATION_FAILED, e.getMessage());
            String message = e.getCause() != null ? e.getCause().getMessage() : e.getMessage();
            listener.onResponse(new MessageStatusResponse(message, RestStatus.BAD_REQUEST));
        } catch (JsonProcessingException e) {
            // A body that is not JSON, an unknown key, or a field of the wrong shape. These are
            // the caller's errors, not the server's, and the Jackson message leaks class names,
            // so they get a 400 with the generic validation message (#1668). This is the only
            // IOException readValue can throw from a String, so no broader catch is needed.
            log.warn(Constants.W_LOG_VALIDATION_FAILED, e.getMessage());
            listener.onResponse(
                    new MessageStatusResponse(Constants.E_400_INVALID_REQUEST_BODY, RestStatus.BAD_REQUEST));
        }
    }

    // ── Gathering phase ──────────────────────────────────────────────────────

    private void gatherPromotionDataAsync(
            SpaceDiff spaceDiff, ActionListener<MessageStatusResponse> listener) {
        Space sourceSpace = spaceDiff.getSpace();
        Space targetSpace = sourceSpace.promote();
        SpaceDiff.Changes changes = spaceDiff.getChanges();

        this.spaceService.getPolicy(
                sourceSpace.toString(),
                ActionListener.wrap(
                        (Map<String, Object> policyDocument) -> {
                            if (policyDocument == null) {
                                respondWithError(
                                        listener,
                                        new IOException("Policy document not found for source space: " + sourceSpace));
                                return;
                            }

                            Map<String, Map<String, Object>> policyToApply = new HashMap<>();
                            Map<String, Map<String, Object>> integrationsToApply = new HashMap<>();
                            Map<String, Map<String, Object>> kvdbsToApply = new HashMap<>();
                            Map<String, Map<String, Object>> decodersToApply = new HashMap<>();
                            Map<String, Map<String, Object>> filtersToApply = new HashMap<>();
                            Map<String, Map<String, Object>> rulesToApply = new HashMap<>();
                            Map<String, Map<String, Object>> sigmaFiltersToApply = new HashMap<>();

                            Set<String> integrationsToDelete = new HashSet<>();
                            Set<String> kvdbsToDelete = new HashSet<>();
                            Set<String> decodersToDelete = new HashSet<>();
                            Set<String> filtersToDelete = new HashSet<>();
                            Set<String> rulesToDelete = new HashSet<>();
                            Set<String> sigmaFiltersToDelete = new HashSet<>();

                            List<ResourceChangeEntry> entries =
                                    List.of(
                                            new ResourceChangeEntry(
                                                    changes.getPolicy(),
                                                    Constants.KEY_POLICY,
                                                    policyToApply,
                                                    HashSet.newHashSet(0)),
                                            new ResourceChangeEntry(
                                                    changes.getIntegrations(),
                                                    Constants.KEY_INTEGRATIONS,
                                                    integrationsToApply,
                                                    integrationsToDelete),
                                            new ResourceChangeEntry(
                                                    changes.getKvdbs(), Constants.KEY_KVDBS, kvdbsToApply, kvdbsToDelete),
                                            new ResourceChangeEntry(
                                                    changes.getDecoders(),
                                                    Constants.KEY_DECODERS,
                                                    decodersToApply,
                                                    decodersToDelete),
                                            new ResourceChangeEntry(
                                                    changes.getFilters(),
                                                    Constants.KEY_FILTERS,
                                                    filtersToApply,
                                                    filtersToDelete),
                                            new ResourceChangeEntry(
                                                    changes.getRules(), Constants.KEY_RULES, rulesToApply, rulesToDelete),
                                            new ResourceChangeEntry(
                                                    changes.getSigmaFilters(),
                                                    Constants.KEY_SIGMA_FILTERS,
                                                    sigmaFiltersToApply,
                                                    sigmaFiltersToDelete));

                            ChangeCheck check = new ChangeCheck();
                            processAllResourceTypesAsync(
                                    entries,
                                    0,
                                    sourceSpace.toString(),
                                    targetSpace.toString(),
                                    check,
                                    ActionListener.wrap(
                                            v -> {
                                                if (respondToFailedCheck(check, listener)) {
                                                    return;
                                                }
                                                buildPayloadAndCapture(
                                                        policyDocument,
                                                        targetSpace,
                                                        policyToApply,
                                                        integrationsToApply,
                                                        kvdbsToApply,
                                                        decodersToApply,
                                                        filtersToApply,
                                                        rulesToApply,
                                                        sigmaFiltersToApply,
                                                        integrationsToDelete,
                                                        kvdbsToDelete,
                                                        decodersToDelete,
                                                        filtersToDelete,
                                                        rulesToDelete,
                                                        sigmaFiltersToDelete,
                                                        spaceDiff,
                                                        listener);
                                            },
                                            e -> respondWithError(listener, e)));
                        },
                        e -> respondWithError(listener, e)));
    }

    /**
     * Answers a promotion whose changes do not fit the spaces, and tells whether it did.
     *
     * <p>Called once the gathering phase has looked up every change and before anything is written,
     * so a rejected promotion leaves both spaces as they were. Ids missing from the space they must
     * be in come first: they are all named in a single {@code 400}, since they usually come from a
     * stale promotion preview and a fresh one fixes every one of them at once. Only when there is
     * none, an {@code add} of an id the target space already holds keeps its {@code 409}, reporting
     * the first one in processing order as it always did.
     *
     * <p>The check reflects the spaces as they were read: a change made to them between this check
     * and the consolidation is not detected.
     *
     * @param check the outcome of the gathering phase.
     * @param listener receives the {@code 400} or {@code 409}, if any.
     * @return {@code true} when the promotion was answered and must stop.
     */
    private boolean respondToFailedCheck(
            ChangeCheck check, ActionListener<MessageStatusResponse> listener) {
        if (!check.missing.isEmpty()) {
            String message =
                    String.format(
                            Locale.ROOT,
                            Constants.E_400_PROMOTION_STALE_CHANGES,
                            String.join("; ", check.missing));
            log.warn(Constants.W_LOG_VALIDATION_FAILED, message);
            listener.onResponse(new MessageStatusResponse(message, RestStatus.BAD_REQUEST));
            return true;
        }
        if (check.firstConflict != null) {
            respondWithError(
                    listener, new OpenSearchStatusException(check.firstConflict, RestStatus.CONFLICT));
            return true;
        }
        return false;
    }

    private void buildPayloadAndCapture(
            Map<String, Object> policyDocument,
            Space targetSpace,
            Map<String, Map<String, Object>> policyToApply,
            Map<String, Map<String, Object>> integrationsToApply,
            Map<String, Map<String, Object>> kvdbsToApply,
            Map<String, Map<String, Object>> decodersToApply,
            Map<String, Map<String, Object>> filtersToApply,
            Map<String, Map<String, Object>> rulesToApply,
            Map<String, Map<String, Object>> sigmaFiltersToApply,
            Set<String> integrationsToDelete,
            Set<String> kvdbsToDelete,
            Set<String> decodersToDelete,
            Set<String> filtersToDelete,
            Set<String> rulesToDelete,
            Set<String> sigmaFiltersToDelete,
            SpaceDiff spaceDiff,
            ActionListener<MessageStatusResponse> listener) {
        this.spaceService.buildEnginePayload(
                policyDocument,
                targetSpace.toString(),
                integrationsToApply,
                kvdbsToApply,
                decodersToApply,
                filtersToApply,
                integrationsToDelete,
                kvdbsToDelete,
                decodersToDelete,
                filtersToDelete,
                ActionListener.wrap(
                        (JsonNode enginePayload) -> {
                            PromotionContext context =
                                    new PromotionContext(
                                            enginePayload,
                                            policyToApply,
                                            integrationsToApply,
                                            kvdbsToApply,
                                            decodersToApply,
                                            filtersToApply,
                                            rulesToApply,
                                            sigmaFiltersToApply,
                                            integrationsToDelete,
                                            kvdbsToDelete,
                                            decodersToDelete,
                                            filtersToDelete,
                                            rulesToDelete,
                                            sigmaFiltersToDelete,
                                            targetSpace.toString());

                            captureAllOldVersionsAsync(
                                    context,
                                    APPLY_RESOURCE_TYPES,
                                    0,
                                    ActionListener.wrap(
                                            v ->
                                                    captureAllDeleteSnapshotsAsync(
                                                            context,
                                                            DELETE_RESOURCE_TYPES,
                                                            0,
                                                            ActionListener.wrap(
                                                                    v2 -> afterGatheringPhase(context, spaceDiff, listener),
                                                                    e -> respondWithError(listener, e))),
                                            e -> respondWithError(listener, e)));
                        },
                        e -> respondWithError(listener, e)));
    }

    // ── Process resource changes ─────────────────────────────────────────────

    private void processAllResourceTypesAsync(
            List<ResourceChangeEntry> entries,
            int idx,
            String sourceSpace,
            String targetSpace,
            ChangeCheck check,
            ActionListener<Void> listener) {
        if (idx >= entries.size()) {
            listener.onResponse(null);
            return;
        }
        ResourceChangeEntry entry = entries.get(idx);
        String indexName = this.spaceService.getIndexForResourceType(entry.resourceType);
        if (indexName == null) {
            listener.onFailure(
                    new IllegalArgumentException("Unknown resource type: " + entry.resourceType));
            return;
        }
        processResourceChangesAsync(
                entry.items,
                0,
                entry.resourceType,
                indexName,
                entry.resourcesToApply,
                entry.resourcesToDelete,
                sourceSpace,
                targetSpace,
                check,
                ActionListener.wrap(
                        v ->
                                processAllResourceTypesAsync(
                                        entries, idx + 1, sourceSpace, targetSpace, check, listener),
                        listener::onFailure));
    }

    private void processResourceChangesAsync(
            List<SpaceDiff.OperationItem> items,
            int idx,
            String resourceType,
            String indexName,
            Map<String, Map<String, Object>> resourcesToApply,
            Set<String> resourcesToDelete,
            String sourceSpace,
            String targetSpace,
            ChangeCheck check,
            ActionListener<Void> listener) {
        if (idx >= items.size()) {
            listener.onResponse(null);
            return;
        }
        SpaceDiff.OperationItem item = items.get(idx);
        String resourceId = item.getId();

        ActionListener<Void> next =
                ActionListener.wrap(
                        v ->
                                processResourceChangesAsync(
                                        items,
                                        idx + 1,
                                        resourceType,
                                        indexName,
                                        resourcesToApply,
                                        resourcesToDelete,
                                        sourceSpace,
                                        targetSpace,
                                        check,
                                        listener),
                        listener::onFailure);

        switch (item.getOperation()) {
            case ADD ->
                    processAddAsync(
                            resourceId,
                            indexName,
                            resourceType,
                            resourcesToApply,
                            sourceSpace,
                            targetSpace,
                            check,
                            next);
            case UPDATE ->
                    processUpdateAsync(
                            resourceId,
                            resourceType,
                            indexName,
                            resourcesToApply,
                            sourceSpace,
                            targetSpace,
                            check,
                            next);
            case REMOVE ->
                    processRemoveAsync(
                            resourceId, resourceType, indexName, resourcesToDelete, targetSpace, check, next);
        }
    }

    /**
     * Stages an {@code add}. An id missing from the source space is recorded in {@code check} and the
     * target space is not looked at; an id the target space already holds is recorded as a conflict.
     */
    private void processAddAsync(
            String resourceId,
            String indexName,
            String resourceType,
            Map<String, Map<String, Object>> resourcesToApply,
            String sourceSpace,
            String targetSpace,
            ChangeCheck check,
            ActionListener<Void> listener) {
        this.spaceService.getDocumentAsync(
                indexName,
                sourceSpace,
                resourceId,
                ActionListener.wrap(
                        (Map<String, Object> sourceDoc) -> {
                            if (sourceDoc == null) {
                                check.notInSpace(resourceType, SpaceDiff.Operation.ADD, resourceId, sourceSpace);
                                listener.onResponse(null);
                                return;
                            }
                            validateSourceSpace(sourceDoc, resourceId, sourceSpace);

                            this.spaceService.getDocumentAsync(
                                    indexName,
                                    targetSpace,
                                    resourceId,
                                    ActionListener.wrap(
                                            (Map<String, Object> targetDoc) -> {
                                                if (targetDoc != null) {
                                                    @SuppressWarnings("unchecked")
                                                    Map<String, String> targetDocSpace =
                                                            (Map<String, String>)
                                                                    targetDoc.getOrDefault(Constants.KEY_SPACE, new HashMap<>());
                                                    String targetDocSpaceName = targetDocSpace.get(Constants.KEY_NAME);
                                                    if (targetSpace.equals(targetDocSpaceName)) {
                                                        check.conflict(
                                                                "Resource '"
                                                                        + resourceId
                                                                        + "' already exists in target space '"
                                                                        + targetSpace
                                                                        + "', use UPDATE operation instead");
                                                        listener.onResponse(null);
                                                        return;
                                                    }
                                                }
                                                resourcesToApply.put(resourceId, sourceDoc);
                                                listener.onResponse(null);
                                            },
                                            listener::onFailure));
                        },
                        listener::onFailure));
    }

    /**
     * Stages an {@code update}. An id missing from the source space, or present there but missing
     * from the target space, is recorded in {@code check}: an update never creates a resource.
     *
     * <p>The policy is left out of that check: its id is matched against the source space's policy
     * (see {@link #processPolicyUpdateAsync}) and the target policy is resolved by space, which
     * always holds one.
     */
    private void processUpdateAsync(
            String resourceId,
            String resourceType,
            String indexName,
            Map<String, Map<String, Object>> resourcesToApply,
            String sourceSpace,
            String targetSpace,
            ChangeCheck check,
            ActionListener<Void> listener) {
        if (resourceType.equals(Constants.KEY_POLICY)) {
            processPolicyUpdateAsync(
                    resourceId,
                    sourceSpace,
                    ActionListener.wrap(
                            (Map<String, Object> sourcePolicy) -> {
                                if (sourcePolicy == null) {
                                    listener.onFailure(
                                            new IOException(
                                                    "Resource '"
                                                            + resourceId
                                                            + "' not found in "
                                                            + resourceType
                                                            + " for UPDATE operation"));
                                    return;
                                }
                                validateSourceSpace(sourcePolicy, resourceId, sourceSpace);
                                resourcesToApply.put(resourceId, sourcePolicy);
                                listener.onResponse(null);
                            },
                            listener::onFailure));
            return;
        }

        this.spaceService.getDocumentAsync(
                indexName,
                sourceSpace,
                resourceId,
                ActionListener.wrap(
                        (Map<String, Object> sourceDoc) -> {
                            if (sourceDoc == null) {
                                check.notInSpace(resourceType, SpaceDiff.Operation.UPDATE, resourceId, sourceSpace);
                                listener.onResponse(null);
                                return;
                            }
                            validateSourceSpace(sourceDoc, resourceId, sourceSpace);

                            this.spaceService.getDocumentAsync(
                                    indexName,
                                    targetSpace,
                                    resourceId,
                                    ActionListener.wrap(
                                            (Map<String, Object> targetDoc) -> {
                                                if (targetDoc == null) {
                                                    check.updateNotInTarget(resourceType, resourceId, targetSpace);
                                                } else {
                                                    resourcesToApply.put(resourceId, sourceDoc);
                                                }
                                                listener.onResponse(null);
                                            },
                                            listener::onFailure));
                        },
                        listener::onFailure));
    }

    /**
     * Loads the source space's policy for promotion, rejecting the request when its {@code id} is not
     * that policy's {@code document.id} — the id the promotion preview hands out.
     *
     * <p>The policy itself is resolved by space, so the {@code id} plays no part in what gets
     * promoted — but the consolidation step used to resolve the target document by (space, {@code
     * document.id}), and an {@code id} that matched nothing there indexed the promoted policy as a
     * second policy document for the target space, which the managers' engine content sync then
     * rejects ("expected 1, got 2") on every cycle with nothing reported to the caller
     * (wazuh-indexer#2006). The write path now resolves the target policy by space too, so the only
     * thing a mismatched {@code id} can mean is a broken client, and it is answered with a 400.
     */
    private void processPolicyUpdateAsync(
            String resourceId, String sourceSpace, ActionListener<Map<String, Object>> docListener) {
        this.spaceService.getPolicy(
                sourceSpace,
                ActionListener.wrap(
                        (Map<String, Object> sourcePolicy) -> {
                            if (sourcePolicy == null) {
                                docListener.onResponse(null);
                                return;
                            }
                            String policyId = documentIdOf(sourcePolicy);
                            if (!resourceId.equals(policyId)) {
                                docListener.onFailure(
                                        new OpenSearchStatusException(
                                                String.format(
                                                        Locale.ROOT,
                                                        Constants.E_400_POLICY_ID_MISMATCH,
                                                        resourceId,
                                                        sourceSpace,
                                                        policyId),
                                                RestStatus.BAD_REQUEST));
                                return;
                            }
                            docListener.onResponse(sourcePolicy);
                        },
                        docListener::onFailure));
    }

    /** Returns the {@code document.id} of a resource, or {@code null} when it has none. */
    private static String documentIdOf(Map<String, Object> source) {
        if (source.get(Constants.KEY_DOCUMENT) instanceof Map<?, ?> document) {
            Object id = document.get(Constants.KEY_ID);
            return id instanceof String ? (String) id : null;
        }
        return null;
    }

    /** Stages a {@code remove}. An id missing from the target space is recorded in {@code check}. */
    private void processRemoveAsync(
            String resourceId,
            String resourceType,
            String indexName,
            Set<String> resourcesToDelete,
            String targetSpace,
            ChangeCheck check,
            ActionListener<Void> listener) {
        this.spaceService.getDocumentAsync(
                indexName,
                targetSpace,
                resourceId,
                ActionListener.wrap(
                        (Map<String, Object> targetDoc) -> {
                            if (targetDoc == null) {
                                check.notInSpace(resourceType, SpaceDiff.Operation.REMOVE, resourceId, targetSpace);
                                listener.onResponse(null);
                                return;
                            }
                            @SuppressWarnings("unchecked")
                            Map<String, String> targetDocSpace =
                                    (Map<String, String>)
                                            targetDoc.getOrDefault(Constants.KEY_SPACE, new HashMap<>());
                            String targetDocSpaceName = targetDocSpace.get(Constants.KEY_NAME);
                            if (!targetSpace.equals(targetDocSpaceName)) {
                                log.warn(
                                        Constants.W_LOG_RESOURCE_NOT_IN_TARGET_SPACE,
                                        resourceId,
                                        targetDocSpaceName,
                                        targetSpace);
                            }
                            resourcesToDelete.add(resourceId);
                            log.debug(Constants.D_LOG_RESOURCE_MARKED_FOR_DELETION, resourceId, targetSpace);
                            listener.onResponse(null);
                        },
                        listener::onFailure));
    }

    @SuppressWarnings("unchecked")
    private static void validateSourceSpace(
            Map<String, Object> sourceDoc, String resourceId, String sourceSpace) {
        Map<String, String> sourceDocSpace =
                (Map<String, String>) sourceDoc.getOrDefault(Constants.KEY_SPACE, new HashMap<>());
        String docSpace = sourceDocSpace.get(Constants.KEY_NAME);
        if (!sourceSpace.equals(docSpace)) {
            throw new IllegalArgumentException(
                    "Resource '"
                            + resourceId
                            + "' is in space '"
                            + docSpace
                            + "', expected source space '"
                            + sourceSpace
                            + "'");
        }
    }

    // ── Capture old versions / delete snapshots ──────────────────────────────

    private void captureAllOldVersionsAsync(
            PromotionContext context, List<String> types, int typeIdx, ActionListener<Void> listener) {
        if (typeIdx >= types.size()) {
            listener.onResponse(null);
            return;
        }
        String resourceType = types.get(typeIdx);
        Map<String, Map<String, Object>> resourcesToApply = context.getApplyMap(resourceType);
        if (resourcesToApply.isEmpty()) {
            captureAllOldVersionsAsync(context, types, typeIdx + 1, listener);
            return;
        }
        String indexName = this.spaceService.getIndexForResourceType(resourceType);
        Map<String, Map<String, Object>> dest =
                context.oldVersions.computeIfAbsent(resourceType, k -> new HashMap<>());
        List<String> docIds = new ArrayList<>(resourcesToApply.keySet());

        captureOldVersionsForTypeAsync(
                context,
                resourceType,
                indexName,
                docIds,
                0,
                dest,
                ActionListener.wrap(
                        v -> captureAllOldVersionsAsync(context, types, typeIdx + 1, listener),
                        listener::onFailure));
    }

    private void captureOldVersionsForTypeAsync(
            PromotionContext context,
            String resourceType,
            String indexName,
            List<String> docIds,
            int idx,
            Map<String, Map<String, Object>> dest,
            ActionListener<Void> listener) {
        if (idx >= docIds.size()) {
            listener.onResponse(null);
            return;
        }
        String docId = docIds.get(idx);
        ActionListener<Map<String, Object>> docListener =
                ActionListener.wrap(
                        (Map<String, Object> existing) -> {
                            dest.put(docId, existing);
                            captureOldVersionsForTypeAsync(
                                    context, resourceType, indexName, docIds, idx + 1, dest, listener);
                        },
                        e -> {
                            log.warn(
                                    Constants.W_LOG_SNAPSHOT_OLD_VERSION_FAILED, docId, resourceType, e.getMessage());
                            listener.onFailure(e);
                        });

        if (resourceType.equals(Constants.KEY_POLICY)) {
            this.spaceService.getPolicy(context.targetSpace, docListener);
        } else {
            this.spaceService.getDocumentAsync(indexName, context.targetSpace, docId, docListener);
        }
    }

    private void captureAllDeleteSnapshotsAsync(
            PromotionContext context, List<String> types, int typeIdx, ActionListener<Void> listener) {
        if (typeIdx >= types.size()) {
            listener.onResponse(null);
            return;
        }
        String resourceType = types.get(typeIdx);
        Set<String> idsToDelete = context.getDeleteSet(resourceType);
        if (idsToDelete.isEmpty()) {
            captureAllDeleteSnapshotsAsync(context, types, typeIdx + 1, listener);
            return;
        }
        String indexName = this.spaceService.getIndexForResourceType(resourceType);
        Map<String, Map<String, Object>> dest =
                context.deleteSnapshots.computeIfAbsent(resourceType, k -> new HashMap<>());
        List<String> docIds = new ArrayList<>(idsToDelete);

        captureDeleteSnapshotsForTypeAsync(
                context,
                resourceType,
                indexName,
                docIds,
                0,
                dest,
                ActionListener.wrap(
                        v -> captureAllDeleteSnapshotsAsync(context, types, typeIdx + 1, listener),
                        listener::onFailure));
    }

    private void captureDeleteSnapshotsForTypeAsync(
            PromotionContext context,
            String resourceType,
            String indexName,
            List<String> docIds,
            int idx,
            Map<String, Map<String, Object>> dest,
            ActionListener<Void> listener) {
        if (idx >= docIds.size()) {
            listener.onResponse(null);
            return;
        }
        String docId = docIds.get(idx);
        this.spaceService.getDocumentAsync(
                indexName,
                context.targetSpace,
                docId,
                ActionListener.wrap(
                        (Map<String, Object> existing) -> {
                            if (existing != null) {
                                dest.put(docId, existing);
                            }
                            captureDeleteSnapshotsForTypeAsync(
                                    context, resourceType, indexName, docIds, idx + 1, dest, listener);
                        },
                        e -> {
                            log.error(
                                    Constants.E_LOG_SNAPSHOT_DELETE_TARGET_FAILED,
                                    docId,
                                    resourceType,
                                    e.getMessage());
                            listener.onFailure(e);
                        }));
    }

    // ── After gathering: engine validation ───────────────────────────────────

    private void afterGatheringPhase(
            PromotionContext context,
            SpaceDiff spaceDiff,
            ActionListener<MessageStatusResponse> listener) {
        Space targetSpace = spaceDiff.getSpace().promote();

        this.validateNoLogTypeInUseRenamedAsync(
                context,
                targetSpace,
                ActionListener.wrap(
                        rejection -> {
                            if (rejection != null) {
                                log.warn(Constants.W_LOG_VALIDATION_FAILED, rejection);
                                listener.onResponse(new MessageStatusResponse(rejection, RestStatus.BAD_REQUEST));
                                return;
                            }
                            this.validateWithEngineAndConsolidate(context, targetSpace, listener);
                        },
                        e -> respondWithDetectorGuardError(listener, e)));
    }

    private void validateWithEngineAndConsolidate(
            PromotionContext context, Space targetSpace, ActionListener<MessageStatusResponse> listener) {
        if ((targetSpace == Space.TEST || targetSpace == Space.CUSTOM)
                && this.hasEngineRelatedChanges(context)) {
            invokeEngineAndConsolidate(context, targetSpace, listener);
            return;
        }

        if (targetSpace == Space.TEST || targetSpace == Space.CUSTOM) {
            this.spaceService.hasEngineResourcesAsync(
                    targetSpace,
                    ActionListener.wrap(
                            (Boolean hasResources) -> {
                                if (hasResources) {
                                    invokeEngineAndConsolidate(context, targetSpace, listener);
                                } else {
                                    consolidateChangesAsync(context, listener);
                                }
                            },
                            e -> respondWithError(listener, e)));
        } else {
            consolidateChangesAsync(context, listener);
        }
    }

    private void invokeEngineAndConsolidate(
            PromotionContext context, Space targetSpace, ActionListener<MessageStatusResponse> listener) {
        this.engine.promoteAsync(
                context.enginePayload,
                ActionListener.wrap(
                        engineResponse -> {
                            if (engineResponse.getStatus() != RestStatus.OK.getStatus()
                                    && engineResponse.getStatus() != RestStatus.ACCEPTED.getStatus()) {
                                if (engineResponse.getStatus() < 500) {
                                    log.warn(Constants.W_LOG_VALIDATION_FAILED, engineResponse.getMessage());
                                } else {
                                    log.error(Constants.W_LOG_VALIDATION_FAILED, engineResponse.getMessage());
                                }
                                try {
                                    log.debug(
                                            Constants.D_LOG_ENGINE_REJECTED_PAYLOAD,
                                            MAPPER.writeValueAsString(context.enginePayload));
                                } catch (IOException ignored) {
                                }
                                listener.onResponse(
                                        new MessageStatusResponse(
                                                engineResponse.getMessage(),
                                                RestStatus.fromCode(engineResponse.getStatus())));
                                return;
                            }
                            log.debug(Constants.D_LOG_ENGINE_VALIDATION_COMPLETE, targetSpace);
                            context.engineLoaded = true;
                            consolidateChangesAsync(context, listener);
                        },
                        listener::onFailure));
    }

    // ── Consolidation phase ──────────────────────────────────────────────────

    private void consolidateChangesAsync(
            PromotionContext context, ActionListener<MessageStatusResponse> listener) {
        applyResourceTypesAsync(
                context,
                APPLY_RESOURCE_TYPES,
                0,
                ActionListener.wrap(
                        v ->
                                deleteResourceTypesAsync(
                                        context,
                                        DELETE_RESOURCE_TYPES,
                                        0,
                                        ActionListener.wrap(
                                                v2 ->
                                                        sapSyncAsync(
                                                                context,
                                                                ActionListener.wrap(
                                                                        v3 -> {
                                                                            if (context.sapRefusals.isEmpty()) {
                                                                                this.afterConsolidationPhase(context, listener);
                                                                            } else {
                                                                                this.rollbackAfterSapRefusals(context, listener);
                                                                            }
                                                                        },
                                                                        e -> this.rollbackAndFail(context, e, listener))),
                                                e -> rollbackAndFail(context, e, listener))),
                        e -> rollbackAndFail(context, e, listener)));
    }

    private void applyResourceTypesAsync(
            PromotionContext context, List<String> types, int idx, ActionListener<Void> listener) {
        if (idx >= types.size()) {
            listener.onResponse(null);
            return;
        }
        String type = types.get(idx);
        Map<String, Map<String, Object>> resources = context.getApplyMap(type);
        if (resources.isEmpty()) {
            applyResourceTypesAsync(context, types, idx + 1, listener);
            return;
        }
        this.spaceService.promoteSpaceAsync(
                this.spaceService.getIndexForResourceType(type),
                resources,
                context.targetSpace,
                ActionListener.wrap(
                        v -> {
                            context.rollbackSteps.add(new RollbackStep(RollbackStep.Kind.APPLY, type));
                            applyResourceTypesAsync(context, types, idx + 1, listener);
                        },
                        listener::onFailure));
    }

    private void deleteResourceTypesAsync(
            PromotionContext context, List<String> types, int idx, ActionListener<Void> listener) {
        if (idx >= types.size()) {
            listener.onResponse(null);
            return;
        }
        String type = types.get(idx);
        Set<String> ids = context.getDeleteSet(type);
        if (ids.isEmpty()) {
            deleteResourceTypesAsync(context, types, idx + 1, listener);
            return;
        }
        this.spaceService.deleteResourcesAsync(
                this.spaceService.getIndexForResourceType(type),
                ids,
                context.targetSpace,
                ActionListener.wrap(
                        v -> {
                            context.rollbackSteps.add(new RollbackStep(RollbackStep.Kind.DELETE, type));
                            deleteResourceTypesAsync(context, types, idx + 1, listener);
                        },
                        listener::onFailure));
    }

    // ── SAP synchronization ──────────────────────────────────────────────────

    /**
     * Sends the promoted rules and integrations to Security Analytics, one at a time. A resource that
     * Security Analytics refuses (see {@link #isRefusal}), or a rule it cannot store (see {@link
     * #isRuleRejection}), is recorded in {@link PromotionContext#sapRefusals} and the sync goes on
     * with the next one, so the answer can name every refused resource; the caller rolls the
     * promotion back when any was refused, because the user may not make that change or the detectors
     * would keep the old rule. Other failures are only logged. The resources Security Analytics
     * deleted are recorded in {@link PromotionContext#sapDeleted}, for the rollback to restore.
     */
    private void sapSyncAsync(PromotionContext context, ActionListener<Void> listener) {
        this.recordDetectorsOfRemovedRulesAsync(
                context,
                ActionListener.wrap(v -> this.sapSyncChangesAsync(context, listener), listener::onFailure));
    }

    /**
     * Records, for each rule a promotion into {@code custom} removes, the detectors that use it.
     *
     * <p>Deleting the custom copy of a rule from Security Analytics also removes it from every
     * detector that uses it. If the promotion is rolled back afterwards, the rule is created again
     * and added back to these detectors (see {@link #restoreSapDeletedEntryAsync}). The detectors are
     * read before any Security Analytics change, so a failed read fails the promotion while there is
     * still nothing to undo there. Other target spaces are not read: detectors only use the custom
     * copies of rules.
     */
    private void recordDetectorsOfRemovedRulesAsync(
            PromotionContext context, ActionListener<Void> listener) {
        if (Space.fromValue(context.targetSpace) != Space.CUSTOM || context.rulesToDelete.isEmpty()) {
            listener.onResponse(null);
            return;
        }
        this.detectorLookupService.findAllDetectorsUsingRules(
                context.rulesToDelete,
                ActionListener.wrap(
                        detectors -> {
                            for (DetectorLookupService.DetectorRules detector : detectors) {
                                for (String ruleId : detector.ruleIds()) {
                                    if (context.rulesToDelete.contains(ruleId)) {
                                        context
                                                .ruleDetectors
                                                .computeIfAbsent(ruleId, k -> new ArrayList<>())
                                                .add(detector.id());
                                    }
                                }
                            }
                            listener.onResponse(null);
                        },
                        listener::onFailure));
    }

    private void sapSyncChangesAsync(PromotionContext context, ActionListener<Void> listener) {
        List<String> rulesToDelete = new ArrayList<>(context.rulesToDelete);
        List<String> integrationsToDelete = new ArrayList<>(context.integrationsToDelete);

        this.sapDeleteAsync(
                context,
                rulesToDelete,
                0,
                "rule",
                ActionListener.wrap(
                        v ->
                                this.sapDeleteAsync(
                                        context,
                                        integrationsToDelete,
                                        0,
                                        "integration",
                                        ActionListener.wrap(
                                                v2 ->
                                                        this.upsertSapResourcesAsync(
                                                                context,
                                                                context.integrationsToApply,
                                                                Constants.KEY_INTEGRATIONS,
                                                                ActionListener.wrap(
                                                                        v3 ->
                                                                                this.upsertSapResourcesAsync(
                                                                                        context,
                                                                                        context.rulesToApply,
                                                                                        Constants.KEY_RULES,
                                                                                        ActionListener.wrap(
                                                                                                v4 ->
                                                                                                        this.resyncSigmaFilterTargetsAsync(
                                                                                                                context, listener),
                                                                                                listener::onFailure)),
                                                                        listener::onFailure)),
                                                listener::onFailure)),
                        listener::onFailure));
    }

    private void sapDeleteAsync(
            PromotionContext context,
            List<String> ids,
            int idx,
            String kind,
            ActionListener<Void> listener) {
        if (idx >= ids.size()) {
            listener.onResponse(null);
            return;
        }
        String id = ids.get(idx);
        ActionListener<ActionResponse> itemListener =
                ActionListener.wrap(
                        r -> {
                            context.sapDeleted.add(kind + " " + id);
                            this.sapDeleteAsync(context, ids, idx + 1, kind, listener);
                        },
                        e -> {
                            log.warn(
                                    Constants.W_LOG_SAP_DELETE_RESOURCE_FAILED,
                                    kind,
                                    id,
                                    context.targetSpace,
                                    e.getMessage());
                            if (TransportPostPromoteAction.isRefusal(e)) {
                                context.sapRefusals.put(kind + " " + id, e);
                            }
                            this.sapDeleteAsync(context, ids, idx + 1, kind, listener);
                        });

        Space targetSpaceEnum = Space.fromValue(context.targetSpace);
        if ("rule".equals(kind)) {
            this.securityAnalyticsService.deleteRule(id, targetSpaceEnum, itemListener);
        } else {
            this.securityAnalyticsService.deleteIntegration(id, targetSpaceEnum, itemListener);
        }
    }

    private void upsertSapResourcesAsync(
            PromotionContext context,
            Map<String, Map<String, Object>> resources,
            String resourceType,
            ActionListener<Void> listener) {
        List<Map.Entry<String, Map<String, Object>>> entries = new ArrayList<>(resources.entrySet());
        this.upsertSapEntryAsync(context, entries, 0, resourceType, listener);
    }

    private void upsertSapEntryAsync(
            PromotionContext context,
            List<Map.Entry<String, Map<String, Object>>> entries,
            int idx,
            String resourceType,
            ActionListener<Void> listener) {
        if (idx >= entries.size()) {
            listener.onResponse(null);
            return;
        }
        Map.Entry<String, Map<String, Object>> entry = entries.get(idx);
        Map<String, Object> doc = entry.getValue();

        if (!doc.containsKey(Constants.KEY_DOCUMENT)) {
            this.upsertSapEntryAsync(context, entries, idx + 1, resourceType, listener);
            return;
        }

        @SuppressWarnings("unchecked")
        Map<String, Object> document = (Map<String, Object>) doc.get(Constants.KEY_DOCUMENT);
        RestRequest.Method method =
                context.oldVersions.getOrDefault(resourceType, Collections.emptyMap()).get(entry.getKey())
                                == null
                        ? RestRequest.Method.POST
                        : RestRequest.Method.PUT;

        ActionListener<ActionResponse> itemListener =
                ActionListener.wrap(
                        r -> this.upsertSapEntryAsync(context, entries, idx + 1, resourceType, listener),
                        e -> {
                            log.warn(
                                    Constants.W_LOG_SAP_SYNC_RESOURCE_FAILED,
                                    resourceType,
                                    entry.getKey(),
                                    context.targetSpace,
                                    e.getMessage());
                            if (TransportPostPromoteAction.isRefusal(e)
                                    || (!Constants.KEY_INTEGRATIONS.equals(resourceType)
                                            && TransportPostPromoteAction.isRuleRejection(e))) {
                                context.sapRefusals.put(
                                        TransportPostPromoteAction.sapKey(resourceType, entry.getKey()), e);
                            }
                            this.upsertSapEntryAsync(context, entries, idx + 1, resourceType, listener);
                        });

        Space targetSpaceEnum = Space.fromValue(context.targetSpace);
        if (Constants.KEY_INTEGRATIONS.equals(resourceType)) {
            this.securityAnalyticsService.upsertIntegration(
                    MAPPER.valueToTree(document), targetSpaceEnum, method, itemListener);
        } else {
            this.upsertSapRule(
                    MAPPER.valueToTree(document), targetSpaceEnum, method, false, itemListener);
        }
    }

    /**
     * Sends a rule to Security Analytics. A Standard or Custom rule is sent with the Custom Sigma
     * filters that target it applied, as the CTI sync sends the Standard ones; the rule document
     * itself is not rewritten.
     */
    private void upsertSapRule(
            JsonNode rule,
            Space space,
            RestRequest.Method method,
            boolean skipDetectorRebuild,
            ActionListener<ActionResponse> listener) {
        if (space != Space.CUSTOM && space != Space.STANDARD) {
            this.securityAnalyticsService.upsertRule(rule, space, method, skipDetectorRebuild, listener);
            return;
        }
        this.sigmaFilterService.filtersByRule(
                Space.CUSTOM,
                List.of(rule.path(Constants.KEY_ID).asText()),
                ActionListener.wrap(
                        filters ->
                                this.securityAnalyticsService.upsertRule(
                                        SigmaFilterComposer.applyOrKeep(rule, filters),
                                        space,
                                        method,
                                        skipDetectorRebuild,
                                        listener),
                        listener::onFailure));
    }

    /**
     * After Sigma filters change in the Custom space, re-sends every rule they target or targeted,
     * with the Custom filters now in place, then rebuilds each affected detector once. The rules
     * promoted by the same request were already sent with their filters, and are left out.
     * Best-effort, like the rest of the Security Analytics sync.
     */
    private void resyncSigmaFilterTargetsAsync(
            PromotionContext context, ActionListener<Void> listener) {
        Space targetSpace = Space.fromValue(context.targetSpace);
        Set<String> ruleIds = new HashSet<>();
        if (targetSpace == Space.CUSTOM) {
            List<Map<String, Object>> changed = new ArrayList<>(context.sigmaFiltersToApply.values());
            changed.addAll(
                    context
                            .oldVersions
                            .getOrDefault(Constants.KEY_SIGMA_FILTERS, Collections.emptyMap())
                            .values());
            changed.addAll(
                    context
                            .deleteSnapshots
                            .getOrDefault(Constants.KEY_SIGMA_FILTERS, Collections.emptyMap())
                            .values());
            for (Map<String, Object> filter : changed) {
                if (filter != null) {
                    MAPPER
                            .valueToTree(filter)
                            .path(Constants.KEY_DOCUMENT)
                            .path(Constants.KEY_FILTER)
                            .path(Constants.KEY_RULES)
                            .forEach(id -> ruleIds.add(id.asText()));
                }
            }
            ruleIds.removeAll(context.rulesToApply.keySet());
        }
        if (ruleIds.isEmpty()) {
            listener.onResponse(null);
            return;
        }
        ActionListener<Void> done =
                ActionListener.wrap(
                        v -> listener.onResponse(null),
                        e -> {
                            log.warn(
                                    Constants.W_LOG_SAP_SYNC_RESOURCE_FAILED,
                                    "rules",
                                    ruleIds,
                                    targetSpace,
                                    e.getMessage());
                            listener.onResponse(null);
                        });
        this.sigmaFilterService.findRulesInSpace(
                ruleIds,
                Space.CUSTOM,
                ActionListener.wrap(
                        customRules ->
                                this.sigmaFilterService.findRulesInSpace(
                                        ruleIds,
                                        Space.STANDARD,
                                        ActionListener.wrap(
                                                standardRules -> {
                                                    List<Map.Entry<Space, JsonNode>> sends = new ArrayList<>();
                                                    customRules.values().forEach(r -> sends.add(Map.entry(Space.CUSTOM, r)));
                                                    standardRules
                                                            .values()
                                                            .forEach(r -> sends.add(Map.entry(Space.STANDARD, r)));
                                                    this.resendRulesThenRefresh(context, sends, done);
                                                },
                                                done::onFailure)),
                        done::onFailure));
    }

    /**
     * Re-sends the rules without rebuilding their detectors, then rebuilds each detector once. A rule
     * or a detector rebuild Security Analytics refuses, and a detector it reports it could not
     * rebuild, is recorded in {@link PromotionContext#sapRefusals}, so the promotion is rolled back
     * and answered with the refusal, as for the rules the promotion itself sends.
     */
    private void resendRulesThenRefresh(
            PromotionContext context,
            List<Map.Entry<Space, JsonNode>> rules,
            ActionListener<Void> listener) {
        if (rules.isEmpty()) {
            listener.onResponse(null);
            return;
        }
        Set<String> ids = new HashSet<>();
        GroupedActionListener<Void> group =
                new GroupedActionListener<>(
                        ActionListener.wrap(
                                v ->
                                        this.securityAnalyticsService.refreshDetectors(
                                                new ArrayList<>(ids),
                                                ActionListener.wrap(
                                                        r -> {
                                                            Exception failed = TransportPostPromoteAction.detectorsNotRebuilt(r);
                                                            if (failed == null) {
                                                                listener.onResponse(null);
                                                                return;
                                                            }
                                                            context.sapRefusals.put(DETECTOR_REFRESH_REFUSAL, failed);
                                                            listener.onFailure(failed);
                                                        },
                                                        e -> {
                                                            if (TransportPostPromoteAction.isRefusal(e)) {
                                                                context.sapRefusals.put(DETECTOR_REFRESH_REFUSAL, e);
                                                            }
                                                            listener.onFailure(e);
                                                        })),
                                listener::onFailure),
                        rules.size());
        for (Map.Entry<Space, JsonNode> rule : rules) {
            String id = rule.getValue().path(Constants.KEY_ID).asText();
            ids.add(id);
            this.upsertSapRule(
                    rule.getValue(),
                    rule.getKey(),
                    rule.getKey() == Space.CUSTOM ? RestRequest.Method.PUT : RestRequest.Method.POST,
                    true,
                    ActionListener.wrap(
                            r -> group.onResponse(null),
                            e -> {
                                log.warn(
                                        Constants.W_LOG_SAP_SYNC_RESOURCE_FAILED,
                                        Constants.KEY_RULES,
                                        id,
                                        rule.getKey(),
                                        e.getMessage());
                                if (TransportPostPromoteAction.isRefusal(e)
                                        || TransportPostPromoteAction.isRuleRejection(e)) {
                                    context.sapRefusals.put(
                                            TransportPostPromoteAction.sapKey(Constants.KEY_RULES, id), e);
                                }
                                group.onResponse(null);
                            }));
        }
    }

    // ── Post-consolidation ───────────────────────────────────────────────────

    private void afterConsolidationPhase(
            PromotionContext context, ActionListener<MessageStatusResponse> listener) {
        this.spaceService.calculateAndUpdate(
                List.of(context.targetSpace),
                ActionListener.wrap(
                        changedSpaces -> {
                            // Promote loaded the content into this (coordinating) node's Engine only; the
                            // Engine socket is node-local. Broadcast a reload so every node loads the
                            // now-consolidated content into its own Engine, keyed off the target space's
                            // freshly recomputed hash. Reuses the same node-local, hash-gated loader as the
                            // STANDARD path; nodes that are down converge later via the cluster-state listener.
                            TransportActionHelper.broadcastEngineReload(this.client);
                            listener.onResponse(
                                    new MessageStatusResponse(Constants.S_200_PROMOTION_COMPLETED, RestStatus.OK));
                        },
                        e -> respondWithError(listener, e)));
    }

    // ── Rollback ─────────────────────────────────────────────────────────────

    /**
     * Whether a Security Analytics failure means the user may not make the change: a security
     * exception, or a {@code 403} Security Analytics raises itself, such as when the user cannot read
     * the event indices of a detector the change updates.
     */
    private static boolean isRefusal(Exception e) {
        return TransportActionHelper.extractSecurityException(e) != null
                || ExceptionsHelper.status(e) == RestStatus.FORBIDDEN;
    }

    /**
     * Whether Security Analytics refused to store a rule with a {@code 400}, such as a rule that,
     * with the Custom Sigma filters applied, compiles to a query longer than a detector can store.
     * The detectors would keep the old rule, so the promotion is rolled back as for a refusal.
     */
    private static boolean isRuleRejection(Exception e) {
        OpenSearchException rejection =
                (OpenSearchException) ExceptionsHelper.unwrap(e, OpenSearchException.class);
        return rejection != null && rejection.status() == RestStatus.BAD_REQUEST;
    }

    /**
     * The failure of a detector refresh that answered with detectors it could not rebuild. They keep
     * the queries compiled before the promotion, so the promotion cannot be reported as done.
     *
     * @param response the refresh response
     * @return the failure naming each detector and its reason, or null if every detector was rebuilt
     */
    static Exception detectorsNotRebuilt(Object response) {
        if (!(response instanceof WRefreshDetectorsResponse refresh) || refresh.getFailed().isEmpty()) {
            return null;
        }
        return new OpenSearchStatusException(
                String.format(
                        Locale.ROOT,
                        Constants.E_500_DETECTORS_NOT_REBUILT,
                        refresh.getFailed().size(),
                        refresh.getFailed().entrySet().stream()
                                .map(f -> f.getKey() + " (" + f.getValue() + ")")
                                .collect(Collectors.joining(", "))),
                RestStatus.INTERNAL_SERVER_ERROR);
    }

    /** The key a refused detector rebuild is recorded under in the promotion context. */
    private static final String DETECTOR_REFRESH_REFUSAL =
            "the rebuild of the detectors that use them";

    /** The key a rule or an integration is recorded under in the promotion context. */
    private static String sapKey(String resourceType, String id) {
        return (Constants.KEY_INTEGRATIONS.equals(resourceType) ? "integration " : "rule ") + id;
    }

    /**
     * Rolls back a promotion that Security Analytics refused, and answers with the refusal's status,
     * naming every refused resource. Otherwise the target space would hold changes Security Analytics
     * never got, and detectors would keep the old rules while the promotion was reported as done. The
     * hash update and the Engine reload broadcast do not run; the rollback loads the restored space
     * back into this node's Engine.
     */
    private void rollbackAfterSapRefusals(
            PromotionContext context, ActionListener<MessageStatusResponse> listener) {
        Exception first = context.sapRefusals.values().iterator().next();
        String message =
                String.format(
                        Locale.ROOT,
                        Constants.E_PROMOTION_SAP_REFUSED,
                        String.join(", ", context.sapRefusals.keySet()),
                        first.getMessage());
        RestStatus status = ExceptionsHelper.status(first);
        log.error(Constants.E_LOG_CONSOLIDATION_FAILED, message);
        this.rollbackChangesAsync(
                context,
                ActionListener.wrap(
                        v -> listener.onResponse(new MessageStatusResponse(message, status)),
                        rollbackError -> {
                            log.error("Rollback also failed: {}", rollbackError.getMessage());
                            listener.onResponse(new MessageStatusResponse(message, status));
                        }));
    }

    private void rollbackAndFail(
            PromotionContext context, Exception cause, ActionListener<MessageStatusResponse> listener) {
        log.error(Constants.E_LOG_CONSOLIDATION_FAILED, cause.getMessage());
        rollbackChangesAsync(
                context,
                ActionListener.wrap(
                        v -> respondWithError(listener, wrapAsIOException(cause)),
                        rollbackError -> {
                            log.error("Rollback also failed: {}", rollbackError.getMessage());
                            respondWithError(listener, wrapAsIOException(cause));
                        }));
    }

    private void rollbackChangesAsync(PromotionContext context, ActionListener<Void> listener) {
        log.info(Constants.I_LOG_ROLLBACK_START, context.targetSpace, context.rollbackSteps.size());
        List<RollbackStep> steps = context.rollbackSteps;
        rollbackStepAsync(
                steps,
                steps.size() - 1,
                context,
                ActionListener.wrap(
                        v -> {
                            log.info(Constants.I_LOG_ROLLBACK_COMPLETE, context.targetSpace);
                            this.reconcileAfterRollbackAsync(context, listener);
                        },
                        e -> {
                            log.info(Constants.I_LOG_ROLLBACK_COMPLETE, context.targetSpace);
                            this.reconcileAfterRollbackAsync(context, listener);
                        }));
    }

    /**
     * Puts Security Analytics and this node's Engine back in line with the target space the rollback
     * restored.
     *
     * <p>Security Analytics is reconciled with the plugin's thread context: it only puts back what
     * was there before the request, and the user may lack the permission an undo needs, such as
     * deleting a rule they were allowed to add. The caller's context is back for what follows.
     */
    private void reconcileAfterRollbackAsync(
            PromotionContext context, ActionListener<Void> listener) {
        ThreadContext threadContext = this.client.threadPool().getThreadContext();
        ActionListener<Void> reload =
                ContextPreservingActionListener.wrapPreservingContext(
                        ActionListener.wrap(
                                v -> this.reloadTargetSpaceIntoEngineAsync(context, listener),
                                e -> this.reloadTargetSpaceIntoEngineAsync(context, listener)),
                        threadContext);
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            this.reconcileSapAfterRollbackAsync(context, reload);
        }
    }

    /**
     * Loads the target space, as the rollback restored it, into this node's Engine when the promotion
     * had already loaded the new content into it. The space hash did not change, so the Engine
     * content loader would skip the space. A failure is logged: the rollback is done either way.
     */
    private void reloadTargetSpaceIntoEngineAsync(
            PromotionContext context, ActionListener<Void> listener) {
        if (!context.engineLoaded) {
            listener.onResponse(null);
            return;
        }
        this.spaceService.buildEnginePayload(
                context.targetSpace,
                ActionListener.wrap(
                        payload ->
                                this.engine.promoteAsync(
                                        payload,
                                        ActionListener.wrap(
                                                response -> {
                                                    if (response.getStatus() != RestStatus.OK.getStatus()
                                                            && response.getStatus() != RestStatus.ACCEPTED.getStatus()) {
                                                        log.warn(
                                                                Constants.W_LOG_ENGINE_ROLLBACK_RELOAD_FAILED,
                                                                context.targetSpace,
                                                                response.getMessage());
                                                    }
                                                    listener.onResponse(null);
                                                },
                                                e -> {
                                                    log.warn(
                                                            Constants.W_LOG_ENGINE_ROLLBACK_RELOAD_FAILED,
                                                            context.targetSpace,
                                                            e.getMessage());
                                                    listener.onResponse(null);
                                                })),
                        e -> {
                            log.warn(
                                    Constants.W_LOG_ENGINE_ROLLBACK_RELOAD_FAILED,
                                    context.targetSpace,
                                    e.getMessage());
                            listener.onResponse(null);
                        }));
    }

    private void rollbackStepAsync(
            List<RollbackStep> steps, int idx, PromotionContext context, ActionListener<Void> listener) {
        if (idx < 0) {
            listener.onResponse(null);
            return;
        }
        RollbackStep step = steps.get(idx);
        rollbackCmStepAsync(
                step,
                context,
                ActionListener.wrap(
                        v -> {
                            log.debug(Constants.D_LOG_ROLLBACK_STEP_OK, step);
                            rollbackStepAsync(steps, idx - 1, context, listener);
                        },
                        e -> {
                            String index = this.spaceService.getIndexForResourceType(step.resourceType);
                            Collection<String> ids =
                                    (step.kind == RollbackStep.Kind.APPLY)
                                            ? context
                                                    .oldVersions
                                                    .getOrDefault(step.resourceType, Collections.emptyMap())
                                                    .keySet()
                                            : context
                                                    .deleteSnapshots
                                                    .getOrDefault(step.resourceType, Collections.emptyMap())
                                                    .keySet();
                            log.error(Constants.E_LOG_ROLLBACK_STEP_FAILED, step, index, ids, e.getMessage());
                            rollbackStepAsync(steps, idx - 1, context, listener);
                        }));
    }

    private void rollbackCmStepAsync(
            RollbackStep step, PromotionContext context, ActionListener<Void> listener) {
        String indexName = this.spaceService.getIndexForResourceType(step.resourceType);

        if (step.kind == RollbackStep.Kind.APPLY) {
            Map<String, Map<String, Object>> versions =
                    context.oldVersions.getOrDefault(step.resourceType, Collections.emptyMap());

            Set<String> toDelete = new HashSet<>();
            Map<String, Map<String, Object>> toRestore = new HashMap<>();

            for (Map.Entry<String, Map<String, Object>> entry : versions.entrySet()) {
                if (entry.getValue() == null) {
                    toDelete.add(entry.getKey());
                } else {
                    toRestore.put(entry.getKey(), entry.getValue());
                }
            }

            ActionListener<Void> afterDelete =
                    ActionListener.wrap(
                            v -> {
                                if (!toRestore.isEmpty()) {
                                    this.spaceService.promoteSpaceAsync(
                                            indexName, toRestore, context.targetSpace, listener);
                                } else {
                                    listener.onResponse(null);
                                }
                            },
                            listener::onFailure);

            if (!toDelete.isEmpty()) {
                this.spaceService.deleteResourcesAsync(
                        indexName, toDelete, context.targetSpace, afterDelete);
            } else {
                afterDelete.onResponse(null);
            }
        } else {
            Map<String, Map<String, Object>> snapshots =
                    context.deleteSnapshots.getOrDefault(step.resourceType, Collections.emptyMap());
            if (!snapshots.isEmpty()) {
                this.spaceService.promoteSpaceAsync(indexName, snapshots, context.targetSpace, listener);
            } else {
                listener.onResponse(null);
            }
        }
    }

    // ── SAP reconciliation after rollback (best-effort) ──────────────────────

    private void reconcileSapAfterRollbackAsync(PromotionContext context, ActionListener<Void> done) {
        Space targetSpaceEnum = Space.fromValue(context.targetSpace);
        // The rules the Sigma filter resync re-sent carry the promoted filters: send them again,
        // composed with the filters the rollback restored, and rebuild their detectors.
        ActionListener<Void> listener =
                ActionListener.wrap(
                        v -> this.resyncSigmaFilterTargetsAsync(context, done),
                        e -> this.resyncSigmaFilterTargetsAsync(context, done));

        revertSapAppliedAsync(
                context.rulesToApply,
                context.oldVersions.getOrDefault(Constants.KEY_RULES, Collections.emptyMap()),
                Constants.KEY_RULES,
                targetSpaceEnum,
                ActionListener.wrap(
                        v ->
                                revertSapAppliedAsync(
                                        context.integrationsToApply,
                                        context.oldVersions.getOrDefault(
                                                Constants.KEY_INTEGRATIONS, Collections.emptyMap()),
                                        Constants.KEY_INTEGRATIONS,
                                        targetSpaceEnum,
                                        ActionListener.wrap(
                                                v2 ->
                                                        restoreSapDeletedAsync(
                                                                context,
                                                                context.deleteSnapshots.getOrDefault(
                                                                        Constants.KEY_INTEGRATIONS, Collections.emptyMap()),
                                                                Constants.KEY_INTEGRATIONS,
                                                                targetSpaceEnum,
                                                                ActionListener.wrap(
                                                                        v3 ->
                                                                                restoreSapDeletedAsync(
                                                                                        context,
                                                                                        context.deleteSnapshots.getOrDefault(
                                                                                                Constants.KEY_RULES, Collections.emptyMap()),
                                                                                        Constants.KEY_RULES,
                                                                                        targetSpaceEnum,
                                                                                        ActionListener.wrap(
                                                                                                v4 ->
                                                                                                        this.addBackRulesNotDeletedAsync(
                                                                                                                context, listener),
                                                                                                e ->
                                                                                                        this.addBackRulesNotDeletedAsync(
                                                                                                                context, listener))),
                                                                        e -> listener.onResponse(null))),
                                                e -> listener.onResponse(null))),
                        e -> listener.onResponse(null)));
    }

    /**
     * Adds back to their detectors the removed rules whose delete did not complete. A rule delete
     * updates every detector that uses the rule before it deletes the rule, so a delete refused on
     * one detector (for example, one whose source indices the user cannot read) can leave the rule
     * already removed from the others. The rule is still in Security Analytics, so {@link
     * #restoreSapDeletedAsync} does not create it again and does not add it back. Security Analytics
     * answers the delete only once every detector update has finished, so the detectors read here are
     * final; the action leaves alone the ones that still hold the rule. A failure is logged and the
     * next rule goes on.
     */
    private void addBackRulesNotDeletedAsync(
            PromotionContext context, ActionListener<Void> listener) {
        List<Map.Entry<String, List<String>>> pending = new ArrayList<>();
        for (Map.Entry<String, List<String>> entry : context.ruleDetectors.entrySet()) {
            if (!entry.getValue().isEmpty()
                    && !context.sapDeleted.contains(
                            TransportPostPromoteAction.sapKey(Constants.KEY_RULES, entry.getKey()))) {
                pending.add(entry);
            }
        }
        this.addBackRuleToDetectorsAsync(pending, 0, listener);
    }

    private void addBackRuleToDetectorsAsync(
            List<Map.Entry<String, List<String>>> pending, int idx, ActionListener<Void> listener) {
        if (idx >= pending.size()) {
            listener.onResponse(null);
            return;
        }
        String id = pending.get(idx).getKey();
        List<String> detectors = pending.get(idx).getValue();
        this.securityAnalyticsService.addRuleToDetectors(
                id,
                detectors,
                ActionListener.wrap(
                        added -> {
                            log.debug(Constants.D_LOG_SAP_ROLLBACK_DETECTORS_RESTORED, id, detectors);
                            this.addBackRuleToDetectorsAsync(pending, idx + 1, listener);
                        },
                        e -> {
                            log.warn(
                                    Constants.W_LOG_SAP_ROLLBACK_DETECTORS_FAILED, id, detectors, e.getMessage());
                            this.addBackRuleToDetectorsAsync(pending, idx + 1, listener);
                        }));
    }

    private void revertSapAppliedAsync(
            Map<String, Map<String, Object>> resources,
            Map<String, Map<String, Object>> oldVersionsForType,
            String resourceType,
            Space targetSpaceEnum,
            ActionListener<Void> listener) {
        List<Map.Entry<String, Map<String, Object>>> entries = new ArrayList<>(resources.entrySet());
        revertSapAppliedEntryAsync(
                entries, 0, oldVersionsForType, resourceType, targetSpaceEnum, listener);
    }

    private void revertSapAppliedEntryAsync(
            List<Map.Entry<String, Map<String, Object>>> entries,
            int idx,
            Map<String, Map<String, Object>> oldVersionsForType,
            String resourceType,
            Space targetSpaceEnum,
            ActionListener<Void> listener) {
        if (idx >= entries.size()) {
            listener.onResponse(null);
            return;
        }
        String id = entries.get(idx).getKey();
        Map<String, Object> oldVersion = oldVersionsForType.get(id);

        ActionListener<Void> next =
                ActionListener.wrap(
                        v ->
                                revertSapAppliedEntryAsync(
                                        entries, idx + 1, oldVersionsForType, resourceType, targetSpaceEnum, listener),
                        e -> {
                            log.warn(Constants.W_LOG_SAP_ROLLBACK_FAILED, resourceType, id, e.getMessage());
                            revertSapAppliedEntryAsync(
                                    entries, idx + 1, oldVersionsForType, resourceType, targetSpaceEnum, listener);
                        });

        ActionListener<ActionResponse> sapListener =
                ActionListener.wrap(r -> next.onResponse(null), next::onFailure);

        if (oldVersion == null) {
            if (Constants.KEY_INTEGRATIONS.equals(resourceType)) {
                this.securityAnalyticsService.deleteIntegration(id, targetSpaceEnum, sapListener);
            } else {
                this.securityAnalyticsService.deleteRule(id, targetSpaceEnum, sapListener);
            }
            log.debug(Constants.D_LOG_SAP_ROLLBACK_DELETED, resourceType, id, targetSpaceEnum);
        } else if (oldVersion.containsKey(Constants.KEY_DOCUMENT)) {
            @SuppressWarnings("unchecked")
            Map<String, Object> document = (Map<String, Object>) oldVersion.get(Constants.KEY_DOCUMENT);
            JsonNode docNode = MAPPER.valueToTree(document);
            if (Constants.KEY_INTEGRATIONS.equals(resourceType)) {
                this.securityAnalyticsService.upsertIntegration(
                        docNode, targetSpaceEnum, RestRequest.Method.PUT, sapListener);
            } else {
                this.upsertSapRule(docNode, targetSpaceEnum, RestRequest.Method.PUT, false, sapListener);
            }
            log.debug(Constants.D_LOG_SAP_ROLLBACK_RESTORED, resourceType, id, targetSpaceEnum);
        } else {
            next.onResponse(null);
        }
    }

    /**
     * Sends back to Security Analytics the resources the promotion deleted from it. Only those in
     * {@link PromotionContext#sapDeleted}: a delete Security Analytics refused, or that failed,
     * changed nothing there, and sending the resource again would add a second copy.
     */
    private void restoreSapDeletedAsync(
            PromotionContext context,
            Map<String, Map<String, Object>> snapshots,
            String resourceType,
            Space targetSpaceEnum,
            ActionListener<Void> listener) {
        List<Map.Entry<String, Map<String, Object>>> entries = new ArrayList<>();
        for (Map.Entry<String, Map<String, Object>> entry : snapshots.entrySet()) {
            if (context.sapDeleted.contains(
                    TransportPostPromoteAction.sapKey(resourceType, entry.getKey()))) {
                entries.add(entry);
            }
        }
        restoreSapDeletedEntryAsync(context, entries, 0, resourceType, targetSpaceEnum, listener);
    }

    /**
     * Creates one deleted resource again in Security Analytics, then the next. A restored rule is
     * also added back to the detectors the delete removed it from (see {@link
     * #recordDetectorsOfRemovedRulesAsync}).
     */
    private void restoreSapDeletedEntryAsync(
            PromotionContext context,
            List<Map.Entry<String, Map<String, Object>>> entries,
            int idx,
            String resourceType,
            Space targetSpaceEnum,
            ActionListener<Void> listener) {
        if (idx >= entries.size()) {
            listener.onResponse(null);
            return;
        }
        String id = entries.get(idx).getKey();
        Map<String, Object> snapshot = entries.get(idx).getValue();

        ActionListener<Void> next =
                ActionListener.wrap(
                        v ->
                                restoreSapDeletedEntryAsync(
                                        context, entries, idx + 1, resourceType, targetSpaceEnum, listener),
                        e -> {
                            log.warn(
                                    Constants.W_LOG_SAP_ROLLBACK_RESTORE_DELETED_FAILED,
                                    resourceType,
                                    id,
                                    e.getMessage());
                            restoreSapDeletedEntryAsync(
                                    context, entries, idx + 1, resourceType, targetSpaceEnum, listener);
                        });

        if (snapshot != null && snapshot.containsKey(Constants.KEY_DOCUMENT)) {
            @SuppressWarnings("unchecked")
            Map<String, Object> document = (Map<String, Object>) snapshot.get(Constants.KEY_DOCUMENT);
            JsonNode docNode = MAPPER.valueToTree(document);

            ActionListener<ActionResponse> sapListener =
                    ActionListener.wrap(
                            r -> {
                                log.debug(
                                        Constants.D_LOG_SAP_ROLLBACK_RESTORED_DELETED,
                                        resourceType,
                                        id,
                                        targetSpaceEnum);
                                List<String> detectors =
                                        Constants.KEY_RULES.equals(resourceType) ? context.ruleDetectors.get(id) : null;
                                if (detectors == null || detectors.isEmpty()) {
                                    next.onResponse(null);
                                    return;
                                }
                                this.securityAnalyticsService.addRuleToDetectors(
                                        id,
                                        detectors,
                                        ActionListener.wrap(
                                                added -> {
                                                    log.debug(Constants.D_LOG_SAP_ROLLBACK_DETECTORS_RESTORED, id, detectors);
                                                    next.onResponse(null);
                                                },
                                                e -> {
                                                    log.warn(
                                                            Constants.W_LOG_SAP_ROLLBACK_DETECTORS_FAILED,
                                                            id,
                                                            detectors,
                                                            e.getMessage());
                                                    next.onResponse(null);
                                                }));
                            },
                            next::onFailure);

            if (Constants.KEY_INTEGRATIONS.equals(resourceType)) {
                this.securityAnalyticsService.upsertIntegration(
                        docNode, targetSpaceEnum, RestRequest.Method.POST, sapListener);
            } else {
                this.upsertSapRule(docNode, targetSpaceEnum, RestRequest.Method.POST, false, sapListener);
            }
        } else {
            next.onResponse(null);
        }
    }

    // ── Error handling ───────────────────────────────────────────────────────

    private void respondWithError(ActionListener<MessageStatusResponse> listener, Exception e) {
        RestResponse classified = TransportActionHelper.classifyException(e);
        if (classified != null) {
            RestStatus status = RestStatus.fromCode(classified.getStatus());
            if (status.getStatus() < 500) {
                log.warn(Constants.W_LOG_OPERATION_FAILED, "Promoting", "space", classified.getMessage());
            } else {
                log.error(Constants.E_LOG_OPERATION_FAILED, "promoting", "space", classified.getMessage());
            }
            listener.onResponse(new MessageStatusResponse(classified.getMessage(), status));
            return;
        }
        if (e instanceof IndexNotFoundException) {
            log.error(Constants.E_LOG_OPERATION_FAILED, "promoting", "index", e.getMessage());
        } else if (e instanceof IOException) {
            log.error(Constants.E_LOG_OPERATION_FAILED, "promoting", "IO", e.getMessage());
        } else {
            log.error(Constants.E_LOG_OPERATION_FAILED, "promoting", "space", e.getMessage());
        }
        listener.onResponse(
                new MessageStatusResponse(
                        Constants.E_500_INTERNAL_SERVER_ERROR, RestStatus.INTERNAL_SERVER_ERROR));
    }

    /** Responds to a promotion whose detector guard could not read its inputs. */
    private void respondWithDetectorGuardError(
            ActionListener<MessageStatusResponse> listener, Exception e) {
        if (TransportActionHelper.extractSecurityException(e) != null) {
            respondWithError(listener, e);
            return;
        }
        String causeType = TransportActionHelper.rootCauseType(e);
        log.error(Constants.E_LOG_DETECTOR_GUARD_FAILED, causeType, e.getMessage(), e);
        listener.onResponse(
                new MessageStatusResponse(
                        String.format(Locale.ROOT, Constants.E_500_DETECTOR_GUARD_FAILED, causeType),
                        RestStatus.INTERNAL_SERVER_ERROR));
    }

    private static IOException wrapAsIOException(Exception e) {
        return e instanceof IOException
                ? (IOException) e
                : new IOException("Consolidation failed: " + e.getMessage(), e);
    }

    // ── Pure-logic helpers (unchanged) ───────────────────────────────────────

    private boolean hasEngineRelatedChanges(PromotionContext context) {
        return !context.decodersToApply.isEmpty()
                || !context.kvdbsToApply.isEmpty()
                || !context.filtersToApply.isEmpty()
                || !context.decodersToDelete.isEmpty()
                || !context.kvdbsToDelete.isEmpty()
                || !context.filtersToDelete.isEmpty();
    }

    private void validatePromoteRequest(SpaceDiff spaceDiff) {
        if (spaceDiff == null) {
            // "null" is valid JSON, so readValue returns null instead of throwing (#1668).
            throw new IllegalArgumentException(Constants.E_400_INVALID_REQUEST_BODY);
        }
        Space sourceSpace = spaceDiff.getSpace();
        if (sourceSpace == null) {
            // {} and {"space": null} parse fine, but are invalid.
            throw new IllegalArgumentException(
                    String.format(Locale.ROOT, Constants.E_400_MISSING_FIELD, Constants.KEY_SPACE));
        }
        Space targetSpace = sourceSpace.promote();

        if (sourceSpace == targetSpace) {
            throw new IllegalArgumentException(
                    String.format(Locale.ROOT, Constants.E_400_UNPROMOTABLE_SPACE, sourceSpace));
        }

        SpaceDiff.Changes changes = spaceDiff.getChanges();

        if (changes == null) {
            throw new IllegalArgumentException("Changes object is required");
        }
        if (changes.getPolicy() == null
                || changes.getIntegrations() == null
                || changes.getKvdbs() == null
                || changes.getDecoders() == null
                || changes.getFilters() == null
                || changes.getRules() == null) {
            throw new IllegalArgumentException(
                    "All resource type lists (policy, integrations, kvdbs, decoders, filters, rules) are required in changes");
        }

        // Each item needs an operation and an id; a missing one would otherwise surface later as a
        // NullPointerException and a 500 (#1668). Must run before any item is dereferenced, the
        // policy loop below included.
        for (List<SpaceDiff.OperationItem> items :
                List.of(
                        changes.getPolicy(),
                        changes.getIntegrations(),
                        changes.getKvdbs(),
                        changes.getDecoders(),
                        changes.getFilters(),
                        changes.getRules(),
                        changes.getSigmaFilters())) {
            for (SpaceDiff.OperationItem item : items) {
                if (item == null
                        || item.getOperation() == null
                        || item.getId() == null
                        || item.getId().isBlank()) {
                    throw new IllegalArgumentException(Constants.E_400_INVALID_REQUEST_BODY);
                }
            }
        }

        for (SpaceDiff.OperationItem item : changes.getPolicy()) {
            if (item.getOperation() != SpaceDiff.Operation.UPDATE) {
                throw new IllegalArgumentException(Constants.E_400_INVALID_PROMOTION_OPERATION_FOR_POLICY);
            }
        }
    }

    /**
     * Rejects a promotion that would leave a running detector with no enabled rules.
     *
     * <p>Only applies when promoting into {@code custom}, the space detectors resolve their rules
     * from. The decision is made on the resulting state, so an update that does not change a rule's
     * {@code enabled} flag never blocks, and a detector that already had no enabled rules is left
     * alone.
     *
     * @param spaceDiff the requested promotion.
     * @param listener receives the rejection message, or {@code null} when the promotion may proceed.
     */
    private void validateNoDetectorLeftEmptyAsync(
            SpaceDiff spaceDiff, ActionListener<String> listener) {
        Space sourceSpace = spaceDiff.getSpace();
        if (sourceSpace == null || sourceSpace.promote() != Space.CUSTOM) {
            listener.onResponse(null);
            return;
        }

        List<SpaceDiff.OperationItem> ruleChanges =
                spaceDiff.getChanges() == null ? null : spaceDiff.getChanges().getRules();
        if (ruleChanges == null || ruleChanges.isEmpty()) {
            listener.onResponse(null);
            return;
        }

        Set<String> changedRuleIds = new HashSet<>();
        Set<String> removedRuleIds = new HashSet<>();
        for (SpaceDiff.OperationItem item : ruleChanges) {
            changedRuleIds.add(item.getId());
            if (item.getOperation() == SpaceDiff.Operation.REMOVE) {
                removedRuleIds.add(item.getId());
            }
        }

        this.detectorLookupService.findDetectorsUsingRules(
                changedRuleIds,
                ActionListener.wrap(
                        affected -> {
                            if (affected.isEmpty()) {
                                listener.onResponse(null);
                                return;
                            }

                            Set<String> allRuleIds = new HashSet<>();
                            affected.forEach(detector -> allRuleIds.addAll(detector.ruleIds()));

                            this.detectorLookupService.fetchRuleEnabledStates(
                                    allRuleIds,
                                    Space.CUSTOM,
                                    ActionListener.wrap(
                                            currentEnabled ->
                                                    this.detectorLookupService.fetchRuleEnabledStates(
                                                            changedRuleIds,
                                                            sourceSpace,
                                                            ActionListener.wrap(
                                                                    incomingEnabled ->
                                                                            listener.onResponse(
                                                                                    rejectionMessage(
                                                                                            affected,
                                                                                            currentEnabled,
                                                                                            incomingEnabled,
                                                                                            removedRuleIds)),
                                                                    listener::onFailure)),
                                            listener::onFailure));
                        },
                        listener::onFailure));
    }

    /**
     * Returns the rejection message naming every detector the promotion would empty, or {@code null}
     * when none would be.
     *
     * <p>A promotion carries the whole space diff, so a single one can empty several detectors, each
     * through a different rule. All of them are reported together, otherwise the user would fix one
     * per attempt without knowing how many are left. The listing is ordered by detector name so the
     * same promotion always produces the same message.
     *
     * @param detectors the enabled detectors referencing the promoted rules.
     * @param currentEnabled enabled state of those detectors' rules in the target space.
     * @param incomingEnabled enabled state carried by the promotion.
     * @param removedRuleIds rule ids the promotion deletes.
     * @return the message to return as {@code 400}, or {@code null} to let the promotion through.
     */
    static String rejectionMessage(
            List<DetectorLookupService.DetectorRules> detectors,
            Map<String, Boolean> currentEnabled,
            Map<String, Boolean> incomingEnabled,
            Set<String> removedRuleIds) {

        List<EmptiedDetector> emptied = new ArrayList<>();
        for (DetectorLookupService.DetectorRules detector : detectors) {
            if (DetectorRuleGuard.wouldLeaveDetectorEmpty(
                    detector.ruleIds(), currentEnabled, incomingEnabled, removedRuleIds)) {
                emptied.add(
                        new EmptiedDetector(
                                detector.name(),
                                culpritRule(detector, currentEnabled, incomingEnabled, removedRuleIds)));
            }
        }

        if (emptied.isEmpty()) {
            return null;
        }
        emptied.sort(Comparator.comparing(EmptiedDetector::detectorName));

        if (emptied.size() == 1) {
            EmptiedDetector only = emptied.get(0);
            return String.format(
                    Locale.ROOT,
                    Constants.E_400_PROMOTION_EMPTIES_DETECTOR,
                    only.culpritRule(),
                    only.detectorName());
        }

        String listing =
                emptied.stream()
                        .map(
                                item ->
                                        String.format(
                                                Locale.ROOT,
                                                "[%s] by disabling rule [%s]",
                                                item.detectorName(),
                                                item.culpritRule()))
                        .collect(Collectors.joining(", "));
        return String.format(
                Locale.ROOT, Constants.E_400_PROMOTION_EMPTIES_DETECTORS, emptied.size(), listing);
    }

    /**
     * Returns the first rule of the detector that the promotion takes away, which is the one worth
     * naming to the user.
     */
    private static String culpritRule(
            DetectorLookupService.DetectorRules detector,
            Map<String, Boolean> currentEnabled,
            Map<String, Boolean> incomingEnabled,
            Set<String> removedRuleIds) {
        return detector.ruleIds().stream()
                .filter(
                        id ->
                                Boolean.TRUE.equals(currentEnabled.get(id))
                                        && (removedRuleIds.contains(id)
                                                || Boolean.FALSE.equals(incomingEnabled.get(id))))
                .findFirst()
                .orElse("");
    }

    /** A detector the promotion would empty, with the rule that empties it. */
    private record EmptiedDetector(String detectorName, String culpritRule) {}

    /**
     * Rejects a promotion that changes the title of an integration while its log type is still in use
     * in the target space.
     *
     * <p>An integration's title is the name of its Security Analytics log type. Security Analytics
     * refuses to rename a log type while a rule of the same space is filed under it, or a detector of
     * the same space, enabled or not, runs on it. That refusal comes after the content is written, so
     * the promotion would answer {@code 200} with the space half renamed. Checking first refuses the
     * promotion before anything changes.
     *
     * <p>The check follows the order in which the promotion writes to Security Analytics: rule
     * removals first, then integrations, then the other rule changes. A rule this promotion removes
     * is therefore gone when the log type is renamed, and does not count. A rule it adds or updates
     * is written after the rename, so one still filed under the current title counts. Only {@code
     * custom} holds detectors.
     *
     * @param context the gathered promotion, with the integrations to write, their current version in
     *     the target space and the rules to remove.
     * @param targetSpace the space the promotion writes to.
     * @param listener receives the rejection message, or {@code null} when the promotion may proceed.
     */
    private void validateNoLogTypeInUseRenamedAsync(
            PromotionContext context, Space targetSpace, ActionListener<String> listener) {
        if (targetSpace != Space.TEST && targetSpace != Space.CUSTOM) {
            listener.onResponse(null);
            return;
        }
        List<RenamedIntegration> renamed =
                TransportPostPromoteAction.renamedIntegrations(
                        context.integrationsToApply,
                        context.oldVersions.getOrDefault(Constants.KEY_INTEGRATIONS, Collections.emptyMap()));
        if (renamed.isEmpty()) {
            listener.onResponse(null);
            return;
        }
        Set<String> currentTitles =
                renamed.stream().map(RenamedIntegration::from).collect(Collectors.toSet());
        this.detectorLookupService.findRulesOfLogTypes(
                currentTitles,
                targetSpace,
                ActionListener.wrap(
                        rules -> {
                            if (targetSpace != Space.CUSTOM) {
                                listener.onResponse(
                                        TransportPostPromoteAction.renameRejectionMessage(
                                                renamed, targetSpace, Map.of(), rules, context.rulesToDelete));
                                return;
                            }
                            this.detectorLookupService.findDetectorsOfLogTypes(
                                    currentTitles,
                                    targetSpace,
                                    ActionListener.wrap(
                                            detectors ->
                                                    listener.onResponse(
                                                            TransportPostPromoteAction.renameRejectionMessage(
                                                                    renamed, targetSpace, detectors, rules, context.rulesToDelete)),
                                            listener::onFailure));
                        },
                        listener::onFailure));
    }

    /**
     * Returns the integrations the promotion writes with a title that differs from the one they have
     * in the target space, ordered by id. Integrations new to the target space are not renamed.
     *
     * @param integrationsToApply the integrations to write, by id, as stored in the source space.
     * @param currentVersions the same integrations as stored in the target space, by id; {@code null}
     *     or missing for the new ones.
     * @return the renamed integrations.
     */
    static List<RenamedIntegration> renamedIntegrations(
            Map<String, Map<String, Object>> integrationsToApply,
            Map<String, Map<String, Object>> currentVersions) {
        List<RenamedIntegration> renamed = new ArrayList<>();
        integrationsToApply.forEach(
                (id, incoming) -> {
                    Map<String, Object> current = currentVersions.get(id);
                    if (current == null) {
                        return;
                    }
                    String from = TransportPostPromoteAction.logTypeName(current);
                    String to = TransportPostPromoteAction.logTypeName(incoming);
                    if (!from.equals(to)) {
                        renamed.add(new RenamedIntegration(id, from, to));
                    }
                });
        renamed.sort(Comparator.comparing(RenamedIntegration::id));
        return renamed;
    }

    /**
     * Returns the log type name Security Analytics gives an integration: its title, or an empty name
     * when it has none.
     */
    @SuppressWarnings("unchecked")
    private static String logTypeName(Map<String, Object> source) {
        Object document = source == null ? null : source.get(Constants.KEY_DOCUMENT);
        Object metadata =
                document instanceof Map
                        ? ((Map<String, Object>) document).get(Constants.KEY_METADATA)
                        : null;
        Object title =
                metadata instanceof Map ? ((Map<String, Object>) metadata).get(Constants.KEY_TITLE) : null;
        return title == null ? "" : title.toString();
    }

    /**
     * Returns the rejection message naming every renamed integration whose current title is still in
     * use in the target space, with what uses it, or {@code null} when there is none. All of them are
     * reported together, ordered by integration id, so one attempt shows everything to fix.
     *
     * @param renamed the integrations the promotion renames.
     * @param targetSpace the space the promotion writes to.
     * @param detectorsByLogType the detectors of the target space, by the log type name they run on.
     * @param rulesByLogType the rules of the target space, by the log type name they are filed under.
     * @param removedRuleIds the rules the promotion removes, which are gone before the rename.
     * @return the message to return as {@code 400}, or {@code null} to let the promotion through.
     */
    static String renameRejectionMessage(
            List<RenamedIntegration> renamed,
            Space targetSpace,
            Map<String, List<String>> detectorsByLogType,
            Map<String, List<String>> rulesByLogType,
            Set<String> removedRuleIds) {
        List<String> descriptions = new ArrayList<>();
        RenamedIntegration onlyBlocked = null;
        String onlyUsers = null;
        boolean anyDetectors = false;
        boolean anyRules = false;
        for (RenamedIntegration item : renamed) {
            List<String> detectors = detectorsByLogType.getOrDefault(item.from(), List.of());
            List<String> rules =
                    rulesByLogType.getOrDefault(item.from(), List.of()).stream()
                            .filter(id -> !removedRuleIds.contains(id))
                            .collect(Collectors.toList());
            if (detectors.isEmpty() && rules.isEmpty()) {
                continue;
            }
            anyDetectors |= !detectors.isEmpty();
            anyRules |= !rules.isEmpty();
            String users = TransportPostPromoteAction.users(detectors, rules);
            descriptions.add(
                    String.format(
                            Locale.ROOT,
                            "[%s] from [%s] to [%s] (%s)",
                            item.id(),
                            item.from(),
                            item.to(),
                            users));
            onlyBlocked = item;
            onlyUsers = users;
        }
        if (descriptions.isEmpty()) {
            return null;
        }
        String advice = TransportPostPromoteAction.renameAdvice(anyDetectors, anyRules);
        if (descriptions.size() == 1) {
            return String.format(
                    Locale.ROOT,
                    Constants.E_400_PROMOTION_RENAMES_LOG_TYPE_IN_USE,
                    onlyBlocked.id(),
                    onlyBlocked.to(),
                    onlyUsers,
                    targetSpace,
                    onlyBlocked.from(),
                    advice);
        }
        return String.format(
                Locale.ROOT,
                Constants.E_400_PROMOTION_RENAMES_LOG_TYPES_IN_USE,
                descriptions.size(),
                targetSpace,
                String.join(", ", descriptions),
                advice);
    }

    /** Names what uses a log type, as {@code detectors [a] and rules [b], [c]}. */
    private static String users(List<String> detectors, List<String> rules) {
        List<String> parts = new ArrayList<>();
        if (!detectors.isEmpty()) {
            parts.add("detectors " + TransportPostPromoteAction.bracketed(detectors));
        }
        if (!rules.isEmpty()) {
            parts.add("rules " + TransportPostPromoteAction.bracketed(rules));
        }
        return String.join(" and ", parts);
    }

    /** Lists names as {@code [a], [b]}. */
    private static String bracketed(List<String> names) {
        return names.stream().map(name -> "[" + name + "]").collect(Collectors.joining(", "));
    }

    /** Tells the user what to do about the detectors and rules that block a rename. */
    private static String renameAdvice(boolean detectors, boolean rules) {
        if (detectors && rules) {
            return Constants.PROMOTION_RENAME_ADVICE_BOTH;
        }
        return detectors
                ? Constants.PROMOTION_RENAME_ADVICE_DETECTORS
                : Constants.PROMOTION_RENAME_ADVICE_RULES;
    }

    /**
     * An integration whose title, and so its log type name, a promotion changes.
     *
     * @param id the integration id.
     * @param from its title in the target space.
     * @param to the title the promotion writes.
     */
    record RenamedIntegration(String id, String from, String to) {}

    // ── Inner classes ────────────────────────────────────────────────────────

    /**
     * What the gathering phase found wrong with the requested changes, in processing order (resource
     * type order of the gathering phase, then payload order).
     */
    private static final class ChangeCheck {
        /** One entry per change whose id is missing from the space it must be in. */
        final List<String> missing = new ArrayList<>();

        /** The message for the first {@code add} of an id the target space already holds, if any. */
        String firstConflict;

        void conflict(String message) {
            if (this.firstConflict == null) {
                this.firstConflict = message;
            }
        }

        void notInSpace(String resourceType, SpaceDiff.Operation operation, String id, String space) {
            this.missing.add(
                    String.format(
                            Locale.ROOT,
                            Constants.E_400_PROMOTION_CHANGE_NOT_IN_SPACE,
                            resourceType,
                            operation,
                            id,
                            space));
        }

        void updateNotInTarget(String resourceType, String id, String targetSpace) {
            this.missing.add(
                    String.format(
                            Locale.ROOT,
                            Constants.E_400_PROMOTION_UPDATE_NOT_IN_TARGET,
                            resourceType,
                            id,
                            targetSpace));
        }
    }

    private record ResourceChangeEntry(
            List<SpaceDiff.OperationItem> items,
            String resourceType,
            Map<String, Map<String, Object>> resourcesToApply,
            Set<String> resourcesToDelete) {}

    /** Internal context class to hold promotion data and rollback state. */
    private static class PromotionContext {
        final JsonNode enginePayload;
        final Map<String, Map<String, Object>> policyToApply;
        final Map<String, Map<String, Object>> integrationsToApply;
        final Map<String, Map<String, Object>> kvdbsToApply;
        final Map<String, Map<String, Object>> decodersToApply;
        final Map<String, Map<String, Object>> filtersToApply;
        final Map<String, Map<String, Object>> rulesToApply;
        final Map<String, Map<String, Object>> sigmaFiltersToApply;
        final Set<String> integrationsToDelete;
        final Set<String> kvdbsToDelete;
        final Set<String> decodersToDelete;
        final Set<String> filtersToDelete;
        final Set<String> rulesToDelete;
        final Set<String> sigmaFiltersToDelete;
        final String targetSpace;

        final Map<String, Map<String, Map<String, Object>>> oldVersions = new HashMap<>();
        final Map<String, Map<String, Map<String, Object>>> deleteSnapshots = new HashMap<>();
        final List<RollbackStep> rollbackSteps = new ArrayList<>();

        /**
         * Resources Security Analytics refused (see {@link #isRefusal}), as "rule <id>" or "integration
         * <id>", in order.
         */
        final Map<String, Exception> sapRefusals = new LinkedHashMap<>();

        /** Resources Security Analytics deleted, as "rule <id>" or "integration <id>". */
        final Set<String> sapDeleted = new HashSet<>();

        /**
         * For each rule a promotion into {@code custom} removes, the detectors that used it before
         * Security Analytics deleted it, to add it back on rollback.
         */
        final Map<String, List<String>> ruleDetectors = new HashMap<>();

        /** Whether this node's Engine was loaded with the promoted content. */
        boolean engineLoaded;

        PromotionContext(
                JsonNode enginePayload,
                Map<String, Map<String, Object>> policyToApply,
                Map<String, Map<String, Object>> integrationsToApply,
                Map<String, Map<String, Object>> kvdbsToApply,
                Map<String, Map<String, Object>> decodersToApply,
                Map<String, Map<String, Object>> filtersToApply,
                Map<String, Map<String, Object>> rulesToApply,
                Map<String, Map<String, Object>> sigmaFiltersToApply,
                Set<String> integrationsToDelete,
                Set<String> kvdbsToDelete,
                Set<String> decodersToDelete,
                Set<String> filtersToDelete,
                Set<String> rulesToDelete,
                Set<String> sigmaFiltersToDelete,
                String targetSpace) {
            this.enginePayload = enginePayload;
            this.policyToApply = policyToApply;
            this.integrationsToApply = integrationsToApply;
            this.kvdbsToApply = kvdbsToApply;
            this.decodersToApply = decodersToApply;
            this.filtersToApply = filtersToApply;
            this.rulesToApply = rulesToApply;
            this.sigmaFiltersToApply = sigmaFiltersToApply;
            this.integrationsToDelete = integrationsToDelete;
            this.kvdbsToDelete = kvdbsToDelete;
            this.decodersToDelete = decodersToDelete;
            this.filtersToDelete = filtersToDelete;
            this.rulesToDelete = rulesToDelete;
            this.sigmaFiltersToDelete = sigmaFiltersToDelete;
            this.targetSpace = targetSpace;
        }

        Map<String, Map<String, Object>> getApplyMap(String type) {
            return switch (type) {
                case Constants.KEY_POLICY -> policyToApply;
                case Constants.KEY_INTEGRATIONS -> integrationsToApply;
                case Constants.KEY_KVDBS -> kvdbsToApply;
                case Constants.KEY_DECODERS -> decodersToApply;
                case Constants.KEY_FILTERS -> filtersToApply;
                case Constants.KEY_RULES -> rulesToApply;
                case Constants.KEY_SIGMA_FILTERS -> sigmaFiltersToApply;
                default -> Collections.emptyMap();
            };
        }

        Set<String> getDeleteSet(String type) {
            return switch (type) {
                case Constants.KEY_INTEGRATIONS -> integrationsToDelete;
                case Constants.KEY_KVDBS -> kvdbsToDelete;
                case Constants.KEY_DECODERS -> decodersToDelete;
                case Constants.KEY_FILTERS -> filtersToDelete;
                case Constants.KEY_RULES -> rulesToDelete;
                case Constants.KEY_SIGMA_FILTERS -> sigmaFiltersToDelete;
                default -> Collections.emptySet();
            };
        }
    }

    private record RollbackStep(Kind kind, String resourceType) {
        enum Kind {
            APPLY,
            DELETE
        }

        @Override
        public String toString() {
            return kind + "/" + resourceType;
        }
    }
}
