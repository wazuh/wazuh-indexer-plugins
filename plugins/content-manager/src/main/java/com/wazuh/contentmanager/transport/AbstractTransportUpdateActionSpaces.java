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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.Strings;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.search.fetch.subphase.FetchSourceContext;
import org.opensearch.tasks.Task;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.wazuh.contentmanager.action.ContentResponse;
import com.wazuh.contentmanager.action.ContentUpdateRequest;
import com.wazuh.contentmanager.cti.catalog.index.ContentIndex;
import com.wazuh.contentmanager.cti.catalog.model.Resource;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.service.SpaceService;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.rest.utils.PayloadValidations;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.YamlUtils;

/**
 * Abstract transport action for updating content resources (Spaces variant).
 *
 * <p>Mirrors the business logic from {@code AbstractUpdateActionSpaces.executeRequest()}.
 */
public abstract class AbstractTransportUpdateActionSpaces
        extends HandledTransportAction<ContentUpdateRequest, ContentResponse> {

    private static final Logger log = LogManager.getLogger(AbstractTransportUpdateActionSpaces.class);
    protected static final ObjectMapper MAPPER = new ObjectMapper();
    protected final PayloadValidations documentValidations = new PayloadValidations();
    protected final Client client;
    protected final EngineService engine;

    protected AbstractTransportUpdateActionSpaces(
            String actionName,
            TransportService transportService,
            ActionFilters actionFilters,
            Client client,
            EngineService engine) {
        super(actionName, transportService, actionFilters, ContentUpdateRequest::new);
        this.client = client;
        this.engine = engine;
    }

    @Override
    protected void doExecute(
            Task task, ContentUpdateRequest request, ActionListener<ContentResponse> listener) {
        SpaceService spaceService = new SpaceService(client);

        TransportActionHelper.validateDraftPolicyExists(
                client,
                ActionListener.wrap(
                        policyError -> {
                            if (policyError != null) {
                                listener.onResponse(
                                        new ContentResponse(
                                                policyError.getMessage(), RestStatus.fromCode(policyError.getStatus())));
                                return;
                            }
                            executeUpdateWorkflow(request, client, spaceService, listener);
                        },
                        e -> respondWithError(listener, request.getId(), e)));
    }

    private void executeUpdateWorkflow(
            ContentUpdateRequest request,
            Client client,
            SpaceService spaceService,
            ActionListener<ContentResponse> listener) {
        byte[] body = request.getBodyContent();
        if (body == null || body.length == 0) {
            log.warn(
                    Constants.W_LOG_OPERATION_FAILED,
                    "Update",
                    this.getResourceType(),
                    "Request body is missing");
            respond(
                    listener,
                    new RestResponse(
                            Constants.E_400_INVALID_REQUEST_BODY, RestStatus.BAD_REQUEST.getStatus()));
            return;
        }

        String id = request.getId();

        try {
            // Validate ID
            RestResponse validationError =
                    this.documentValidations.validateRequiredParam(id, Constants.KEY_ID);
            if (validationError != null) {
                respond(listener, validationError);
                return;
            }

            validationError = this.documentValidations.validateIdFormat(id, Constants.KEY_ID);
            if (validationError != null) {
                log.warn(
                        Constants.W_LOG_OPERATION_FAILED_ID,
                        "Update",
                        this.getResourceType(),
                        id,
                        "Invalid ID format");
                respond(listener, validationError);
                return;
            }

            ContentIndex index = new ContentIndex(client, this.getIndexName(), null);
            if (!index.exists(id)) {
                log.warn(Constants.W_LOG_RESOURCE_NOT_FOUND, this.getResourceType(), id);
                respond(
                        listener,
                        new RestResponse(Constants.E_404_RESOURCE_NOT_FOUND, RestStatus.NOT_FOUND.getStatus()));
                return;
            }

            // Parse body
            String rawYaml = null;
            JsonNode rootNode;
            ObjectNode resourceNode;
            boolean isYaml = "yaml".equals(request.getContentType());

            if (isYaml && this.supportsYamlField()) {
                try {
                    String yamlBody = new String(body, java.nio.charset.StandardCharsets.UTF_8);
                    rootNode = YamlUtils.fromYaml(yamlBody);
                } catch (IOException e) {
                    log.warn(
                            Constants.W_LOG_OPERATION_FAILED_ID,
                            "Update",
                            this.getResourceType(),
                            id,
                            "Invalid YAML format");
                    respond(
                            listener,
                            new RestResponse(
                                    Constants.E_400_INVALID_REQUEST_BODY, RestStatus.BAD_REQUEST.getStatus()));
                    return;
                }

                validationError = this.documentValidations.validateResourcePayload(rootNode, false);
                if (validationError != null) {
                    log.warn(
                            Constants.W_LOG_OPERATION_FAILED_ID,
                            "Payload validation",
                            this.getResourceType(),
                            id,
                            validationError.getMessage());
                    respond(listener, validationError);
                    return;
                }
                resourceNode = (ObjectNode) rootNode.get(Constants.KEY_RESOURCE);
                rawYaml = YamlUtils.toYaml(resourceNode);
            } else {
                try {
                    rootNode = MAPPER.readTree(new ByteArrayInputStream(body));
                } catch (IOException e) {
                    log.warn(
                            Constants.W_LOG_OPERATION_FAILED_ID,
                            "Update",
                            this.getResourceType(),
                            id,
                            "Invalid JSON format");
                    respond(
                            listener,
                            new RestResponse(
                                    Constants.E_400_INVALID_REQUEST_BODY, RestStatus.BAD_REQUEST.getStatus()));
                    return;
                }

                validationError = this.documentValidations.validateResourcePayload(rootNode, false);
                if (validationError != null) {
                    log.warn(
                            Constants.W_LOG_OPERATION_FAILED_ID,
                            "Payload validation",
                            this.getResourceType(),
                            id,
                            validationError.getMessage());
                    respond(listener, validationError);
                    return;
                }
                resourceNode = (ObjectNode) rootNode.get(Constants.KEY_RESOURCE);
            }
            resourceNode.put(Constants.KEY_ID, id);

            // Resource-specific validation & Space validation
            validationError = this.validatePayload(client, rootNode, resourceNode);
            if (validationError != null) {
                log.warn(
                        Constants.W_LOG_OPERATION_FAILED_ID,
                        "Validation",
                        this.getResourceType(),
                        id,
                        validationError.getMessage());
                respond(listener, validationError);
                return;
            }

            final String spaceName = rootNode.path(Constants.KEY_SPACE).asText();

            String spaceError =
                    this.validateDocumentInSpace(
                            client,
                            this.getIndexName(),
                            id,
                            this.getResourceType(),
                            this.getAllowedSpaces(),
                            spaceName);
            if (spaceError != null) {
                log.warn(
                        Constants.W_LOG_OPERATION_FAILED_ID, "Update", this.getResourceType(), id, spaceError);
                respond(listener, new RestResponse(spaceError, RestStatus.BAD_REQUEST.getStatus()));
                return;
            }

            // Resolved once, as a local variable, and threaded explicitly through the calls below.
            // Subclasses used to cache this on an instance field, but transport actions are
            // singletons shared across concurrently in-flight requests, so any per-request state
            // must live on the stack, not on `this`.
            Space space = Space.fromValue(spaceName);

            // Update timestamps & preserve metadata
            String currentTimestamp = getCurrentDate();
            Resource.setLastModificationTime(resourceNode, currentTimestamp);
            Resource.nestMetadataFields(resourceNode);
            validationError = this.preserveMetadata(index, id, resourceNode, space);
            if (validationError != null) {
                log.warn(
                        Constants.W_LOG_OPERATION_FAILED_ID,
                        "Preserve metadata validation",
                        this.getResourceType(),
                        id,
                        validationError.getMessage());
                respond(listener, validationError);
                return;
            }

            final String finalRawYaml = rawYaml;
            final ObjectNode finalResourceNode = resourceNode;
            final JsonNode storedOffset = Space.STANDARD.equals(space) ? storedOffset(index, id) : null;

            // External Sync (async)
            this.syncExternalServices(
                    id,
                    resourceNode,
                    space,
                    ActionListener.wrap(
                            syncError -> {
                                if (syncError != null) {
                                    if (syncError.getStatus() < 500) {
                                        log.warn(
                                                Constants.E_LOG_FAILED_TO,
                                                "sync updated",
                                                this.getResourceType(),
                                                id,
                                                "with external services. Reason: " + syncError.getMessage());
                                    } else {
                                        log.error(
                                                Constants.E_LOG_FAILED_TO,
                                                "sync updated",
                                                this.getResourceType(),
                                                id,
                                                "with external services. Reason: " + syncError.getMessage());
                                    }
                                    respond(listener, syncError);
                                    return;
                                }
                                indexAndUpdateHash(
                                        id,
                                        finalResourceNode,
                                        finalRawYaml,
                                        spaceName,
                                        storedOffset,
                                        index,
                                        spaceService,
                                        listener);
                            },
                            e -> respondWithError(listener, id, e)));

        } catch (Exception e) {
            respondWithError(listener, id, e);
        }
    }

    /**
     * Reads the CTI offset of a stored Standard document.
     *
     * <p>A Standard document is CTI content, and its {@code offset} says which CTI change it holds:
     * updates use it to skip changes the document already has. A user's update changes the document
     * but not that, so it keeps the offset.
     *
     * @param index the index holding the document.
     * @param id the document id.
     * @return the stored {@code offset}, or {@code null} if the document has none.
     */
    private static JsonNode storedOffset(ContentIndex index, String id) {
        JsonNode stored = index.getDocument(id);
        return stored != null ? stored.get(Constants.KEY_OFFSET) : null;
    }

    private void indexAndUpdateHash(
            String id,
            ObjectNode resourceNode,
            String rawYaml,
            String spaceName,
            JsonNode storedOffset,
            ContentIndex index,
            SpaceService spaceService,
            ActionListener<ContentResponse> listener) {
        // Indexing (async)
        ObjectNode ctiWrapper = new Resource().wrapResource(resourceNode, spaceName);
        if (storedOffset != null) {
            ctiWrapper.set(Constants.KEY_OFFSET, storedOffset);
        }

        if (this.supportsYamlField()) {
            if (rawYaml != null) {
                ctiWrapper.put(Constants.KEY_YAML, rawYaml);
            } else {
                ctiWrapper.put(Constants.KEY_YAML, YamlUtils.toYaml(resourceNode));
            }
        }

        index.create(
                id,
                ctiWrapper,
                ActionListener.wrap(
                        indexResponse ->
                                // Update Space Hash (async)
                                spaceService.calculateAndUpdate(
                                        List.of(spaceName),
                                        ActionListener.wrap(
                                                changed -> {
                                                    TransportActionHelper.reloadStandardSpaceIntoEngine(changed, this.client);
                                                    log.info(Constants.I_LOG_SUCCESS, "Updated", this.getResourceType(), id);
                                                    this.afterResourceCommitted(
                                                            id,
                                                            spaceName,
                                                            ctiWrapper,
                                                            () ->
                                                                    respond(
                                                                            listener, new RestResponse(id, RestStatus.OK.getStatus())));
                                                },
                                                e -> respondWithError(listener, id, e))),
                        e -> {
                            this.restoreExternalServicesAsPlugin(id, Space.fromValue(spaceName));
                            respondWithError(listener, id, e);
                        }));
    }

    /**
     * Sends back to the external services the version of a resource the content still holds, after
     * its content write failed: {@link #syncExternalServices} had already sent the new one. The
     * stored document is read, and {@link #restoreExternalServices} called, with the plugin's thread
     * context (see {@link TransportActionHelper#runAsPlugin}).
     */
    private void restoreExternalServicesAsPlugin(String id, Space space) {
        TransportActionHelper.runAsPlugin(
                this.client,
                () ->
                        this.client.get(
                                new GetRequest(this.getIndexName(), id),
                                ActionListener.wrap(
                                        response -> {
                                            Object document =
                                                    response.isExists()
                                                            ? response.getSourceAsMap().get(Constants.KEY_DOCUMENT)
                                                            : null;
                                            if (document != null) {
                                                this.restoreExternalServices(id, MAPPER.valueToTree(document), space);
                                            }
                                        },
                                        e ->
                                                log.warn(
                                                        Constants.W_LOG_SAP_UNDO_FAILED,
                                                        this.getResourceType(),
                                                        id,
                                                        e.getMessage()))));
    }

    /**
     * Sends {@code storedResource}, the version the content still holds, back to the external
     * services after a failed content write. Runs with the plugin's thread context. Does nothing by
     * default.
     *
     * @param id the id of the resource.
     * @param storedResource the {@code document} of the stored resource.
     * @param space the space the resource lives in.
     */
    protected void restoreExternalServices(String id, JsonNode storedResource, Space space) {}

    /**
     * Listener for the request {@link #restoreExternalServices} sends: a failure is logged, since the
     * answer to the caller is already decided.
     *
     * @param <T> the response type.
     * @param id the id of the resource being restored.
     * @return the listener.
     */
    protected <T> ActionListener<T> undoListener(String id) {
        return ActionListener.wrap(
                response -> {},
                e -> log.warn(Constants.W_LOG_SAP_UNDO_FAILED, this.getResourceType(), id, e.getMessage()));
    }

    private void respond(ActionListener<ContentResponse> listener, RestResponse result) {
        listener.onResponse(
                new ContentResponse(result.getMessage(), RestStatus.fromCode(result.getStatus())));
    }

    private void respondWithError(ActionListener<ContentResponse> listener, String id, Exception e) {
        RestResponse classified = TransportActionHelper.classifyException(e);
        if (classified != null) {
            log.warn(
                    Constants.W_LOG_OPERATION_FAILED,
                    "Updating",
                    this.getResourceType(),
                    classified.getMessage());
            listener.onResponse(
                    new ContentResponse(
                            classified.getMessage(), RestStatus.fromCode(classified.getStatus())));
            return;
        }
        log.error(Constants.E_LOG_UNEXPECTED, "updating", this.getResourceType(), id, e.getMessage());
        listener.onResponse(
                new ContentResponse(
                        Constants.E_500_INTERNAL_SERVER_ERROR, RestStatus.INTERNAL_SERVER_ERROR));
    }

    protected RestResponse preserveMetadata(
            ContentIndex index, String id, ObjectNode resourceNode, Space space) {
        JsonNode existingDoc = index.getDocument(id);
        if (existingDoc == null || !existingDoc.has(Constants.KEY_DOCUMENT)) return null;

        JsonNode doc = existingDoc.get(Constants.KEY_DOCUMENT);

        String date = null;
        if (doc.has(Constants.KEY_METADATA)
                && doc.get(Constants.KEY_METADATA).has(Constants.KEY_DATE)) {
            date = doc.get(Constants.KEY_METADATA).get(Constants.KEY_DATE).asText();
        }

        if (date != null) {
            ObjectNode metadataNode = Resource.getOrCreateMetadataNode(resourceNode);
            metadataNode.put(Constants.KEY_DATE, date);
        }

        if (!resourceNode.has(Constants.KEY_ENABLED)) {
            if (doc.has(Constants.KEY_ENABLED)) {
                resourceNode.put(Constants.KEY_ENABLED, doc.get(Constants.KEY_ENABLED).asBoolean());
            } else {
                resourceNode.put(Constants.KEY_ENABLED, true);
            }
        }
        return null;
    }

    private String validateDocumentInSpace(
            Client client,
            String index,
            String docId,
            String docType,
            Set<Space> validSpaces,
            String spaceNameFromRequest) {
        FetchSourceContext spaceOnly =
                new FetchSourceContext(true, new String[] {Constants.Q_SPACE_NAME}, new String[0]);
        GetResponse response =
                client.get(new GetRequest(index, docId).fetchSourceContext(spaceOnly)).actionGet();
        docType = Strings.capitalize(docType);

        if (!response.isExists()) {
            return String.format(Locale.ROOT, Constants.E_400_RESOURCE_NOT_FOUND, docType, docId);
        }

        Map<String, Object> source = response.getSourceAsMap();
        if (source == null || !source.containsKey(Constants.KEY_SPACE)) {
            return String.format(Locale.ROOT, Constants.E_400_RESOURCE_NOT_FOUND, docType, docId);
        }

        Object spaceObj = source.get(Constants.KEY_SPACE);
        if (!(spaceObj instanceof Map)) {
            return String.format(Locale.ROOT, Constants.E_400_RESOURCE_NOT_FOUND, docType, docId);
        }

        @SuppressWarnings("unchecked")
        Map<String, Object> spaceMap = (Map<String, Object>) spaceObj;
        Object spaceName = spaceMap.get(Constants.KEY_NAME);

        if (this.getAllowedSpaces() != null
                && spaceNameFromRequest != null
                && !this.getAllowedSpaces().contains(Space.fromValue(spaceNameFromRequest))) {
            return String.format(Locale.ROOT, Constants.E_400_RESOURCE_SPACE_MISMATCH, validSpaces);
        }

        if (spaceNameFromRequest != null
                && !spaceNameFromRequest.equalsIgnoreCase(String.valueOf(spaceName))) {
            return String.format(Locale.ROOT, Constants.E_400_RESOURCE_SPACE_INVALID);
        }

        return null;
    }

    protected String getCurrentDate() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
    }

    protected boolean supportsYamlField() {
        return false;
    }

    /**
     * Called once the resource has been reindexed and the space hash recalculated -- that is, once
     * the update is committed and the request is about to be answered.
     *
     * <p>Exists so a subclass can persist something derived from the updated resource without failing
     * the request if that persistence fails. The default does nothing.
     *
     * @param id the updated resource's document id.
     * @param spaceName the space it lives in.
     * @param ctiWrapper the document exactly as it was indexed.
     * @param onDone must be run once, whatever the outcome, to answer the request.
     */
    protected void afterResourceCommitted(
            String id, String spaceName, ObjectNode ctiWrapper, Runnable onDone) {
        onDone.run();
    }

    protected abstract String getIndexName();

    protected abstract String getResourceType();

    protected abstract Set<Space> getAllowedSpaces();

    protected abstract RestResponse validatePayload(Client client, JsonNode root, JsonNode resource);

    /**
     * External-services sync hook. Implementations notify the listener with a non-null {@link
     * RestResponse} to abort the update, or {@code null} to proceed.
     */
    protected abstract void syncExternalServices(
            String id, JsonNode resource, Space space, ActionListener<RestResponse> listener);
}
