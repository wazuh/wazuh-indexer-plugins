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

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.delete.DeleteResponse;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.Strings;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.search.fetch.subphase.FetchSourceContext;
import org.opensearch.tasks.Task;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.wazuh.contentmanager.action.ContentDeleteRequest;
import com.wazuh.contentmanager.action.ContentResponse;
import com.wazuh.contentmanager.cti.catalog.index.ContentIndex;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsService;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsServiceImpl;
import com.wazuh.contentmanager.cti.catalog.service.SpaceService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.rest.utils.PayloadValidations;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.MockSecurityAnalyticsService;

/**
 * Abstract transport action for deleting content resources (Spaces variant).
 *
 * <p>Mirrors the business logic from {@code AbstractDeleteActionSpaces.executeRequest()}.
 */
public abstract class AbstractTransportDeleteActionSpaces
        extends HandledTransportAction<ContentDeleteRequest, ContentResponse> {

    private static final Logger log = LogManager.getLogger(AbstractTransportDeleteActionSpaces.class);
    protected final PayloadValidations documentValidations = new PayloadValidations();
    protected final Client client;

    protected AbstractTransportDeleteActionSpaces(
            String actionName,
            TransportService transportService,
            ActionFilters actionFilters,
            Client client) {
        super(actionName, transportService, actionFilters, ContentDeleteRequest::new);
        this.client = client;
    }

    @Override
    protected void doExecute(
            Task task, ContentDeleteRequest request, ActionListener<ContentResponse> listener) {
        SecurityAnalyticsService securityAnalyticsService;
        if (PluginSettings.getInstance().isEngineMockEnabled()) {
            securityAnalyticsService = new MockSecurityAnalyticsService();
        } else {
            securityAnalyticsService = new SecurityAnalyticsServiceImpl(client);
        }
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
                            executeDeleteWorkflow(request, client, spaceService, listener);
                        },
                        e -> respondWithError(listener, request.getId(), e)));
    }

    private void executeDeleteWorkflow(
            ContentDeleteRequest request,
            Client client,
            SpaceService spaceService,
            ActionListener<ContentResponse> listener) {
        String id = request.getId();

        try {
            // 1. Validation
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
                        "Delete",
                        this.getResourceType(),
                        id,
                        "Invalid ID format");
                respond(listener, validationError);
                return;
            }

            // No indices:admin/exists pre-check, so a delete needs only read: a missing index fails the
            // get below.

            ContentIndex index = new ContentIndex(client, this.getIndexName(), null);
            if (!index.exists(id)) {
                log.warn(Constants.W_LOG_RESOURCE_NOT_FOUND, this.getResourceType(), id);
                respond(
                        listener,
                        new RestResponse(Constants.E_404_RESOURCE_NOT_FOUND, RestStatus.NOT_FOUND.getStatus()));
                return;
            }

            // Validate document is in valid space
            SpaceCheck spaceCheck =
                    validateDocumentInSpace(client, this.getIndexName(), id, this.getResourceType());
            if (spaceCheck.error() != null) {
                log.warn(
                        Constants.W_LOG_OPERATION_FAILED_ID,
                        "Delete",
                        this.getResourceType(),
                        id,
                        "Resource is not in a valid space");
                respond(listener, new RestResponse(spaceCheck.error(), RestStatus.BAD_REQUEST.getStatus()));
                return;
            }
            final String spaceName = spaceCheck.spaceName();

            // 2. Pre-delete validation (async)
            this.validateDelete(
                    client,
                    id,
                    ActionListener.wrap(
                            preError -> {
                                if (preError != null) {
                                    log.warn(
                                            Constants.W_LOG_OPERATION_FAILED_ID,
                                            "Delete validation",
                                            this.getResourceType(),
                                            id,
                                            preError.getMessage());
                                    respond(listener, preError);
                                    return;
                                }
                                deleteExternalStep(client, id, index, spaceService, spaceName, listener);
                            },
                            e -> respondWithError(listener, id, e)));
        } catch (Exception e) {
            respondWithError(listener, id, e);
        }
    }

    private void deleteExternalStep(
            Client client,
            String id,
            ContentIndex index,
            SpaceService spaceService,
            String spaceName,
            ActionListener<ContentResponse> listener) {
        // 3. External Sync (async)
        this.deleteExternalServices(
                id,
                ActionListener.wrap(
                        v -> unlinkStep(client, id, index, spaceService, spaceName, listener),
                        e -> {
                            if (this.isNotFoundException(e)) {
                                log.warn(Constants.W_LOG_EXTERNAL_NOT_FOUND, this.getResourceType(), id);
                                unlinkStep(client, id, index, spaceService, spaceName, listener);
                                return;
                            }
                            RestResponse classified = TransportActionHelper.classifyException(e);
                            if (classified != null) {
                                log.warn(
                                        Constants.E_LOG_FAILED_TO,
                                        "delete",
                                        this.getResourceType(),
                                        id,
                                        "from external service: " + classified.getMessage());
                                respond(listener, classified);
                                return;
                            }
                            log.error(
                                    Constants.E_LOG_FAILED_TO,
                                    "delete",
                                    this.getResourceType(),
                                    id,
                                    "from external service: " + e.getMessage());
                            respond(
                                    listener,
                                    new RestResponse(
                                            Constants.E_500_INTERNAL_SERVER_ERROR,
                                            RestStatus.INTERNAL_SERVER_ERROR.getStatus()));
                        }));
    }

    private void unlinkStep(
            Client client,
            String id,
            ContentIndex index,
            SpaceService spaceService,
            String spaceName,
            ActionListener<ContentResponse> listener) {
        // 4. Unlink Parent (async)
        this.unlinkFromParent(
                client,
                id,
                spaceName,
                ActionListener.wrap(
                        v -> deleteFromIndexStep(id, index, spaceService, spaceName, listener),
                        e -> {
                            RestResponse classified = TransportActionHelper.classifyException(e);
                            if (classified != null) {
                                log.warn(
                                        Constants.E_LOG_FAILED_TO,
                                        "unlink",
                                        this.getResourceType(),
                                        id,
                                        "from parent: " + classified.getMessage());
                                respond(listener, classified);
                                return;
                            }
                            log.error(
                                    Constants.E_LOG_FAILED_TO,
                                    "unlink",
                                    this.getResourceType(),
                                    id,
                                    "from parent: " + e.getMessage());
                            respond(
                                    listener,
                                    new RestResponse(
                                            Constants.E_500_INTERNAL_SERVER_ERROR,
                                            RestStatus.INTERNAL_SERVER_ERROR.getStatus()));
                        }));
    }

    private void deleteFromIndexStep(
            String id,
            ContentIndex index,
            SpaceService spaceService,
            String spaceName,
            ActionListener<ContentResponse> listener) {
        // 5. Delete from Index (async). Refreshed and awaited, so once the request is answered a
        // search no longer finds the resource. notifyOnce: the hash step must not run twice if a
        // callback throws.
        ActionListener<DeleteResponse> deleted =
                ActionListener.notifyOnce(
                        new ActionListener<>() {
                            @Override
                            public void onResponse(DeleteResponse response) {
                                // A NOT_FOUND result means a concurrent request deleted it first: it is gone.
                                this.hash(null);
                            }

                            @Override
                            public void onFailure(Exception e) {
                                this.hash(indexDeleteFailure(id, e));
                            }

                            private void hash(RestResponse deleteFailure) {
                                try {
                                    hashStep(id, spaceService, spaceName, deleteFailure, listener);
                                } catch (Exception e) {
                                    if (deleteFailure != null) {
                                        respond(listener, deleteFailure);
                                    } else {
                                        respondWithError(listener, id, e);
                                    }
                                }
                            }
                        });
        try {
            index.delete(id, deleted, WriteRequest.RefreshPolicy.IMMEDIATE);
        } catch (Exception e) {
            deleted.onFailure(e);
        }
    }

    /**
     * Logs an index delete failure and builds the response for it.
     *
     * <p>The external delete and the unlink from the parent have already been applied, so the
     * resource is left in the index without its links. Repeating the DELETE completes it.
     */
    private RestResponse indexDeleteFailure(String id, Exception e) {
        RestResponse classified = TransportActionHelper.classifyException(e);
        if (classified != null) {
            log.warn(
                    Constants.E_LOG_FAILED_TO,
                    "delete",
                    this.getResourceType(),
                    id,
                    "from index: " + classified.getMessage());
            return classified;
        }
        log.error(
                Constants.E_LOG_FAILED_TO,
                "delete",
                this.getResourceType(),
                id,
                "from index: " + e.getMessage());
        return new RestResponse(
                Constants.E_500_INTERNAL_SERVER_ERROR, RestStatus.INTERNAL_SERVER_ERROR.getStatus());
    }

    private void hashStep(
            String id,
            SpaceService spaceService,
            String spaceName,
            RestResponse deleteFailure,
            ActionListener<ContentResponse> listener) {
        // 6. Hash Update (async). Also after a failed index delete: the unlink from the parent has
        // already changed the space, so the hash and the Engine follow it. afterResourceDeleted only
        // runs for a resource that is gone.
        spaceService.calculateAndUpdate(
                List.of(spaceName),
                ActionListener.wrap(
                        changed -> {
                            TransportActionHelper.reloadStandardSpaceIntoEngine(changed, this.client);
                            if (deleteFailure != null) {
                                respond(listener, deleteFailure);
                                return;
                            }
                            log.info(Constants.I_LOG_SUCCESS, "Deleted", this.getResourceType(), id);
                            this.afterResourceDeleted(
                                    id,
                                    spaceName,
                                    () -> respond(listener, new RestResponse(id, RestStatus.OK.getStatus())));
                        },
                        e -> {
                            if (deleteFailure != null) {
                                respond(listener, deleteFailure);
                                return;
                            }
                            respondWithError(listener, id, e);
                        }));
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
                    "Deleting",
                    this.getResourceType(),
                    classified.getMessage());
            listener.onResponse(
                    new ContentResponse(
                            classified.getMessage(), RestStatus.fromCode(classified.getStatus())));
            return;
        }
        log.error(Constants.E_LOG_UNEXPECTED, "deleting", this.getResourceType(), id, e.getMessage());
        listener.onResponse(
                new ContentResponse(
                        Constants.E_500_INTERNAL_SERVER_ERROR, RestStatus.INTERNAL_SERVER_ERROR));
    }

    /**
     * Outcome of {@link #validateDocumentInSpace}: the document's space, or why it cannot be deleted.
     *
     * <p>Returned rather than kept in a field: the action is a singleton shared by every in-flight
     * request, so a field would hand one request the space of another.
     *
     * @param spaceName the space the document belongs to; {@code null} when {@code error} is set.
     * @param error the client-facing error message, or {@code null} if the document may be deleted.
     */
    private record SpaceCheck(String spaceName, String error) {
        static SpaceCheck failed(String error) {
            return new SpaceCheck(null, error);
        }
    }

    private SpaceCheck validateDocumentInSpace(
            Client client, String index, String docId, String docType) {
        FetchSourceContext spaceOnly =
                new FetchSourceContext(true, new String[] {Constants.Q_SPACE_NAME}, new String[0]);
        GetResponse response =
                client.get(new GetRequest(index, docId).fetchSourceContext(spaceOnly)).actionGet();
        docType = Strings.capitalize(docType);

        if (!response.isExists()) {
            return SpaceCheck.failed(
                    String.format(Locale.ROOT, Constants.E_400_RESOURCE_NOT_FOUND, docType, docId));
        }

        Map<String, Object> source = response.getSourceAsMap();
        if (source == null || !source.containsKey(Constants.KEY_SPACE)) {
            return SpaceCheck.failed(
                    String.format(Locale.ROOT, Constants.E_400_RESOURCE_NOT_FOUND, docType, docId));
        }

        Object spaceObj = source.get(Constants.KEY_SPACE);
        if (!(spaceObj instanceof Map)) {
            return SpaceCheck.failed(
                    String.format(Locale.ROOT, Constants.E_400_RESOURCE_NOT_FOUND, docType, docId));
        }

        @SuppressWarnings("unchecked")
        Map<String, Object> spaceMap = (Map<String, Object>) spaceObj;
        String spaceName = String.valueOf(spaceMap.get(Constants.KEY_NAME));

        if (!getAllowedSpaces().contains(Space.fromValue(spaceName))) {
            return SpaceCheck.failed(
                    String.format(
                            Locale.ROOT, Constants.E_400_RESOURCE_SPACE_MISMATCH, this.getAllowedSpaces()));
        }

        return new SpaceCheck(Space.fromValue(spaceName).toString(), null);
    }

    private boolean isNotFoundException(Exception e) {
        Throwable cause = e;
        while (cause != null) {
            if (cause instanceof OpenSearchStatusException statusException) {
                if (statusException.status() == RestStatus.NOT_FOUND) {
                    return true;
                }
            }
            cause = cause.getCause();
        }
        return false;
    }

    /**
     * Called once the resource has been unlinked from its parent, deleted and the space hash
     * recalculated -- that is, once the deletion is committed and the request is about to be
     * answered.
     *
     * <p>Exists so a subclass can drop something it had persisted for this resource without failing
     * the request if that fails. The default does nothing.
     *
     * @param id the deleted resource's document id.
     * @param spaceName the space it was deleted from.
     * @param onDone must be run once, whatever the outcome, to answer the request.
     */
    protected void afterResourceDeleted(String id, String spaceName, Runnable onDone) {
        onDone.run();
    }

    protected abstract String getIndexName();

    protected abstract String getResourceType();

    protected abstract Set<Space> getAllowedSpaces();

    /**
     * Pre-delete validation hook. Implementations notify the listener with a non-null {@link
     * RestResponse} to abort the deletion, or {@code null} to proceed.
     */
    protected void validateDelete(Client client, String id, ActionListener<RestResponse> listener) {
        listener.onResponse(null);
    }

    protected abstract void deleteExternalServices(String id, ActionListener<Void> listener);

    protected abstract void unlinkFromParent(
            Client client, String id, String spaceName, ActionListener<Void> listener);
}
