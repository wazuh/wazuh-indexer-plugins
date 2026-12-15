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
import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.delete.DeleteResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.block.ClusterBlockException;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.MediaTypeRegistry;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.transport.client.Client;

import java.io.IOException;
import java.util.Objects;
import java.util.Set;

import com.wazuh.contentmanager.action.ReloadEngineContentAction;
import com.wazuh.contentmanager.action.ReloadEngineContentRequest;
import com.wazuh.contentmanager.cti.catalog.index.ContentIndex;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.service.EngineContentLoader;
import com.wazuh.contentmanager.cti.catalog.service.SpaceService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.utils.Constants;

/** Shared helper methods for transport actions. */
public final class TransportActionHelper {

    private static final Logger log = LogManager.getLogger(TransportActionHelper.class);

    private TransportActionHelper() {}

    /**
     * Checks if the draft policy exists.
     *
     * @param client the OpenSearch client
     * @param listener receives null if the draft policy exists, or a RestResponse with the error
     */
    public static void validateDraftPolicyExists(
            Client client, ActionListener<RestResponse> listener) {
        SearchRequest searchRequest = new SearchRequest(Constants.INDEX_POLICIES);
        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder();
        sourceBuilder.query(QueryBuilders.termQuery(Constants.Q_SPACE_NAME, Space.DRAFT.toString()));
        sourceBuilder.size(0);
        searchRequest.source(sourceBuilder);

        client.search(
                searchRequest,
                ActionListener.wrap(
                        response -> {
                            if (Objects.requireNonNull(response.getHits().getTotalHits()).value() == 0) {
                                log.error(Constants.E_500_MISSING_DRAFT_POLICY);
                                listener.onResponse(
                                        new RestResponse(
                                                Constants.E_500_MISSING_DRAFT_POLICY,
                                                RestStatus.INTERNAL_SERVER_ERROR.getStatus()));
                            } else {
                                listener.onResponse(null);
                            }
                        },
                        ex -> {
                            RestResponse classified = classifyException(ex);
                            if (classified != null) {
                                log.warn("Draft policy check failed: {}", classified.getMessage());
                                listener.onResponse(classified);
                                return;
                            }
                            log.error("Draft policy check failed: {}", ex.getMessage(), ex);
                            listener.onResponse(
                                    new RestResponse(
                                            Constants.E_500_INTERNAL_SERVER_ERROR,
                                            RestStatus.INTERNAL_SERVER_ERROR.getStatus()));
                        }));
    }

    /**
     * Reloads the standard space into the Engine when a mutation changed that space's hash.
     *
     * <p>The Engine holds its own copy of the standard policy and resolves asset selection from it,
     * for both the production router and the log test endpoint. Content mutations only write to the
     * OpenSearch indices, so without this reload the Engine keeps serving the snapshot it received at
     * the last full load and changes such as toggling an integration's {@code enabled} flag never
     * reach log test.
     *
     * <p>The reload is a broadcast to every node, this one included, where {@link
     * EngineContentLoader#reloadIfChanged()} loads the space if its hash changed. It is not also
     * loaded here: a second load of the same space can overlap the loader's, and the Engine fails
     * overlapping loads ("The 'standard' environment already exists", "Namespace does not exist").
     *
     * <p>Fire-and-forget: the reload runs asynchronously and failures are only logged. The mutation
     * that triggered it has already been persisted, so it must not be reported as failed.
     *
     * @param changedSpaces the spaces whose hash changed, as reported by {@link
     *     SpaceService#calculateAndUpdate}. The reload is skipped unless it contains the standard
     *     space.
     * @param client used to send the broadcast.
     */
    public static void reloadStandardSpaceIntoEngine(Set<String> changedSpaces, Client client) {
        if (changedSpaces == null || !changedSpaces.contains(Space.STANDARD.toString())) {
            return;
        }
        TransportActionHelper.broadcastEngineReload(client);
    }

    /**
     * Broadcasts an Engine content reload to every node, as the plugin.
     *
     * <p>The reload follows a content change the caller was allowed to make. It carries nothing from
     * the request: each node loads the spaces whose hash changed. It is sent with the plugin's thread
     * context, so that no role needs the internal reload action, and the caller's context is back on
     * this thread once the request is sent.
     *
     * <p>Fire-and-forget: failures are only logged. The change that triggered the reload has already
     * been persisted, so it must not be reported as failed.
     *
     * @param client used to send the broadcast.
     */
    public static void broadcastEngineReload(Client client) {
        ThreadContext threadContext = client.threadPool().getThreadContext();
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            client.execute(
                    ReloadEngineContentAction.INSTANCE,
                    new ReloadEngineContentRequest(),
                    ActionListener.wrap(
                            r -> log.debug(Constants.D_LOG_ENGINE_RELOAD_BROADCAST_SENT),
                            e -> log.warn(Constants.W_LOG_ENGINE_RELOAD_BROADCAST_FAILED, e.getMessage())));
        }
    }

    /** Walks the exception cause chain looking for an OpenSearchSecurityException. */
    public static OpenSearchSecurityException extractSecurityException(Throwable throwable) {
        Throwable cause = throwable;
        while (cause != null) {
            if (cause instanceof OpenSearchSecurityException) {
                return (OpenSearchSecurityException) cause;
            }
            cause = cause.getCause();
        }
        return null;
    }

    /**
     * Walks the exception cause chain looking for an OpenSearchException, e.g. a {@code
     * MapperParsingException} raised when a caller-supplied value (such as a malformed date) fails
     * index mapping validation. OpenSearchException subclasses carry their own correct {@link
     * org.opensearch.core.rest.RestStatus} (400 for mapping/parsing failures), so callers should
     * prefer it over a hardcoded Internal Server Error.
     */
    public static OpenSearchException extractOpenSearchException(Throwable throwable) {
        Throwable cause = throwable;
        while (cause != null) {
            if (cause instanceof OpenSearchException) {
                return (OpenSearchException) cause;
            }
            cause = cause.getCause();
        }
        return null;
    }

    /**
     * Returns the type of the exception's root cause, as the REST layer names it in {@code
     * root_cause[0].type} (for example {@code too_many_clauses} for a query over {@code
     * indices.query.bool.max_clause_count}).
     *
     * @param throwable the failure to inspect.
     * @return the root cause type, in snake case.
     */
    public static String rootCauseType(Throwable throwable) {
        OpenSearchException[] causes = OpenSearchException.guessRootCauses(throwable);
        if (causes.length == 0) {
            return OpenSearchException.getExceptionName(throwable);
        }
        try (XContentBuilder builder = XContentFactory.jsonBuilder()) {
            builder.startObject();
            causes[0].toXContent(builder, ToXContent.EMPTY_PARAMS);
            builder.endObject();
            Object type =
                    XContentHelper.convertToMap(BytesReference.bytes(builder), false, MediaTypeRegistry.JSON)
                            .v2()
                            .get("type");
            return type == null ? OpenSearchException.getExceptionName(causes[0]) : type.toString();
        } catch (IOException e) {
            return OpenSearchException.getExceptionName(causes[0]);
        }
    }

    /**
     * Walks the exception cause chain looking for an {@link IllegalArgumentException}. Application
     * code throws this type deliberately to signal a business condition (e.g. "resource already
     * exists in target space" during promotion) rather than a server fault, so it should map to a
     * client error rather than fall through to a generic Internal Server Error.
     */
    public static IllegalArgumentException extractIllegalArgumentException(Throwable throwable) {
        Throwable cause = throwable;
        while (cause != null) {
            if (cause instanceof IllegalArgumentException) {
                return (IllegalArgumentException) cause;
            }
            cause = cause.getCause();
        }
        return null;
    }

    /**
     * Classifies an exception into a client-facing {@link RestResponse} following the plugin's
     * status-code convention, in a fixed order:
     *
     * <ol>
     *   <li>{@link OpenSearchSecurityException} -&gt; its own status.
     *   <li>{@link ClusterBlockException} and {@link IndexNotFoundException} are always left
     *       unclassified so the caller logs it and returns a generic 500, even though their own
     *       {@code status()} is below 500 (403 for a write block, 404 for a missing index); by
     *       convention these are server faults, not client errors, and their raw message (e.g. an
     *       internal index name) must not leak in the response body.
     *   <li>Any other {@link OpenSearchException} (this includes {@code
     *       VersionConflictEngineException}, whose {@code status()} already correctly resolves to
     *       409) -&gt; its own status, but only when it's below 500; any other genuine server fault
     *       is left unclassified so the caller logs it and returns a generic 500.
     *   <li>An {@link IllegalArgumentException} raised by our own code to signal a business condition
     *       -&gt; 400.
     * </ol>
     *
     * @return the classified response, or {@code null} if the exception is unclassified. Callers
     *     should treat {@code null} as a genuine server fault: log it at {@code ERROR} with the real
     *     exception detail and respond with a fixed, generic 500 message (never the raw exception
     *     text) — see {@link Constants#E_500_INTERNAL_SERVER_ERROR}.
     */
    public static RestResponse classifyException(Throwable throwable) {
        OpenSearchSecurityException secEx = extractSecurityException(throwable);
        if (secEx != null) {
            return new RestResponse(secEx.getMessage(), secEx.status().getStatus());
        }
        if (ExceptionsHelper.unwrap(throwable, ClusterBlockException.class) != null) {
            return null;
        }
        if (ExceptionsHelper.unwrap(throwable, IndexNotFoundException.class) != null) {
            return null;
        }
        OpenSearchException osEx = extractOpenSearchException(throwable);
        if (osEx != null && osEx.status().getStatus() < 500) {
            return new RestResponse(osEx.getMessage(), osEx.status().getStatus());
        }
        IllegalArgumentException iae = extractIllegalArgumentException(throwable);
        if (iae != null) {
            return new RestResponse(iae.getMessage(), RestStatus.BAD_REQUEST.getStatus());
        }
        return null;
    }

    /**
     * Builds the client-facing response for an Engine validation call from that call's own status,
     * never forcing a communication failure into a 400:
     *
     * <ul>
     *   <li>Below 500 the Engine rejected the content itself, so its validation message is passed
     *       through behind the {@link Constants#E_400_ENGINE_VALIDATION_FAILED} prefix.
     *   <li>500 or above the Engine could not be reached or failed, so the status is preserved and
     *       the Engine client's own message is surfaced unchanged.
     * </ul>
     *
     * @param engineResponse the non-OK response returned by the Engine.
     * @return the response to send to the client.
     */
    public static RestResponse fromEngineValidation(RestResponse engineResponse) {
        if (engineResponse.getStatus() < 500) {
            return new RestResponse(
                    Constants.E_400_ENGINE_VALIDATION_FAILED + " " + engineResponse.getMessage(),
                    engineResponse.getStatus());
        }
        return engineResponse;
    }

    /**
     * Deletes the document a failed create had already indexed, and runs {@code then} once the delete
     * has completed or failed.
     *
     * <p>The delete is refreshed ({@link WriteRequest.RefreshPolicy#IMMEDIATE}) and awaited, so the
     * caller answers once a retry of the create with the same title is no longer refused as a
     * duplicate by the search of the duplicate-title check. A failed delete is logged: the caller
     * answers with the error of the create either way.
     *
     * @param index the content index the document was created in.
     * @param id the document id.
     * @param then run once, after the delete.
     */
    public static void rollbackIndexedDocument(ContentIndex index, String id, Runnable then) {
        ActionListener<DeleteResponse> deleted =
                ActionListener.notifyOnce(
                        new ActionListener<>() {
                            @Override
                            public void onResponse(DeleteResponse response) {
                                then.run();
                            }

                            @Override
                            public void onFailure(Exception e) {
                                log.error(Constants.E_LOG_DELETE_DOCUMENT_FAILED, id, e.getMessage());
                                then.run();
                            }
                        });
        try {
            index.delete(id, deleted, WriteRequest.RefreshPolicy.IMMEDIATE);
        } catch (Exception e) {
            deleted.onFailure(e);
        }
    }

    /**
     * Runs {@code action} with the plugin's thread context, and restores the caller's context on this
     * thread once it returns.
     *
     * <p>For undoing a change the caller has just made in Security Analytics when the content write
     * that follows it is refused. The undo needs permissions the caller may not hold, such as a rule
     * delete after a rule create, and it only puts back what was there before the request.
     *
     * @param client the client whose thread context is switched.
     * @param action the work to run as the plugin.
     */
    public static void runAsPlugin(Client client, Runnable action) {
        ThreadContext threadContext = client.threadPool().getThreadContext();
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            action.run();
        }
    }
}
