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

import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.common.inject.Inject;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.search.SearchHit;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.wazuh.contentmanager.action.UpdateRuleAction;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsService;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsServiceImpl;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.utils.Constants;

/** Transport action for updating Rule resources. */
public class TransportUpdateRuleAction extends AbstractTransportUpdateAction {

    @Inject
    public TransportUpdateRuleAction(
            TransportService transportService,
            ActionFilters actionFilters,
            Client client,
            EngineService engine) {
        super(UpdateRuleAction.NAME, transportService, actionFilters, client, engine);
    }

    @Override
    protected String getIndexName() {
        return Constants.INDEX_RULES;
    }

    @Override
    protected String getResourceType() {
        return Constants.KEY_RULE;
    }

    @Override
    protected RestResponse validatePayload(Client client, JsonNode root, JsonNode resource) {
        RestResponse fieldValidation =
                this.documentValidations.validateRequiredFields(resource, List.of(Constants.KEY_ENABLED));
        if (fieldValidation != null) return fieldValidation;

        RestResponse metadataValidation =
                this.documentValidations.validateMetadataFields(
                        resource, List.of(Constants.KEY_TITLE, Constants.KEY_AUTHOR));
        if (metadataValidation != null) return metadataValidation;

        String title = resource.get(Constants.KEY_METADATA).get(Constants.KEY_TITLE).asText();
        String id = resource.get(Constants.KEY_ID).asText();

        RestResponse duplicateValidation =
                this.documentValidations.validateDuplicateTitle(
                        client, Constants.INDEX_RULES, Space.DRAFT.toString(), title, id, Constants.KEY_RULE);
        if (duplicateValidation != null) return duplicateValidation;

        return this.validateLogsourceProduct(client, id, resource);
    }

    /**
     * Checks the rule's {@code logsource.product} against the title of the draft integration that
     * lists the rule, as the create does against the integration it is created in.
     */
    @SuppressWarnings("unchecked")
    private RestResponse validateLogsourceProduct(Client client, String id, JsonNode resource) {
        SearchRequest searchRequest = new SearchRequest(Constants.INDEX_INTEGRATIONS);
        searchRequest
                .source()
                .query(
                        QueryBuilders.boolQuery()
                                .must(
                                        QueryBuilders.termQuery(Constants.KEY_DOCUMENT + "." + Constants.KEY_RULES, id))
                                .filter(QueryBuilders.termQuery(Constants.Q_SPACE_NAME, Space.DRAFT.toString())))
                .size(1)
                .fetchSource(Constants.Q_DOCUMENT_TITLE, null);
        SearchHit[] hits = client.search(searchRequest).actionGet().getHits().getHits();
        if (hits.length == 0) {
            return new RestResponse(
                    String.format(Locale.ROOT, Constants.E_400_RULE_WITHOUT_INTEGRATION, id),
                    RestStatus.BAD_REQUEST.getStatus());
        }

        String integrationTitle = null;
        Map<String, Object> source = hits[0].getSourceAsMap();
        Map<String, Object> document =
                source != null ? (Map<String, Object>) source.get(Constants.KEY_DOCUMENT) : null;
        Map<String, Object> metadata =
                document != null ? (Map<String, Object>) document.get(Constants.KEY_METADATA) : null;
        if (metadata != null) {
            integrationTitle = (String) metadata.get(Constants.KEY_TITLE);
        }
        return this.documentValidations.validateRuleProduct(resource, integrationTitle);
    }

    /** Sends back to Security Analytics the rule the content still holds. */
    @Override
    protected void restoreExternalServices(
            String id, JsonNode storedResource, SecurityAnalyticsService securityAnalyticsService) {
        securityAnalyticsService.upsertRule(
                storedResource, Space.DRAFT, Method.PUT, this.undoListener(id));
    }

    @Override
    protected void syncExternalServices(
            String id,
            JsonNode resource,
            SecurityAnalyticsService securityAnalyticsService,
            ActionListener<RestResponse> listener) {
        securityAnalyticsService.upsertRule(
                resource,
                Space.DRAFT,
                Method.PUT,
                ActionListener.wrap(
                        response -> listener.onResponse(null),
                        e -> {
                            String msg = e.getMessage() != null ? e.getMessage() : "Unknown error";
                            if (msg.contains("Wazuh Common Schema (WCS)")) {
                                listener.onResponse(
                                        new RestResponse(
                                                Constants.E_SECURITY_ANALYTICS_ERROR
                                                        + " "
                                                        + SecurityAnalyticsServiceImpl.extractErrorMessage(msg),
                                                RestStatus.BAD_REQUEST.getStatus()));
                                return;
                            }
                            OpenSearchSecurityException secEx = TransportActionHelper.extractSecurityException(e);
                            if (secEx != null) {
                                listener.onResponse(
                                        new RestResponse(secEx.getMessage(), secEx.status().getStatus()));
                                return;
                            }
                            OpenSearchException osEx = TransportActionHelper.extractOpenSearchException(e);
                            if (osEx != null) {
                                listener.onResponse(
                                        new RestResponse(
                                                Constants.E_SECURITY_ANALYTICS_ERROR + " " + osEx.getMessage(),
                                                osEx.status().getStatus()));
                                return;
                            }
                            listener.onResponse(
                                    new RestResponse(
                                            Constants.E_SECURITY_ANALYTICS_ERROR + " " + msg,
                                            RestStatus.INTERNAL_SERVER_ERROR.getStatus()));
                        }));
    }
}
