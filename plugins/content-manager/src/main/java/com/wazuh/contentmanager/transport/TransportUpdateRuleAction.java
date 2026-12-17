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
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.common.inject.Inject;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

import com.wazuh.contentmanager.action.UpdateRuleAction;
import com.wazuh.contentmanager.cti.catalog.index.ContentIndex;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsService;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsServiceImpl;
import com.wazuh.contentmanager.cti.catalog.service.UserOverridesService;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.MockSecurityAnalyticsService;

/**
 * Transport action for updating Rule resources.
 *
 * <p>Rules can be updated in the {@code draft} and {@code standard} spaces. The target space is
 * resolved from the stored document, so callers keep using {@code PUT /rules/{id}} without
 * supplying a space:
 *
 * <ul>
 *   <li>A <b>draft</b> rule is fully editable.
 *   <li>A <b>standard</b> rule only allows toggling {@code enabled}, and the request must carry
 *       nothing else. The rest of the rule stays as CTI published it, so it keeps receiving CTI
 *       updates, and re-enabling it gives back the latest version. The choice is recorded in the
 *       user overrides registry, which re-applies it after every rebuild of the space.
 * </ul>
 *
 * <p>Rules in any other space are refused, as before.
 */
public class TransportUpdateRuleAction extends AbstractTransportUpdateActionSpaces {

    private static final Set<Space> validSpaces = Set.of(Space.DRAFT, Space.STANDARD);

    /** The only fields a request for a Standard rule may carry; the id comes from the path. */
    private static final Set<String> STANDARD_FIELDS =
            Set.of(Constants.KEY_ID, Constants.KEY_ENABLED);

    private final UserOverridesService userOverridesService;

    @Inject
    public TransportUpdateRuleAction(
            TransportService transportService,
            ActionFilters actionFilters,
            Client client,
            EngineService engine,
            UserOverridesService userOverridesService) {
        super(UpdateRuleAction.NAME, transportService, actionFilters, client, engine);
        this.userOverridesService = userOverridesService;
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
    protected Set<Space> getAllowedSpaces() {
        return validSpaces;
    }

    @Override
    protected RestResponse validatePayload(Client client, JsonNode root, JsonNode resource) {
        String id = resource.get(Constants.KEY_ID).asText();

        ContentIndex index = new ContentIndex(client, Constants.INDEX_RULES, null);
        JsonNode existingDoc = index.getDocument(id);
        if (existingDoc == null || !existingDoc.has(Constants.KEY_DOCUMENT)) {
            return new RestResponse(Constants.E_404_RESOURCE_NOT_FOUND, RestStatus.NOT_FOUND.getStatus());
        }

        // The space is resolved from the stored rule. Test and Custom rules are changed through a
        // promotion only, and keep the answer they had before Standard rules could be toggled.
        String storedSpace = existingDoc.path(Constants.KEY_SPACE).path(Constants.KEY_NAME).asText();
        boolean standard = Space.STANDARD.equals(storedSpace);
        if (!standard && !Space.DRAFT.equals(storedSpace)) {
            return new RestResponse(
                    String.format(Locale.ROOT, Constants.E_400_RESOURCE_NOT_IN_DRAFT, "Rule", id),
                    RestStatus.BAD_REQUEST.getStatus());
        }
        ((ObjectNode) root).put(Constants.KEY_SPACE, storedSpace);

        RestResponse fieldValidation =
                this.documentValidations.validateRequiredFields(resource, List.of(Constants.KEY_ENABLED));
        if (fieldValidation != null) {
            return fieldValidation;
        }

        if (standard) {
            return validateStandardToggle(id, resource);
        }

        RestResponse metadataValidation =
                this.documentValidations.validateMetadataFields(
                        resource, List.of(Constants.KEY_TITLE, Constants.KEY_AUTHOR));
        if (metadataValidation != null) {
            return metadataValidation;
        }

        String title = resource.get(Constants.KEY_METADATA).get(Constants.KEY_TITLE).asText();
        return this.documentValidations.validateDuplicateTitle(
                client, Constants.INDEX_RULES, Space.DRAFT.toString(), title, id, Constants.KEY_RULE);
    }

    /**
     * Accepts a request for a Standard rule only when it carries a boolean {@code enabled} and
     * nothing else.
     *
     * <p>Refused rather than ignored, unlike a Standard integration: a caller who sends a changed
     * detection would otherwise get a 200 for a change that never happened.
     *
     * @param id the rule id.
     * @param resource the request's resource.
     * @return the rejection, or {@code null} when the request is a plain toggle.
     */
    static RestResponse validateStandardToggle(String id, JsonNode resource) {
        Set<String> extra = new TreeSet<>();
        resource.fieldNames().forEachRemaining(extra::add);
        extra.removeAll(STANDARD_FIELDS);
        if (!extra.isEmpty()) {
            return new RestResponse(
                    String.format(Locale.ROOT, Constants.E_400_STANDARD_RULE_ENABLED_ONLY, id, extra),
                    RestStatus.BAD_REQUEST.getStatus());
        }
        if (!resource.get(Constants.KEY_ENABLED).isBoolean()) {
            return new RestResponse(
                    String.format(Locale.ROOT, Constants.E_400_STANDARD_RULE_ENABLED_NOT_BOOLEAN, id),
                    RestStatus.BAD_REQUEST.getStatus());
        }
        return null;
    }

    /**
     * Keeps a Standard rule exactly as it is stored, but for {@code enabled}.
     *
     * <p>The timestamps the update adds are dropped too: the rule is CTI's, and CTI did not change
     * it. Draft rules keep their creation date and default {@code enabled}, as before.
     */
    @Override
    protected RestResponse preserveMetadata(
            ContentIndex index, String id, ObjectNode resourceNode, Space space) {
        if (!Space.STANDARD.equals(space)) {
            return super.preserveMetadata(index, id, resourceNode, space);
        }
        JsonNode existingDoc = index.getDocument(id);
        if (existingDoc == null || !existingDoc.has(Constants.KEY_DOCUMENT)) {
            return new RestResponse(Constants.E_404_RESOURCE_NOT_FOUND, RestStatus.NOT_FOUND.getStatus());
        }
        boolean enabled = resourceNode.path(Constants.KEY_ENABLED).asBoolean();
        ObjectNode restored = ((ObjectNode) existingDoc.get(Constants.KEY_DOCUMENT)).deepCopy();
        resourceNode.removeAll();
        resourceNode.setAll(restored);
        resourceNode.put(Constants.KEY_ID, id);
        resourceNode.put(Constants.KEY_ENABLED, enabled);
        return null;
    }

    /**
     * Records the state the user chose for a Standard rule, so it survives the next rebuild of the
     * space. A disabled rule is recorded with the CTI offset it has now; an enabled one is removed
     * from the registry.
     */
    @Override
    protected void afterResourceCommitted(
            String id, String spaceName, ObjectNode ctiWrapper, Runnable onDone) {
        boolean enabled =
                ctiWrapper.path(Constants.KEY_DOCUMENT).path(Constants.KEY_ENABLED).asBoolean(true);
        JsonNode offset = ctiWrapper.get(Constants.KEY_OFFSET);
        OverrideRecorder.record(
                this.userOverridesService,
                spaceName,
                UserOverridesService.setRuleEnabled(
                        id, enabled, offset != null && offset.canConvertToLong() ? offset.asLong() : null),
                id,
                Constants.KEY_RULE,
                onDone);
    }

    /** Sends back to Security Analytics the rule the content still holds. */
    @Override
    protected void restoreExternalServices(String id, JsonNode storedResource, Space space) {
        this.resolveSecurityAnalyticsService()
                .upsertRule(
                        storedResource,
                        Space.STANDARD.equals(space) ? Space.STANDARD : Space.DRAFT,
                        Method.PUT,
                        this.undoListener(id));
    }

    @Override
    protected void syncExternalServices(
            String id, JsonNode resource, Space space, ActionListener<RestResponse> listener) {
        SecurityAnalyticsService securityAnalyticsService = this.resolveSecurityAnalyticsService();
        if (!Space.STANDARD.equals(space)) {
            this.upsertRule(securityAnalyticsService, resource, Space.DRAFT, listener);
            return;
        }
        // Security Analytics rebuilds every detector that lists the rule when its enabled state
        // flips, so the detectors follow without being touched here. Disabling the last enabled rule
        // of a running detector is the user's choice: the detector produces no findings until one of
        // its rules is enabled again.
        this.upsertRule(securityAnalyticsService, resource, Space.STANDARD, listener);
    }

    /** Sends the rule to Security Analytics, mapping a refusal to the answer for the caller. */
    private void upsertRule(
            SecurityAnalyticsService securityAnalyticsService,
            JsonNode resource,
            Space space,
            ActionListener<RestResponse> listener) {
        securityAnalyticsService.upsertRule(
                resource,
                space,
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

    private SecurityAnalyticsService resolveSecurityAnalyticsService() {
        if (PluginSettings.getInstance().isEngineMockEnabled()) {
            return new MockSecurityAnalyticsService();
        }
        return new SecurityAnalyticsServiceImpl(this.client);
    }
}
