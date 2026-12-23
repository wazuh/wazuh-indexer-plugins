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

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.common.inject.Inject;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;

import com.wazuh.contentmanager.action.UpdateRuleAction;
import com.wazuh.contentmanager.cti.catalog.index.ContentIndex;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.model.UserOverrides;
import com.wazuh.contentmanager.cti.catalog.service.DetectorLookupService;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsService;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsServiceImpl;
import com.wazuh.contentmanager.cti.catalog.service.UserOverridesService;
import com.wazuh.contentmanager.cti.catalog.utils.DetectorRuleGuard;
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
 *       user overrides registry, which re-applies it after every rebuild of the space, before the
 *       rule changes anywhere else: a choice that cannot be recorded is refused rather than lost.
 *       The last enabled rule of a Standard integration cannot be disabled.
 * </ul>
 *
 * <p>Rules in any other space are refused, as before.
 */
public class TransportUpdateRuleAction extends AbstractTransportUpdateActionSpaces {

    private static final Logger log = LogManager.getLogger(TransportUpdateRuleAction.class);

    private static final Set<Space> validSpaces = Set.of(Space.DRAFT, Space.STANDARD);

    /** The only fields a request for a Standard rule may carry; the id comes from the path. */
    private static final Set<String> STANDARD_FIELDS =
            Set.of(Constants.KEY_ID, Constants.KEY_ENABLED);

    private final UserOverridesService userOverridesService;
    private final DetectorLookupService detectorLookupService;

    @Inject
    public TransportUpdateRuleAction(
            TransportService transportService,
            ActionFilters actionFilters,
            Client client,
            EngineService engine,
            UserOverridesService userOverridesService) {
        this(
                transportService,
                actionFilters,
                client,
                engine,
                userOverridesService,
                new DetectorLookupService(client));
    }

    /** Constructor with the rule state lookup to use, for tests. */
    TransportUpdateRuleAction(
            TransportService transportService,
            ActionFilters actionFilters,
            Client client,
            EngineService engine,
            UserOverridesService userOverridesService,
            DetectorLookupService detectorLookupService) {
        super(UpdateRuleAction.NAME, transportService, actionFilters, client, engine);
        this.userOverridesService = userOverridesService;
        this.detectorLookupService = detectorLookupService;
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
     * Sends back to Security Analytics the rule the content still holds. For a Standard rule, the
     * registry is also put back in line with it, since it was written before the content: the entry
     * is removed for an enabled rule, and recorded with the rule's current CTI offset for a disabled
     * one.
     */
    @Override
    protected void restoreExternalServices(String id, JsonNode storedResource, Space space) {
        if (!Space.STANDARD.equals(space)) {
            this.resolveSecurityAnalyticsService()
                    .upsertRule(storedResource, Space.DRAFT, Method.PUT, this.undoListener(id));
            return;
        }
        this.resolveSecurityAnalyticsService()
                .upsertRule(storedResource, Space.STANDARD, Method.PUT, this.undoListener(id));
        boolean enabled = storedResource.path(Constants.KEY_ENABLED).asBoolean(true);
        this.client.get(
                new GetRequest(Constants.INDEX_RULES, id),
                ActionListener.wrap(
                        response -> {
                            Object offset =
                                    response.isExists() ? response.getSourceAsMap().get(Constants.KEY_OFFSET) : null;
                            this.undoRecord(
                                    id,
                                    UserOverridesService.setRuleEnabled(
                                            id, enabled, offset instanceof Number n ? n.longValue() : null));
                        },
                        e -> log.warn(Constants.W_LOG_RULE_STATE_UNDO_FAILED, id, e.getMessage())));
    }

    @Override
    protected void syncExternalServices(
            String id, JsonNode resource, Space space, ActionListener<RestResponse> listener) {
        SecurityAnalyticsService securityAnalyticsService = this.resolveSecurityAnalyticsService();
        if (!Space.STANDARD.equals(space)) {
            this.upsertRule(securityAnalyticsService, resource, Space.DRAFT, listener);
            return;
        }
        boolean enabled = resource.path(Constants.KEY_ENABLED).asBoolean(true);
        JsonNode stored = new ContentIndex(this.client, Constants.INDEX_RULES, null).getDocument(id);
        JsonNode storedOffset = stored != null ? stored.get(Constants.KEY_OFFSET) : null;
        Long offset =
                storedOffset != null && storedOffset.canConvertToLong() ? storedOffset.asLong() : null;

        Runnable recordAndSend =
                () ->
                        this.recordThenSend(id, resource, enabled, offset, securityAnalyticsService, listener);
        if (enabled) {
            recordAndSend.run();
            return;
        }
        this.rejectionIfLastEnabledRule(
                id,
                ActionListener.wrap(
                        rejection -> {
                            if (rejection != null) {
                                listener.onResponse(rejection);
                                return;
                            }
                            recordAndSend.run();
                        },
                        e -> listener.onResponse(checkFailure(id, e))));
    }

    /**
     * Records the choice in the registry, then sends the rule to Security Analytics, which rebuilds
     * every detector that lists it when its enabled state flips.
     *
     * <p>The registry comes first because it is what the next rebuild of the space applies: a toggle
     * answered without its entry would be undone by it. Version conflicts are retried until the entry
     * lands, and any other failure refuses the request with nothing changed. If Security Analytics
     * then refuses the rule, the entry is put back as it was.
     */
    private void recordThenSend(
            String id,
            JsonNode resource,
            boolean enabled,
            Long offset,
            SecurityAnalyticsService securityAnalyticsService,
            ActionListener<RestResponse> listener) {
        AtomicReference<UserOverrides.RuleOverride> previous = new AtomicReference<>();
        this.userOverridesService.updateUntilApplied(
                Space.STANDARD.toString(),
                current -> {
                    previous.set(
                            current.getRules().stream()
                                    .filter(entry -> id.equals(entry.getId()))
                                    .findFirst()
                                    .orElse(null));
                    return UserOverridesService.setRuleEnabled(id, enabled, offset).apply(current);
                },
                ActionListener.wrap(
                        recorded ->
                                this.upsertRule(
                                        securityAnalyticsService,
                                        resource,
                                        Space.STANDARD,
                                        ActionListener.wrap(
                                                refusal -> {
                                                    if (refusal != null) {
                                                        this.undoRecord(
                                                                id, UserOverridesService.restoreRule(id, previous.get()));
                                                    }
                                                    listener.onResponse(refusal);
                                                },
                                                e -> {
                                                    this.undoRecord(id, UserOverridesService.restoreRule(id, previous.get()));
                                                    listener.onFailure(e);
                                                })),
                        e -> {
                            log.error(Constants.E_LOG_RULE_STATE_NOT_RECORDED, id, e.getMessage());
                            listener.onResponse(
                                    new RestResponse(
                                            String.format(
                                                    Locale.ROOT,
                                                    Constants.E_500_RULE_STATE_NOT_RECORDED,
                                                    id,
                                                    TransportActionHelper.rootCauseType(e)),
                                            RestStatus.INTERNAL_SERVER_ERROR.getStatus()));
                        }));
    }

    /**
     * Puts a rule's registry entry back after the change it recorded was refused. A failure is
     * logged: the answer to the caller is already decided, and the next rebuild of the space makes
     * the rule follow whatever the registry holds.
     */
    private void undoRecord(String id, UnaryOperator<UserOverrides> mutator) {
        this.userOverridesService.updateUntilApplied(
                Space.STANDARD.toString(),
                mutator,
                ActionListener.wrap(
                        v -> {}, e -> log.warn(Constants.W_LOG_RULE_STATE_UNDO_FAILED, id, e.getMessage())));
    }

    /**
     * A Standard integration and the rules it lists.
     *
     * @param title the integration title, used in the rejection.
     * @param ruleIds the rule ids in its {@code rules} list.
     */
    record IntegrationRules(String title, List<String> ruleIds) {}

    /**
     * Refuses to disable the last enabled rule of a Standard integration.
     *
     * <p>Security Analytics refuses to store a detector with no enabled rule, so its integration
     * could no longer be turned off or on, nor its detector stopped or started, and a full resync
     * would not create the detector again. The check is on the integration's rules, whatever the
     * state of its detector. To silence every rule, the integration is turned off instead.
     *
     * @param id the Standard rule being disabled.
     * @param listener receives the rejection, or {@code null} when the rule may be disabled. A
     *     failure to read the integrations or the rules is passed on: the rule must not be disabled
     *     on a check that could not read its inputs.
     */
    private void rejectionIfLastEnabledRule(String id, ActionListener<RestResponse> listener) {
        SearchRequest request =
                new SearchRequest(Constants.INDEX_INTEGRATIONS)
                        .source(
                                new SearchSourceBuilder()
                                        .query(
                                                QueryBuilders.boolQuery()
                                                        .filter(
                                                                QueryBuilders.termQuery(
                                                                        Constants.Q_SPACE_NAME, Space.STANDARD.toString()))
                                                        .filter(QueryBuilders.termQuery(Constants.Q_DOCUMENT_RULES, id)))
                                        .fetchSource(
                                                new String[] {Constants.Q_DOCUMENT_TITLE, Constants.Q_DOCUMENT_RULES}, null)
                                        .size(Constants.MAX_RESULT_WINDOW));
        this.client.search(
                request,
                ActionListener.wrap(
                        response -> {
                            List<IntegrationRules> integrations = new ArrayList<>();
                            for (SearchHit hit : response.getHits().getHits()) {
                                integrations.add(integrationRules(hit));
                            }
                            if (integrations.isEmpty()) {
                                listener.onResponse(null);
                                return;
                            }
                            Set<String> ruleIds = new HashSet<>();
                            integrations.forEach(integration -> ruleIds.addAll(integration.ruleIds()));
                            this.detectorLookupService.fetchRuleEnabledStates(
                                    ruleIds,
                                    Space.STANDARD,
                                    ActionListener.wrap(
                                            states -> listener.onResponse(rejectionMessage(id, integrations, states)),
                                            listener::onFailure));
                        },
                        listener::onFailure));
    }

    @SuppressWarnings("unchecked")
    private static IntegrationRules integrationRules(SearchHit hit) {
        Map<String, Object> source = hit.getSourceAsMap();
        Object document = source == null ? null : source.get(Constants.KEY_DOCUMENT);
        Map<String, Object> doc = document instanceof Map ? (Map<String, Object>) document : Map.of();
        Object metadata = doc.get(Constants.KEY_METADATA);
        Object title =
                metadata instanceof Map ? ((Map<String, Object>) metadata).get(Constants.KEY_TITLE) : null;
        List<String> ruleIds = new ArrayList<>();
        if (doc.get(Constants.KEY_RULES) instanceof List<?> rules) {
            rules.forEach(rule -> ruleIds.add(String.valueOf(rule)));
        }
        return new IntegrationRules(title != null ? title.toString() : hit.getId(), ruleIds);
    }

    /**
     * Returns the rejection naming every integration that disabling the rule would leave without an
     * enabled rule, ordered by title so the same request always gets the same message, or {@code
     * null} when there is none. An integration that already had no enabled rule is not considered.
     *
     * @param id the Standard rule being disabled.
     * @param integrations the Standard integrations that list it.
     * @param enabledStates enabled state of their rules; a rule missing from it counts as disabled.
     * @return the {@code 400} to answer, or {@code null} to let the rule be disabled.
     */
    static RestResponse rejectionMessage(
            String id, List<IntegrationRules> integrations, Map<String, Boolean> enabledStates) {
        Set<String> emptied = new TreeSet<>();
        for (IntegrationRules integration : integrations) {
            if (DetectorRuleGuard.wouldLeaveDetectorEmpty(
                    integration.ruleIds(), enabledStates, Map.of(id, false), Set.of())) {
                emptied.add(integration.title());
            }
        }
        if (emptied.isEmpty()) {
            return null;
        }
        return new RestResponse(
                String.format(
                        Locale.ROOT,
                        Constants.E_400_RULE_DISABLE_EMPTIES_INTEGRATION,
                        id,
                        String.join(", ", emptied)),
                RestStatus.BAD_REQUEST.getStatus());
    }

    /**
     * The answer when the check could not run: the caller's own permission error as it is, anything
     * else as a 500 that says the rule was left as it was.
     */
    private static RestResponse checkFailure(String id, Exception e) {
        OpenSearchSecurityException secEx = TransportActionHelper.extractSecurityException(e);
        if (secEx != null) {
            return new RestResponse(secEx.getMessage(), secEx.status().getStatus());
        }
        String causeType = TransportActionHelper.rootCauseType(e);
        log.error(Constants.E_LOG_RULE_DISABLE_CHECK_FAILED, id, causeType, e.getMessage(), e);
        return new RestResponse(
                String.format(Locale.ROOT, Constants.E_500_RULE_DISABLE_CHECK_FAILED, id, causeType),
                RestStatus.INTERNAL_SERVER_ERROR.getStatus());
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
