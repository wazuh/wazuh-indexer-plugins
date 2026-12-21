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
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.common.inject.Inject;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.tasks.Task;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.List;
import java.util.Locale;

import com.wazuh.contentmanager.action.GetEffectiveRuleAction;
import com.wazuh.contentmanager.action.GetEffectiveRuleRequest;
import com.wazuh.contentmanager.action.GetEffectiveRuleResponse;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.service.SigmaFilterService;
import com.wazuh.contentmanager.cti.catalog.utils.SigmaFilterComposer.Composition;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.YamlUtils;

/**
 * Transport action for {@link GetEffectiveRuleAction}.
 *
 * <p>Reads the rule of the requested space. In the draft, test and custom spaces a Standard rule is
 * read when the space has no rule with that id: a Sigma filter may target a Standard rule, and
 * Standard rules are not copied to the other spaces. Nothing is stored: the view is composed on
 * every read.
 */
public class TransportGetEffectiveRuleAction
        extends HandledTransportAction<GetEffectiveRuleRequest, GetEffectiveRuleResponse> {
    private static final Logger log = LogManager.getLogger(TransportGetEffectiveRuleAction.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final SigmaFilterService sigmaFilterService;

    /**
     * Constructor.
     *
     * @param transportService The transport service.
     * @param actionFilters The action filters.
     * @param client The node client.
     */
    @Inject
    public TransportGetEffectiveRuleAction(
            TransportService transportService, ActionFilters actionFilters, Client client) {
        this(transportService, actionFilters, new SigmaFilterService(client));
    }

    /**
     * Constructor with the services it reads through.
     *
     * @param transportService The transport service.
     * @param actionFilters The action filters.
     * @param sigmaFilterService Reads the rule and its Sigma filters.
     */
    public TransportGetEffectiveRuleAction(
            TransportService transportService,
            ActionFilters actionFilters,
            SigmaFilterService sigmaFilterService) {
        super(
                GetEffectiveRuleAction.NAME, transportService, actionFilters, GetEffectiveRuleRequest::new);
        this.sigmaFilterService = sigmaFilterService;
    }

    @Override
    protected void doExecute(
            Task task,
            GetEffectiveRuleRequest request,
            ActionListener<GetEffectiveRuleResponse> listener) {
        String spaceParam = request.getSpace();
        if (spaceParam == null || spaceParam.isBlank()) {
            listener.onResponse(
                    new GetEffectiveRuleResponse(
                            String.format(Locale.ROOT, Constants.E_400_MISSING_FIELD, Constants.KEY_SPACE),
                            RestStatus.BAD_REQUEST));
            return;
        }
        Space space;
        try {
            space = Space.fromValue(spaceParam);
        } catch (IllegalArgumentException e) {
            log.warn(Constants.W_LOG_VALIDATION_FAILED, e.getMessage());
            listener.onResponse(
                    new GetEffectiveRuleResponse(
                            String.format(Locale.ROOT, Constants.E_400_INVALID_EFFECTIVE_RULE_SPACE, spaceParam),
                            RestStatus.BAD_REQUEST));
            return;
        }
        String id = request.getId();
        this.sigmaFilterService.findRules(
                List.of(id),
                space,
                ActionListener.wrap(
                        rules -> {
                            JsonNode source = rules.get(id);
                            if (source == null) {
                                listener.onResponse(
                                        new GetEffectiveRuleResponse(
                                                String.format(
                                                        Locale.ROOT, Constants.E_404_RULE_NOT_FOUND_IN_SPACE, id, space),
                                                RestStatus.NOT_FOUND));
                                return;
                            }
                            JsonNode rule = source.path(Constants.KEY_DOCUMENT);
                            listener.onResponse(
                                    new GetEffectiveRuleResponse(
                                            view(id, space, new Composition(rule, List.of(), List.of()))));
                        },
                        listener::onFailure));
    }

    /** Builds the response body: the rule with its filters applied, and the filters. */
    private static ObjectNode view(String id, Space space, Composition composition) {
        JsonNode rule = composition.rule();
        ObjectNode body = MAPPER.createObjectNode();
        body.put(Constants.KEY_ID, id);
        body.put(Constants.KEY_SPACE, space.toString());
        body.put(Constants.KEY_ENABLED, rule.path(Constants.KEY_ENABLED).asBoolean(true));
        body.set(Constants.KEY_RULE, rule);
        body.put(Constants.KEY_YAML, YamlUtils.toYaml(rule));
        body.putArray(Constants.KEY_SIGMA_FILTERS);
        return body;
    }
}
