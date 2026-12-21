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
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchException;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.common.inject.Inject;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.tasks.Task;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import com.wazuh.contentmanager.action.GetEffectiveRuleAction;
import com.wazuh.contentmanager.action.GetEffectiveRuleRequest;
import com.wazuh.contentmanager.action.GetEffectiveRuleResponse;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsService;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsServiceImpl;
import com.wazuh.contentmanager.cti.catalog.service.SigmaFilterService;
import com.wazuh.contentmanager.cti.catalog.utils.CompiledQueries;
import com.wazuh.contentmanager.cti.catalog.utils.SigmaFilterComposer;
import com.wazuh.contentmanager.cti.catalog.utils.SigmaFilterComposer.Composition;
import com.wazuh.contentmanager.cti.catalog.utils.SigmaFilterComposer.Skipped;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.YamlUtils;
import com.wazuh.securityanalytics.action.WGetRuleResponse;
import com.wazuh.securityanalytics.action.WValidateRuleResponse;

/**
 * Transport action for {@link GetEffectiveRuleAction}.
 *
 * <p>Reads the rule of the requested space. In the draft, test and custom spaces a Standard rule is
 * read when the space has no rule with that id: a Sigma filter may target a Standard rule, and
 * Standard rules are not copied to the other spaces. Nothing is stored: the view is composed on
 * every read, with {@link SigmaFilterComposer#apply}, the function the CTI sync, the promotion and
 * the log test use.
 *
 * <p>The filters are those the rule runs with in that space: the Custom ones for the standard and
 * custom spaces, which is what the detectors run, and the space's own for test and draft. A
 * Standard rule with Custom filters is also validated as Security Analytics stores it: when it
 * cannot be stored with them, the CTI sync sends it without them, and so does the view.
 *
 * <p>With {@code include_query}, the effective rule is compiled as its path compiles it: a Standard
 * rule and every rule seen from test or draft (the log test) as a Standard rule, a Custom rule seen
 * from custom as a custom one. For the standard and custom spaces the query Security Analytics
 * stores for the rule, which is what the detectors run, is added too, and whether both are
 * equivalent ({@link CompiledQueries#equivalent}).
 */
public class TransportGetEffectiveRuleAction
        extends HandledTransportAction<GetEffectiveRuleRequest, GetEffectiveRuleResponse> {
    private static final Logger log = LogManager.getLogger(TransportGetEffectiveRuleAction.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final SigmaFilterService sigmaFilterService;
    private final SecurityAnalyticsService securityAnalyticsService;

    /**
     * Constructor.
     *
     * @param transportService The transport service.
     * @param actionFilters The action filters.
     * @param client The node client.
     * @param securityAnalyticsService Validates a Standard rule with its filters applied.
     */
    @Inject
    public TransportGetEffectiveRuleAction(
            TransportService transportService,
            ActionFilters actionFilters,
            Client client,
            SecurityAnalyticsService securityAnalyticsService) {
        this(transportService, actionFilters, new SigmaFilterService(client), securityAnalyticsService);
    }

    /**
     * Constructor with the services it reads through.
     *
     * @param transportService The transport service.
     * @param actionFilters The action filters.
     * @param sigmaFilterService Reads the rule and its Sigma filters.
     * @param securityAnalyticsService Validates a Standard rule with its filters applied.
     */
    public TransportGetEffectiveRuleAction(
            TransportService transportService,
            ActionFilters actionFilters,
            SigmaFilterService sigmaFilterService,
            SecurityAnalyticsService securityAnalyticsService) {
        super(
                GetEffectiveRuleAction.NAME, transportService, actionFilters, GetEffectiveRuleRequest::new);
        this.sigmaFilterService = sigmaFilterService;
        this.securityAnalyticsService = securityAnalyticsService;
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
                            boolean standardRule = Space.STANDARD.equals(source.at("/space/name").asText());
                            this.compose(
                                    id,
                                    space,
                                    source.path(Constants.KEY_DOCUMENT),
                                    standardRule,
                                    request.isIncludeQuery(),
                                    listener);
                        },
                        listener::onFailure));
    }

    /** Applies to the rule the Sigma filters it runs with when seen from {@code space}. */
    private void compose(
            String id,
            Space space,
            JsonNode rule,
            boolean standardRule,
            boolean includeQuery,
            ActionListener<GetEffectiveRuleResponse> listener) {
        Space filterSpace = filterSpace(space);
        this.sigmaFilterService.filtersByRule(
                filterSpace,
                List.of(id),
                ActionListener.wrap(
                        filtersByRule -> {
                            List<JsonNode> filters = new ArrayList<>(filtersByRule.getOrDefault(id, List.of()));
                            filters.sort(Comparator.comparing(f -> f.path(Constants.KEY_ID).asText()));
                            Composition composition = SigmaFilterComposer.apply(rule, filtersByRule);
                            ObjectNode body = view(id, space, composition, filters, filterSpace);
                            if (!standardRule || filterSpace != Space.CUSTOM || composition.applied().isEmpty()) {
                                this.respond(body, standardRule, includeQuery, listener);
                                return;
                            }
                            // The CTI sync sends a Standard rule without its filters when Security
                            // Analytics refuses it with them (a 400): the detectors then run the rule alone.
                            this.securityAnalyticsService.validateRule(
                                    composition.rule(),
                                    Space.STANDARD,
                                    ActionListener.wrap(
                                            valid -> this.respond(body, standardRule, includeQuery, listener),
                                            e -> {
                                                OpenSearchException rejection = badRequest(e);
                                                if (rejection == null) {
                                                    listener.onFailure(e);
                                                    return;
                                                }
                                                Composition alone = withoutFilters(rule, composition, rejection);
                                                this.respond(
                                                        view(id, space, alone, filters, filterSpace),
                                                        standardRule,
                                                        includeQuery,
                                                        listener);
                                            }));
                        },
                        listener::onFailure));
    }

    /**
     * Answers with the view, after adding the compiled query when it is asked for: the effective rule
     * compiled as its path compiles it and, for the standard and custom spaces, the query Security
     * Analytics stores for the rule and whether both are equal.
     */
    private void respond(
            ObjectNode body,
            boolean standardRule,
            boolean includeQuery,
            ActionListener<GetEffectiveRuleResponse> listener) {
        if (!includeQuery) {
            listener.onResponse(new GetEffectiveRuleResponse(body));
            return;
        }
        Space space = Space.fromValue(body.path(Constants.KEY_SPACE).asText());
        Space ruleSpace = standardRule ? Space.STANDARD : Space.CUSTOM;
        // Custom rules are compiled with the log type's field mappings when stored; Standard rules,
        // and every rule the log test evaluates, without them.
        Space compileAs = space == Space.CUSTOM && !standardRule ? Space.CUSTOM : Space.STANDARD;
        ObjectNode query = body.putObject(Constants.KEY_QUERY);
        this.securityAnalyticsService.validateRule(
                body.path(Constants.KEY_RULE),
                compileAs,
                ActionListener.wrap(
                        validated -> {
                            List<String> compiled =
                                    validated == null ? null : ((WValidateRuleResponse) validated).getQueries();
                            query.put(Constants.KEY_COMPILED, joined(compiled));
                            this.addDeployed(body, query, compiled, ruleSpace, listener);
                        },
                        e -> {
                            OpenSearchException rejection = badRequest(e);
                            if (rejection == null) {
                                listener.onFailure(e);
                                return;
                            }
                            query.putNull(Constants.KEY_COMPILED);
                            query.put(
                                    Constants.KEY_REASON,
                                    SecurityAnalyticsServiceImpl.extractErrorMessage(rejection.getMessage()));
                            this.addDeployed(body, query, null, ruleSpace, listener);
                        }));
    }

    /**
     * Adds, for the standard and custom spaces, the query Security Analytics stores for the rule and
     * whether it is equivalent to the compiled one. Draft and test rules never reach a detector.
     */
    private void addDeployed(
            ObjectNode body,
            ObjectNode query,
            List<String> compiled,
            Space ruleSpace,
            ActionListener<GetEffectiveRuleResponse> listener) {
        Space space = Space.fromValue(body.path(Constants.KEY_SPACE).asText());
        if (filterSpace(space) != Space.CUSTOM) {
            listener.onResponse(new GetEffectiveRuleResponse(body));
            return;
        }
        this.securityAnalyticsService.getRule(
                body.path(Constants.KEY_ID).asText(),
                ruleSpace,
                ActionListener.wrap(
                        stored -> {
                            List<String> deployed =
                                    stored == null ? null : ((WGetRuleResponse) stored).getQueries();
                            query.put(Constants.KEY_DEPLOYED, joined(deployed));
                            // The CTI sync compiles a Standard rule with its detection keys in another order:
                            // the same operands of an AND or an OR in another order are in sync.
                            query.put(
                                    Constants.KEY_IN_SYNC,
                                    compiled != null
                                            && deployed != null
                                            && CompiledQueries.equivalent(joined(compiled), joined(deployed)));
                            listener.onResponse(new GetEffectiveRuleResponse(body));
                        },
                        e -> {
                            OpenSearchException failure =
                                    (OpenSearchException) ExceptionsHelper.unwrap(e, OpenSearchException.class);
                            if (failure == null || failure.status() != RestStatus.NOT_FOUND) {
                                listener.onFailure(e);
                                return;
                            }
                            // Security Analytics does not hold the rule: no detector runs it.
                            query.putNull(Constants.KEY_DEPLOYED);
                            query.put(Constants.KEY_IN_SYNC, false);
                            listener.onResponse(new GetEffectiveRuleResponse(body));
                        }));
    }

    /**
     * A rule's compiled queries as one query: the query itself, or the queries joined with {@code OR}
     * for a rule with several conditions, as the detectors run each of them.
     */
    private static String joined(List<String> queries) {
        if (queries == null) {
            return null;
        }
        return queries.size() == 1
                ? queries.get(0)
                : queries.stream().map(q -> "(" + q + ")").collect(Collectors.joining(" OR "));
    }

    /**
     * The space whose Sigma filters a rule runs with when seen from {@code space}.
     *
     * @param space the requested space.
     * @return Custom for the standard and custom spaces, the space itself for test and draft.
     */
    static Space filterSpace(Space space) {
        return space == Space.STANDARD ? Space.CUSTOM : space;
    }

    /** The rule alone, with every filter applied so far reported as not applied. */
    private static Composition withoutFilters(
            JsonNode rule, Composition composition, OpenSearchException rejection) {
        String reason =
                String.format(
                        Locale.ROOT,
                        Constants.S_200_SIGMA_FILTERS_DO_NOT_FIT,
                        SecurityAnalyticsServiceImpl.extractErrorMessage(rejection.getMessage()));
        List<Skipped> skipped = new ArrayList<>(composition.skipped());
        for (JsonNode filter : composition.applied()) {
            skipped.add(new Skipped(filter.path(Constants.KEY_ID).asText(), reason));
        }
        return new Composition(rule, List.of(), skipped);
    }

    /** Security Analytics' refusal of a rule it cannot store (a 400), or {@code null}. */
    private static OpenSearchException badRequest(Exception e) {
        OpenSearchException rejection =
                (OpenSearchException) ExceptionsHelper.unwrap(e, OpenSearchException.class);
        return rejection != null && rejection.status() == RestStatus.BAD_REQUEST ? rejection : null;
    }

    /** Builds the response body: the rule with its filters applied, and the filters. */
    private static ObjectNode view(
            String id, Space space, Composition composition, List<JsonNode> filters, Space filterSpace) {
        JsonNode rule = composition.rule();
        ObjectNode body = MAPPER.createObjectNode();
        body.put(Constants.KEY_ID, id);
        body.put(Constants.KEY_SPACE, space.toString());
        body.put(Constants.KEY_ENABLED, rule.path(Constants.KEY_ENABLED).asBoolean(true));
        body.set(Constants.KEY_RULE, rule);
        body.put(Constants.KEY_YAML, YamlUtils.toYaml(rule));
        Set<String> applied =
                composition.applied().stream()
                        .map(f -> f.path(Constants.KEY_ID).asText())
                        .collect(Collectors.toSet());
        Map<String, String> reasons =
                composition.skipped().stream()
                        .collect(Collectors.toMap(Skipped::id, Skipped::reason, (a, b) -> a));
        ArrayNode sigmaFilters = body.putArray(Constants.KEY_SIGMA_FILTERS);
        for (JsonNode filter : filters) {
            String filterId = filter.path(Constants.KEY_ID).asText();
            ObjectNode entry = sigmaFilters.addObject();
            entry.put(Constants.KEY_ID, filterId);
            entry.put(Constants.KEY_TITLE, filter.at("/metadata/title").asText(null));
            entry.put(Constants.KEY_SPACE, filterSpace.toString());
            entry.put(Constants.KEY_APPLIED, applied.contains(filterId));
            if (reasons.containsKey(filterId)) {
                entry.put(Constants.KEY_REASON, reasons.get(filterId));
            }
        }
        return body;
    }
}
