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
package com.wazuh.contentmanager.cti.catalog.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchException;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.utils.SigmaFilterComposer;
import com.wazuh.contentmanager.utils.Constants;

/**
 * Reads the Sigma filters and the rules they target.
 *
 * <p>A filter targets rules by their {@code document.id}: a Standard rule, or a rule of the
 * filter's own space.
 */
public class SigmaFilterService {

    private static final Logger log = LogManager.getLogger(SigmaFilterService.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final Client client;

    /** Validates the rules with a filter applied; {@code null} when the caller only reads. */
    private final SecurityAnalyticsService securityAnalytics;

    /**
     * Creates the service, for reading only.
     *
     * @param client the node client.
     */
    public SigmaFilterService(Client client) {
        this(client, null);
    }

    /**
     * Creates the service.
     *
     * @param client the node client.
     * @param securityAnalytics validates the rules with a filter applied, in {@link #checkTargets}.
     */
    public SigmaFilterService(Client client, SecurityAnalyticsService securityAnalytics) {
        this.client = client;
        this.securityAnalytics = securityAnalytics;
    }

    /**
     * Reads the Sigma filters of a space, grouped by the id of each rule they target, for the CTI
     * sync. A missing index or a failed read yields no filters, with a warning: a filter never blocks
     * the rules it targets.
     *
     * @param space the space whose filters to read.
     * @param listener receives the filter documents by target rule id.
     */
    public void filtersByRule(Space space, ActionListener<Map<String, List<JsonNode>>> listener) {
        this.filtersByRule(
                space,
                null,
                ActionListener.wrap(
                        listener::onResponse,
                        e -> {
                            log.warn(Constants.W_LOG_SIGMA_FILTERS_READ_FAILED, space, e.getMessage());
                            listener.onResponse(Collections.emptyMap());
                        }));
    }

    /**
     * Reads the Sigma filters of a space that target any of the given rules, grouped by the id of
     * each rule they target. A missing index yields no filters. A failed read, such as a caller
     * without read access to the Sigma filters index, is passed on: the rule checks, the promotion
     * and the log test run as the caller, and must not take an unreadable index for one without
     * filters.
     *
     * @param space the space whose filters to read.
     * @param ruleIds the rules whose filters to read, or {@code null} for every rule.
     * @param listener receives the filter documents by target rule id.
     */
    public void filtersByRule(
            Space space,
            Collection<String> ruleIds,
            ActionListener<Map<String, List<JsonNode>>> listener) {
        BoolQueryBuilder query =
                QueryBuilders.boolQuery()
                        .filter(QueryBuilders.termQuery(Constants.Q_SPACE_NAME, space.toString()));
        if (ruleIds != null) {
            query.filter(QueryBuilders.termsQuery(Constants.Q_SIGMA_FILTER_RULES, ruleIds));
        }
        SearchRequest request =
                new SearchRequest(Constants.INDEX_SIGMA_FILTERS)
                        .indicesOptions(IndicesOptions.lenientExpandOpen())
                        .source(new SearchSourceBuilder().query(query).size(Constants.MAX_RESULT_WINDOW));
        this.client.search(
                request,
                ActionListener.wrap(
                        response -> {
                            Map<String, List<JsonNode>> byRule = new HashMap<>();
                            for (SearchHit hit : response.getHits().getHits()) {
                                JsonNode filter =
                                        MAPPER.readTree(hit.getSourceAsString()).path(Constants.KEY_DOCUMENT);
                                for (JsonNode ruleId :
                                        filter.path(Constants.KEY_FILTER).path(Constants.KEY_RULES)) {
                                    byRule.computeIfAbsent(ruleId.asText(), k -> new ArrayList<>()).add(filter);
                                }
                            }
                            listener.onResponse(byRule);
                        },
                        listener::onFailure));
    }

    /**
     * Checks that a rule can be deleted from a space: no Sigma filter of that space targets it.
     *
     * @param ruleId the rule id.
     * @param space the space the rule is deleted from.
     * @param listener receives {@code null} when no filter targets the rule, or the reason it cannot
     *     be deleted, which is safe to return to the user.
     */
    public void checkRuleDelete(String ruleId, Space space, ActionListener<String> listener) {
        this.filtersByRule(
                space,
                List.of(ruleId),
                ActionListener.wrap(
                        byRule -> {
                            List<JsonNode> filters = byRule.getOrDefault(ruleId, List.of());
                            listener.onResponse(
                                    filters.isEmpty()
                                            ? null
                                            : String.format(
                                                    Locale.ROOT,
                                                    Constants.E_400_RULE_HAS_SIGMA_FILTERS,
                                                    ruleId,
                                                    filterIds(filters)));
                        },
                        listener::onFailure));
    }

    /**
     * Checks that a change to a rule keeps every Sigma filter of the space that targets it
     * applicable: the filter's logsource still fits the rule, and the rule can still take a filter.
     *
     * @param rule the rule document as it would be stored.
     * @param space the space the rule is changed in.
     * @param listener receives {@code null} when every filter still applies, or the reason the first
     *     one does not, which is safe to return to the user.
     */
    public void checkRuleChange(JsonNode rule, Space space, ActionListener<String> listener) {
        String ruleId = rule.path(Constants.KEY_ID).asText();
        this.filtersByRule(
                space,
                List.of(ruleId),
                ActionListener.wrap(
                        byRule -> {
                            List<JsonNode> filters = new ArrayList<>(byRule.getOrDefault(ruleId, List.of()));
                            filters.sort(Comparator.comparing(f -> f.path(Constants.KEY_ID).asText()));
                            for (JsonNode filter : filters) {
                                try {
                                    SigmaFilterComposer.compose(rule, List.of(filter));
                                } catch (SigmaFilterComposer.ComposeException e) {
                                    listener.onResponse(
                                            String.format(
                                                    Locale.ROOT,
                                                    Constants.E_400_RULE_CHANGE_BREAKS_SIGMA_FILTER,
                                                    ruleId,
                                                    filter.path(Constants.KEY_ID).asText(),
                                                    e.getMessage()));
                                    return;
                                }
                            }
                            listener.onResponse(null);
                        },
                        listener::onFailure));
    }

    private static List<String> filterIds(List<JsonNode> filters) {
        return filters.stream().map(f -> f.path(Constants.KEY_ID).asText()).sorted().toList();
    }

    /**
     * Reads the rules a filter of {@code space} can target, by id. When a rule exists in that space
     * and in Standard, the space's copy is returned.
     *
     * @param ruleIds the rule ids.
     * @param space the filter's space.
     * @param listener receives the stored rules ({@code document} and {@code space}) by id; an id
     *     that is not found has no entry.
     */
    public void findRules(
            Collection<String> ruleIds, Space space, ActionListener<Map<String, JsonNode>> listener) {
        SearchRequest request =
                new SearchRequest(Constants.INDEX_RULES)
                        .source(
                                new SearchSourceBuilder()
                                        .query(
                                                QueryBuilders.boolQuery()
                                                        .filter(QueryBuilders.termsQuery(Constants.Q_DOCUMENT_ID, ruleIds))
                                                        .filter(
                                                                QueryBuilders.termsQuery(
                                                                        Constants.Q_SPACE_NAME,
                                                                        Space.STANDARD.toString(),
                                                                        space.toString())))
                                        .size(2 * ruleIds.size()));
        this.client.search(
                request,
                ActionListener.wrap(
                        response -> {
                            Map<String, JsonNode> rules = new HashMap<>();
                            for (SearchHit hit : response.getHits().getHits()) {
                                JsonNode source = MAPPER.readTree(hit.getSourceAsString());
                                String id = source.path(Constants.KEY_DOCUMENT).path(Constants.KEY_ID).asText();
                                if (space.toString().equals(source.at("/space/name").asText())) {
                                    rules.put(id, source);
                                } else {
                                    rules.putIfAbsent(id, source);
                                }
                            }
                            listener.onResponse(rules);
                        },
                        listener::onFailure));
    }

    /**
     * Reads the rules with the given ids in one space.
     *
     * @param ruleIds the rule ids.
     * @param space the space to read them from.
     * @param listener receives the rule documents by id; an id that is not found has no entry.
     */
    public void findRulesInSpace(
            Collection<String> ruleIds, Space space, ActionListener<Map<String, JsonNode>> listener) {
        SearchRequest request =
                new SearchRequest(Constants.INDEX_RULES)
                        .source(
                                new SearchSourceBuilder()
                                        .query(
                                                QueryBuilders.boolQuery()
                                                        .filter(QueryBuilders.termsQuery(Constants.Q_DOCUMENT_ID, ruleIds))
                                                        .filter(
                                                                QueryBuilders.termQuery(Constants.Q_SPACE_NAME, space.toString())))
                                        .size(ruleIds.size()));
        this.client.search(
                request,
                ActionListener.wrap(
                        response -> {
                            Map<String, JsonNode> rules = new HashMap<>();
                            for (SearchHit hit : response.getHits().getHits()) {
                                JsonNode rule =
                                        MAPPER.readTree(hit.getSourceAsString()).path(Constants.KEY_DOCUMENT);
                                rules.put(rule.path(Constants.KEY_ID).asText(), rule);
                            }
                            listener.onResponse(rules);
                        },
                        listener::onFailure));
    }

    /**
     * Checks that a filter of {@code space} applies to every rule it targets: each rule exists, the
     * filter composes with it and, when the service validates, Security Analytics accepts the
     * composed rule (its fields belong to WCS and it compiles to a query that parses). The rule is
     * composed with the filter and with the other enabled filters of the space that target it, as the
     * detector gets it once the space is promoted, so their combined query is what is checked.
     *
     * @param filter the filter document.
     * @param space the filter's space.
     * @param listener receives {@code null} when the filter applies to every target, or the reason it
     *     does not, which is safe to return to the user.
     */
    public void checkTargets(JsonNode filter, Space space, ActionListener<String> listener) {
        List<String> ruleIds = new ArrayList<>();
        filter
                .path(Constants.KEY_FILTER)
                .path(Constants.KEY_RULES)
                .forEach(id -> ruleIds.add(id.asText()));
        this.findRules(
                ruleIds,
                space,
                ActionListener.wrap(
                        rules -> {
                            for (String ruleId : ruleIds) {
                                if (rules.get(ruleId) == null) {
                                    listener.onResponse(
                                            String.format(
                                                    Locale.ROOT, Constants.E_400_SIGMA_FILTER_RULE_NOT_FOUND, ruleId, space));
                                    return;
                                }
                            }
                            this.filtersByRule(
                                    space,
                                    ruleIds,
                                    ActionListener.wrap(
                                            byRule -> this.checkComposed(filter, ruleIds, rules, byRule, listener),
                                            listener::onFailure));
                        },
                        listener::onFailure));
    }

    /**
     * Composes each target rule with the filter and the other filters of the space that apply to it,
     * then has Security Analytics validate the results.
     */
    private void checkComposed(
            JsonNode filter,
            List<String> ruleIds,
            Map<String, JsonNode> rules,
            Map<String, List<JsonNode>> byRule,
            ActionListener<String> listener) {
        String filterId = filter.path(Constants.KEY_ID).asText();
        List<Target> targets = new ArrayList<>();
        for (String ruleId : ruleIds) {
            JsonNode stored = rules.get(ruleId);
            JsonNode rule = stored.path(Constants.KEY_DOCUMENT);
            try {
                JsonNode withFilterOnly = SigmaFilterComposer.compose(rule, List.of(filter));
                // The filters already stored that the detector would apply along with this one: an
                // update replaces its own stored copy, and a filter that does not apply is skipped.
                List<JsonNode> others = new ArrayList<>();
                for (JsonNode other : byRule.getOrDefault(ruleId, List.of())) {
                    if (filterId.equals(other.path(Constants.KEY_ID).asText())
                            || !other.path(Constants.KEY_ENABLED).asBoolean(true)) {
                        continue;
                    }
                    try {
                        SigmaFilterComposer.compose(rule, List.of(other));
                        others.add(other);
                    } catch (SigmaFilterComposer.ComposeException e) {
                        // Left out of the detector's query too, with a warning when it is composed.
                    }
                }
                List<JsonNode> applied = new ArrayList<>(others);
                applied.add(filter);
                targets.add(
                        new Target(
                                Space.fromValue(stored.at("/space/name").asText()),
                                rule,
                                withFilterOnly,
                                SigmaFilterComposer.compose(rule, applied),
                                filterIds(others)));
            } catch (SigmaFilterComposer.ComposeException e) {
                listener.onResponse(e.getMessage());
                return;
            }
        }
        this.validateComposed(targets, 0, listener);
    }

    /**
     * A rule a filter targets: the space it is stored in, the rule, the rule with the filter only,
     * the rule with the filter and the other filters of the space applied, and the ids of those other
     * filters.
     */
    private record Target(
            Space space,
            JsonNode rule,
            JsonNode withFilterOnly,
            JsonNode composed,
            List<String> others) {}

    /**
     * Has Security Analytics validate each composed rule in turn, as it would compile it, without
     * storing it. Answers {@code null} when every rule is valid, or the first rejection's reason.
     */
    private void validateComposed(List<Target> targets, int idx, ActionListener<String> listener) {
        if (this.securityAnalytics == null || idx >= targets.size()) {
            listener.onResponse(null);
            return;
        }
        Target target = targets.get(idx);
        this.validate(
                target.composed(),
                target.space(),
                ActionListener.wrap(
                        rejection -> {
                            if (rejection == null) {
                                this.validateComposed(targets, idx + 1, listener);
                                return;
                            }
                            this.explainRejection(target, rejection, listener);
                        },
                        listener::onFailure));
    }

    /**
     * Names what makes a composed rule invalid: the rule itself, when it is invalid without any
     * filter; the filter, when the rule with it alone is already invalid; or else the combination
     * with the other filters that target the rule.
     */
    private void explainRejection(Target target, String rejection, ActionListener<String> listener) {
        String ruleId = target.rule().path(Constants.KEY_ID).asText();
        this.validate(
                target.rule(),
                target.space(),
                ActionListener.wrap(
                        alone -> {
                            if (alone != null) {
                                listener.onResponse(
                                        String.format(
                                                Locale.ROOT,
                                                Constants.E_400_SIGMA_FILTER_RULE_INVALID_ALONE,
                                                ruleId,
                                                alone));
                                return;
                            }
                            if (target.others().isEmpty()) {
                                listener.onResponse(
                                        String.format(
                                                Locale.ROOT, Constants.E_400_SIGMA_FILTER_RULE_INVALID, ruleId, rejection));
                                return;
                            }
                            this.validate(
                                    target.withFilterOnly(),
                                    target.space(),
                                    ActionListener.wrap(
                                            filterOnly ->
                                                    listener.onResponse(
                                                            filterOnly != null
                                                                    ? String.format(
                                                                            Locale.ROOT,
                                                                            Constants.E_400_SIGMA_FILTER_RULE_INVALID,
                                                                            ruleId,
                                                                            filterOnly)
                                                                    : String.format(
                                                                            Locale.ROOT,
                                                                            Constants.E_400_SIGMA_FILTER_RULE_INVALID_COMBINED,
                                                                            target.others(),
                                                                            ruleId,
                                                                            rejection)),
                                            listener::onFailure));
                        },
                        listener::onFailure));
    }

    /**
     * Has Security Analytics validate a rule. Answers {@code null} when it is valid, or the reason
     * Security Analytics refused it.
     */
    private void validate(JsonNode rule, Space space, ActionListener<String> listener) {
        this.securityAnalytics.validateRule(
                rule,
                space,
                ActionListener.wrap(
                        response -> listener.onResponse(null),
                        e -> {
                            OpenSearchException rejection =
                                    (OpenSearchException) ExceptionsHelper.unwrap(e, OpenSearchException.class);
                            // Only a 400 is Security Analytics refusing the rule. Anything else, a 403 for a
                            // caller without the validate permission included, is answered as it is.
                            if (rejection == null || rejection.status() != RestStatus.BAD_REQUEST) {
                                listener.onFailure(e);
                                return;
                            }
                            listener.onResponse(
                                    SecurityAnalyticsServiceImpl.extractErrorMessage(rejection.getMessage()));
                        }));
    }

    /**
     * Resolves the {@code sigma_filters} value of a log test request: which space's Sigma filters
     * apply to the rules it evaluates.
     *
     * @param value the request's value, or {@code null} when it omits it.
     * @param ruleSpace the space whose rules are evaluated.
     * @return the space whose filters apply, or {@code null} for none. By default a Test run applies
     *     the Test filters, and a Standard or Custom run the Custom ones, as the detectors do.
     * @throws IllegalArgumentException if the value is not test, custom or none.
     */
    public static Space resolveLogtestFilterSpace(String value, Space ruleSpace) {
        if (value == null) {
            return ruleSpace == Space.TEST ? Space.TEST : Space.CUSTOM;
        }
        String v = value.toLowerCase(Locale.ROOT);
        if (Constants.SIGMA_FILTERS_NONE.equals(v)) {
            return null;
        }
        if (Space.TEST.toString().equals(v)) {
            return Space.TEST;
        }
        if (Space.CUSTOM.toString().equals(v)) {
            return Space.CUSTOM;
        }
        throw new IllegalArgumentException(
                String.format(Locale.ROOT, Constants.E_400_INVALID_SIGMA_FILTERS, value));
    }
}
