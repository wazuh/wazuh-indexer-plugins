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

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.lucene.search.TotalHits;
import org.apache.lucene.search.join.ScoreMode;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.core.action.ActionListener;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.utils.Constants;

/**
 * Reads the data needed to decide whether a promotion would leave a detector without enabled rules:
 * the detectors currently running and the {@code enabled} state of rules in a given space. Also
 * tells the catalog sync which standard detectors are missing, and a promotion which detectors and
 * rules use a log type it renames.
 *
 * <p>Contains no decision logic; see {@link
 * com.wazuh.contentmanager.cti.catalog.utils.DetectorRuleGuard}.
 */
public class DetectorLookupService {

    private static final Logger log = LogManager.getLogger(DetectorLookupService.class);

    /**
     * Security Analytics detectors index. Read-only: content-manager never writes to it, and cannot
     * reference the constant from security-analytics because only its {@code commons} module is on
     * the compile classpath.
     */
    static final String DETECTORS_INDEX = ".opensearch-sap-detectors-config";

    private static final String CUSTOM_RULES_PATH = "detector.inputs.detector_input.custom_rules";

    /**
     * Security Analytics maps the whole {@code detector} object as {@code nested}, so its fields are
     * only reachable through a nested query on this path; a plain query on them matches nothing.
     */
    private static final String DETECTOR_PATH = "detector";

    private static final String DETECTOR_ENABLED_FIELD = DETECTOR_PATH + ".enabled";

    /** The log type a detector runs on, by name; mapped as {@code keyword}. */
    private static final String DETECTOR_TYPE_FIELD = DETECTOR_PATH + ".detector_type";

    /** The space a detector belongs to; mapped as {@code keyword}. */
    private static final String DETECTOR_SOURCE_FIELD = DETECTOR_PATH + ".source";

    /**
     * Security Analytics custom rules index, one copy of each rule per space. Read-only, for the same
     * reason as {@link #DETECTORS_INDEX}.
     */
    static final String CUSTOM_RULES_INDEX = ".opensearch-sap-custom-rules-config";

    /** The log type a Security Analytics rule is filed under, by name; mapped as {@code keyword}. */
    private static final String RULE_CATEGORY_FIELD = "rule.category";

    /** The space a Security Analytics rule copy belongs to; mapped as {@code keyword}. */
    private static final String RULE_SPACE_FIELD = "rule.space";

    private final Client client;

    /**
     * @param client the OpenSearch client.
     */
    public DetectorLookupService(Client client) {
        this.client = client;
    }

    /**
     * A detector and the custom rules it references.
     *
     * @param id the detector document id.
     * @param name the detector name, used in user-facing messages.
     * @param enabled whether the detector is running.
     * @param ruleIds the content-manager rule ids referenced through {@code custom_rules}.
     */
    public record DetectorRules(String id, String name, boolean enabled, List<String> ruleIds) {}

    /**
     * Returns the enabled detectors that reference any of the given rules, with the custom rules each
     * one references.
     *
     * <p>The search reads every enabled detector and the rule intersection is computed here, not in
     * the query. Filtering by rule id server-side would take one clause per id, and because {@code
     * custom_rules.id} is mapped as {@code text}, each id is further split into several analysed
     * terms: a promotion carrying a few hundred rules exceeds {@code
     * indices.query.bool.max_clause_count} and fails on every shard. Detectors are few (roughly one
     * per integration), so reading all enabled ones stays cheap and keeps the query the same size
     * however many rules are promoted. Disabled detectors are not read: a stopped detector needs no
     * protection.
     *
     * <p>A failed search is propagated to the caller and fails the promotion: it must not be let
     * through on a guard that could not read its inputs. The same applies when there are more enabled
     * detectors than one search returns, since the ones left out would be silently skipped. A cluster
     * with no detectors index yet is not one of those failures, because the search uses {@code
     * LENIENT_EXPAND_OPEN} and gets an empty result instead of an error.
     *
     * @param ruleIds the content-manager rule ids being promoted.
     * @param listener receives the affected detectors, or the failure that prevented reading them.
     */
    public void findDetectorsUsingRules(
            Set<String> ruleIds, ActionListener<List<DetectorRules>> listener) {
        this.findDetectors(ruleIds, true, listener);
    }

    /**
     * Returns every detector, enabled or not, that references any of the given rules, with the custom
     * rules each one references.
     *
     * <p>Deleting the custom copy of a rule from Security Analytics removes it from all of them, so a
     * promotion reads them before that delete, to add the rule back if it is rolled back. The search
     * works as in {@link #findDetectorsUsingRules}, and fails the same way.
     *
     * @param ruleIds the content-manager rule ids.
     * @param listener receives the detectors, or the failure that prevented reading them.
     */
    public void findAllDetectorsUsingRules(
            Set<String> ruleIds, ActionListener<List<DetectorRules>> listener) {
        this.findDetectors(ruleIds, false, listener);
    }

    private void findDetectors(
            Set<String> ruleIds, boolean enabledOnly, ActionListener<List<DetectorRules>> listener) {
        if (ruleIds.isEmpty()) {
            listener.onResponse(Collections.emptyList());
            return;
        }

        SearchRequest request =
                new SearchRequest(DETECTORS_INDEX)
                        .source(
                                new SearchSourceBuilder()
                                        .query(
                                                enabledOnly
                                                        ? QueryBuilders.nestedQuery(
                                                                DETECTOR_PATH,
                                                                QueryBuilders.termQuery(DETECTOR_ENABLED_FIELD, true),
                                                                ScoreMode.None)
                                                        : QueryBuilders.matchAllQuery())
                                        .trackTotalHits(true)
                                        .fetchSource(
                                                new String[] {
                                                    "detector.name", "detector.enabled", CUSTOM_RULES_PATH + ".id"
                                                },
                                                null)
                                        .size(Constants.MAX_RESULT_WINDOW))
                        .indicesOptions(IndicesOptions.LENIENT_EXPAND_OPEN);

        this.client.search(
                request,
                ActionListener.wrap(
                        response -> {
                            TotalHits total = response.getHits().getTotalHits();
                            if (total != null && total.value() > response.getHits().getHits().length) {
                                String message =
                                        String.format(
                                                Locale.ROOT,
                                                Constants.E_DETECTOR_LOOKUP_TRUNCATED,
                                                total.value(),
                                                Constants.MAX_RESULT_WINDOW);
                                log.warn(Constants.W_LOG_DETECTOR_LOOKUP_FAILED, message);
                                listener.onFailure(new IllegalStateException(message));
                                return;
                            }
                            List<DetectorRules> detectors = new ArrayList<>();
                            for (SearchHit hit : response.getHits()) {
                                DetectorRules parsed = parseDetector(hit);
                                if (parsed != null
                                        && (parsed.enabled() || !enabledOnly)
                                        && parsed.ruleIds().stream().anyMatch(ruleIds::contains)) {
                                    detectors.add(parsed);
                                }
                            }
                            listener.onResponse(detectors);
                        },
                        e -> {
                            log.warn(Constants.W_LOG_DETECTOR_LOOKUP_FAILED, e.getMessage());
                            listener.onFailure(e);
                        }));
    }

    /**
     * Returns the detectors of a space that run on each of the given log types, enabled or not.
     *
     * <p>A detector refers to its log type by name, so Security Analytics refuses to rename a log
     * type while a detector of the same space uses it, whether that detector runs or not. A promotion
     * that changes an integration's title renames its log type, and reads this first to refuse the
     * rename before writing anything. The query matches the names exactly, as Security Analytics
     * does.
     *
     * <p>A failed search is propagated to the caller, and so is a result with more detectors than one
     * search returns. A cluster with no detectors index yet has no detectors: the search uses {@code
     * LENIENT_EXPAND_OPEN}.
     *
     * @param logTypeNames the log type names, that is, the integrations' current titles.
     * @param space the space whose detectors are read.
     * @param listener receives, for each log type name used by a detector, the names of its detectors
     *     in alphabetical order, or the failure that prevented reading them.
     */
    public void findDetectorsOfLogTypes(
            Set<String> logTypeNames, Space space, ActionListener<Map<String, List<String>>> listener) {
        if (logTypeNames.isEmpty()) {
            listener.onResponse(Collections.emptyMap());
            return;
        }

        SearchRequest request =
                new SearchRequest(DETECTORS_INDEX)
                        .source(
                                new SearchSourceBuilder()
                                        .query(
                                                QueryBuilders.nestedQuery(
                                                        DETECTOR_PATH,
                                                        QueryBuilders.boolQuery()
                                                                .filter(QueryBuilders.termsQuery(DETECTOR_TYPE_FIELD, logTypeNames))
                                                                .filter(
                                                                        QueryBuilders.termQuery(
                                                                                DETECTOR_SOURCE_FIELD, space.toString())),
                                                        ScoreMode.None))
                                        .trackTotalHits(true)
                                        .fetchSource(new String[] {"detector.name", DETECTOR_TYPE_FIELD}, null)
                                        .size(Constants.MAX_RESULT_WINDOW))
                        .indicesOptions(IndicesOptions.LENIENT_EXPAND_OPEN);

        this.client.search(
                request,
                ActionListener.wrap(
                        response -> {
                            TotalHits total = response.getHits().getTotalHits();
                            if (total != null && total.value() > response.getHits().getHits().length) {
                                String message =
                                        String.format(
                                                Locale.ROOT,
                                                Constants.E_DETECTOR_LOOKUP_TRUNCATED,
                                                total.value(),
                                                Constants.MAX_RESULT_WINDOW);
                                log.warn(Constants.W_LOG_DETECTOR_LOOKUP_FAILED, message);
                                listener.onFailure(new IllegalStateException(message));
                                return;
                            }
                            Map<String, List<String>> detectorsByLogType = new TreeMap<>();
                            for (SearchHit hit : response.getHits()) {
                                Map<String, Object> source = hit.getSourceAsMap();
                                Object detectorObj = source == null ? null : source.get(Constants.KEY_DETECTOR);
                                if (!(detectorObj instanceof Map<?, ?> detector)) {
                                    continue;
                                }
                                Object logType = detector.get("detector_type");
                                if (logType == null || !logTypeNames.contains(logType.toString())) {
                                    continue;
                                }
                                Object name = detector.get(Constants.KEY_NAME);
                                detectorsByLogType
                                        .computeIfAbsent(logType.toString(), k -> new ArrayList<>())
                                        .add(name == null ? hit.getId() : name.toString());
                            }
                            detectorsByLogType.values().forEach(Collections::sort);
                            listener.onResponse(detectorsByLogType);
                        },
                        e -> {
                            log.warn(Constants.W_LOG_DETECTOR_LOOKUP_FAILED, e.getMessage());
                            listener.onFailure(e);
                        }));
    }

    /**
     * Returns the rules of a space that Security Analytics files under each of the given log types.
     *
     * <p>A rule is filed under the log type its {@code logsource.product} names, and Security
     * Analytics refuses to rename a log type while a rule of the same space is filed under it. A
     * promotion that changes an integration's title renames its log type, and reads this first to
     * refuse the rename before writing anything. The rules are read from Security Analytics' own
     * copy, matched exactly as its check does.
     *
     * <p>A failed search is propagated to the caller, and so is a result with more rules than one
     * search returns. A cluster with no custom rules index yet has no rules: the search uses {@code
     * LENIENT_EXPAND_OPEN}.
     *
     * @param logTypeNames the log type names, that is, the integrations' current titles.
     * @param space the space whose rules are read.
     * @param listener receives, for each log type name with rules, the content-manager ids of those
     *     rules in order, or the failure that prevented reading them.
     */
    public void findRulesOfLogTypes(
            Set<String> logTypeNames, Space space, ActionListener<Map<String, List<String>>> listener) {
        if (logTypeNames.isEmpty()) {
            listener.onResponse(Collections.emptyMap());
            return;
        }

        SearchRequest request =
                new SearchRequest(CUSTOM_RULES_INDEX)
                        .source(
                                new SearchSourceBuilder()
                                        .query(
                                                QueryBuilders.boolQuery()
                                                        .filter(QueryBuilders.termsQuery(RULE_CATEGORY_FIELD, logTypeNames))
                                                        .filter(QueryBuilders.termQuery(RULE_SPACE_FIELD, space.toString())))
                                        .trackTotalHits(true)
                                        .fetchSource(new String[] {"rule.category", "rule.document"}, null)
                                        .size(Constants.MAX_RESULT_WINDOW))
                        .indicesOptions(IndicesOptions.LENIENT_EXPAND_OPEN);

        this.client.search(
                request,
                ActionListener.wrap(
                        response -> {
                            TotalHits total = response.getHits().getTotalHits();
                            if (total != null && total.value() > response.getHits().getHits().length) {
                                String message =
                                        String.format(
                                                Locale.ROOT,
                                                Constants.E_RULE_LOOKUP_TRUNCATED,
                                                total.value(),
                                                Constants.MAX_RESULT_WINDOW);
                                log.warn(Constants.W_LOG_RULE_LOOKUP_FAILED, message);
                                listener.onFailure(new IllegalStateException(message));
                                return;
                            }
                            Map<String, List<String>> rulesByLogType = new TreeMap<>();
                            for (SearchHit hit : response.getHits()) {
                                Map<String, Object> source = hit.getSourceAsMap();
                                Object ruleObj = source == null ? null : source.get("rule");
                                if (!(ruleObj instanceof Map<?, ?> rule)) {
                                    continue;
                                }
                                Object category = rule.get("category");
                                if (category == null || !logTypeNames.contains(category.toString())) {
                                    continue;
                                }
                                Object document = rule.get("document");
                                Object id = document instanceof Map<?, ?> doc ? doc.get(Constants.KEY_ID) : null;
                                rulesByLogType
                                        .computeIfAbsent(category.toString(), k -> new ArrayList<>())
                                        .add(id == null ? hit.getId() : id.toString());
                            }
                            rulesByLogType.values().forEach(Collections::sort);
                            listener.onResponse(rulesByLogType);
                        },
                        e -> {
                            log.warn(Constants.W_LOG_RULE_LOOKUP_FAILED, e.getMessage());
                            listener.onFailure(e);
                        }));
    }

    /**
     * Returns those of the given detector ids that have no detector. A standard detector's id is the
     * {@code document.id} of the integration it is built from, so this tells which integrations are
     * left without their detector.
     *
     * <p>A cluster with no detectors index yet reports every id as missing, because the search uses
     * {@code LENIENT_EXPAND_OPEN}. A failed search is propagated to the caller.
     *
     * @param detectorIds the detector ids to look up.
     * @param listener receives the ids that have no detector, or the failure that prevented reading
     *     them.
     */
    public void findMissingDetectors(Set<String> detectorIds, ActionListener<Set<String>> listener) {
        if (detectorIds.isEmpty()) {
            listener.onResponse(Collections.emptySet());
            return;
        }

        SearchRequest request =
                new SearchRequest(DETECTORS_INDEX)
                        .source(
                                new SearchSourceBuilder()
                                        .query(QueryBuilders.idsQuery().addIds(detectorIds.toArray(String[]::new)))
                                        .fetchSource(false)
                                        .size(detectorIds.size()))
                        .indicesOptions(IndicesOptions.LENIENT_EXPAND_OPEN);

        this.client.search(
                request,
                ActionListener.wrap(
                        response -> {
                            Set<String> missing = new TreeSet<>(detectorIds);
                            for (SearchHit hit : response.getHits()) {
                                missing.remove(hit.getId());
                            }
                            listener.onResponse(missing);
                        },
                        listener::onFailure));
    }

    /** Extracts the name, enabled flag and referenced custom rule ids from a detector document. */
    @SuppressWarnings("unchecked")
    private static DetectorRules parseDetector(SearchHit hit) {
        Map<String, Object> source = hit.getSourceAsMap();
        Object detectorObj = source == null ? null : source.get(Constants.KEY_DETECTOR);
        if (!(detectorObj instanceof Map)) {
            return null;
        }
        Map<String, Object> detector = (Map<String, Object>) detectorObj;

        boolean enabled = Boolean.TRUE.equals(detector.get(Constants.KEY_ENABLED));
        Object name = detector.get(Constants.KEY_NAME);

        List<String> ruleIds = new ArrayList<>();
        Object inputsObj = detector.get("inputs");
        if (inputsObj instanceof List) {
            for (Object inputObj : (List<Object>) inputsObj) {
                if (!(inputObj instanceof Map)) {
                    continue;
                }
                Object detectorInputObj = ((Map<String, Object>) inputObj).get("detector_input");
                if (!(detectorInputObj instanceof Map)) {
                    continue;
                }
                Object customRulesObj = ((Map<String, Object>) detectorInputObj).get("custom_rules");
                if (!(customRulesObj instanceof List)) {
                    continue;
                }
                for (Object ruleObj : (List<Object>) customRulesObj) {
                    if (ruleObj instanceof Map) {
                        Object id = ((Map<String, Object>) ruleObj).get(Constants.KEY_ID);
                        if (id != null) {
                            ruleIds.add(id.toString());
                        }
                    }
                }
            }
        }

        return new DetectorRules(
                hit.getId(), name == null ? hit.getId() : name.toString(), enabled, ruleIds);
    }

    /**
     * Returns the {@code enabled} state of the given rules within a space. A rule whose document has
     * no {@code enabled} field counts as enabled, matching the convention used elsewhere. Rules that
     * do not exist in the space are simply absent from the result.
     *
     * @param ruleIds the content-manager rule ids to look up.
     * @param space the space to read from.
     * @param listener receives rule id to enabled state.
     */
    public void fetchRuleEnabledStates(
            Set<String> ruleIds, Space space, ActionListener<Map<String, Boolean>> listener) {
        if (ruleIds.isEmpty()) {
            listener.onResponse(Collections.emptyMap());
            return;
        }

        SearchRequest request =
                new SearchRequest(Constants.INDEX_RULES)
                        .source(
                                new SearchSourceBuilder()
                                        .query(
                                                QueryBuilders.boolQuery()
                                                        .must(QueryBuilders.termsQuery(Constants.Q_DOCUMENT_ID, ruleIds))
                                                        .must(
                                                                QueryBuilders.termQuery(Constants.Q_SPACE_NAME, space.toString())))
                                        .fetchSource(
                                                new String[] {Constants.Q_DOCUMENT_ID, Constants.Q_DOCUMENT_ENABLED}, null)
                                        .size(Constants.MAX_RESULT_WINDOW));

        this.client.search(
                request,
                ActionListener.wrap(
                        response -> {
                            Map<String, Boolean> states = new HashMap<>();
                            for (SearchHit hit : response.getHits()) {
                                Map<String, Object> source = hit.getSourceAsMap();
                                Object documentObj = source == null ? null : source.get(Constants.KEY_DOCUMENT);
                                if (!(documentObj instanceof Map)) {
                                    continue;
                                }
                                @SuppressWarnings("unchecked")
                                Map<String, Object> document = (Map<String, Object>) documentObj;
                                Object id = document.get(Constants.KEY_ID);
                                if (id == null) {
                                    continue;
                                }
                                states.put(
                                        id.toString(), !Boolean.FALSE.equals(document.get(Constants.KEY_ENABLED)));
                            }
                            listener.onResponse(states);
                        },
                        listener::onFailure));
    }
}
