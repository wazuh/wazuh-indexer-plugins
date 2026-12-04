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
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.core.action.ActionListener;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import com.wazuh.contentmanager.utils.Constants;

/**
 * Reads Security Analytics detectors for the Content Manager: the detectors that use given custom
 * rules, which a promotion records before it deletes those rules so a rollback can add them back,
 * and the standard detectors the catalog sync finds missing.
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
     * Returns every detector, enabled or not, that references any of the given rules, with the custom
     * rules each one references.
     *
     * <p>Deleting the custom copy of a rule from Security Analytics removes it from all of them, so a
     * promotion reads them before that delete, to add the rule back if it is rolled back.
     *
     * <p>The search reads every detector and the rule intersection is computed here, not in the
     * query. Filtering by rule id server-side would take one clause per id, and because {@code
     * custom_rules.id} is mapped as {@code text}, each id is further split into several analysed
     * terms: a promotion carrying a few hundred rules exceeds {@code
     * indices.query.bool.max_clause_count} and fails on every shard. Detectors are few (roughly one
     * per integration), so reading all of them stays cheap and keeps the query the same size however
     * many rules are promoted.
     *
     * <p>A failed search is propagated to the caller and fails the promotion. The same applies when
     * there are more detectors than one search returns, since the ones left out would be silently
     * skipped. A cluster with no detectors index yet is not one of those failures, because the search
     * uses {@code LENIENT_EXPAND_OPEN} and gets an empty result instead of an error.
     *
     * @param ruleIds the content-manager rule ids.
     * @param listener receives the detectors, or the failure that prevented reading them.
     */
    public void findAllDetectorsUsingRules(
            Set<String> ruleIds, ActionListener<List<DetectorRules>> listener) {
        if (ruleIds.isEmpty()) {
            listener.onResponse(Collections.emptyList());
            return;
        }

        SearchRequest request =
                new SearchRequest(DETECTORS_INDEX)
                        .source(
                                new SearchSourceBuilder()
                                        .query(QueryBuilders.matchAllQuery())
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
                                if (parsed != null && parsed.ruleIds().stream().anyMatch(ruleIds::contains)) {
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
}
