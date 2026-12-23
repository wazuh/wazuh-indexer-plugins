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
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.ExceptionsHelper;
import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.action.ActionListener;
import org.opensearch.index.engine.VersionConflictEngineException;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.UnaryOperator;

import com.wazuh.contentmanager.cti.catalog.model.Resource;
import com.wazuh.contentmanager.cti.catalog.model.UserOverrides;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;

/**
 * Reads and writes the single registry document that holds the user's overrides for a space: the
 * policy settings they changed, a serialized copy of the filters they created, the enabled state
 * they chose for each integration, and the rules they disabled.
 *
 * <p>The document lives in the policies index under {@link Constants#USER_OVERRIDES_DOC_ID} and
 * deliberately carries no {@code space} field. That absence is what keeps it out of the
 * pre-snapshot wipe, which selects by {@code space.name}, and what makes the plan-change reindex
 * carry it into the new physical index. Its space keys live inside the {@code user_overrides}
 * object instead.
 *
 * <p>Every write is a read-modify-write on one shared document, so writers are serialized
 * optimistically with {@code ifSeqNo}/{@code ifPrimaryTerm} rather than with a mutex: a conflict
 * re-reads and re-applies the change against the winner's document, bounded by {@link
 * PluginSettings#USER_OVERRIDES_MAX_UPDATE_ATTEMPTS}.
 */
public class UserOverridesService {

    private static final Logger log = LogManager.getLogger(UserOverridesService.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final Client client;
    private final SpaceService spaceService;

    /**
     * Constructor.
     *
     * @param client OpenSearch client used for the registry's get and index operations.
     * @param spaceService used to locate a space's policy and its real document id when re-applying.
     */
    public UserOverridesService(Client client, SpaceService spaceService) {
        this.client = client;
        this.spaceService = spaceService;
    }

    /**
     * Reads one space's stored overrides.
     *
     * @param spaceName the space to read.
     * @param listener receives the overrides; empty when the registry does not exist yet, which is
     *     the normal state of a cluster where nobody has changed anything.
     */
    public void read(String spaceName, ActionListener<UserOverrides> listener) {
        this.client.get(
                registryGetRequest(),
                ActionListener.wrap(
                        response -> listener.onResponse(parse(response, spaceName)),
                        e -> {
                            log.error(Constants.E_LOG_USER_OVERRIDES_REGISTRY_READ_FAILED, e.getMessage());
                            listener.onFailure(e);
                        }));
    }

    /**
     * Applies {@code mutator} to one space's stored overrides and writes the result back.
     *
     * <p>The mutator receives the overrides currently stored for that space and returns the ones to
     * store. Only that space's key is replaced; the other spaces in the document are left untouched.
     *
     * @param spaceName the space whose overrides are being changed.
     * @param mutator receives the current overrides and returns the ones to store.
     * @param listener notified once the registry has been written.
     */
    public void update(
            String spaceName, UnaryOperator<UserOverrides> mutator, ActionListener<Void> listener) {
        this.tryUpdate(
                spaceName,
                mutator,
                1,
                PluginSettings.getInstance().getUserOverridesMaxUpdateAttempts(),
                listener);
    }

    /**
     * Like {@link #update(String, UnaryOperator, ActionListener)}, but a version conflict is retried
     * until the write lands, however many there are.
     *
     * <p>For a change the caller answers only once it is recorded. Each conflict means another writer
     * got its change in, so the retries always end once the concurrent writers do. Any other failure
     * is passed on, so the caller can refuse the request instead of answering a change that the next
     * rebuild of the space would undo.
     *
     * @param spaceName the space whose overrides are being changed.
     * @param mutator receives the current overrides and returns the ones to store. It may run once
     *     per attempt, each time on the document as it is then.
     * @param listener notified once the registry has been written, or with the failure that is not a
     *     version conflict.
     */
    public void updateUntilApplied(
            String spaceName, UnaryOperator<UserOverrides> mutator, ActionListener<Void> listener) {
        this.tryUpdate(spaceName, mutator, 1, Integer.MAX_VALUE, listener);
    }

    private void tryUpdate(
            String spaceName,
            UnaryOperator<UserOverrides> mutator,
            int attempt,
            int maxAttempts,
            ActionListener<Void> listener) {
        this.client.get(
                registryGetRequest(),
                ActionListener.wrap(
                        response -> {
                            IndexRequest request = buildWriteRequest(response);
                            ObjectNode root = readRoot(response);

                            ObjectNode registry = (ObjectNode) root.get(Constants.KEY_USER_OVERRIDES);
                            mutator
                                    .apply(UserOverrides.forSpace(registry, spaceName))
                                    .writeInto(registry, spaceName);

                            this.client.index(
                                    request.source(root.toString(), XContentType.JSON),
                                    ActionListener.wrap(
                                            indexed -> listener.onResponse(null),
                                            e ->
                                                    this.onWriteFailure(
                                                            spaceName, mutator, attempt, maxAttempts, e, listener)));
                        },
                        e -> {
                            log.error(Constants.E_LOG_USER_OVERRIDES_REGISTRY_READ_FAILED, e.getMessage());
                            listener.onFailure(e);
                        }));
    }

    /**
     * Retries the whole read-modify-write on a version conflict.
     *
     * <p>Re-reading is the point: retrying with the document already in hand would write the same
     * stale content again and discard the concurrent writer's change just as surely as having no
     * guard at all.
     */
    private void onWriteFailure(
            String spaceName,
            UnaryOperator<UserOverrides> mutator,
            int attempt,
            int maxAttempts,
            Exception e,
            ActionListener<Void> listener) {
        boolean conflict = ExceptionsHelper.unwrap(e, VersionConflictEngineException.class) != null;
        if (conflict && attempt < maxAttempts) {
            log.debug(Constants.D_LOG_USER_OVERRIDES_REGISTRY_CONFLICT, attempt);
            this.tryUpdate(spaceName, mutator, attempt + 1, maxAttempts, listener);
            return;
        }
        log.error(Constants.E_LOG_USER_OVERRIDES_REGISTRY_WRITE_FAILED, e.getMessage());
        listener.onFailure(e);
    }

    /**
     * Re-applies a space's stored overrides after it has been rebuilt from CTI.
     *
     * <p>Runs after every sync that changed anything, so it must be idempotent: filters are recreated
     * under their original ids, their ids appended to the policy only when missing, and an
     * integration or a rule already in the user's state is left alone.
     *
     * <p>The order matters. Filters are restored first so their ids exist by the time the policy's
     * {@code filters} array is rewritten, and the policy is written once with everything merged
     * rather than once per change.
     *
     * <p>Nothing may be left in flight when the listener fires. The sync recomputes the space hash as
     * soon as this returns, and a hash taken over writes that had not landed would describe content
     * that never existed -- and, because the engine reload is gated on that hash, could leave peer
     * nodes serving the old content indefinitely.
     *
     * @param spaceName the space to restore.
     * @param listener notified once everything has been applied. A missing policy, an unreadable
     *     stored filter, or an integration or a rule the catalogue no longer publishes all resolve
     *     successfully: the registry is durable, so the next sync retries.
     */
    public void apply(String spaceName, ActionListener<Void> listener) {
        this.read(
                spaceName,
                ActionListener.wrap(
                        overrides -> {
                            if (overrides.isEmpty()) {
                                listener.onResponse(null);
                                return;
                            }
                            this.restoreFilters(
                                    overrides,
                                    ActionListener.wrap(
                                            restoredIds ->
                                                    this.restoreIntegrations(
                                                            spaceName,
                                                            overrides,
                                                            ActionListener.wrap(
                                                                    unused ->
                                                                            this.restoreRules(
                                                                                    spaceName,
                                                                                    overrides,
                                                                                    ActionListener.wrap(
                                                                                            none ->
                                                                                                    this.applyToPolicy(
                                                                                                            spaceName, overrides, restoredIds, listener),
                                                                                            listener::onFailure)),
                                                                    listener::onFailure)),
                                            listener::onFailure));
                        },
                        listener::onFailure));
    }

    /**
     * Writes the user's choice back onto the integration documents the rebuild recreated.
     *
     * <p>The choice has to be materialised rather than resolved on read: Security Analytics and the
     * engine consume these documents directly and know nothing about the registry.
     *
     * @param spaceName the space being restored.
     * @param overrides the stored overrides.
     * @param listener notified once the writes have landed.
     */
    private void restoreIntegrations(
            String spaceName, UserOverrides overrides, ActionListener<Void> listener) {
        if (overrides.getIntegrations().isEmpty()) {
            listener.onResponse(null);
            return;
        }
        this.collectIntegrationWrites(
                spaceName,
                overrides.getIntegrations(),
                0,
                new BulkRequest().setRefreshPolicy(WriteRequest.RefreshPolicy.IMMEDIATE),
                ActionListener.wrap(
                        bulk -> {
                            if (bulk.numberOfActions() == 0) {
                                listener.onResponse(null);
                                return;
                            }
                            log.info(
                                    Constants.I_LOG_USER_OVERRIDES_INTEGRATIONS_APPLIED,
                                    bulk.numberOfActions(),
                                    spaceName);
                            this.client.bulk(
                                    bulk,
                                    ActionListener.wrap(response -> listener.onResponse(null), listener::onFailure));
                        },
                        listener::onFailure));
    }

    /**
     * Walks the recorded integrations one at a time, collecting the writes that are actually needed.
     *
     * <p>Sequential rather than parallel because each one needs its real {@code _id} resolved first,
     * which is a search: the same shape {@code SpaceService} uses to walk a space's integrations.
     */
    private void collectIntegrationWrites(
            String spaceName,
            List<UserOverrides.IntegrationOverride> overrides,
            int index,
            BulkRequest bulk,
            ActionListener<BulkRequest> listener) {
        if (index == overrides.size()) {
            listener.onResponse(bulk);
            return;
        }
        UserOverrides.IntegrationOverride override = overrides.get(index);

        this.spaceService.findDocumentIdAsync(
                Constants.INDEX_INTEGRATIONS,
                spaceName,
                override.getId(),
                ActionListener.wrap(
                        realId -> {
                            if (realId == null) {
                                log.warn(
                                        Constants.W_LOG_USER_OVERRIDES_INTEGRATION_MISSING,
                                        override.getId(),
                                        spaceName);
                                this.collectIntegrationWrites(spaceName, overrides, index + 1, bulk, listener);
                                return;
                            }
                            this.spaceService.getDocumentAsync(
                                    Constants.INDEX_INTEGRATIONS,
                                    realId,
                                    ActionListener.wrap(
                                            source -> {
                                                addIntegrationWrite(bulk, spaceName, realId, source, override);
                                                this.collectIntegrationWrites(
                                                        spaceName, overrides, index + 1, bulk, listener);
                                            },
                                            listener::onFailure));
                        },
                        listener::onFailure));
    }

    /**
     * Adds the write for one integration, unless it already holds the user's value.
     *
     * <p>Its {@code hash.sha256} is recomputed along with the change. The space hash is built from
     * the stored hash of every integration, so a stale one there propagates straight into the space
     * hash the sync compares against.
     */
    private static void addIntegrationWrite(
            BulkRequest bulk,
            String spaceName,
            String realId,
            Map<String, Object> source,
            UserOverrides.IntegrationOverride override) {
        if (override.getEnabled() == null) {
            return;
        }
        ObjectNode wrapper = source != null ? MAPPER.valueToTree(source) : null;
        if (wrapper == null || !wrapper.path(Constants.KEY_DOCUMENT).isObject()) {
            log.warn(Constants.W_LOG_USER_OVERRIDES_INTEGRATION_MISSING, override.getId(), spaceName);
            return;
        }
        ObjectNode document = (ObjectNode) wrapper.get(Constants.KEY_DOCUMENT);

        JsonNode current = document.get(Constants.KEY_ENABLED);
        if (current != null
                && current.isBoolean()
                && current.asBoolean() == override.getEnabled().booleanValue()) {
            return;
        }

        document.put(Constants.KEY_ENABLED, override.getEnabled().booleanValue());
        refreshHash(wrapper, document);
        bulk.add(
                new IndexRequest(Constants.INDEX_INTEGRATIONS)
                        .id(realId)
                        .source(wrapper.toString(), XContentType.JSON));
    }

    /**
     * Disables again the rules the user disabled, on the rule documents the rebuild wrote.
     *
     * <p>Like the integrations, the choice is materialised on the document: Security Analytics and
     * logtest read {@code document.enabled} and know nothing about the registry. The sync sends the
     * rules to Security Analytics after this, so a disabled rule never reaches a detector as enabled.
     *
     * <p>One search reads every recorded rule, rather than one lookup per rule as for the
     * integrations: a user may disable many rules, and a space holds a few hundred rules at most. A
     * recorded rule the space no longer holds is logged and kept, so it is disabled again if CTI
     * publishes it back.
     *
     * @param spaceName the space being restored.
     * @param overrides the stored overrides.
     * @param listener notified once the writes have landed.
     */
    private void restoreRules(
            String spaceName, UserOverrides overrides, ActionListener<Void> listener) {
        if (overrides.getRules().isEmpty()) {
            listener.onResponse(null);
            return;
        }
        List<String> ruleIds = new ArrayList<>();
        overrides.getRules().forEach(rule -> ruleIds.add(rule.getId()));

        SearchRequest request =
                new SearchRequest(Constants.INDEX_RULES)
                        .source(
                                new SearchSourceBuilder()
                                        .query(
                                                QueryBuilders.boolQuery()
                                                        .filter(QueryBuilders.termsQuery(Constants.Q_DOCUMENT_ID, ruleIds))
                                                        .filter(QueryBuilders.termQuery(Constants.Q_SPACE_NAME, spaceName)))
                                        .size(Math.min(ruleIds.size(), Constants.MAX_RESULT_WINDOW)));

        this.client.search(
                request,
                ActionListener.wrap(
                        response -> {
                            BulkRequest bulk =
                                    new BulkRequest().setRefreshPolicy(WriteRequest.RefreshPolicy.IMMEDIATE);
                            Map<String, SearchHit> found = new LinkedHashMap<>();
                            for (SearchHit hit : response.getHits().getHits()) {
                                Object document =
                                        hit.getSourceAsMap() == null
                                                ? null
                                                : hit.getSourceAsMap().get(Constants.KEY_DOCUMENT);
                                if (document instanceof Map<?, ?> map && map.get(Constants.KEY_ID) != null) {
                                    found.put(map.get(Constants.KEY_ID).toString(), hit);
                                }
                            }
                            for (String ruleId : ruleIds) {
                                SearchHit hit = found.get(ruleId);
                                if (hit == null) {
                                    log.warn(Constants.W_LOG_USER_OVERRIDES_RULE_MISSING, ruleId, spaceName);
                                    continue;
                                }
                                addRuleWrite(bulk, hit);
                            }
                            if (bulk.numberOfActions() == 0) {
                                listener.onResponse(null);
                                return;
                            }
                            log.info(
                                    Constants.I_LOG_USER_OVERRIDES_RULES_APPLIED, bulk.numberOfActions(), spaceName);
                            this.client.bulk(
                                    bulk,
                                    ActionListener.wrap(written -> listener.onResponse(null), listener::onFailure));
                        },
                        listener::onFailure));
    }

    /**
     * Adds the write that disables one rule, unless its document already says so.
     *
     * <p>Everything else on the stored document passes through, {@code offset} included: it tells
     * which CTI change the rule holds. Its {@code hash.sha256} is recomputed, for the same reason as
     * an integration's.
     */
    private static void addRuleWrite(BulkRequest bulk, SearchHit hit) {
        ObjectNode wrapper = MAPPER.valueToTree(hit.getSourceAsMap());
        ObjectNode document = (ObjectNode) wrapper.get(Constants.KEY_DOCUMENT);

        JsonNode current = document.get(Constants.KEY_ENABLED);
        if (current != null && current.isBoolean() && !current.asBoolean()) {
            return;
        }

        document.put(Constants.KEY_ENABLED, false);
        refreshHash(wrapper, document);
        bulk.add(
                new IndexRequest(Constants.INDEX_RULES)
                        .id(hit.getId())
                        .source(wrapper.toString(), XContentType.JSON));
    }

    /**
     * Recreates the user's filters, each under the id it originally had.
     *
     * <p>Reusing the id is what lets the policy's {@code filters} array keep pointing at the same
     * values, and what makes a second apply a no-op rather than a duplicate.
     *
     * @param overrides the stored overrides.
     * @param listener receives the ids that were restored, in registry order.
     */
    private void restoreFilters(UserOverrides overrides, ActionListener<List<String>> listener) {
        List<String> ids = new ArrayList<>();
        BulkRequest bulk = new BulkRequest().setRefreshPolicy(WriteRequest.RefreshPolicy.IMMEDIATE);

        for (UserOverrides.StoredFilter stored : overrides.getFilters()) {
            try {
                MAPPER.readTree(stored.getDocument());
            } catch (Exception e) {
                // One corrupt entry must not cost the user the rest of their filters.
                log.warn(Constants.W_LOG_USER_OVERRIDES_FILTER_UNREADABLE, stored.getId(), e.getMessage());
                continue;
            }
            bulk.add(
                    new IndexRequest(Constants.INDEX_FILTERS)
                            .id(stored.getId())
                            .source(stored.getDocument(), XContentType.JSON));
            ids.add(stored.getId());
        }

        if (bulk.numberOfActions() == 0) {
            listener.onResponse(ids);
            return;
        }
        this.client.bulk(
                bulk, ActionListener.wrap(response -> listener.onResponse(ids), listener::onFailure));
    }

    /**
     * Merges the stored settings into the rebuilt policy and writes it back once.
     *
     * <p>Everything the rebuild wrote that is not a user-owned setting passes through untouched --
     * {@code space}, {@code offset} and the rest of {@code document}. Losing {@code space.name} in
     * particular would make the policy invisible to every space-scoped query in the plugin.
     */
    private void applyToPolicy(
            String spaceName,
            UserOverrides overrides,
            List<String> restoredFilterIds,
            ActionListener<Void> listener) {
        this.spaceService.getPolicy(
                spaceName,
                ActionListener.wrap(
                        policySource -> {
                            if (policySource == null) {
                                log.warn(Constants.W_LOG_USER_OVERRIDES_POLICY_MISSING, spaceName);
                                listener.onResponse(null);
                                return;
                            }

                            ObjectNode wrapper = MAPPER.valueToTree(policySource);
                            ObjectNode document = (ObjectNode) wrapper.get(Constants.KEY_DOCUMENT);
                            if (document == null) {
                                log.warn(Constants.W_LOG_USER_OVERRIDES_POLICY_MISSING, spaceName);
                                listener.onResponse(null);
                                return;
                            }

                            this.resolvePolicySettings(
                                    document,
                                    overrides.getPolicy(),
                                    ActionListener.wrap(
                                            resolved -> {
                                                mergeSettings(document, resolved);
                                                int attached = attachFilterIds(document, restoredFilterIds);
                                                refreshHash(wrapper, document);

                                                log.info(
                                                        Constants.I_LOG_USER_OVERRIDES_APPLIED,
                                                        spaceName,
                                                        resolved != null,
                                                        attached);

                                                ActionListener<Void> afterWrite =
                                                        resolved != null && overrides.getPolicy().isLegacy()
                                                                ? ActionListener.wrap(
                                                                        v ->
                                                                                this.storeConvertedEnrichments(
                                                                                        spaceName, resolved.getDisabledEnrichments(), listener),
                                                                        listener::onFailure)
                                                                : listener;
                                                this.writePolicy(spaceName, document, wrapper, afterWrite);
                                            },
                                            listener::onFailure));
                        },
                        listener::onFailure));
    }

    /**
     * Gives the stored settings in the current format, converting a legacy override.
     *
     * <p>A legacy override holds the enrichments the user kept, so the ones they turned off are the
     * types CTI publishes that are missing from it. The policy document alone cannot tell which those
     * are: not every pass rewrites it from CTI (an incremental update that does not touch the policy,
     * or a pass resuming a cut one), and then it already lacks the types the user turned off. The
     * types known from the IOC catalog are added to it for that reason.
     *
     * @param document the rebuilt policy document.
     * @param settings the stored settings, or {@code null}.
     * @param listener receives the settings to merge, never legacy; {@code null} when there are none.
     */
    private void resolvePolicySettings(
            ObjectNode document,
            UserOverrides.PolicySettings settings,
            ActionListener<UserOverrides.PolicySettings> listener) {
        if (settings == null || !settings.isLegacy()) {
            listener.onResponse(settings);
            return;
        }
        this.spaceService.getKnownEnrichmentTypesAsync(
                ActionListener.wrap(
                        known -> {
                            Set<String> candidates = new LinkedHashSet<>(publishedEnrichments(document));
                            candidates.addAll(new TreeSet<>(known));
                            listener.onResponse(
                                    settings.withDisabledEnrichments(
                                            settings.resolveDisabledEnrichments(candidates)));
                        },
                        listener::onFailure));
    }

    /**
     * Stores a converted legacy override, so the next pass does not convert it again: by then CTI may
     * publish a type the user never saw, which the conversion would take as turned off.
     *
     * <p>Only an override that is still legacy is replaced; a save that landed meanwhile already
     * wrote the current format and wins. A failure is logged and swallowed: the policy is already
     * written, and the conversion is retried on the next pass.
     */
    private void storeConvertedEnrichments(
            String spaceName, List<String> disabled, ActionListener<Void> listener) {
        this.update(
                spaceName,
                current ->
                        current.getPolicy() != null && current.getPolicy().isLegacy()
                                ? new UserOverrides(
                                        current.getPolicy().withDisabledEnrichments(disabled),
                                        current.getFilters(),
                                        current.getIntegrations(),
                                        current.getRules())
                                : current,
                ActionListener.wrap(
                        v -> {
                            log.info(Constants.I_LOG_USER_OVERRIDES_ENRICHMENTS_CONVERTED, spaceName, disabled);
                            listener.onResponse(null);
                        },
                        e -> {
                            log.warn(
                                    Constants.W_LOG_USER_OVERRIDES_ENRICHMENTS_CONVERSION_FAILED,
                                    spaceName,
                                    e.getMessage());
                            listener.onResponse(null);
                        }));
    }

    /** Writes the merged policy back under its real document id. */
    private void writePolicy(
            String spaceName, ObjectNode document, ObjectNode wrapper, ActionListener<Void> listener) {
        this.spaceService.findDocumentIdAsync(
                Constants.INDEX_POLICIES,
                spaceName,
                document.path(Constants.KEY_ID).asText(null),
                ActionListener.wrap(
                        realId -> {
                            if (realId == null) {
                                log.warn(Constants.W_LOG_USER_OVERRIDES_POLICY_MISSING, spaceName);
                                listener.onResponse(null);
                                return;
                            }
                            this.client.index(
                                    new IndexRequest(Constants.INDEX_POLICIES)
                                            .id(realId)
                                            .setRefreshPolicy(WriteRequest.RefreshPolicy.IMMEDIATE)
                                            .source(wrapper.toString(), XContentType.JSON),
                                    ActionListener.wrap(indexed -> listener.onResponse(null), listener::onFailure));
                        },
                        listener::onFailure));
    }

    /**
     * Writes the settings the user owns over CTI's values.
     *
     * <p>A {@code null} setting means the user never decided that field, so CTI's value stays.
     *
     * @param settings the stored settings, already converted from the legacy format, or {@code null}.
     */
    private static void mergeSettings(ObjectNode document, UserOverrides.PolicySettings settings) {
        if (settings == null) {
            return;
        }
        if (settings.getEnabled() != null) {
            document.put(Constants.KEY_ENABLED, settings.getEnabled().booleanValue());
        }
        if (settings.getIndexUnclassifiedEvents() != null) {
            document.put(
                    Constants.KEY_INDEX_UNCLASSIFIED_EVENTS,
                    settings.getIndexUnclassifiedEvents().booleanValue());
        }
        if (settings.getIndexDiscardedEvents() != null) {
            document.put(
                    Constants.KEY_INDEX_DISCARDED_EVENTS, settings.getIndexDiscardedEvents().booleanValue());
        }
        if (settings.getDisabledEnrichments() != null) {
            // Everything CTI publishes, except what the user turned off. A type CTI publishes for the
            // first time is on, and one CTI stopped publishing is not resurrected.
            List<String> effective = publishedEnrichments(document);
            effective.removeAll(settings.getDisabledEnrichments());

            ArrayNode merged = document.arrayNode();
            effective.forEach(merged::add);
            document.set(Constants.KEY_ENRICHMENTS, merged);
        }
    }

    /**
     * @return the enrichments of the rebuilt policy document, in order.
     */
    private static List<String> publishedEnrichments(ObjectNode document) {
        List<String> published = new ArrayList<>();
        document.path(Constants.KEY_ENRICHMENTS).forEach(entry -> published.add(entry.asText()));
        return published;
    }

    /**
     * Appends the restored filter ids to the policy's {@code filters} array, which the rebuild
     * empties.
     *
     * <p>Ids already present are skipped, which is what makes applying twice harmless.
     *
     * @return how many ids were appended.
     */
    private static int attachFilterIds(ObjectNode document, List<String> filterIds) {
        ArrayNode filters =
                document.has(Constants.KEY_FILTERS) && document.get(Constants.KEY_FILTERS).isArray()
                        ? (ArrayNode) document.get(Constants.KEY_FILTERS)
                        : document.putArray(Constants.KEY_FILTERS);

        Set<String> present = new LinkedHashSet<>();
        filters.forEach(entry -> present.add(entry.asText()));

        int attached = 0;
        for (String id : filterIds) {
            if (present.add(id)) {
                filters.add(id);
                attached++;
            }
        }
        return attached;
    }

    /**
     * Recomputes {@code hash.sha256} over the merged document.
     *
     * <p>The sync compares this hash to decide whether content changed, so leaving the rebuild's hash
     * in place would make it describe a document that no longer exists.
     */
    private static void refreshHash(ObjectNode wrapper, ObjectNode document) {
        ObjectNode hashNode =
                wrapper.has(Constants.KEY_HASH) && wrapper.get(Constants.KEY_HASH).isObject()
                        ? (ObjectNode) wrapper.get(Constants.KEY_HASH)
                        : wrapper.putObject(Constants.KEY_HASH);
        hashNode.put(Constants.KEY_SHA256, Resource.computeSha256(document.toString()));
    }

    /**
     * A mutator that stores a filter the user created, or refreshes the copy of one they edited.
     *
     * <p>The document is kept as a serialized string rather than a nested object: the policies
     * mapping is {@code dynamic: true}, so nesting a filter's fields there would auto-map every field
     * of every stored filter into the policies index.
     *
     * <p>Everything else in the space's overrides passes through untouched. That matters because all
     * three sections share one registry document, so returning a fresh instance here would erase the
     * settings and the integration decisions the user had saved.
     *
     * @param filterId the filter's document id, reused when the filter is recreated.
     * @param document the filter's full stored document, serialized.
     * @return a mutator suitable for {@link #update(String, UnaryOperator, ActionListener)}.
     */
    public static UnaryOperator<UserOverrides> storeFilter(String filterId, String document) {
        return current -> {
            List<UserOverrides.StoredFilter> filters = new ArrayList<>(current.getFilters());
            filters.removeIf(stored -> filterId.equals(stored.getId()));
            filters.add(new UserOverrides.StoredFilter(filterId, document));
            return new UserOverrides(
                    current.getPolicy(), filters, current.getIntegrations(), current.getRules());
        };
    }

    /**
     * A mutator that drops a filter the user deleted, so the next rebuild does not recreate it.
     *
     * <p>Removing an id that was never stored is a no-op: the caller does not have to know whether
     * the filter had been recorded, which keeps the delete path free of an extra read.
     *
     * @param filterId the filter's document id.
     * @return a mutator suitable for {@link #update(String, UnaryOperator, ActionListener)}.
     */
    public static UnaryOperator<UserOverrides> removeFilter(String filterId) {
        return current -> {
            List<UserOverrides.StoredFilter> filters = new ArrayList<>(current.getFilters());
            filters.removeIf(stored -> filterId.equals(stored.getId()));
            return new UserOverrides(
                    current.getPolicy(), filters, current.getIntegrations(), current.getRules());
        };
    }

    /**
     * A mutator that records the state the user chose for one integration.
     *
     * <p>Only the decision is recorded, not the document: the integration comes from CTI and the
     * rebuild recreates it, so all that has to survive is which of the two states the user picked.
     *
     * <p>Everything else in the space's overrides passes through untouched, for the same reason as in
     * {@link #storeFilter(String, String)}.
     *
     * @param integrationId the integration's document id.
     * @param enabled the state the user chose.
     * @return a mutator suitable for {@link #update(String, UnaryOperator, ActionListener)}.
     */
    public static UnaryOperator<UserOverrides> setIntegrationEnabled(
            String integrationId, boolean enabled) {
        return current -> {
            List<UserOverrides.IntegrationOverride> integrations =
                    new ArrayList<>(current.getIntegrations());
            integrations.removeIf(override -> integrationId.equals(override.getId()));
            // The null is the clearing rule, not an oversight: toggling the integration drops any
            // detector decision, so re-enabling an integration brings its detector back instead of
            // leaving a stale override in charge of it.
            integrations.add(new UserOverrides.IntegrationOverride(integrationId, enabled, null));
            return new UserOverrides(
                    current.getPolicy(), current.getFilters(), integrations, current.getRules());
        };
    }

    /**
     * A mutator that records the state the user chose for one Standard rule.
     *
     * <p>Only a disabled rule has an entry, with the CTI offset the rule had when it was disabled.
     * Enabling the rule removes its entry, so CTI's {@code enabled} decides again from the next
     * rebuild on, and nothing of the user's stays on the rule.
     *
     * <p>Everything else in the space's overrides passes through untouched, for the same reason as in
     * {@link #storeFilter(String, String)}.
     *
     * @param ruleId the rule's document id.
     * @param enabled the state the user chose.
     * @param offset the rule's CTI offset when it was disabled, or {@code null} if unknown. Ignored
     *     when enabling.
     * @return a mutator suitable for {@link #update(String, UnaryOperator, ActionListener)}.
     */
    public static UnaryOperator<UserOverrides> setRuleEnabled(
            String ruleId, boolean enabled, Long offset) {
        return current -> {
            List<UserOverrides.RuleOverride> rules = new ArrayList<>(current.getRules());
            rules.removeIf(override -> ruleId.equals(override.getId()));
            if (!enabled) {
                rules.add(new UserOverrides.RuleOverride(ruleId, offset));
            }
            return new UserOverrides(
                    current.getPolicy(), current.getFilters(), current.getIntegrations(), rules);
        };
    }

    /**
     * A mutator that puts one rule's registry entry back as it was: the entry itself, or no entry.
     *
     * <p>Undoes {@link #setRuleEnabled(String, boolean, Long)} when the change it recorded could not
     * be applied to the rule.
     *
     * @param ruleId the rule's document id.
     * @param previous the entry the rule had, or {@code null} if it had none.
     * @return a mutator suitable for {@link #update(String, UnaryOperator, ActionListener)}.
     */
    public static UnaryOperator<UserOverrides> restoreRule(
            String ruleId, UserOverrides.RuleOverride previous) {
        return current -> {
            List<UserOverrides.RuleOverride> rules = new ArrayList<>(current.getRules());
            rules.removeIf(override -> ruleId.equals(override.getId()));
            if (previous != null) {
                rules.add(previous);
            }
            return new UserOverrides(
                    current.getPolicy(), current.getFilters(), current.getIntegrations(), rules);
        };
    }

    private static GetRequest registryGetRequest() {
        return new GetRequest(Constants.INDEX_POLICIES, Constants.USER_OVERRIDES_DOC_ID);
    }

    /**
     * Builds the write request for the registry, guarded against concurrent writers.
     *
     * <p>An existing document is written with the sequence number and primary term just read, so a
     * writer that raced us loses and retries. A document that does not exist yet has no sequence
     * number to compare, so {@code opType=CREATE} takes that role: of two callers creating the
     * registry at once, exactly one succeeds.
     */
    private static IndexRequest buildWriteRequest(GetResponse response) {
        IndexRequest request =
                new IndexRequest(Constants.INDEX_POLICIES)
                        .id(Constants.USER_OVERRIDES_DOC_ID)
                        .setRefreshPolicy(WriteRequest.RefreshPolicy.IMMEDIATE);

        if (response.isExists()) {
            return request.setIfSeqNo(response.getSeqNo()).setIfPrimaryTerm(response.getPrimaryTerm());
        }
        return request.opType(DocWriteRequest.OpType.CREATE);
    }

    /**
     * @return the registry document's root, with the {@code user_overrides} object guaranteed
     *     present.
     */
    private static ObjectNode readRoot(GetResponse response) throws Exception {
        ObjectNode root =
                response.isExists()
                        ? (ObjectNode) MAPPER.readTree(response.getSourceAsString())
                        : MAPPER.createObjectNode();

        if (!root.has(Constants.KEY_USER_OVERRIDES)) {
            root.set(Constants.KEY_USER_OVERRIDES, MAPPER.createObjectNode());
        }
        return root;
    }

    private static UserOverrides parse(GetResponse response, String spaceName) throws Exception {
        if (!response.isExists()) {
            return UserOverrides.forSpace(null, spaceName);
        }
        ObjectNode root = (ObjectNode) MAPPER.readTree(response.getSourceAsString());
        return UserOverrides.forSpace(root.get(Constants.KEY_USER_OVERRIDES), spaceName);
    }
}
