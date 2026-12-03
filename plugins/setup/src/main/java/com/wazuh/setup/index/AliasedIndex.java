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
package com.wazuh.setup.index;

import com.fasterxml.jackson.databind.ObjectMapper;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.ResourceAlreadyExistsException;
import org.opensearch.action.admin.indices.alias.Alias;
import org.opensearch.action.admin.indices.alias.IndicesAliasesRequest;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.admin.indices.create.CreateIndexResponse;
import org.opensearch.action.admin.indices.delete.DeleteIndexRequest;
import org.opensearch.action.admin.indices.mapping.put.PutMappingRequest;
import org.opensearch.action.admin.indices.readonly.AddIndexBlockAction;
import org.opensearch.action.admin.indices.readonly.AddIndexBlockRequest;
import org.opensearch.action.admin.indices.readonly.AddIndexBlockResponse;
import org.opensearch.action.admin.indices.refresh.RefreshRequest;
import org.opensearch.action.admin.indices.settings.put.UpdateSettingsRequest;
import org.opensearch.action.admin.indices.stats.IndicesStatsRequest;
import org.opensearch.action.admin.indices.stats.ShardStats;
import org.opensearch.action.bulk.BulkItemResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.delete.DeleteRequest;
import org.opensearch.action.get.MultiGetItemResponse;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.search.ClearScrollRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.search.SearchScrollRequest;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.VersionType;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.reindex.BulkByScrollResponse;
import org.opensearch.index.reindex.ReindexAction;
import org.opensearch.index.reindex.ReindexRequest;
import org.opensearch.script.Script;
import org.opensearch.script.ScriptType;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.fetch.subphase.FetchSourceContext;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.wazuh.setup.model.IndexTemplate;
import com.wazuh.setup.settings.PluginSettings;

/**
 * An index that is never addressed by its own name. The concrete index is created as {@code
 * <name>-a} and a write alias named {@code <name>} points at it, so the content can be rebuilt into
 * the alternate {@code <name>-b} slot and the alias swapped atomically, without exposing a
 * partially populated index or blocking writes for the duration of the rebuild.
 *
 * <p>Once the alias exists the topology is in place and nothing more is done, whichever physical
 * index it points at. It is not always {@code -a}: a blue/green swap moves the alias to the
 * alternate slot and then deletes the one it came from, so a cluster that has been rebuilt sits on
 * {@code <name>-b} with no {@code <name>-a} at all. Creating {@code <name>-a} with the alias then
 * would ask OpenSearch for a second write index on the same alias, which fails with {@code alias
 * [...] has more than one write index}. That aborts {@code SetupPlugin}'s initialization loop, so
 * every index registered after this one is skipped and the readiness marker is set to failed, on
 * every restart.
 *
 * <p>A concrete index whose name is the alias name cannot coexist with the alias. What to do with
 * one is up to the subclass ({@link #onConcreteIndexAtAliasName(String)}): content indices delete
 * it, state indices delete it only when it is empty and refuse to go on otherwise.
 */
public abstract class AliasedIndex extends WazuhIndex {
    private static final Logger log = LogManager.getLogger(AliasedIndex.class);

    /** Suffix of the concrete index this class creates and points the public alias at. */
    public static final String SUFFIX_A = "-a";

    /** Suffix of the alternate slot a rebuild copies the index into. */
    public static final String SUFFIX_B = "-b";

    /** Rebuild step recorded once the spare index has been created from the stored template. */
    public static final String STEP_SPARE_CREATED = "spare_created";

    /** Rebuild step recorded once the first, unblocked copy into the spare index has finished. */
    public static final String STEP_SPARE_COPIED = "spare_copied";

    /**
     * Rebuild step recorded once the alias points at the rebuilt index. From this step on the rebuild
     * only completes — the previous index is deleted — and never rolls back, so the step survives the
     * index becoming up to date, unlike every other step.
     */
    public static final String STEP_ALIAS_FLIPPED = "alias_flipped";

    /**
     * Rebuild step recorded right before the flip of a copy that excluded documents. The previous
     * index is then the only copy of those documents: from this step on it is kept, read-only and
     * hidden, and never deleted by the rebuild, whichever node completes it. Like {@link
     * #STEP_ALIAS_FLIPPED}, the step survives the index becoming up to date until the previous index
     * is hidden.
     */
    public static final String STEP_PREVIOUS_KEPT = "previous_kept";

    /**
     * Documents compared per page when the spare is purged of the documents deleted from the live
     * index.
     */
    static final int DIFF_PAGE_SIZE = 5000;

    /** How long a page of the purge scroll stays open. */
    private static final TimeValue DIFF_SCROLL_KEEP_ALIVE = TimeValue.timeValueMinutes(1);

    /** Thrown when the alias name is taken by a concrete index the subclass refuses to remove. */
    public static class ConcreteIndexAtAliasName extends IllegalStateException {

        /**
         * Default constructor.
         *
         * @param message the reason, which names the index.
         */
        public ConcreteIndexAtAliasName(String message) {
            super(message);
        }
    }

    /**
     * Constructor.
     *
     * @param index public alias name. The concrete index is this name plus {@link #SUFFIX_A}.
     * @param template path to the index template resource (without the .json extension).
     */
    AliasedIndex(String index, String template) {
        super(index, template);
    }

    /**
     * Returns the name of the concrete index backing the public alias.
     *
     * @return the alias name plus {@link #SUFFIX_A}.
     */
    public String getPhysicalName() {
        return this.index + SUFFIX_A;
    }

    /**
     * Rewrites the index patterns to {@code <name>*} so the template applies to the live {@code -a}
     * index, to the {@code -b} slot a rebuild creates and, as a last line of defence, to the alias
     * name itself, whatever pattern the shipped JSON declares.
     *
     * @param indexTemplate the parsed template, modified in place.
     */
    @Override
    protected void customizeTemplate(IndexTemplate indexTemplate) {
        indexTemplate.setIndexPatterns(List.of(this.index + "*"));
    }

    /**
     * Overrides {@link Index#createIndex(String)} to create the concrete {@code <name>-a} index with
     * the public alias {@code <name>} pointing at it.
     *
     * @param index name of the public alias. The concrete index created is this name plus {@link
     *     #SUFFIX_A}.
     */
    @Override
    public void createIndex(String index) {
        String physicalName = this.getPhysicalName();
        try {
            if (this.clusterService.state().metadata().hasIndex(index)) {
                this.onConcreteIndexAtAliasName(index);
            }

            if (this.aliasExists(index)) {
                log.debug("Alias {} already exists. Skipping.", index);
                return;
            }

            if (this.indexExists(physicalName)) {
                this.addAlias(index, physicalName);
                return;
            }

            CreateIndexRequest request =
                    new CreateIndexRequest(physicalName).alias(new Alias(index).writeIndex(true));
            CreateIndexResponse response =
                    this.client
                            .admin()
                            .indices()
                            .create(request)
                            .actionGet(PluginSettings.getTimeout(this.clusterService.getSettings()));
            log.info(
                    "Index created successfully: {} {} (alias {})",
                    response.index(),
                    response.isAcknowledged(),
                    index);
        } catch (ResourceAlreadyExistsException e) {
            log.debug("Index {} already exists. Skipping.", physicalName);
        } catch (ConcreteIndexAtAliasName e) {
            // The name is taken by an index the subclass refuses to remove. Not a transient failure:
            // no retry, and the initialization fails naming the index.
            log.error("Cannot create the alias [{}]: {}", index, e.getMessage());
            throw e;
        } catch (
                Exception
                        e) { // TimeoutException may be raised by actionGet(), but we cannot catch that one.
            // Exit condition. Re-attempt to create the index also failed. Original exception is rethrown.
            if (this.indexCreationAttempts
                    >= PluginSettings.getMaxRetries(this.clusterService.getSettings())) {
                log.error(
                        "Initialization of index [{}] finally failed. The setup stops with status [{}].",
                        physicalName,
                        SetupStatusIndex.SETUP_STATUS_FAILED);
                throw e;
            }
            log.warn("Operation to create the index [{}] timed out. Retrying...", physicalName);
            this.indexCreationAttempts++;
            this.sleep(PluginSettings.getBackoff(this.clusterService.getSettings()));
            this.createIndex(index);
        }
    }

    /**
     * Handles a concrete index whose name equals the public alias name. It occupies the name the
     * alias needs, so when this method returns the name is free and the concrete index and the alias
     * are created as on a fresh cluster.
     *
     * @param alias the public alias name, which is also the name of the concrete index.
     * @throws ConcreteIndexAtAliasName if the index is kept, which fails the initialization.
     */
    protected abstract void onConcreteIndexAtAliasName(String alias);

    /**
     * Returns whether the public alias exists, whichever concrete index it points at.
     *
     * @param alias the public alias name.
     * @return true if the alias exists on the cluster, false otherwise.
     */
    protected boolean aliasExists(String alias) {
        return this.clusterService.state().metadata().hasAlias(alias);
    }

    /**
     * Points the public alias at the concrete index. Only called when the concrete index exists and
     * the alias does not, so there is no write index to conflict with.
     *
     * @param alias the public alias name.
     * @param physicalName the concrete index the alias must point at.
     */
    private void addAlias(String alias, String physicalName) {
        log.info("Index {} exists without its alias {}. Adding it.", physicalName, alias);
        IndicesAliasesRequest request =
                new IndicesAliasesRequest()
                        .addAliasAction(
                                IndicesAliasesRequest.AliasActions.add()
                                        .index(physicalName)
                                        .alias(alias)
                                        .writeIndex(true));
        this.client
                .admin()
                .indices()
                .aliases(request)
                .actionGet(PluginSettings.getTimeout(this.clusterService.getSettings()));
    }

    /**
     * Returns whether {@code SchemaUpgrader} rebuilds this index itself on a breaking schema change,
     * by copying the documents into the spare slot and flipping the alias.
     *
     * @return false when another component owns the data and its rebuild; the index then stays
     *     pending here.
     */
    public abstract boolean isRebuiltBySetup();

    /**
     * Returns whether a step recorded in an index record belongs to a rebuild.
     *
     * @param step the recorded step, possibly null.
     * @return true for the steps written by the rebuild sequence.
     */
    public static boolean isRebuildStep(String step) {
        return STEP_SPARE_CREATED.equals(step)
                || STEP_SPARE_COPIED.equals(step)
                || STEP_PREVIOUS_KEPT.equals(step)
                || STEP_ALIAS_FLIPPED.equals(step);
    }

    /**
     * Returns the name of the concrete index the public alias points at right now.
     *
     * @return the name of the live index.
     * @throws IllegalStateException if the alias resolves to no concrete index.
     */
    public String getLivePhysicalName() {
        IndexMetadata live = this.resolveLiveIndex();
        if (live == null) {
            throw new IllegalStateException(
                    "the alias [" + this.index + "] resolves to no concrete index");
        }
        return live.getIndex().getName();
    }

    /**
     * Returns the name of the slot the alias does not point at: the one a rebuild copies into, or the
     * one holding the previous index right after a flip.
     *
     * @param livePhysical the concrete index the alias points at.
     * @return the name of the other slot.
     * @throws IllegalStateException if the live index is in neither the {@value #SUFFIX_A} nor the
     *     {@value #SUFFIX_B} slot.
     */
    public String spareName(String livePhysical) {
        if (livePhysical.equals(this.index + SUFFIX_A)) {
            return this.index + SUFFIX_B;
        }
        if (livePhysical.equals(this.index + SUFFIX_B)) {
            return this.index + SUFFIX_A;
        }
        throw new IllegalStateException(
                "["
                        + livePhysical
                        + "] behind the alias ["
                        + this.index
                        + "] is in neither the "
                        + SUFFIX_A
                        + " nor the "
                        + SUFFIX_B
                        + " slot");
    }

    /**
     * Makes sure the spare slot holds an index at the shipped schema version, ready to be copied
     * into. A spare left by an interrupted rebuild is kept, with everything already copied into it;
     * one left by an older package carries outdated mappings, so it is deleted and created again. The
     * index is created from the stored template, whose patterns cover both slots, and hidden, so the
     * copy in progress does not show up in wildcard searches next to the live index; {@link
     * #restoreVisibility(String)} undoes it before the flip.
     *
     * @param spare the name of the spare slot.
     * @param shippedVersion the schema version the shipped template declares.
     * @return true when an existing spare was kept; false when the spare was created empty.
     */
    public boolean prepareSpare(String spare, long shippedVersion) {
        long timeout = PluginSettings.getTimeout(this.clusterService.getSettings());
        IndexMetadata existing = this.clusterService.state().metadata().index(spare);
        if (existing != null) {
            long version = Index.schemaVersionOf(existing);
            if (version == shippedVersion) {
                log.info(
                        "Reusing the spare [{}] left by an interrupted rebuild, already at schema version {}.",
                        spare,
                        version);
                return true;
            }
            if (IndexMetadata.INDEX_BLOCKS_WRITE_SETTING.get(existing.getSettings())) {
                // Only the previous index a rebuild kept carries the write block in this slot.
                log.warn(
                        "Deleting [{}], the previous index kept by an earlier rebuild of [{}] because it held documents that rebuild could not copy; this rebuild needs the slot.",
                        spare,
                        this.index);
            } else {
                log.warn(
                        "Deleting the spare [{}], left at schema version {} by a previous rebuild; this one needs it at {}.",
                        spare,
                        version,
                        shippedVersion);
            }
            this.deleteIndexIfExists(spare);
        }
        this.ensureClusterManager("creating the spare [" + spare + "]");
        CreateIndexRequest request =
                new CreateIndexRequest(spare)
                        .settings(Settings.builder().put(IndexMetadata.SETTING_INDEX_HIDDEN, true).build());
        this.client.admin().indices().create(request).actionGet(timeout);
        log.info("Spare [{}] created hidden from the stored template of [{}].", spare, this.index);
        return false;
    }

    /**
     * What the copies of one rebuild learned about the documents the destination rejects, so every
     * later pass applies it: the fields the shipped mappings no longer hold, stripped from the
     * documents on the way; the fields whose new type some stored values do not fit, made lenient on
     * the spare for the duration of the copy; and the ids of the documents rejected for a reason
     * neither answers, excluded from the copy and kept in the previous index.
     */
    public static final class CopyPlan {
        private final Set<String> strippedPaths = new LinkedHashSet<>();
        private final Set<String> lenientFields = new LinkedHashSet<>();
        private final Set<String> rejected = new LinkedHashSet<>();

        /** Default constructor. */
        public CopyPlan() {}

        /**
         * Paths removed from every document copied.
         *
         * @return the paths, in the order they were found.
         */
        public Set<String> strippedPaths() {
            return this.strippedPaths;
        }

        /**
         * Fields made lenient ({@code ignore_malformed}) on the spare while the copy runs.
         *
         * @return the field paths, in the order they were found.
         */
        public Set<String> lenientFields() {
            return this.lenientFields;
        }

        /**
         * Ids of the documents rejected for a reason the plan cannot address.
         *
         * @return the ids, in the order they were rejected.
         */
        public Set<String> rejected() {
            return this.rejected;
        }
    }

    /** Painless script that removes the paths given as {@code params.paths} from the source. */
    public static final String STRIP_SCRIPT =
            "for (String p : params.paths) {"
                    + " String[] parts = p.splitOnToken('.');"
                    + " List nodes = new ArrayList(); nodes.add(ctx._source);"
                    + " for (int i = 0; i < parts.length - 1; i++) {"
                    + "  List next = new ArrayList();"
                    + "  for (def n : nodes) {"
                    + "   if (n instanceof Map) {"
                    + "    def c = n.get(parts[i]);"
                    + "    if (c instanceof List) { for (def e : c) { if (e instanceof Map) { next.add(e); } } }"
                    + "    else if (c instanceof Map) { next.add(c); }"
                    + "   }"
                    + "  }"
                    + "  nodes = next;"
                    + " }"
                    + " for (def n : nodes) { if (n instanceof Map) { n.remove(parts[parts.length - 1]); } }"
                    + "}";

    /** A field the strict mappings of the destination do not declare, named by its rejection. */
    private static final Pattern STRICT_REJECTION =
            Pattern.compile("dynamic introduction of \\[([^\\]]+)\\] within \\[([^\\]]+)\\]");

    /** A stored value the new type of a field does not fit, named by its rejection. */
    private static final Pattern PARSE_REJECTION =
            Pattern.compile("failed to parse field \\[([^\\]]+)\\] of type \\[([^\\]]+)\\]");

    /** The field types that accept {@code ignore_malformed}. */
    private static final Set<String> LENIENT_TYPES =
            Set.of(
                    "long",
                    "integer",
                    "short",
                    "byte",
                    "double",
                    "float",
                    "half_float",
                    "scaled_float",
                    "unsigned_long",
                    "date",
                    "date_nanos",
                    "ip",
                    "geo_point",
                    "geo_shape");

    /**
     * Copies every document of one physical index into another with the reindex API, adapting to the
     * documents the destination mappings reject.
     *
     * <p>Each document is copied with its version ({@code external} versioning), so a pass copies
     * only what the destination does not hold yet, or holds older: the first pass over an empty
     * destination copies everything, and a later pass over the same pair is an incremental catch-up
     * that skips the documents unchanged in between.
     *
     * <p>The reindex stops at the first batch holding a rejection, and the rejection names what the
     * new mappings cannot hold. A field they no longer declare ({@code dynamic: strict}) is stripped
     * from every document by a script in the passes that follow: the schema dropped it, so the
     * document is copied without it. A stored value that does not fit the new type of a field is
     * kept: the field is made lenient on the destination ({@code ignore_malformed}) for the rest of
     * the copy, so the value stays in the source of the document without being indexed, and {@link
     * #restoreStrictness(String, CopyPlan)} puts the shipped mapping back before the flip. The passes
     * are therefore bounded by the number of fields the schema changed, not by the number of
     * documents. A document rejected for a reason neither answers is excluded from the copy and its
     * id kept in the plan; only when every document of the source is rejected that way does the copy
     * fail. A search failure or timeout fails it too.
     *
     * <p>The calls wait with no deadline: copying a large index legitimately outlasts any fixed
     * client timeout, and failing the wait would leave the reindex running against the spare while
     * the caller deletes it. The copy runs on the initialization thread, which has nothing else to
     * do, and the readiness marker stays {@code running} meanwhile.
     *
     * @param source the physical index to copy from.
     * @param destination the physical index to copy into.
     * @param plan what earlier passes learned, applied to this one and extended by it.
     * @param fromSeqNo when not null, only the documents written at or after this sequence number are
     *     read: a catch-up after a full copy only needs what changed since the copy started, and
     *     reading everything again is what would otherwise fill the write-blocked window.
     * @throws IllegalStateException if the copy cannot finish.
     * @throws IOException if the shipped template cannot be read.
     */
    public void copyDocuments(String source, String destination, CopyPlan plan, Long fromSeqNo)
            throws IOException {
        while (true) {
            this.ensureClusterManager("copying [" + source + "] into [" + destination + "]");
            ReindexRequest request =
                    new ReindexRequest()
                            .setSourceIndices(source)
                            .setDestIndex(destination)
                            .setDestVersionType(VersionType.EXTERNAL)
                            .setAbortOnVersionConflict(false)
                            .setRefresh(true);
            if (!plan.strippedPaths.isEmpty()) {
                request.setScript(
                        new Script(
                                ScriptType.INLINE,
                                "painless",
                                STRIP_SCRIPT,
                                Map.of("paths", new ArrayList<>(plan.strippedPaths))));
            }
            if (!plan.rejected.isEmpty() || fromSeqNo != null) {
                BoolQueryBuilder query = QueryBuilders.boolQuery();
                if (fromSeqNo != null) {
                    query.filter(QueryBuilders.rangeQuery("_seq_no").gte(fromSeqNo));
                }
                if (!plan.rejected.isEmpty()) {
                    query.mustNot(QueryBuilders.idsQuery().addIds(plan.rejected.toArray(new String[0])));
                }
                request.setSourceQuery(query);
            }
            BulkByScrollResponse response =
                    this.client.execute(ReindexAction.INSTANCE, request).actionGet();
            if (!response.getSearchFailures().isEmpty() || response.isTimedOut()) {
                throw new IllegalStateException(
                        "copying ["
                                + source
                                + "] into ["
                                + destination
                                + "] failed ("
                                + response.getSearchFailures().size()
                                + " search failures, timed out: "
                                + response.isTimedOut()
                                + ")");
            }
            List<BulkItemResponse.Failure> failures = response.getBulkFailures();
            if (failures.isEmpty()) {
                log.info(
                        "Copied [{}] into [{}]: {} documents created, {} updated, {} unchanged; {} fields stripped, {} lenient, {} documents rejected.",
                        source,
                        destination,
                        response.getCreated(),
                        response.getUpdated(),
                        response.getVersionConflicts(),
                        plan.strippedPaths.size(),
                        plan.lenientFields.size(),
                        plan.rejected.size());
                return;
            }
            // What the plan held before this pass: a rejection it already answers means the answer
            // did not work, while one answered by this very pass is simply another document of the
            // same batch.
            Set<String> strippedBefore = new LinkedHashSet<>(plan.strippedPaths);
            Set<String> lenientBefore = new LinkedHashSet<>(plan.lenientFields);
            boolean learned = false;
            for (BulkItemResponse.Failure failure : failures) {
                learned |= this.learn(source, destination, failure, plan, strippedBefore, lenientBefore);
            }
            if (!learned) {
                // Every rejection of this pass was already answered; another pass cannot progress.
                throw new IllegalStateException(
                        "copying ["
                                + source
                                + "] into ["
                                + destination
                                + "] failed again on ["
                                + failures.get(0).getId()
                                + "]: "
                                + failures.get(0).getMessage());
            }
            long total = this.countDocuments(source);
            if (plan.rejected.size() >= total) {
                throw new IllegalStateException(
                        "all "
                                + total
                                + " documents of ["
                                + source
                                + "] were rejected by the mappings of ["
                                + destination
                                + "]");
            }
        }
    }

    /**
     * Turns one rejection into something the next pass does differently.
     *
     * @param strippedBefore the paths the plan stripped before this pass.
     * @param lenientBefore the fields the plan had made lenient before this pass.
     * @return true when this pass answered the rejection, by a new entry in the plan or by one this
     *     same pass added for another document of the batch; false when the plan already answered it
     *     before this pass, so the answer did not work.
     */
    private boolean learn(
            String source,
            String destination,
            BulkItemResponse.Failure failure,
            CopyPlan plan,
            Set<String> strippedBefore,
            Set<String> lenientBefore)
            throws IOException {
        String message = failure.getMessage();
        Matcher strict = STRICT_REJECTION.matcher(message);
        if (strict.find()) {
            String path =
                    "_doc".equals(strict.group(2))
                            ? strict.group(1)
                            : strict.group(2) + "." + strict.group(1);
            if (strippedBefore.contains(path)) {
                return false;
            }
            if (plan.strippedPaths.add(path)) {
                log.warn(
                        "The shipped mappings of [{}] do not declare the field [{}] that documents of [{}] carry. It is stripped from the documents copied into [{}].",
                        this.index,
                        path,
                        source,
                        destination);
            }
            return true;
        }
        Matcher parse = PARSE_REJECTION.matcher(message);
        if (parse.find() && LENIENT_TYPES.contains(parse.group(2))) {
            String path = parse.group(1);
            if (lenientBefore.contains(path)) {
                return false;
            }
            if (plan.lenientFields.contains(path)) {
                return true;
            }
            Map<String, Object> declared = this.fieldDefinition(path);
            if (declared != null) {
                this.setIgnoreMalformed(destination, path, declared, true);
                plan.lenientFields.add(path);
                log.warn(
                        "Some values of the field [{}] in [{}] do not fit its new type [{}]. The field is lenient on [{}] while the copy runs: those values stay in the documents, not indexed.",
                        path,
                        source,
                        parse.group(2),
                        destination);
                return true;
            }
        }
        if (!plan.rejected.add(failure.getId())) {
            return false;
        }
        log.warn(
                "Document [{}] of [{}] cannot be indexed into [{}] and is kept in [{}]: {}",
                failure.getId(),
                source,
                destination,
                source,
                message);
        return true;
    }

    /**
     * Puts the shipped mapping of the fields made lenient during the copy back on the spare, before
     * it becomes the live index. The values that did not fit stay in the documents, unindexed.
     *
     * @param spare the name of the spare index.
     * @param plan the plan of the copy.
     * @throws IOException if the shipped template cannot be read.
     */
    public void restoreStrictness(String spare, CopyPlan plan) throws IOException {
        for (String path : plan.lenientFields) {
            this.setIgnoreMalformed(spare, path, this.fieldDefinition(path), false);
        }
    }

    /**
     * Returns the definition of a field in the shipped mappings, or null when the path is not
     * declared there (a field a dynamic template mapped, for instance).
     */
    @SuppressWarnings("unchecked")
    private Map<String, Object> fieldDefinition(String path) throws IOException {
        Object node = this.loadTemplate().getMappings();
        for (String part : path.split("\\.")) {
            if (!(node instanceof Map)
                    || !(((Map<String, Object>) node).get("properties") instanceof Map)) {
                return null;
            }
            node = ((Map<String, Object>) ((Map<String, Object>) node).get("properties")).get(part);
        }
        return node instanceof Map ? (Map<String, Object>) node : null;
    }

    /**
     * Updates one field of the spare with its shipped definition plus the given leniency, nested
     * under its path so the rest of the mapping is untouched.
     */
    private void setIgnoreMalformed(
            String spare, String path, Map<String, Object> declared, boolean lenient) throws IOException {
        this.ensureClusterManager("updating the mapping of [" + path + "] on [" + spare + "]");
        Map<String, Object> field = new HashMap<>(declared);
        if (lenient) {
            field.put("ignore_malformed", true);
        } else {
            field.remove("ignore_malformed");
            if (declared.containsKey("ignore_malformed")) {
                field.put("ignore_malformed", declared.get("ignore_malformed"));
            }
        }
        String[] parts = path.split("\\.");
        Map<String, Object> node = field;
        for (int i = parts.length - 1; i >= 0; i--) {
            node = Map.of("properties", Map.of(parts[i], node));
        }
        this.client
                .admin()
                .indices()
                .putMapping(
                        new PutMappingRequest(spare)
                                .source(new ObjectMapper().writeValueAsString(node), XContentType.JSON))
                .actionGet(PluginSettings.getTimeout(this.clusterService.getSettings()));
    }

    /**
     * Blocks or unblocks writes to a physical index ({@code index.blocks.write}). Reads, the alias
     * flip and the deletion of the index are unaffected.
     *
     * <p>The block is added with the add-block API, which acknowledges only once every copy of every
     * shard has finished the writes it had already admitted. A settings update would not wait for
     * them, and a write admitted just before the block could then land after the catch-up copy has
     * read the index.
     *
     * <p>The block is removed with a settings update, and the removal is then checked. An add-block
     * whose verification of the shards failed leaves its temporary block behind, a write block with a
     * UUID of its own, which the settings update does not remove. Only a successful add-block clears
     * it, replacing every write block of the index with the regular one; so when a write block is
     * left, the block is added again and the settings update repeated.
     *
     * @param physical the concrete index.
     * @param blocked true to block writes, false to remove the block.
     * @throws IllegalStateException if the block could not be added on every shard, or if writes are
     *     still blocked after the removal.
     */
    public void setWriteBlock(String physical, boolean blocked) {
        this.ensureClusterManager(
                (blocked ? "blocking" : "unblocking") + " writes to [" + physical + "]");
        if (blocked) {
            this.addWriteBlock(physical);
            log.info("Writes to [{}] blocked for the final copy.", physical);
            return;
        }
        this.removeWriteBlock(physical);
        if (this.hasWriteBlock(physical)) {
            log.warn(
                    "Writes to [{}] are still blocked, by the temporary block of an add-block that failed. Adding the block again to replace it, then removing it.",
                    physical);
            this.addWriteBlock(physical);
            this.removeWriteBlock(physical);
            if (this.hasWriteBlock(physical)) {
                throw new IllegalStateException("writes to [" + physical + "] are still blocked");
            }
        }
        log.info("Writes to [{}] unblocked.", physical);
    }

    /**
     * Adds the write block with the add-block API. The call waits for the outcome with no client
     * deadline: the request carries its own timeouts, and giving up earlier could leave a block
     * finalized after this method had already reported a failure.
     *
     * @throws IllegalStateException if the block could not be added on every shard.
     */
    private void addWriteBlock(String physical) {
        AddIndexBlockResponse response =
                this.client
                        .execute(
                                AddIndexBlockAction.INSTANCE,
                                new AddIndexBlockRequest(IndexMetadata.APIBlock.WRITE, physical))
                        .actionGet();
        if (!response.isAcknowledged()
                || response.getIndices().stream()
                        .anyMatch(AddIndexBlockResponse.AddBlockResult::hasFailures)) {
            throw new IllegalStateException(
                    "writes to [" + physical + "] could not be blocked on every shard: " + response);
        }
    }

    private void removeWriteBlock(String physical) {
        this.updateSettings(
                physical, Settings.builder().putNull(IndexMetadata.SETTING_BLOCKS_WRITE).build());
    }

    /** Returns whether any write block, the regular one or a temporary one, is on the index. */
    private boolean hasWriteBlock(String physical) {
        return this.clusterService
                        .state()
                        .blocks()
                        .getIndexBlockWithId(physical, IndexMetadata.INDEX_WRITE_BLOCK.id())
                != null;
    }

    /**
     * Puts the visibility of the spare back to what the shipped template declares, before the alias
     * flip makes it the live index. {@link #prepareSpare(String, long)} creates it hidden.
     *
     * @param spare the name of the spare index.
     * @throws IOException if the shipped template cannot be read.
     */
    public void restoreVisibility(String spare) throws IOException {
        // A demoted node must not make the spare visible: the new cluster manager may not have
        // flipped yet, and wildcard readers would then see every document twice.
        this.ensureClusterManager("making [" + spare + "] visible");
        Settings stored = Settings.builder().loadFromMap(this.loadTemplate().getSettings()).build();
        String declared = stored.get(IndexMetadata.SETTING_INDEX_HIDDEN);
        Settings.Builder settings = Settings.builder();
        if (declared == null) {
            settings.putNull(IndexMetadata.SETTING_INDEX_HIDDEN);
        } else {
            settings.put(IndexMetadata.SETTING_INDEX_HIDDEN, declared);
        }
        this.updateSettings(spare, settings.build());
    }

    /**
     * Hides the previous index of a rebuild that excluded documents, which is kept because it holds
     * the only copy of them. It keeps its write block. Hidden, it stays out of the wildcard reads of
     * the state indices, where all of its documents, the copied ones included, would show next to
     * those of the live index, and out of the writes by wildcard, such as the deletion of an agent's
     * documents across {@code wazuh-states-*}, which its write block would fail.
     *
     * @param previous the concrete index the alias left. Nothing is done when it does not exist.
     */
    public void hidePrevious(String previous) {
        this.ensureClusterManager("hiding [" + previous + "]");
        if (this.clusterService.state().metadata().index(previous) == null) {
            log.debug("Previous index [{}] does not exist. Nothing to hide.", previous);
            return;
        }
        this.updateSettings(
                previous, Settings.builder().put(IndexMetadata.SETTING_INDEX_HIDDEN, true).build());
        log.info("Previous index [{}] of [{}] hidden.", previous, this.index);
    }

    /** Sends a dynamic settings update to one index and waits for it to be acknowledged. */
    private void updateSettings(String physical, Settings settings) {
        this.client
                .admin()
                .indices()
                .updateSettings(new UpdateSettingsRequest(physical).settings(settings))
                .actionGet(PluginSettings.getTimeout(this.clusterService.getSettings()));
    }

    /**
     * Atomically moves the public alias from one physical index to the other: a single request
     * removes it from the retired index and adds it to the rebuilt one as the write index, so at no
     * point does the alias lack a write index or have two.
     *
     * @param from the concrete index the alias leaves.
     * @param to the concrete index the alias lands on.
     */
    public void flipAlias(String from, String to) {
        this.ensureClusterManager("flipping the alias [" + this.index + "]");
        IndicesAliasesRequest request =
                new IndicesAliasesRequest()
                        .addAliasAction(
                                IndicesAliasesRequest.AliasActions.remove().index(from).alias(this.index))
                        .addAliasAction(
                                IndicesAliasesRequest.AliasActions.add()
                                        .index(to)
                                        .alias(this.index)
                                        .writeIndex(true));
        this.client
                .admin()
                .indices()
                .aliases(request)
                .actionGet(PluginSettings.getTimeout(this.clusterService.getSettings()));
        log.info("Alias [{}] flipped from [{}] to [{}].", this.index, from, to);
    }

    /**
     * Counts the documents of an index, after refreshing it.
     *
     * @param index the index, concrete or alias.
     * @return the number of documents.
     */
    public long countDocuments(String index) {
        long timeout = PluginSettings.getTimeout(this.clusterService.getSettings());
        this.client.admin().indices().refresh(new RefreshRequest(index)).actionGet(timeout);
        SearchResponse response =
                this.client
                        .search(
                                new SearchRequest(index)
                                        .source(new SearchSourceBuilder().size(0).trackTotalHits(true)))
                        .actionGet(timeout);
        return response.getHits().getTotalHits().value();
    }

    /**
     * Refreshes a physical index, so every write acknowledged so far is visible to a search, and to
     * the reindex that copies it.
     *
     * @param physical the concrete index.
     */
    public void refresh(String physical) {
        this.client
                .admin()
                .indices()
                .refresh(new RefreshRequest(physical))
                .actionGet(PluginSettings.getTimeout(this.clusterService.getSettings()));
    }

    /**
     * Refreshes the live index for the first copy of a rebuild, and returns the sequence number the
     * catch-up copy starts from: one past the global checkpoint of every primary shard, the lowest of
     * them when there are several.
     *
     * <p>The floor is read before the refresh, and that order is the point. Every operation at or
     * below the global checkpoint has been processed by every in-sync copy of the shard, replicas
     * included, so the refresh makes it visible to the first copy whichever copy it reads; every
     * operation above it, including one still being replicated, is at or above the floor, so the
     * catch-up copies it. The local checkpoint of the primary would not do: the primary processes an
     * operation before its replicas do, and the first copy may read a replica. Read after the
     * refresh, an update acknowledged between the two calls would be too recent for the first copy
     * and below the floor. Either way the spare would keep the previous version of the document,
     * which no count notices.
     *
     * @param live the concrete index the alias points at.
     * @return the floor, or null when the index reports no primary.
     */
    public Long refreshForFirstCopy(String live) {
        Long floor = null;
        // The sequence number stats come with every shard, whatever metrics are asked for.
        for (ShardStats shard :
                this.client
                        .admin()
                        .indices()
                        .stats(new IndicesStatsRequest().clear().indices(live))
                        .actionGet(PluginSettings.getTimeout(this.clusterService.getSettings()))
                        .getShards()) {
            if (shard.getShardRouting().primary() && shard.getSeqNoStats() != null) {
                long next = shard.getSeqNoStats().getGlobalCheckpoint() + 1;
                floor = floor == null ? next : Math.min(floor, next);
            }
        }
        this.refresh(live);
        return floor;
    }

    /**
     * Removes from the spare the documents that no longer exist in the live index: those deleted from
     * it while the first, unblocked copy ran, which a copy by version cannot notice. Meant to run
     * under the write block, after the catch-up copy, so the live index is stable and the spare ends
     * as an exact copy of it.
     *
     * <p>The ids of the spare are read page by page with a scroll, each page is looked up in the live
     * index in one multi-get, and the ids absent from it are deleted from the spare in one bulk.
     *
     * @param live the concrete index the alias points at.
     * @param spare the concrete index being rebuilt.
     * @return how many documents were removed from the spare.
     * @throws IllegalStateException if a deletion fails.
     */
    public long purgeDeletedDocuments(String live, String spare) {
        long timeout = PluginSettings.getTimeout(this.clusterService.getSettings());
        long removed = 0;
        SearchResponse page =
                this.client
                        .search(
                                new SearchRequest(spare)
                                        .scroll(DIFF_SCROLL_KEEP_ALIVE)
                                        .source(
                                                new SearchSourceBuilder()
                                                        .size(DIFF_PAGE_SIZE)
                                                        .fetchSource(false)
                                                        .sort("_doc")))
                        .actionGet(timeout);
        String scrollId = page.getScrollId();
        try {
            while (page.getHits().getHits().length > 0) {
                // A demoted node stops here: the new cluster manager may have flipped the alias onto
                // the spare already, and new writes there are absent from the index compared against.
                this.ensureClusterManager("purging [" + spare + "]");
                List<String> ids = new ArrayList<>();
                for (SearchHit hit : page.getHits().getHits()) {
                    ids.add(hit.getId());
                }
                Set<String> present = new HashSet<>();
                MultiGetRequest lookup = new MultiGetRequest();
                for (String id : ids) {
                    lookup.add(
                            new MultiGetRequest.Item(live, id)
                                    .fetchSourceContext(FetchSourceContext.DO_NOT_FETCH_SOURCE));
                }
                for (MultiGetItemResponse item : this.client.multiGet(lookup).actionGet(timeout)) {
                    if (item.isFailed()) {
                        throw new IllegalStateException(
                                "looking up ["
                                        + item.getId()
                                        + "] in ["
                                        + live
                                        + "] failed: "
                                        + item.getFailure().getMessage());
                    }
                    if (item.getResponse().isExists()) {
                        present.add(item.getId());
                    }
                }
                BulkRequest deletions = new BulkRequest();
                for (String id : ids) {
                    if (!present.contains(id)) {
                        deletions.add(new DeleteRequest(spare, id));
                    }
                }
                if (deletions.numberOfActions() > 0) {
                    BulkResponse response = this.client.bulk(deletions).actionGet(timeout);
                    if (response.hasFailures()) {
                        throw new IllegalStateException(
                                "removing from ["
                                        + spare
                                        + "] the documents deleted from ["
                                        + live
                                        + "] failed: "
                                        + response.buildFailureMessage());
                    }
                    removed += deletions.numberOfActions();
                }
                if (scrollId == null) {
                    break;
                }
                page =
                        this.client
                                .searchScroll(new SearchScrollRequest(scrollId).scroll(DIFF_SCROLL_KEEP_ALIVE))
                                .actionGet(timeout);
                scrollId = page.getScrollId();
            }
        } finally {
            if (scrollId != null) {
                ClearScrollRequest clear = new ClearScrollRequest();
                clear.addScrollId(scrollId);
                try {
                    this.client.clearScroll(clear).actionGet(timeout);
                } catch (Exception e) {
                    log.debug("The purge scroll of [{}] could not be cleared: {}", spare, e.getMessage());
                }
            }
        }
        if (removed > 0) {
            this.refresh(spare);
        }
        log.info(
                "Removed from [{}] {} documents deleted from [{}] during the copy.", spare, removed, live);
        return removed;
    }

    /**
     * Stops a step when this node is no longer the elected cluster manager: another node has taken
     * the initialization over and is rebuilding from the records, so nothing here may change the
     * cluster any more. The requests below are forwarded to whichever node is the cluster manager and
     * execute there, so the check is the only thing that keeps a demoted node from deleting or
     * flipping what the new one works on.
     *
     * @param operation what was about to be done, named in the exception.
     * @throws ClusterManagerChangedException if the node is not the elected cluster manager.
     */
    public void ensureClusterManager(String operation) {
        if (!this.clusterService.state().nodes().isLocalNodeElectedClusterManager()) {
            throw new ClusterManagerChangedException(operation);
        }
    }

    /**
     * Deletes a physical index, tolerating one already deleted. The index the alias points at is
     * never deleted, whatever the caller believes: the alias is resolved again right here, so a flip
     * performed meanwhile by another node is honoured.
     *
     * @param physical the concrete index to delete.
     * @throws IllegalStateException if the alias points at the index.
     * @throws ClusterManagerChangedException if the node is not the elected cluster manager.
     */
    public void deleteIndexIfExists(String physical) {
        this.ensureClusterManager("deleting [" + physical + "]");
        IndexMetadata live = this.resolveLiveIndex();
        if (live != null && physical.equals(live.getIndex().getName())) {
            throw new IllegalStateException(
                    "refusing to delete [" + physical + "]: the alias [" + this.index + "] points at it");
        }
        try {
            this.client
                    .admin()
                    .indices()
                    .delete(new DeleteIndexRequest(physical))
                    .actionGet(PluginSettings.getTimeout(this.clusterService.getSettings()));
            log.info("Index [{}] deleted.", physical);
        } catch (IndexNotFoundException e) {
            log.debug("Index [{}] does not exist. Nothing to delete.", physical);
        }
    }
}
