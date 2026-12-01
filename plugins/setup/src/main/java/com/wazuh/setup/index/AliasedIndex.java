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

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.ResourceAlreadyExistsException;
import org.opensearch.action.admin.indices.alias.Alias;
import org.opensearch.action.admin.indices.alias.IndicesAliasesRequest;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.admin.indices.create.CreateIndexResponse;
import org.opensearch.action.admin.indices.delete.DeleteIndexRequest;
import org.opensearch.action.admin.indices.refresh.RefreshRequest;
import org.opensearch.action.admin.indices.settings.put.UpdateSettingsRequest;
import org.opensearch.action.bulk.BulkItemResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.delete.DeleteRequest;
import org.opensearch.action.search.ClearScrollRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.search.SearchScrollRequest;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.VersionType;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.reindex.BulkByScrollResponse;
import org.opensearch.index.reindex.ReindexAction;
import org.opensearch.index.reindex.ReindexRequest;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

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
            log.warn(
                    "Deleting the spare [{}], left at schema version {} by a previous rebuild; this one needs it at {}.",
                    spare,
                    version,
                    shippedVersion);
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
     * Copies every document of one physical index into another with the reindex API, tolerating the
     * documents the destination mappings reject.
     *
     * <p>Each document is copied with its version ({@code external} versioning), so a pass copies
     * only what the destination does not hold yet, or holds older: the first pass over an empty
     * destination copies everything, and a later pass over the same pair is an incremental catch-up
     * that skips the documents unchanged in between. A document the destination rejects (a type
     * conflict on a field the new mappings changed) does not stop the copy: the reindex terminates on
     * a rejection, so it is run again excluding the ids already rejected, until a pass ends clean.
     * The rejected ids are collected and each is logged; only when every document of the source is
     * rejected does the copy fail. A search failure or timeout fails it too.
     *
     * <p>The calls wait with no deadline: copying a large index legitimately outlasts any fixed
     * client timeout, and failing the wait would leave the reindex running against the spare while
     * the caller deletes it. The copy runs on the initialization thread, which has nothing else to
     * do, and the readiness marker stays {@code running} meanwhile.
     *
     * @param source the physical index to copy from.
     * @param destination the physical index to copy into.
     * @param rejected ids of documents already rejected, excluded from the copy; the ids rejected by
     *     this copy are added to it.
     * @throws IllegalStateException if the copy cannot finish.
     */
    public void copyDocuments(String source, String destination, Set<String> rejected) {
        while (true) {
            ReindexRequest request =
                    new ReindexRequest()
                            .setSourceIndices(source)
                            .setDestIndex(destination)
                            .setDestVersionType(VersionType.EXTERNAL)
                            .setAbortOnVersionConflict(false)
                            .setRefresh(true);
            if (!rejected.isEmpty()) {
                request.setSourceQuery(
                        QueryBuilders.boolQuery()
                                .mustNot(QueryBuilders.idsQuery().addIds(rejected.toArray(new String[0]))));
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
                        "Copied [{}] into [{}]: {} documents created, {} updated, {} unchanged, {} rejected so far.",
                        source,
                        destination,
                        response.getCreated(),
                        response.getUpdated(),
                        response.getVersionConflicts(),
                        rejected.size());
                return;
            }
            for (BulkItemResponse.Failure failure : failures) {
                if (!rejected.add(failure.getId())) {
                    // The reindex failed on an id it was told to skip; another pass cannot progress.
                    throw new IllegalStateException(
                            "copying ["
                                    + source
                                    + "] into ["
                                    + destination
                                    + "] failed twice on the document ["
                                    + failure.getId()
                                    + "]: "
                                    + failure.getMessage());
                }
                log.warn(
                        "Document [{}] of [{}] cannot be indexed into [{}] and is left behind: {}",
                        failure.getId(),
                        source,
                        destination,
                        failure.getMessage());
            }
            long total = this.countDocuments(source);
            if (rejected.size() >= total) {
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
     * Blocks or unblocks writes to a physical index ({@code index.blocks.write}). Reads, the alias
     * flip and the deletion of the index are unaffected.
     *
     * @param physical the concrete index.
     * @param blocked true to block writes, false to remove the block.
     */
    public void setWriteBlock(String physical, boolean blocked) {
        this.ensureClusterManager(
                (blocked ? "blocking" : "unblocking") + " writes to [" + physical + "]");
        Settings.Builder settings = Settings.builder();
        if (blocked) {
            settings.put(IndexMetadata.SETTING_BLOCKS_WRITE, true);
        } else {
            settings.putNull(IndexMetadata.SETTING_BLOCKS_WRITE);
        }
        this.client
                .admin()
                .indices()
                .updateSettings(new UpdateSettingsRequest(physical).settings(settings.build()))
                .actionGet(PluginSettings.getTimeout(this.clusterService.getSettings()));
        log.info(
                blocked ? "Writes to [{}] blocked for the final copy." : "Writes to [{}] unblocked.",
                physical);
    }

    /**
     * Puts the visibility of the spare back to what the shipped template declares, before the alias
     * flip makes it the live index. {@link #prepareSpare(String, long)} creates it hidden.
     *
     * @param spare the name of the spare index.
     * @throws IOException if the shipped template cannot be read.
     */
    public void restoreVisibility(String spare) throws IOException {
        Settings stored = Settings.builder().loadFromMap(this.loadTemplate().getSettings()).build();
        String declared = stored.get(IndexMetadata.SETTING_INDEX_HIDDEN);
        Settings.Builder settings = Settings.builder();
        if (declared == null) {
            settings.putNull(IndexMetadata.SETTING_INDEX_HIDDEN);
        } else {
            settings.put(IndexMetadata.SETTING_INDEX_HIDDEN, declared);
        }
        this.client
                .admin()
                .indices()
                .updateSettings(new UpdateSettingsRequest(spare).settings(settings.build()))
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
     * Removes from the spare the documents that no longer exist in the live index: those deleted from
     * it while the first, unblocked copy ran, which a copy by version cannot notice. Meant to run
     * under the write block, after the catch-up copy, so the live index is stable and the spare ends
     * as an exact copy of it.
     *
     * <p>The ids of the spare are read page by page with a scroll, each page is looked up in the live
     * index in one query, and the ids absent from it are deleted from the spare in one bulk.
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
                List<String> ids = new ArrayList<>();
                for (SearchHit hit : page.getHits().getHits()) {
                    ids.add(hit.getId());
                }
                Set<String> present = new HashSet<>();
                SearchResponse found =
                        this.client
                                .search(
                                        new SearchRequest(live)
                                                .source(
                                                        new SearchSourceBuilder()
                                                                .size(ids.size())
                                                                .fetchSource(false)
                                                                .query(
                                                                        QueryBuilders.idsQuery().addIds(ids.toArray(new String[0])))))
                                .actionGet(timeout);
                for (SearchHit hit : found.getHits().getHits()) {
                    present.add(hit.getId());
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
