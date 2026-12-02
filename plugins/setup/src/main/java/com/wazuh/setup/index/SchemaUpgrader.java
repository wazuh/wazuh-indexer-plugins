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
import org.opensearch.index.mapper.MapperException;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;

import com.wazuh.setup.model.IndexRecord;
import com.wazuh.setup.model.SchemaStatus;

/**
 * Brings the indices that {@link SchemaDriftDetector} reported as pending to the shipped schema
 * version, as far as it can be done without copying data.
 *
 * <p>An index that can be upgraded in place receives, in this order, the shipped dynamic settings,
 * the shipped mappings (without their {@code _meta}), and finally the shipped schema versions in
 * its {@code _meta}. The settings go first because a mapping update can depend on them, a raised
 * field limit for instance, and they are compatible by definition, so nothing harmful is left
 * behind when the mappings are then rejected. The mappings are the only step OpenSearch can reject:
 * a field whose type changed is a conflict the versioning missed, and the index is then recorded as
 * {@link SchemaStatus#REBUILD_REQUIRED} and rebuilt in the same boot, as below. The versions go
 * last because they are what the detection reads, so an upgrade interrupted before them is still
 * pending on the next boot and resumes after the step it recorded.
 *
 * <p>A data stream that must be rebuilt is rolled over instead: its new write index is created from
 * the stored template, and the previous backing indices keep their definition until retention
 * removes them.
 *
 * <p>An alias-backed index that must be rebuilt, and whose documents belong to this plugin ({@link
 * AliasedIndex#isRebuiltBySetup()}), is rebuilt blue/green behind its alias: the spare slot is
 * created from the stored template, the documents are copied into it with writes still flowing,
 * writes are blocked only for a final incremental catch-up and the atomic alias flip, and the
 * previous index is deleted once the copy is verified, or kept hidden when the copy excluded
 * documents. Each step is recorded ({@code spare_created}, {@code spare_copied}, {@code
 * alias_flipped} or {@code previous_kept}), so an interrupted rebuild resumes on the next boot:
 * before the flip by copying again into the kept spare, after it by deleting or hiding the previous
 * index, which is all that is left. A rebuild that fails before the flip deletes the spare and
 * leaves the live index as it was, with writes unblocked; the status stays pending and the next
 * boot retries. The rebuilds run one at a time, in registration order, so a cluster never pays the
 * disk and shards of more than one extra copy. The content indices are not rebuilt here: their data
 * belongs to the Content Manager, which rebuilds them from CTI itself. Any other index that must be
 * rebuilt stays pending.
 *
 * <p>A step that fails for another reason is logged and left pending, so the upgrade of the other
 * indices goes on. The detection on the next boot classifies the index again from its live version
 * and what is left of the upgrade resumes from there: a rollover already performed is not repeated,
 * since the new write index is then at the shipped version. A record that cannot be written stops
 * the upgrade: the records drive the upgrades, so an initialization that cannot store them has
 * failed, as in {@link SchemaDriftDetector}.
 */
public class SchemaUpgrader {
    private static final Logger log = LogManager.getLogger(SchemaUpgrader.class);

    private final Map<String, Index> indices;
    private final SetupStatusIndex statusIndex;
    private final BooleanSupplier clusterManager;

    /** A record that could not be written, which fails the initialization instead of the index. */
    private static class RecordWriteException extends RuntimeException {
        RecordWriteException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Constructor.
     *
     * @param indices every index the plugin manages.
     * @param statusIndex the index holding the records.
     */
    public SchemaUpgrader(List<Index> indices, SetupStatusIndex statusIndex) {
        this(indices, statusIndex, () -> true);
    }

    /**
     * Constructor.
     *
     * @param indices every index the plugin manages.
     * @param statusIndex the index holding the records.
     * @param clusterManager answers whether this node is still the elected cluster manager. The
     *     upgrade stops as soon as it is not: another node then runs it from the records, and a
     *     demoted node that went on could delete or flip what the new one works on.
     */
    public SchemaUpgrader(
            List<Index> indices, SetupStatusIndex statusIndex, BooleanSupplier clusterManager) {
        this.indices = new HashMap<>();
        indices.forEach(index -> this.indices.put(index.getIndexName(), index));
        this.statusIndex = statusIndex;
        this.clusterManager = clusterManager;
    }

    /**
     * Upgrades every pending index and writes the resulting records.
     *
     * @param records the records the detection wrote, one per versioned index.
     * @return the records after the upgrade, in the same order. A record stays pending when its index
     *     could not be upgraded.
     * @throws IllegalStateException if a record cannot be written. The message names the index.
     * @throws ClusterManagerChangedException if this node stopped being the elected cluster manager.
     */
    public List<IndexRecord> upgrade(List<IndexRecord> records) {
        List<IndexRecord> result = new ArrayList<>();
        for (IndexRecord record : records) {
            this.ensureClusterManager("the upgrade of [" + record.index() + "]");
            if (!record.isPending()) {
                result.add(this.completeRebuild(record));
                continue;
            }
            Index index = this.indices.get(record.index());
            if (index == null) {
                log.error("No managed index named [{}]; its record is left as it is.", record.index());
                result.add(record);
                continue;
            }
            result.add(this.upgrade(index, record));
        }
        long pending = result.stream().filter(IndexRecord::isPending).count();
        if (pending == 0) {
            log.info(
                    "All {} managed indices were already at the shipped schema version, or were upgraded to it.",
                    result.size());
        } else {
            log.warn("{} of {} managed indices still need a schema upgrade.", pending, result.size());
        }
        return result;
    }

    /**
     * Upgrades one index according to its status.
     *
     * @param index the index.
     * @param record its pending record.
     * @return the record after the upgrade.
     */
    private IndexRecord upgrade(Index index, IndexRecord record) {
        String name = record.index();
        try {
            return switch (record.status()) {
                case UPGRADE_IN_PLACE -> {
                    IndexRecord result = this.upgradeInPlace(index, record);
                    // A conflict the versioning missed: what a rebuild is for, without waiting for
                    // another boot.
                    yield result.status() == SchemaStatus.REBUILD_REQUIRED
                            ? this.rebuildRequired(index, result)
                            : result;
                }
                case REBUILD_REQUIRED -> this.rebuildRequired(index, record);
                default -> record;
            };
        } catch (RecordWriteException e) {
            throw new IllegalStateException(e.getMessage(), e.getCause());
        } catch (ClusterManagerChangedException e) {
            throw e;
        } catch (Exception e) {
            log.error(
                    "Upgrade of [{}] stopped: {}. The next boot classifies the index again from its live version and resumes from there.",
                    name,
                    e.getMessage(),
                    e);
            return this.statusIndex.getIndexRecord(name).orElse(record);
        }
    }

    /**
     * Rebuilds an index that must be rebuilt, the way its family allows: a data stream is rolled
     * over, a state index is rebuilt behind its alias, anything else stays pending.
     *
     * @param index the index.
     * @param record its record, with status {@link SchemaStatus#REBUILD_REQUIRED}.
     * @return the record after the rebuild, or the record as it was when the rebuild is not automated
     *     for the index.
     * @throws IOException if the shipped template cannot be read.
     */
    private IndexRecord rebuildRequired(Index index, IndexRecord record) throws IOException {
        if (index instanceof StreamIndex stream) {
            return this.rollover(stream, record);
        }
        if (index instanceof AliasedIndex aliased && aliased.isRebuiltBySetup()) {
            return this.rebuild(aliased, record);
        }
        log.warn(
                "Index [{}] must be rebuilt from the shipped template, which is not automated for it. It stays pending.",
                record.index());
        return record;
    }

    /**
     * Applies the shipped settings, mappings and versions to the live index, resuming after the step
     * the record carries.
     *
     * @param index the index.
     * @param record its pending record.
     * @return the record after the upgrade: up to date, or rebuild required on a mapping conflict.
     * @throws IOException if the shipped template cannot be read.
     */
    private IndexRecord upgradeInPlace(Index index, IndexRecord record) throws IOException {
        String name = record.index();
        String step = record.step();
        log.info(
                "Upgrading [{}] in place from schema version {} to {}{}.",
                name,
                record.installed(),
                record.shipped(),
                step == null ? "" : ", resuming after step [" + step + "]");

        if (!Index.STEP_SETTINGS_UPDATED.equals(step) && !Index.STEP_MAPPINGS_UPDATED.equals(step)) {
            index.applyShippedSettings();
            step = Index.STEP_SETTINGS_UPDATED;
            this.write(this.pending(record, step));
        }

        if (!Index.STEP_MAPPINGS_UPDATED.equals(step)) {
            try {
                index.applyShippedMappings();
            } catch (IllegalArgumentException | MapperException e) {
                log.error(
                        "The shipped mappings of [{}] cannot be merged into the live index: {}. The index must be rebuilt.",
                        name,
                        e.getMessage());
                return this.write(
                        new IndexRecord(
                                name,
                                record.installed(),
                                record.shipped(),
                                record.compat(),
                                SchemaStatus.REBUILD_REQUIRED,
                                null,
                                Instant.now()));
            }
            step = Index.STEP_MAPPINGS_UPDATED;
            this.write(this.pending(record, step));
        }

        index.stampShippedVersion();
        return this.write(
                IndexRecord.of(name, record.shipped(), record.shipped(), record.compat(), null));
    }

    /**
     * Rolls a data stream over and reads the version its new write index carries.
     *
     * @param stream the data stream.
     * @param record its pending record.
     * @return the record after the rollover.
     */
    private IndexRecord rollover(StreamIndex stream, IndexRecord record) {
        log.info(
                "Rolling over [{}]: its write index is at schema version {}, shipped {} (compatible from {}).",
                record.index(),
                record.installed(),
                record.shipped(),
                record.compat());
        stream.rollover();
        return this.write(
                IndexRecord.of(
                        record.index(),
                        stream.getInstalledSchemaVersion(),
                        record.shipped(),
                        record.compat(),
                        null));
    }

    /**
     * Rebuilds an alias-backed index into its spare slot and flips the alias, resuming after the step
     * the record carries.
     *
     * <p>The write block on the live index covers only the final catch-up copy, the count
     * verification and the flip; any failure under it unblocks the writes, deletes the spare and
     * leaves the index exactly as it was, still pending. Once the alias is flipped the rebuild only
     * completes: the previous index — holding its block, which dies with it — is deleted after the
     * {@code alias_flipped} step is recorded, so a failure from then on is finished by the next boot
     * instead of retried.
     *
     * @param index the aliased index.
     * @param record its pending record.
     * @return the record after the rebuild: up to date, with the previous index deleted.
     * @throws IOException if the shipped template cannot be read.
     */
    private IndexRecord rebuild(AliasedIndex index, IndexRecord record) throws IOException {
        String name = record.index();
        String step = record.step();
        log.info(
                "Rebuilding [{}] from schema version {} to {}{}.",
                name,
                record.installed(),
                record.shipped(),
                step == null ? "" : ", resuming after step [" + step + "]");

        // A flip a previous boot recorded: the data is already behind the alias and only the
        // previous index is left to delete. If the record is still pending afterwards, an even
        // newer template shipped in between, and a fresh rebuild follows.
        if (AliasedIndex.STEP_ALIAS_FLIPPED.equals(step)) {
            record = this.write(this.finishRebuild(index, record));
            if (!record.isPending()) {
                return record;
            }
            step = null;
        }

        String live = index.getLivePhysicalName();
        String spare = index.spareName(live);

        // The spare of an interrupted rebuild is reused along with everything already copied into
        // it; one at another version is replaced, and the copy reruns. A pending record that kept
        // the previous index stopped before the flip, after the copy.
        boolean copied =
                AliasedIndex.STEP_SPARE_COPIED.equals(step) || AliasedIndex.STEP_PREVIOUS_KEPT.equals(step);
        if (!index.prepareSpare(spare, record.shipped())) {
            copied = false;
            this.write(this.pending(record, AliasedIndex.STEP_SPARE_CREATED));
        }

        // What the copies learn about the documents the shipped mappings reject.
        AliasedIndex.CopyPlan plan = new AliasedIndex.CopyPlan();
        // Where the writes that reach the live index during the first copy start, so the catch-up
        // reads only them. Unknown on a resume: the catch-up then reads everything again.
        Long sinceSeqNo = null;
        if (!copied) {
            // The first copy, with writes still flowing to the live index.
            try {
                sinceSeqNo = index.refreshForFirstCopy(live);
                index.copyDocuments(live, spare, plan, null);
            } catch (Exception e) {
                this.discardSpare(index, spare, e);
                throw e;
            }
            this.write(this.pending(record, AliasedIndex.STEP_SPARE_COPIED));
        }

        try {
            index.setWriteBlock(live, true);
            // The block stops new writes; the ones acknowledged in the last refresh interval are
            // still invisible to a search, and to the reindex, until the index is refreshed.
            index.refresh(live);
            index.copyDocuments(live, spare, plan, sinceSeqNo);
            // A copy by version cannot notice a document deleted from the live index while the
            // first, unblocked copy ran; it would come back after the flip.
            index.purgeDeletedDocuments(live, spare);
            long liveCount = index.countDocuments(live);
            long spareCount = index.countDocuments(spare);
            Set<String> rejected = plan.rejected();
            if (spareCount < liveCount - rejected.size()) {
                throw new IllegalStateException(
                        "["
                                + spare
                                + "] holds "
                                + spareCount
                                + " documents after the copy; at least "
                                + (liveCount - rejected.size())
                                + " were expected from the "
                                + liveCount
                                + " of ["
                                + live
                                + "] minus the "
                                + rejected.size()
                                + " rejected");
            }
            if (!rejected.isEmpty()) {
                // From the flip on, the previous index holds the only copy of the excluded documents.
                // Recorded before it, so whichever node completes the rebuild keeps that index.
                this.write(this.pending(record, AliasedIndex.STEP_PREVIOUS_KEPT));
            }
            index.restoreStrictness(spare, plan);
            index.restoreVisibility(spare);
            index.flipAlias(live, spare);
        } catch (ClusterManagerChangedException e) {
            // Nothing here may be undone from a node that is no longer the cluster manager: the
            // block, if it was set, is removed by the node that finishes the rebuild.
            throw e;
        } catch (Exception e) {
            try {
                index.setWriteBlock(live, false);
            } catch (Exception unblock) {
                log.error(
                        "Writes to [{}] could not be unblocked after the failed rebuild of [{}]: {}. Unblock them by hand (PUT <index>/_block/write, then set index.blocks.write to null), or let the next boot retry the rebuild, whose block replaces it.",
                        live,
                        name,
                        unblock.getMessage());
                e.addSuppressed(unblock);
            }
            this.discardSpare(index, spare, e);
            throw e;
        }

        String completion = AliasedIndex.STEP_PREVIOUS_KEPT;
        if (plan.rejected().isEmpty()) {
            completion = AliasedIndex.STEP_ALIAS_FLIPPED;
            this.write(this.pending(record, completion));
        } else {
            log.warn(
                    "{} documents of [{}] could not be copied into [{}] and are kept in [{}], read-only and hidden until the next rebuild of the index: {}",
                    plan.rejected().size(),
                    name,
                    spare,
                    live,
                    plan.rejected());
        }
        this.retirePrevious(index, live, completion);
        return this.write(
                IndexRecord.of(name, record.shipped(), record.shipped(), record.compat(), null));
    }

    /**
     * Completes the rebuild of an index that is already at the shipped version but whose record still
     * carries a rebuild step: the alias flip happened — on a boot that then went down, or right
     * before a record write that failed — and only the cleanup is left.
     *
     * @param record a record that is not pending.
     * @return the record after the cleanup, or the record as it was when there is nothing to do or
     *     the cleanup failed, which the next boot retries.
     */
    private IndexRecord completeRebuild(IndexRecord record) {
        if (!AliasedIndex.isRebuildStep(record.step())) {
            return record;
        }
        if (!(this.indices.get(record.index()) instanceof AliasedIndex aliased)) {
            log.error(
                    "No managed aliased index named [{}]; its record is left as it is.", record.index());
            return record;
        }
        try {
            return this.write(this.finishRebuild(aliased, record));
        } catch (RecordWriteException e) {
            throw new IllegalStateException(e.getMessage(), e.getCause());
        } catch (ClusterManagerChangedException e) {
            // As in upgrade(Index, IndexRecord): a demoted node stops here, it does not go on to
            // the next index nor to the readiness marker.
            throw e;
        } catch (Exception e) {
            log.error(
                    "The rebuild of [{}] could not be completed: {}. The next boot retries the cleanup of the retired index.",
                    record.index(),
                    e.getMessage(),
                    e);
            return record;
        }
    }

    /**
     * Completes a rebuild interrupted after the flip: retires whatever occupies the slot the alias
     * does not point at ({@link #retirePrevious}), and removes the write block an interrupted rebuild
     * may have left behind.
     *
     * @param index the aliased index.
     * @param record its record.
     * @return the record after the cleanup, classified from the live index, not yet written.
     */
    private IndexRecord finishRebuild(AliasedIndex index, IndexRecord record) {
        String live = index.getLivePhysicalName();
        this.retirePrevious(index, index.spareName(live), record.step());
        index.setWriteBlock(live, false);
        log.info("Rebuild of [{}] completed: it lives in [{}].", record.index(), live);
        return IndexRecord.of(
                record.index(), index.getInstalledSchemaVersion(), record.shipped(), record.compat(), null);
    }

    /**
     * Deletes the index the alias left, or keeps it hidden when the step says it holds the only copy
     * of documents the copy excluded. The one place that decides, for a rebuild that just flipped and
     * for one a later boot completes. No later boot deletes a kept index; the next rebuild of the
     * index replaces it.
     *
     * @param index the aliased index.
     * @param previous the concrete index the alias left.
     * @param step the rebuild step on record.
     */
    private void retirePrevious(AliasedIndex index, String previous, String step) {
        if (AliasedIndex.STEP_PREVIOUS_KEPT.equals(step)) {
            index.hidePrevious(previous);
        } else {
            index.deleteIndexIfExists(previous);
        }
    }

    /**
     * Deletes the spare of a failed rebuild, so the next attempt starts from a clean slot. Its own
     * failure does not mask the rebuild's: the next rebuild deletes a stale spare anyway. The spare
     * is kept when deleting it is not safe: the alias points at it, which means another cluster
     * manager flipped it meanwhile, or this node is no longer the cluster manager.
     *
     * @param index the aliased index.
     * @param spare the name of the spare index.
     * @param cause the failure that ended the rebuild.
     */
    private void discardSpare(AliasedIndex index, String spare, Exception cause) {
        try {
            index.deleteIndexIfExists(spare);
        } catch (Exception e) {
            log.warn(
                    "The spare [{}] of the failed rebuild is kept: {}. The next rebuild reuses or replaces it.",
                    spare,
                    e.getMessage());
            cause.addSuppressed(e);
        }
    }

    private void ensureClusterManager(String operation) {
        if (!this.clusterManager.getAsBoolean()) {
            throw new ClusterManagerChangedException(operation);
        }
    }

    private IndexRecord pending(IndexRecord record, String step) {
        return IndexRecord.of(
                record.index(), record.installed(), record.shipped(), record.compat(), step);
    }

    private IndexRecord write(IndexRecord record) {
        this.ensureClusterManager("writing the record of [" + record.index() + "]");
        try {
            this.statusIndex.putIndexRecord(record);
        } catch (Exception e) {
            throw new RecordWriteException(
                    "The record of ["
                            + record.index()
                            + "] could not be written after its upgrade reached ["
                            + record.status().getValue()
                            + (record.step() == null ? "" : ", step " + record.step())
                            + "]: "
                            + e.getMessage(),
                    e);
        }
        return record;
    }
}
