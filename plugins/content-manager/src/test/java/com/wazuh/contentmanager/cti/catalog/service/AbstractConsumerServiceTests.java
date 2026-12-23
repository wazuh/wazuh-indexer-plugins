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

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.apache.logging.log4j.Level;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.common.settings.Settings;
import org.opensearch.node.NodeClosedException;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.NodeNotConnectedException;
import org.opensearch.transport.client.Client;
import org.junit.After;
import org.junit.Before;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

import com.wazuh.contentmanager.cti.catalog.index.ContentIndex;
import com.wazuh.contentmanager.cti.catalog.model.LocalConsumer;
import com.wazuh.contentmanager.cti.catalog.model.RemoteConsumer;
import com.wazuh.contentmanager.cti.console.model.Plan;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.CapturingAppender;
import com.wazuh.contentmanager.utils.NodeShutdown;
import com.wazuh.contentmanager.utils.NodeShutdownTests;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for the per-consumer part of a pass in {@link AbstractConsumerService}: the offsets
 * its document shows while it synchronizes, and what it does with the outcome of the pass's swap.
 */
public class AbstractConsumerServiceTests extends OpenSearchTestCase {

    private static final String IOCS = "iocs";
    private static final String OPEN_IOCS = resource("open-iocs");
    private static final String PRO_IOCS = resource("pro-iocs");
    private static final String EARLIER = "2026-01-02T03:04:05.678Z";

    private List<String> events;
    private InMemoryConsumersIndex consumersIndex;
    private TestConsumer consumer;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        PluginSettings.resetForTesting();
        PluginSettings.getInstance(Settings.EMPTY);
        this.events = new ArrayList<>();
        this.consumersIndex = new InMemoryConsumersIndex();
        this.consumer =
                new TestConsumer(this.consumersIndex, IOCS, List.of("iocs"), false, this.events);
    }

    @After
    @Override
    public void tearDown() throws Exception {
        PluginSettings.resetForTesting();
        super.tearDown();
    }

    /**
     * While an update runs, the document shows the remote offset it updates to next to the local
     * offset of the content already live. The remote offset is written by the same write that marks
     * the consumer running, before any change is applied, so no reader sees the running document with
     * the offsets of the previous pass. It completes with both equal.
     */
    public void testUpdateShowsTheGapUntilItCompletes() {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumersIndex.events = this.events;
        this.consumer.setRemote(remote("open-iocs", 1150, 900));

        boolean needsRetry = this.consumer.synchronize(SyncPass.withPlan(null));

        assertFalse(needsRetry);
        assertEquals(
                List.of(
                        "write iocs open-iocs running 1000/1150",
                        "update iocs 1000->1150",
                        "write iocs open-iocs running 1150/1150",
                        "post-sync iocs updated=true",
                        "write iocs open-iocs ready 1150/1150"),
                this.events);
    }

    /** A consumer already at the remote head writes no remote offset: there is no gap to show. */
    public void testUpToDateConsumerWritesNoRemoteOffset() {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1150, 1150));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));

        this.consumer.synchronize(SyncPass.withPlan(null));

        assertEquals(List.of("running 1150/1150", "ready 1150/1150"), this.writtenStates());
        assertEquals(List.of("post-sync iocs updated=false"), this.events);
    }

    /**
     * A configured catalog URL other than the document's data source does not set the remote offset:
     * the offsets of another data source cannot be compared with the document's local offset.
     */
    public void testRemoteOffsetOfAnotherDataSourceIsNotRecorded() {
        this.consumer.customCatalogUri = resource("custom-iocs");
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumer.setRemote(remote("custom-iocs", 5000, 4000));

        this.consumer.synchronize(SyncPass.withPlan(null));

        assertFalse(this.writtenStates().contains("running 1000/5000"));
    }

    /**
     * A consumer the pass's swap moved catches up from the loaded snapshot to the remote head and
     * completes on the new data source, with its post-synchronization work run as an update.
     */
    public void testSwappedConsumerCatchesUpAndCompletesOnTheNewSource() {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 900120, 900120));
        this.consumer.setRemote(remote("pro-iocs", 803322, 777591));
        SyncPass pass = SyncPass.withPlan(plan());
        this.swap(pass);

        boolean needsRetry = this.consumer.synchronize(pass);

        assertFalse(needsRetry);
        assertEquals(SyncPass.SwapOutcome.SWAPPED, pass.swapOutcome(IOCS));
        assertEquals(
                List.of("load iocs", "update iocs 777591->803322", "post-sync iocs updated=true"),
                this.events);
        LocalConsumer document = this.consumersIndex.documents.get(IOCS);
        assertEquals(PRO_IOCS, document.getResource());
        assertEquals("ready 803322/803322", state(document));
    }

    /**
     * A swapped consumer whose snapshot is already at the remote head has nothing to catch up, and
     * still runs its post-synchronization work as an update: its content was replaced.
     */
    public void testSwappedConsumerAtTheHeadStillCompletesAsAnUpdate() {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 900120, 900120));
        this.consumer.setRemote(remote("pro-iocs", 803322, 803322));
        SyncPass pass = SyncPass.withPlan(plan());
        this.swap(pass);

        this.consumer.synchronize(pass);

        assertFalse(this.events.stream().anyMatch(e -> e.startsWith("update")));
        assertTrue(this.events.contains("post-sync iocs updated=true"));
        assertEquals("ready 803322/803322", state(this.consumersIndex.documents.get(IOCS)));
    }

    /**
     * A consumer whose data source changes but could not be swapped keeps its content as it is and
     * asks for a retry.
     */
    public void testPendingSourceChangeKeepsTheContent() {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 900120, 900120));
        this.consumer.loadSucceeds = false;
        this.consumer.setRemote(remote("pro-iocs", 803322, 777591));
        SyncPass pass = SyncPass.withPlan(plan());
        this.swap(pass);

        boolean needsRetry = this.consumer.synchronize(pass);

        assertTrue(needsRetry);
        assertEquals(SyncPass.SwapOutcome.PENDING, pass.swapOutcome(IOCS));
        assertFalse(this.events.stream().anyMatch(e -> e.startsWith("update")));
        assertTrue(this.events.contains("post-sync iocs updated=false"));
        LocalConsumer document = this.consumersIndex.documents.get(IOCS);
        assertEquals(OPEN_IOCS, document.getResource());
        assertEquals("ready 900120/900120", state(document));
    }

    /** A consumer the swap holds is not touched at all, and asks for a retry. */
    public void testHeldConsumerIsLeftUntouched() {
        this.consumersIndex.put(document(PRO_IOCS, LocalConsumer.Status.RUNNING, 0, 803322));
        this.consumer.setRemote(remote("pro-iocs", 803322, 777591));
        SyncPass pass = SyncPass.withPlan(plan());
        pass.recordSwapOutcome(IOCS, SyncPass.SwapOutcome.HELD);

        boolean needsRetry = this.consumer.synchronize(pass);

        assertTrue(needsRetry);
        assertTrue(this.consumersIndex.writes.isEmpty());
        assertTrue(this.events.isEmpty());
    }

    /**
     * An offline pass rebuilds a consumer with content from the snapshot file placed in its snapshots
     * directory, whatever its offset, through a swap, and does not ask CTI for the remote consumer.
     * The document then records the highest offset of the file.
     */
    public void testOfflinePassRebuildsConsumerFromItsSnapshotFile() throws Exception {
        this.placeSnapshotFile();
        this.consumer.swapService = this.stubSwapService();
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumer.setRemote(remote("open-iocs", 1500, 1400));

        boolean needsRetry = this.consumer.synchronize(SyncPass.offline());

        assertFalse(needsRetry);
        verify(this.consumer.consumerService, never()).getRemoteConsumer();
        assertEquals(List.of("load file iocs test.zip", "post-sync iocs updated=true"), this.events);
        assertEquals(
                List.of("running 1000/1000", "running 2000/2000", "ready 2000/2000"), this.writtenStates());
    }

    /**
     * A snapshot file that cannot be loaded leaves the current content and its offsets as they are.
     */
    public void testOfflinePassKeepsContentWhenTheFileCannotBeLoaded() throws Exception {
        this.placeSnapshotFile();
        this.consumer.swapService = this.stubSwapService();
        this.consumer.fileOffset = -1;
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumer.setRemote(remote("open-iocs", 1500, 1400));

        boolean needsRetry = this.consumer.synchronize(SyncPass.offline());

        assertFalse(needsRetry);
        assertEquals(List.of("load file iocs test.zip", "post-sync iocs updated=false"), this.events);
        assertEquals(List.of("running 1000/1000", "ready 1000/1000"), this.writtenStates());
    }

    /**
     * An offline pass whose file loads nothing, such as an empty file or the snapshot of another
     * consumer, keeps the current content and offset: the consumer is not reloaded from that file as
     * if it had no content.
     */
    public void testOfflinePassKeepsContentWhenTheFileHoldsNothing() throws Exception {
        this.placeSnapshotFile();
        this.consumer.swapService = this.stubSwapService();
        this.consumer.fileOffset = 0;
        SnapshotServiceImpl snapshotService = this.mockSnapshotService(0);
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumer.setRemote(remote("open-iocs", 1500, 1400));

        this.consumer.synchronize(SyncPass.offline());

        verify(snapshotService, never()).initialize(any(Path.class), any());
        assertEquals(List.of("load file iocs test.zip", "post-sync iocs updated=false"), this.events);
        assertEquals(List.of("running 1000/1000", "ready 1000/1000"), this.writtenStates());
    }

    /**
     * An offline pass leaves a consumer without a snapshot file as it is, instead of reloading it
     * from the stable snapshot of an earlier load.
     */
    public void testOfflinePassLeavesConsumerWithoutSnapshotFile() throws Exception {
        this.consumer.snapshotsDir = createTempDir();
        Files.createFile(this.consumer.snapshotsDir.resolve("test.stable.zip"));
        SnapshotServiceImpl snapshotService = this.mockSnapshotService(1200);
        this.consumer.swapService = this.stubSwapService();
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumer.setRemote(remote("open-iocs", 1500, 1400));

        boolean needsRetry = this.consumer.synchronize(SyncPass.offline());

        assertFalse(needsRetry);
        verify(snapshotService, never()).initialize(any(Path.class), any());
        assertEquals(List.of("post-sync iocs updated=false"), this.events);
    }

    /**
     * Without an offline pass, a snapshot file placed for a consumer that already has content is not
     * loaded while CTI cannot be reached: the offset says the content is there. This is why an
     * air-gapped deployment needs the offline update.
     */
    public void testRegularPassDoesNotLoadPlacedSnapshotFile() throws Exception {
        this.placeSnapshotFile();
        SnapshotServiceImpl snapshotService = this.mockSnapshotService(1200);
        this.consumer.swapService = this.stubSwapService();
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumer.setRemote(null);

        boolean needsRetry = this.consumer.synchronize(SyncPass.withPlan(null));

        assertTrue(needsRetry);
        verify(snapshotService, never()).initialize(any(Path.class), any());
        assertEquals(List.of("post-sync iocs updated=false"), this.events);
    }

    /** Only a snapshot file waiting to be loaded counts, not the stable one of an earlier load. */
    public void testHasLocalSnapshot() throws Exception {
        assertFalse(this.consumer.hasLocalSnapshot());
        this.consumer.snapshotsDir = createTempDir();
        Files.createFile(this.consumer.snapshotsDir.resolve("test.stable.zip"));
        assertFalse(this.consumer.hasLocalSnapshot());
        Files.createFile(this.consumer.snapshotsDir.resolve("test.zip"));
        assertTrue(this.consumer.hasLocalSnapshot());
    }

    /** Creates the consumer's snapshots directory with a snapshot file in it. */
    private Path placeSnapshotFile() throws Exception {
        this.consumer.snapshotsDir = createTempDir();
        return Files.createFile(this.consumer.snapshotsDir.resolve("test.zip"));
    }

    /** Gives the consumer a snapshot service whose local loads succeed up to {@code maxOffset}. */
    private SnapshotServiceImpl mockSnapshotService(long maxOffset) {
        SnapshotServiceImpl snapshotService = mock(SnapshotServiceImpl.class);
        when(snapshotService.initialize(any(Path.class), any())).thenReturn(true);
        when(snapshotService.getMaxOffsetSeen()).thenReturn(maxOffset);
        this.consumer.setSnapshotService(snapshotService);
        return snapshotService;
    }

    /**
     * The phases a content change leaves owed are recorded as pending after the consumer is marked
     * running and before the update moves its local offset.
     */
    public void testUpdateRecordsTheOwedPhasesBeforeTheContentChanges() {
        this.consumer.owedPhases = List.of("first", "second");
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumersIndex.events = this.events;
        this.consumer.setRemote(remote("open-iocs", 1150, 900));

        this.consumer.synchronize(SyncPass.withPlan(null));

        assertEquals(
                List.of(
                        "write iocs open-iocs running 1000/1150",
                        "write iocs open-iocs running 1000/1150",
                        "update iocs 1000->1150"),
                this.events.subList(0, 3));
        assertEquals(
                List.of(), this.consumersIndex.writes.get(0).documents().get(0).getPendingSyncPhases());
        assertEquals(
                List.of("first", "second"),
                this.consumersIndex.writes.get(1).documents().get(0).getPendingSyncPhases());
    }

    /**
     * A pass cut after its update and before its post-synchronization work leaves the owed phases
     * pending next to the new local offset, so the next pass, which has nothing new to apply, still
     * finds them.
     */
    public void testPassCutAfterTheUpdateLeavesTheOwedPhasesPending() {
        this.consumer.owedPhases = List.of("first", "second");
        this.consumer.postSyncFailure = new IllegalStateException("node closed");
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));

        expectThrows(RuntimeException.class, () -> this.consumer.synchronize(SyncPass.withPlan(null)));

        LocalConsumer document = this.consumersIndex.documents.get(IOCS);
        assertEquals("failed 1150/1150", state(document));
        assertEquals(List.of("first", "second"), document.getPendingSyncPhases());
    }

    /** The owed phases are added to the ones already pending, which are kept. */
    public void testOwedPhasesKeepThePendingOnes() {
        this.consumer.owedPhases = List.of("first", "second");
        this.consumersIndex.put(
                new LocalConsumer(
                        "open-iocs",
                        "open-iocs",
                        IOCS,
                        OPEN_IOCS,
                        true,
                        LocalConsumer.Status.READY,
                        1000,
                        1000,
                        List.of("second", "third")));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));

        this.consumer.synchronize(SyncPass.withPlan(null));

        assertEquals(
                List.of("second", "third", "first"),
                this.consumersIndex.documents.get(IOCS).getPendingSyncPhases());
    }

    /**
     * When the owed phases cannot be recorded, the pass stops before the content changes: updating it
     * without the record is what lets a cut pass lose them.
     */
    public void testUnrecordedPhasesStopThePassBeforeTheContentChanges() {
        this.consumer.owedPhases = List.of("first");
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumersIndex.writesFail = true;
        this.consumer.setRemote(remote("open-iocs", 1150, 900));

        expectThrows(RuntimeException.class, () -> this.consumer.synchronize(SyncPass.withPlan(null)));

        assertTrue(this.events.isEmpty());
        assertEquals(1000, this.consumersIndex.documents.get(IOCS).getLocalOffset());
    }

    /** A pass that changes no content owes nothing and records nothing. */
    public void testUpToDateConsumerRecordsNoPhases() {
        this.consumer.owedPhases = List.of("first");
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1150, 1150));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));

        this.consumer.synchronize(SyncPass.withPlan(null));

        assertEquals(List.of(), this.consumersIndex.documents.get(IOCS).getPendingSyncPhases());
    }

    /**
     * A consumer the swap moved has its owed phases pending from the swap's first document write, so
     * a pass cut before its post-synchronization work leaves them pending on the new data source.
     */
    public void testSwappedConsumerCutBeforePostSyncKeepsTheOwedPhasesPending() {
        this.consumer.owedPhases = List.of("first", "second");
        this.consumer.postSyncFailure = new IllegalStateException("node closed");
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 900120, 900120));
        this.consumer.setRemote(remote("pro-iocs", 803322, 777591));
        SyncPass pass = SyncPass.withPlan(plan());
        this.swap(pass);

        expectThrows(RuntimeException.class, () -> this.consumer.synchronize(pass));

        LocalConsumer document = this.consumersIndex.documents.get(IOCS);
        assertEquals(PRO_IOCS, document.getResource());
        assertEquals("failed 803322/803322", state(document));
        assertEquals(List.of("first", "second"), document.getPendingSyncPhases());
    }

    /**
     * A pass that updates the content records the time in the write that completes it. Every write
     * before that one, while the content is still changing, keeps the time of the previous change.
     */
    public void testUpdateRecordsTheTimeOfTheChange() {
        this.consumersIndex.put(
                document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000).withUpdatedAt(EARLIER));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));
        Instant start = Instant.now().truncatedTo(ChronoUnit.MILLIS);

        this.consumer.synchronize(SyncPass.withPlan(null));

        List<String> times = this.writtenUpdateTimes();
        assertEquals(
                List.of("running 1000/1150", "running 1150/1150", "ready 1150/1150"), this.writtenStates());
        assertEquals(List.of(EARLIER, EARLIER), times.subList(0, 2));
        assertRecordedSince(start, times.get(2));
    }

    /** A pass that finds nothing new keeps the time of the previous change in every write. */
    public void testPassWithNothingNewKeepsTheTimeOfTheLastChange() {
        this.consumersIndex.put(
                document(OPEN_IOCS, LocalConsumer.Status.READY, 1150, 1150).withUpdatedAt(EARLIER));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));

        this.consumer.synchronize(SyncPass.withPlan(null));

        assertEquals(List.of(EARLIER, EARLIER), this.writtenUpdateTimes());
    }

    /**
     * A consumer the swap moves to a new data source keeps the time of the previous change until the
     * pass completes, and then records the time of the new content.
     */
    public void testSwappedConsumerRecordsTheTimeOfTheNewContent() {
        this.consumersIndex.put(
                document(OPEN_IOCS, LocalConsumer.Status.READY, 900120, 900120).withUpdatedAt(EARLIER));
        this.consumer.setRemote(remote("pro-iocs", 803322, 803322));
        SyncPass pass = SyncPass.withPlan(plan());
        Instant start = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        this.swap(pass);

        assertTrue(this.writtenUpdateTimes().stream().allMatch(EARLIER::equals));

        this.consumer.synchronize(pass);

        assertRecordedSince(start, this.consumersIndex.documents.get(IOCS).getUpdatedAt());
    }

    /** An offline pass that reloads the consumer from its snapshot file records the time. */
    public void testOfflineReloadRecordsTheTimeOfTheChange() throws Exception {
        this.placeSnapshotFile();
        this.consumer.swapService = this.stubSwapService();
        this.consumersIndex.put(
                document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000).withUpdatedAt(EARLIER));
        Instant start = Instant.now().truncatedTo(ChronoUnit.MILLIS);

        this.consumer.synchronize(SyncPass.offline());

        List<String> times = this.writtenUpdateTimes();
        assertEquals(List.of(EARLIER, EARLIER), times.subList(0, 2));
        assertRecordedSince(start, times.get(2));
    }

    /** An offline pass whose snapshot file cannot be loaded keeps the time of the last change. */
    public void testOfflinePassThatChangesNothingKeepsTheTime() throws Exception {
        this.placeSnapshotFile();
        this.consumer.swapService = this.stubSwapService();
        this.consumer.fileOffset = -1;
        this.consumersIndex.put(
                document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000).withUpdatedAt(EARLIER));

        this.consumer.synchronize(SyncPass.offline());

        assertEquals(List.of(EARLIER, EARLIER), this.writtenUpdateTimes());
    }

    /** A pass cut before it completes does not record a time: the update did not complete. */
    public void testFailedPassKeepsTheTimeOfTheLastChange() {
        this.consumersIndex.put(
                document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000).withUpdatedAt(EARLIER));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));
        this.consumer.postSyncFailure = new IllegalStateException("cut");

        expectThrows(RuntimeException.class, () -> this.consumer.synchronize(SyncPass.withPlan(null)));

        LocalConsumer document = this.consumersIndex.documents.get(IOCS);
        assertEquals("failed 1150/1150", state(document));
        assertEquals(EARLIER, document.getUpdatedAt());
    }

    /**
     * A pass that applies no new content but finishes the phases a prior content change left owed
     * records the time: the content update that pass began completes here, even though the offset did
     * not move.
     */
    public void testPassThatCompletesOwedPhasesRecordsTheTime() {
        this.consumer.owedPhases = List.of("first");
        this.consumer.completesOwedPhases = true;
        this.consumersIndex.put(
                new LocalConsumer(
                                "open-iocs",
                                "open-iocs",
                                IOCS,
                                OPEN_IOCS,
                                true,
                                LocalConsumer.Status.READY,
                                1150,
                                1150,
                                List.of("first"))
                        .withUpdatedAt(EARLIER));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));
        Instant start = Instant.now().truncatedTo(ChronoUnit.MILLIS);

        this.consumer.synchronize(SyncPass.withPlan(null));

        LocalConsumer document = this.consumersIndex.documents.get(IOCS);
        assertEquals(List.of(), document.getPendingSyncPhases());
        assertRecordedSince(start, document.getUpdatedAt());
    }

    /**
     * A pass that leaves the owed phases pending keeps the time of the last change: the content
     * update they stand for has not completed.
     */
    public void testPassThatLeavesOwedPhasesPendingKeepsTheTime() {
        this.consumer.owedPhases = List.of("first");
        this.consumersIndex.put(
                new LocalConsumer(
                                "open-iocs",
                                "open-iocs",
                                IOCS,
                                OPEN_IOCS,
                                true,
                                LocalConsumer.Status.READY,
                                1150,
                                1150,
                                List.of("first"))
                        .withUpdatedAt(EARLIER));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));

        this.consumer.synchronize(SyncPass.withPlan(null));

        LocalConsumer document = this.consumersIndex.documents.get(IOCS);
        assertEquals(List.of("first"), document.getPendingSyncPhases());
        assertEquals(EARLIER, document.getUpdatedAt());
    }

    /** Each answer of the CTI catalog is recorded as its last check, content changed or not. */
    public void testAnsweredCatalogRecordsTheCheck() {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1150, 1150));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));
        Instant start = Instant.now().truncatedTo(ChronoUnit.MILLIS);

        this.consumer.synchronize(SyncPass.withPlan(null));

        assertEquals(1, this.consumersIndex.catalogChecks.size());
        assertRecordedSince(start, this.consumersIndex.catalogChecks.get(0).toString());
    }

    /** A catalog that does not answer is not recorded as checked. */
    public void testUnreachableCatalogRecordsNoCheck() {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumer.setRemote(null);

        assertTrue(this.consumer.synchronize(SyncPass.withPlan(null)));

        assertTrue(this.consumersIndex.catalogChecks.isEmpty());
    }

    /** An offline pass does not ask the CTI catalog, so it is not recorded as checked. */
    public void testOfflinePassRecordsNoCheck() throws Exception {
        this.placeSnapshotFile();
        this.consumer.swapService = this.stubSwapService();
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumer.setRemote(remote("open-iocs", 1500, 1400));

        this.consumer.synchronize(SyncPass.offline());

        assertTrue(this.consumersIndex.catalogChecks.isEmpty());
    }

    /** A check that cannot be recorded does not stop the pass. */
    public void testUnrecordedCheckDoesNotStopThePass() {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumersIndex.catalogCheckFailure = new IllegalStateException("boom");
        this.consumer.setRemote(remote("open-iocs", 1150, 900));

        assertFalse(this.consumer.synchronize(SyncPass.withPlan(null)));

        assertEquals("ready 1150/1150", state(this.consumersIndex.documents.get(IOCS)));
    }

    /**
     * A check that cannot be recorded because this node is stopping, or because another one is away,
     * is not a warning: the next pass that reaches the catalog records its own. Another failure still
     * is. The pass goes on in every case.
     */
    public void testUnrecordedCheckIsAWarningOnlyForARealFailure() {
        RuntimeException real = new IllegalStateException("boom");
        assertEquals(0, this.warningsOfUnrecordedCheck(new NodeClosedException((DiscoveryNode) null)));
        assertEquals(
                0,
                this.warningsOfUnrecordedCheck(new NodeNotConnectedException(null, "Node not connected")));
        assertEquals(1, this.warningsOfUnrecordedCheck(real));

        NodeShutdownTests.stopNode();
        try {
            assertEquals(0, this.warningsOfUnrecordedCheck(real));
        } finally {
            NodeShutdown.watch(NodeShutdownTests.idleComponent());
        }
    }

    /** Runs a pass whose check of the catalog cannot be recorded and counts its warnings. */
    private long warningsOfUnrecordedCheck(RuntimeException failure) {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1150, 1150));
        this.consumersIndex.catalogCheckFailure = failure;
        this.consumer.setRemote(remote("open-iocs", 1150, 900));
        try (CapturingAppender appender = CapturingAppender.attach(AbstractConsumerService.class)) {
            assertFalse(this.consumer.synchronize(SyncPass.withPlan(null)));
            assertEquals("ready 1150/1150", state(this.consumersIndex.documents.get(IOCS)));
            return appender.count(Level.WARN);
        }
    }

    /** Asserts that a recorded time is in milliseconds, at or after {@code start}, and not ahead. */
    private static void assertRecordedSince(Instant start, String recorded) {
        assertNotNull(recorded);
        Instant time = Instant.parse(recorded);
        assertEquals(time, time.truncatedTo(ChronoUnit.MILLIS));
        assertFalse(recorded + " is before " + start, time.isBefore(start));
        assertFalse(recorded + " is in the future", time.isAfter(Instant.now()));
    }

    /** The content update time of every write of the consumer's document, in order. */
    private List<String> writtenUpdateTimes() {
        return this.consumersIndex.writes.stream()
                .flatMap(w -> w.documents().stream())
                .map(LocalConsumer::getUpdatedAt)
                .toList();
    }

    /** Runs the pass's swap for the consumer, without staging indices left from earlier passes. */
    private void swap(SyncPass pass) {
        this.stubSwapService().swapChangedSources(List.of(this.consumer), pass);
    }

    /** A swap service whose cluster operations do nothing. */
    private ShadowSwapService stubSwapService() {
        return new ShadowSwapService(mock(Client.class), this.consumersIndex) {
            @Override
            Map<String, ContentIndex> createStagingIndices(AbstractConsumerService consumer) {
                return Map.of();
            }

            @Override
            String livePhysicalName(String alias) {
                return alias + "-a";
            }

            @Override
            String shadowPhysicalName(String alias) {
                return alias + "-b";
            }

            @Override
            boolean shadowIndexExists(String alias) {
                return false;
            }

            @Override
            void refreshIndices(Collection<String> indices) {}

            @Override
            void switchAliases(Map<String, String> aliasToStaging, Map<String, String> aliasToLive) {}

            @Override
            void deleteIndices(Collection<String> indices) {}
        };
    }

    /** The status and offsets of every write of the consumer's document, in order. */
    private List<String> writtenStates() {
        return this.consumersIndex.writes.stream()
                .flatMap(w -> w.documents().stream())
                .map(AbstractConsumerServiceTests::state)
                .toList();
    }

    private static String state(LocalConsumer document) {
        return document.getStatus()
                + " "
                + document.getLocalOffset()
                + "/"
                + document.getRemoteOffset();
    }

    private static String resource(String name) {
        return "https://cti.example/api/v1/catalog/contexts/" + name + "/consumers/" + name;
    }

    private static LocalConsumer document(
            String resource, LocalConsumer.Status status, long localOffset, long remoteOffset) {
        String name = PluginSettings.getConsumerFromCatalogUri(resource);
        return new LocalConsumer(
                name, name, IOCS, resource, name.startsWith("open-"), status, localOffset, remoteOffset);
    }

    private static RemoteConsumer remote(String name, long head, long snapshotOffset) {
        RemoteConsumer remote = mock(RemoteConsumer.class);
        when(remote.getName()).thenReturn(name);
        when(remote.getContext()).thenReturn(name);
        when(remote.getOffset()).thenReturn(head);
        when(remote.getSnapshotOffset()).thenReturn(snapshotOffset);
        when(remote.getSnapshotLink()).thenReturn("https://cti.example/iocs.zip");
        when(remote.isPublic()).thenReturn(name.startsWith("open-"));
        return remote;
    }

    /** A plan that moves the IoC consumer to the pro feed. */
    private static Plan plan() {
        ObjectMapper mapper = new ObjectMapper();
        ObjectNode plan = mapper.createObjectNode().put("name", "Pro").put("is_public", false);
        plan.putArray("features").addObject().put("type", IOCS).put("resource", PRO_IOCS);
        return mapper.convertValue(plan, Plan.class);
    }

    /**
     * When a peer that is away holds the consumer document, the pass ends before it changes anything:
     * no snapshot, no update, no write. It asks for a retry that can wait (wazuh-indexer#2232).
     */
    public void testUnavailableConsumerDocumentEndsThePassUntouched() throws Exception {
        this.placeSnapshotFile();
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1000, 1000));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));
        when(this.consumer.consumerService.getLocalConsumer())
                .thenThrow(
                        new LocalConsumerUnavailableException(
                                IOCS, new NodeNotConnectedException(null, "Node not connected")));

        assertTrue(this.consumer.synchronize(SyncPass.withPlan(null)));

        assertTrue(this.consumer.isRetryDeferred());
        assertTrue(this.events.isEmpty());
        assertTrue(this.consumersIndex.writes.isEmpty());

        // The next pass finds the document again and applies just the changes.
        this.consumer.setRemote(remote("open-iocs", 1150, 900));
        assertFalse(this.consumer.synchronize(SyncPass.withPlan(null)));
        assertFalse(this.consumer.isRetryDeferred());
        assertEquals(List.of("update iocs 1000->1150", "post-sync iocs updated=true"), this.events);
    }

    /**
     * A finished pass whose last status write met a peer that is away asks for a retry that can wait,
     * so the consumer does not read as running until the next scheduled run. Another failure of that
     * write is still a warning and asks for nothing.
     */
    public void testReadyStatusNotWritten() {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1150, 1150));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));

        try (CapturingAppender appender = CapturingAppender.attach(AbstractConsumerService.class)) {
            this.consumersIndex.readyWriteFailure =
                    new NodeNotConnectedException(null, "Node not connected");
            assertTrue(this.consumer.synchronize(SyncPass.withPlan(null)));
            assertTrue(this.consumer.isRetryDeferred());
            assertEquals(0, appender.count(Level.WARN));

            this.consumersIndex.readyWriteFailure = new IllegalStateException("boom");
            assertFalse(this.consumer.synchronize(SyncPass.withPlan(null)));
            assertEquals(1, appender.count(Level.WARN));
        }
    }

    /** A pass cut in two places keeps both causes: only the last warning shows them. */
    public void testDeferredRetryKeepsEveryCause() {
        this.consumer.requestDeferredRetry("first");
        this.consumer.requestDeferredRetry("second");

        assertEquals("first; second", this.consumer.deferredRetryCause());
    }

    /** An unreachable feed needs the immediate retry, whatever else can wait. */
    public void testImmediateRetryWinsOverADeferredOne() {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1150, 1150));
        this.consumer.customCatalogUri = resource("open-iocs");
        this.consumer.setRemote(null);
        this.consumersIndex.readyWriteFailure =
                new NodeNotConnectedException(null, "Node not connected");

        assertTrue(this.consumer.synchronize(SyncPass.withPlan(null)));
        assertFalse(this.consumer.isRetryDeferred());
        // The job still learns that the other kind is needed too.
        assertNotNull(this.consumer.deferredRetryCause());
    }

    /**
     * A swap whose pass was cut before it could record when the content changed leaves that to the
     * next pass, although that one changes nothing itself.
     */
    public void testUpdateTimeOfASwapCutByAnUnavailableDocument() throws Exception {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1150, 1150));
        this.consumer.setRemote(remote("open-iocs", 1150, 900));
        when(this.consumer.consumerService.getLocalConsumer())
                .thenThrow(
                        new LocalConsumerUnavailableException(
                                IOCS, new NodeNotConnectedException(null, "Node not connected")));
        SyncPass swapped = SyncPass.withPlan(null);
        swapped.recordSwapOutcome(IOCS, SyncPass.SwapOutcome.SWAPPED);
        assertTrue(this.consumer.synchronize(swapped));
        assertTrue(this.consumer.deferredRetryCause().contains("Node not connected"));

        this.consumer.setRemote(remote("open-iocs", 1150, 900));
        assertFalse(this.consumer.synchronize(SyncPass.withPlan(null)));
        assertNull(this.consumer.deferredRetryCause());
        this.consumer.setRemote(remote("open-iocs", 1150, 900));
        assertFalse(this.consumer.synchronize(SyncPass.withPlan(null)));
        assertEquals(
                List.of("post-sync iocs updated=true", "post-sync iocs updated=false"), this.events);
    }

    /** Pending phases that cannot be written are a warning only for a real failure. */
    public void testPendingPhasesNotWritten() {
        this.consumersIndex.put(document(OPEN_IOCS, LocalConsumer.Status.READY, 1150, 1150));
        try (CapturingAppender appender = CapturingAppender.attach(AbstractConsumerService.class)) {
            this.consumersIndex.readyWriteFailure =
                    new RuntimeException(new NodeClosedException((DiscoveryNode) null));
            this.consumer.setPendingSyncPhases(List.of("first"));
            assertEquals(0, appender.count(Level.WARN));

            this.consumersIndex.readyWriteFailure = new IllegalStateException("boom");
            this.consumer.setPendingSyncPhases(List.of("first"));
            assertEquals(1, appender.count(Level.WARN));
        }
    }
}
