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
package com.wazuh.setup;

import org.apache.lucene.tests.util.LuceneTestCase;
import org.opensearch.OpenSearchTimeoutException;
import org.opensearch.action.NoShardAvailableActionException;
import org.opensearch.action.UnavailableShardsException;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.Assert;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import com.wazuh.setup.config.SetupConfig;
import com.wazuh.setup.config.SetupConfigException;
import com.wazuh.setup.index.Index;
import com.wazuh.setup.index.SetupStatusIndex;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;

import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/** Unit tests for the initialization sequence of {@link SetupPlugin}. */
public class SetupPluginTests extends OpenSearchTestCase {

    private static final String EVENTS_TEMPLATE = "templates/streams/events";
    private static final String SHARDS_KEY =
            "templates.streams.events.settings.index.number_of_shards";

    private Path directory;
    private SetupStatusIndex setupStatusIndex;
    private Index eventsIndex;

    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.directory = LuceneTestCase.createTempDir();
        this.setupStatusIndex = mock(SetupStatusIndex.class);
        this.eventsIndex = mock(Index.class);
        doReturn("templates/setup-status").when(this.setupStatusIndex).getTemplate();
        doReturn(EVENTS_TEMPLATE).when(this.eventsIndex).getTemplate();
    }

    /**
     * Runs the initialization with a configuration file of the given content.
     *
     * @param yaml content of the configuration file.
     * @throws IOException if the file cannot be written.
     */
    private void initialize(String yaml) throws IOException {
        Files.writeString(this.directory.resolve(SetupConfig.FILE), yaml, StandardCharsets.UTF_8);
        SetupPlugin.initialize(
                List.of(this.setupStatusIndex, this.eventsIndex),
                this.setupStatusIndex,
                this.directory,
                NamedXContentRegistry.EMPTY);
    }

    /**
     * An invalid configuration file stops the initialization after the setup status index: no other
     * index is initialized, and the error names the key.
     */
    public void testInvalidConfigurationFile() {
        SetupConfigException e =
                LuceneTestCase.expectThrows(
                        SetupConfigException.class, () -> this.initialize(SHARDS_KEY + ": \"three\"\n"));

        Assert.assertTrue(e.getMessage(), e.getMessage().contains("[" + SHARDS_KEY + "]"));
        verify(this.setupStatusIndex).initialize();
        verify(this.eventsIndex, never()).initialize();
    }

    /**
     * The setup status index is initialized first and only once. Every other index gets the
     * configuration before it is initialized. Each index starts its initialization with its whole
     * retry budget, since the initialization can run more than once on a node.
     *
     * @throws IOException if the file cannot be written.
     */
    public void testValidConfigurationFile() throws IOException {
        this.initialize(SHARDS_KEY + ": 3\n");

        InOrder order = inOrder(this.setupStatusIndex, this.eventsIndex);
        ArgumentCaptor<SetupConfig> config = ArgumentCaptor.forClass(SetupConfig.class);
        order.verify(this.setupStatusIndex).resetCreationAttempts();
        order.verify(this.setupStatusIndex).initialize();
        order.verify(this.eventsIndex).resetCreationAttempts();
        order.verify(this.eventsIndex).setConfig(config.capture());
        order.verify(this.eventsIndex).initialize();
        order.verifyNoMoreInteractions();
        Assert.assertEquals(
                "3", config.getValue().templateOverrides(EVENTS_TEMPLATE).get("index.number_of_shards"));
    }

    /**
     * The cluster can refuse a value the file accepts, such as a number of shards over its shard
     * limit. The error of the index then also names the file and the overrides in effect for it.
     *
     * @throws IOException if the file cannot be written.
     */
    public void testFailedIndexWithOverrides() throws IOException {
        doThrow(new IllegalArgumentException("this action would add [30] shards"))
                .when(this.eventsIndex)
                .initialize();

        IllegalStateException e =
                LuceneTestCase.expectThrows(
                        IllegalStateException.class, () -> this.initialize(SHARDS_KEY + ": 30\n"));

        Assert.assertTrue(
                e.getMessage(), e.getMessage().startsWith("this action would add [30] shards"));
        Assert.assertTrue(
                e.getMessage(),
                e.getMessage().contains(this.directory.resolve(SetupConfig.FILE).toString()));
        Assert.assertTrue(e.getMessage(), e.getMessage().contains("[index.number_of_shards = 30]"));
    }

    /**
     * An index that fails with no override of its template fails with its own error, unchanged.
     *
     * @throws IOException if the file cannot be written.
     */
    public void testFailedIndexWithoutOverrides() throws IOException {
        IllegalArgumentException failure = new IllegalArgumentException("no shard available");
        doThrow(failure).when(this.eventsIndex).initialize();

        IllegalArgumentException e =
                LuceneTestCase.expectThrows(
                        IllegalArgumentException.class, () -> this.initialize("#" + SHARDS_KEY + ": 30\n"));

        Assert.assertSame(failure, e);
    }

    /**
     * The readiness marker is written only while the node is the elected cluster manager: a node
     * demoted after its last guarded step leaves it to the node elected next.
     */
    public void testMarkerIsWrittenOnlyByTheClusterManager() {
        int[] writes = {0};

        SetupPlugin.writeMarker(() -> true, () -> writes[0]++, SetupStatusIndex.SETUP_STATUS_READY);
        SetupPlugin.writeMarker(() -> false, () -> writes[0]++, SetupStatusIndex.SETUP_STATUS_READY);
        SetupPlugin.writeMarker(() -> false, () -> writes[0]++, SetupStatusIndex.SETUP_STATUS_FAILED);

        Assert.assertEquals(1, writes[0]);
    }

    /**
     * The failure of the issue #1958: the records cannot be read because no shard of the index is
     * active. It is not marked as failed, and the initialization has to run again.
     */
    public void testTemporaryFailureIsNotMarkedAsFailed() {
        int[] writes = {0};
        Exception failure =
                new IllegalStateException(
                        "Schema drift detection failed for index [.wazuh-setup-status]",
                        new NoShardAvailableActionException(null, "No shard available"));

        Assert.assertFalse(SetupPlugin.concludeFailure(failure, () -> true, () -> writes[0]++));

        Assert.assertEquals(0, writes[0]);
    }

    /** An error that running it again does not fix is marked as failed, and it is not retried. */
    public void testPermanentFailureIsMarkedAsFailed() {
        int[] writes = {0};
        Exception failure = new SetupConfigException("invalid value");

        Assert.assertTrue(SetupPlugin.concludeFailure(failure, () -> true, () -> writes[0]++));

        Assert.assertEquals(1, writes[0]);
    }

    /**
     * The marker cannot be set to failed because its shard is not active. The initialization runs
     * again, so an earlier ready marker does not outlive the failure.
     */
    public void testUnwrittenFailedMarkerIsRetried() {
        Exception failure = new SetupConfigException("invalid value");

        Assert.assertFalse(
                SetupPlugin.concludeFailure(
                        failure,
                        () -> true,
                        () -> {
                            throw new UnavailableShardsException(
                                    SetupStatusIndex.INDEX_NAME, 0, "primary shard is not active");
                        }));
        Assert.assertTrue(
                SetupPlugin.concludeFailure(
                        failure,
                        () -> true,
                        () -> {
                            throw new IllegalArgumentException("rejected");
                        }));
    }

    /**
     * An error of an index with overrides is wrapped to name them. A temporary one is still seen as
     * temporary.
     *
     * @throws IOException if the file cannot be written.
     */
    public void testTemporaryFailureWithOverridesIsNotMarkedAsFailed() throws IOException {
        doThrow(new OpenSearchTimeoutException("Timeout waiting for task."))
                .when(this.eventsIndex)
                .initialize();

        IllegalStateException e =
                LuceneTestCase.expectThrows(
                        IllegalStateException.class, () -> this.initialize(SHARDS_KEY + ": 3\n"));

        Assert.assertFalse(
                SetupPlugin.concludeFailure(
                        e, () -> true, () -> Assert.fail("The marker must not be written")));
    }

    /** Without a configuration file, every index is initialized with no overrides. */
    public void testNoConfigurationFile() {
        SetupPlugin.initialize(
                List.of(this.setupStatusIndex, this.eventsIndex),
                this.setupStatusIndex,
                this.directory,
                NamedXContentRegistry.EMPTY);

        ArgumentCaptor<SetupConfig> config = ArgumentCaptor.forClass(SetupConfig.class);
        verify(this.eventsIndex).setConfig(config.capture());
        verify(this.eventsIndex).initialize();
        Assert.assertTrue(config.getValue().templateOverrides(EVENTS_TEMPLATE).isEmpty());
    }
}
