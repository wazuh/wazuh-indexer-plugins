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

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.apache.lucene.search.TotalHits;
import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.PlainActionFuture;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.index.engine.VersionConflictEngineException;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.client.Client;
import org.junit.Before;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import com.wazuh.contentmanager.cti.catalog.model.UserOverrides;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import org.mockito.ArgumentCaptor;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Unit tests for {@link UserOverridesService}. */
public class UserOverridesServiceTests extends OpenSearchTestCase {

    private Client client;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private SpaceService spaceService;
    private UserOverridesService service;

    @Before
    public void setUpService() {
        PluginSettings.resetForTesting();
        PluginSettings.getInstance(Settings.EMPTY);
        this.client = mock(Client.class);
        this.spaceService = mock(SpaceService.class);
        this.service = new UserOverridesService(this.client, this.spaceService);
    }

    /** Stubs the registry GET as absent. */
    private void stubRegistryMissing() {
        GetResponse missing = mock(GetResponse.class);
        when(missing.isExists()).thenReturn(false);
        stubGet(missing);
    }

    /** Stubs the registry GET as present, with the given source and concurrency metadata. */
    private void stubRegistryPresent(String source, long seqNo, long primaryTerm) {
        GetResponse present = mock(GetResponse.class);
        when(present.isExists()).thenReturn(true);
        when(present.getSourceAsString()).thenReturn(source);
        when(present.getSeqNo()).thenReturn(seqNo);
        when(present.getPrimaryTerm()).thenReturn(primaryTerm);
        stubGet(present);
    }

    private void stubGet(GetResponse response) {
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<GetResponse>>getArgument(1).onResponse(response);
                            return null;
                        })
                .when(this.client)
                .get(any(GetRequest.class), any());
    }

    /** Stubs a successful index call, capturing the request. */
    private void stubIndexSucceeding(ArgumentCaptor<IndexRequest> captor) {
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onResponse(mock(IndexResponse.class));
                            return null;
                        })
                .when(this.client)
                .index(captor.capture(), any());
    }

    /** A mutator that pins {@code enabled} and leaves the other sections alone. */
    private static UserOverrides pinEnabled(UserOverrides current) {
        return new UserOverrides(
                new UserOverrides.PolicySettings(Boolean.FALSE, null, null, null),
                current.getFilters(),
                current.getIntegrations(),
                current.getRules());
    }

    /** A cluster that has never stored an override reads as empty, not as an error. */
    public void testReadReturnsEmptyWhenTheRegistryDoesNotExist() {
        stubRegistryMissing();

        PlainActionFuture<UserOverrides> future = PlainActionFuture.newFuture();
        this.service.read("standard", future);

        UserOverrides overrides = future.actionGet();
        assertNull(overrides.getPolicy());
        assertTrue(overrides.getFilters().isEmpty());
    }

    /** Reading returns only the requested space's overrides. */
    public void testReadReturnsOnlyTheRequestedSpace() {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"policy\":{\"enabled\":false}},"
                        + "\"draft\":{\"policy\":{\"enabled\":true}}}}",
                4L,
                1L);

        PlainActionFuture<UserOverrides> future = PlainActionFuture.newFuture();
        this.service.read("standard", future);

        assertEquals(Boolean.FALSE, future.actionGet().getPolicy().getEnabled());
    }

    /**
     * The written document must not carry a {@code space} field, and must land on the reserved id.
     * The pre-snapshot wipe selects by {@code space.name}, so adding one would make the registry
     * delete itself on the next sync.
     */
    public void testUpdateWritesADocumentWithoutASpaceField() {
        stubRegistryMissing();
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        stubIndexSucceeding(captor);

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.update("standard", UserOverridesServiceTests::pinEnabled, future);
        future.actionGet();

        String written = captor.getValue().source().utf8ToString();
        assertFalse("the registry must not carry a space field", written.contains("\"space\""));
        assertTrue(written.contains("\"user_overrides\""));
        assertEquals(Constants.USER_OVERRIDES_DOC_ID, captor.getValue().id());
        assertEquals(Constants.INDEX_POLICIES, captor.getValue().index());
    }

    /**
     * The first write uses {@code opType=CREATE}, so two callers racing to create the registry cannot
     * both succeed with one silently overwriting the other.
     */
    public void testFirstWriteUsesCreateOpType() {
        stubRegistryMissing();
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        stubIndexSucceeding(captor);

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.update("standard", UserOverridesServiceTests::pinEnabled, future);
        future.actionGet();

        assertEquals(DocWriteRequest.OpType.CREATE, captor.getValue().opType());
    }

    /**
     * A write against an existing registry carries the sequence number and primary term read from the
     * GET, so a concurrent writer's change cannot be lost.
     */
    public void testUpdateOfAnExistingRegistryUsesOptimisticConcurrency() {
        stubRegistryPresent("{\"user_overrides\":{}}", 7L, 3L);
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        stubIndexSucceeding(captor);

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.update("standard", UserOverridesServiceTests::pinEnabled, future);
        future.actionGet();

        assertEquals(7L, captor.getValue().ifSeqNo());
        assertEquals(3L, captor.getValue().ifPrimaryTerm());
    }

    /**
     * A version conflict re-reads and retries, rather than dropping the user's change. This is what
     * replaces a mutex: the read-modify-write is repeated against the winner's document.
     */
    public void testUpdateRetriesOnVersionConflict() {
        stubRegistryPresent("{\"user_overrides\":{}}", 7L, 3L);

        AtomicInteger attempts = new AtomicInteger();
        doAnswer(
                        invocation -> {
                            ActionListener<IndexResponse> listener = invocation.getArgument(1);
                            if (attempts.incrementAndGet() == 1) {
                                listener.onFailure(
                                        new VersionConflictEngineException(
                                                new ShardId(Constants.INDEX_POLICIES, "_na_", 0), "conflict", "reason"));
                            } else {
                                listener.onResponse(mock(IndexResponse.class));
                            }
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any());

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.update("standard", UserOverridesServiceTests::pinEnabled, future);
        future.actionGet();

        assertEquals("the write must be retried once", 2, attempts.get());
        // The retry must re-read, not reuse the stale document.
        verify(this.client, times(2)).get(any(GetRequest.class), any());
    }

    /**
     * A change that must be recorded retries every version conflict, past the limit of {@code
     * update}, until the write lands: each conflict means another writer got its change in.
     */
    public void testUpdateUntilAppliedRetriesConflictsPastTheLimit() {
        stubRegistryPresent("{\"user_overrides\":{}}", 7L, 3L);
        int conflicts = PluginSettings.getInstance().getUserOverridesMaxUpdateAttempts() + 5;
        AtomicInteger attempts = new AtomicInteger();
        doAnswer(
                        invocation -> {
                            ActionListener<IndexResponse> listener = invocation.getArgument(1);
                            if (attempts.incrementAndGet() <= conflicts) {
                                listener.onFailure(
                                        new VersionConflictEngineException(
                                                new ShardId(Constants.INDEX_POLICIES, "_na_", 0), "conflict", "reason"));
                            } else {
                                listener.onResponse(mock(IndexResponse.class));
                            }
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any());

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.updateUntilApplied("standard", UserOverridesServiceTests::pinEnabled, future);
        future.actionGet();

        assertEquals(conflicts + 1, attempts.get());
        verify(this.client, times(conflicts + 1)).get(any(GetRequest.class), any());
    }

    /** Any failure that is not a version conflict is passed on at once, so the caller can refuse. */
    public void testUpdateUntilAppliedPassesOnOtherFailures() {
        stubRegistryPresent("{\"user_overrides\":{}}", 7L, 3L);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onFailure(new IllegalStateException("index read-only"));
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any());

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.updateUntilApplied("standard", UserOverridesServiceTests::pinEnabled, future);

        expectThrows(IllegalStateException.class, future::actionGet);
        verify(this.client, times(1)).index(any(IndexRequest.class), any());
    }

    /** Retries are bounded: a permanently conflicting document fails instead of looping forever. */
    public void testUpdateGivesUpAfterTheRetryLimit() {
        stubRegistryPresent("{\"user_overrides\":{}}", 7L, 3L);

        AtomicInteger attempts = new AtomicInteger();
        doAnswer(
                        invocation -> {
                            attempts.incrementAndGet();
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onFailure(
                                            new VersionConflictEngineException(
                                                    new ShardId(Constants.INDEX_POLICIES, "_na_", 0), "conflict", "reason"));
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any());

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.update("standard", UserOverridesServiceTests::pinEnabled, future);

        expectThrows(VersionConflictEngineException.class, future::actionGet);
        assertEquals(PluginSettings.getInstance().getUserOverridesMaxUpdateAttempts(), attempts.get());
    }

    /**
     * Updating one space must leave the others untouched. The registry is a single shared document,
     * so a write that rebuilt it from scratch would silently discard the other spaces.
     */
    public void testUpdateLeavesOtherSpacesUntouched() {
        stubRegistryPresent(
                "{\"user_overrides\":{\"draft\":{\"policy\":{\"enabled\":true},"
                        + "\"filters\":[{\"id\":\"d1\",\"document\":\"{}\"}]}}}",
                2L,
                1L);
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        stubIndexSucceeding(captor);

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.update("standard", UserOverridesServiceTests::pinEnabled, future);
        future.actionGet();

        String written = captor.getValue().source().utf8ToString();
        assertTrue("the draft space must survive", written.contains("\"draft\""));
        assertTrue("its stored filter must survive", written.contains("\"d1\""));
        assertTrue(written.contains("\"standard\""));
    }

    /** The mutator receives the overrides currently stored, not an empty instance. */
    public void testMutatorSeesTheStoredOverrides() {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"filters\":"
                        + "[{\"id\":\"existing\",\"document\":\"{}\"}]}}}",
                5L,
                1L);
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        stubIndexSucceeding(captor);

        List<String> seen = new ArrayList<>();
        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.update(
                "standard",
                current -> {
                    current.getFilters().forEach(filter -> seen.add(filter.getId()));
                    return new UserOverrides(
                            new UserOverrides.PolicySettings(null, null, null, List.of("geo")),
                            current.getFilters(),
                            current.getIntegrations(),
                            current.getRules());
                },
                future);
        future.actionGet();

        assertEquals(List.of("existing"), seen);
        assertTrue(captor.getValue().source().utf8ToString().contains("\"existing\""));
    }

    // --- Filter mutators ---------------------------------------------------------------------

    /** Storing a filter adds it, keeping the policy settings the user had already saved. */
    public void testStoreFilterAddsItAndKeepsThePolicySettings() {
        UserOverrides current =
                new UserOverrides(
                        new UserOverrides.PolicySettings(Boolean.FALSE, null, null, null),
                        new ArrayList<>(),
                        new ArrayList<>(),
                        new ArrayList<>());

        UserOverrides result =
                UserOverridesService.storeFilter("f1", "{\"document\":{\"name\":\"filter/a/0\"}}")
                        .apply(current);

        assertEquals(1, result.getFilters().size());
        assertEquals("f1", result.getFilters().get(0).getId());
        assertTrue(result.getFilters().get(0).getDocument().contains("filter/a/0"));
        assertEquals(
                "storing a filter must not drop the policy settings",
                Boolean.FALSE,
                result.getPolicy().getEnabled());
    }

    /** Storing the same id twice refreshes the copy instead of duplicating the entry. */
    public void testStoreFilterRefreshesAnExistingEntry() {
        UserOverrides current =
                new UserOverrides(
                        null,
                        new ArrayList<>(List.of(new UserOverrides.StoredFilter("f1", "{\"old\":true}"))),
                        new ArrayList<>(),
                        new ArrayList<>());

        UserOverrides result = UserOverridesService.storeFilter("f1", "{\"new\":true}").apply(current);

        assertEquals(1, result.getFilters().size());
        assertEquals("{\"new\":true}", result.getFilters().get(0).getDocument());
    }

    /** Storing one filter leaves the others alone. */
    public void testStoreFilterKeepsTheOtherFilters() {
        UserOverrides current =
                new UserOverrides(
                        null,
                        new ArrayList<>(List.of(new UserOverrides.StoredFilter("f1", "{}"))),
                        new ArrayList<>(),
                        new ArrayList<>());

        UserOverrides result = UserOverridesService.storeFilter("f2", "{}").apply(current);

        assertEquals(2, result.getFilters().size());
    }

    /** Removing a filter prunes only that one, and keeps the policy settings. */
    public void testRemoveFilterPrunesOnlyTheMatchingEntry() {
        UserOverrides current =
                new UserOverrides(
                        new UserOverrides.PolicySettings(Boolean.TRUE, null, null, null),
                        new ArrayList<>(
                                List.of(
                                        new UserOverrides.StoredFilter("f1", "{}"),
                                        new UserOverrides.StoredFilter("f2", "{}"))),
                        new ArrayList<>(),
                        new ArrayList<>());

        UserOverrides result = UserOverridesService.removeFilter("f1").apply(current);

        assertEquals(1, result.getFilters().size());
        assertEquals("f2", result.getFilters().get(0).getId());
        assertEquals(Boolean.TRUE, result.getPolicy().getEnabled());
    }

    /** Removing a filter that was never stored is a no-op, not an error. */
    public void testRemoveFilterOfAnUnknownIdIsANoOp() {
        UserOverrides current =
                new UserOverrides(
                        null,
                        new ArrayList<>(List.of(new UserOverrides.StoredFilter("f1", "{}"))),
                        new ArrayList<>(),
                        new ArrayList<>());

        UserOverrides result = UserOverridesService.removeFilter("nope").apply(current);

        assertEquals(1, result.getFilters().size());
    }

    /** The mutators must not modify the instance they are given. */
    public void testFilterMutatorsDoNotMutateTheirInput() {
        List<UserOverrides.StoredFilter> original =
                new ArrayList<>(List.of(new UserOverrides.StoredFilter("f1", "{}")));
        UserOverrides current = new UserOverrides(null, original, new ArrayList<>(), new ArrayList<>());

        UserOverridesService.storeFilter("f2", "{}").apply(current);
        UserOverridesService.removeFilter("f1").apply(current);

        assertEquals("the input list must be untouched", 1, original.size());
        assertEquals("f1", original.get(0).getId());
    }

    // --- Integration mutator -----------------------------------------------------------------

    /** Recording an integration keeps the policy settings and the stored filters. */
    public void testSetIntegrationEnabledKeepsTheOtherSections() {
        UserOverrides current =
                new UserOverrides(
                        new UserOverrides.PolicySettings(Boolean.FALSE, null, null, null),
                        new ArrayList<>(List.of(new UserOverrides.StoredFilter("f1", "{}"))),
                        new ArrayList<>(),
                        new ArrayList<>());

        UserOverrides result = UserOverridesService.setIntegrationEnabled("i1", false).apply(current);

        assertEquals(1, result.getIntegrations().size());
        assertEquals(Boolean.FALSE, result.getIntegrations().get(0).getEnabled());
        assertEquals(Boolean.FALSE, result.getPolicy().getEnabled());
        assertEquals(1, result.getFilters().size());
    }

    /** Recording the same integration twice replaces the decision instead of duplicating it. */
    public void testSetIntegrationEnabledReplacesAnExistingDecision() {
        UserOverrides current =
                new UserOverrides(
                        null,
                        new ArrayList<>(),
                        new ArrayList<>(List.of(new UserOverrides.IntegrationOverride("i1", false, null))),
                        new ArrayList<>());

        UserOverrides result = UserOverridesService.setIntegrationEnabled("i1", true).apply(current);

        assertEquals(1, result.getIntegrations().size());
        assertEquals(Boolean.TRUE, result.getIntegrations().get(0).getEnabled());
    }

    /** Recording one integration leaves the others alone. */
    public void testSetIntegrationEnabledKeepsTheOtherIntegrations() {
        UserOverrides current =
                new UserOverrides(
                        null,
                        new ArrayList<>(),
                        new ArrayList<>(List.of(new UserOverrides.IntegrationOverride("i1", false, null))),
                        new ArrayList<>());

        assertEquals(
                2,
                UserOverridesService.setIntegrationEnabled("i2", true)
                        .apply(current)
                        .getIntegrations()
                        .size());
    }

    /**
     * Toggling the integration clears the detector decision, so re-enabling an integration brings its
     * detector back instead of leaving a stale override in charge of it.
     */
    public void testSetIntegrationEnabledClearsTheDetectorOverride() {
        UserOverrides current =
                new UserOverrides(
                        null,
                        new ArrayList<>(),
                        new ArrayList<>(
                                List.of(new UserOverrides.IntegrationOverride("i1", Boolean.TRUE, Boolean.FALSE))),
                        new ArrayList<>());

        UserOverrides result = UserOverridesService.setIntegrationEnabled("i1", true).apply(current);

        assertEquals(Boolean.TRUE, result.getIntegrations().get(0).getEnabled());
        assertNull(
                "re-enabling the integration must bring the detector back",
                result.getIntegrations().get(0).getDetectorEnabled());
    }

    /** The mutator must not modify its input, since update may re-run it after a conflict. */
    public void testSetIntegrationEnabledDoesNotMutateItsInput() {
        List<UserOverrides.IntegrationOverride> original =
                new ArrayList<>(List.of(new UserOverrides.IntegrationOverride("i1", false, null)));

        UserOverridesService.setIntegrationEnabled("i2", true)
                .apply(new UserOverrides(null, new ArrayList<>(), original, new ArrayList<>()));

        assertEquals("the input list must be untouched", 1, original.size());
    }

    // --- apply -------------------------------------------------------------------------------

    /** Stubs the rebuilt policy that {@code apply} merges into, and its real document id. */
    private void stubRebuiltPolicy(String source) throws Exception {
        Map<String, Object> policyMap =
                new ObjectMapper().readValue(source, new TypeReference<Map<String, Object>>() {});
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Map<String, Object>>>getArgument(1).onResponse(policyMap);
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(any(), any());
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<String>>getArgument(3).onResponse("real-policy-id");
                            return null;
                        })
                .when(this.spaceService)
                .findDocumentIdAsync(any(), any(), any(), any());
    }

    private void stubBulkSucceeding(ArgumentCaptor<BulkRequest> captor) {
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<BulkResponse>>getArgument(1)
                                    .onResponse(mock(BulkResponse.class));
                            return null;
                        })
                .when(this.client)
                .bulk(captor.capture(), any());
    }

    /** Runs apply against the stubs and returns the policy document that was written back. */
    private String applyAndCaptureWrittenPolicy() {
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        stubIndexSucceeding(captor);

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.apply("standard", future);
        future.actionGet();

        return captor.getValue().source().utf8ToString();
    }

    /** An empty registry means nothing to do: no writes at all. */
    public void testApplyDoesNothingWhenTheRegistryIsEmpty() {
        stubRegistryMissing();

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.apply("standard", future);
        future.actionGet();

        verify(this.client, never()).index(any(IndexRequest.class), any());
        verify(this.client, never()).bulk(any(BulkRequest.class), any());
        verify(this.spaceService, never()).getPolicy(any(), any());
    }

    /**
     * The user's booleans are written over CTI's, and the policy gets everything CTI publishes except
     * the types the user turned off -- including a type published after the user saved.
     */
    public void testApplyGivesEverythingPublishedExceptTheTypesTurnedOff() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"policy\":{\"enabled\":false,"
                        + "\"disabled_enrichments\":[\"geo\"]},\"filters\":[]}}}",
                1L,
                1L);
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enabled\":true,\"index_unclassified_events\":true,"
                        + "\"enrichments\":[\"geo\",\"connection\",\"asn\"],\"filters\":[]},"
                        + "\"hash\":{\"sha256\":\"stale\"},\"space\":{\"name\":\"standard\"},\"offset\":640}");

        JsonNode written = MAPPER.readTree(applyAndCaptureWrittenPolicy()).path("document");

        assertFalse("the user's choice must win", written.path("enabled").asBoolean());
        assertEquals(
                "a type CTI published after the save must reach the policy",
                List.of("connection", "asn"),
                textValues(written.path("enrichments")));
    }

    /**
     * A type turned off that CTI stopped publishing is not resurrected, and stays recorded: it is
     * still off if CTI publishes it again.
     */
    public void testApplyIgnoresTurnedOffTypesCtiNoLongerPublishes() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"policy\":"
                        + "{\"disabled_enrichments\":[\"retired\"]},\"filters\":[]}}}",
                1L,
                1L);
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enrichments\":[\"geo\",\"connection\"],\"filters\":[]},"
                        + "\"hash\":{\"sha256\":\"x\"},\"space\":{\"name\":\"standard\"}}");

        JsonNode written = MAPPER.readTree(applyAndCaptureWrittenPolicy()).path("document");

        assertEquals(List.of("geo", "connection"), textValues(written.path("enrichments")));
        verify(this.client, times(1)).index(any(IndexRequest.class), any());
    }

    /** An empty delta keeps everything CTI publishes. */
    public void testApplyWithNothingTurnedOffKeepsEverythingPublished() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"policy\":"
                        + "{\"disabled_enrichments\":[]},\"filters\":[]}}}",
                1L,
                1L);
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enrichments\":[\"geo\",\"connection\"],\"filters\":[]},"
                        + "\"hash\":{\"sha256\":\"x\"},\"space\":{\"name\":\"standard\"}}");

        JsonNode written = MAPPER.readTree(applyAndCaptureWrittenPolicy()).path("document");

        assertEquals(List.of("geo", "connection"), textValues(written.path("enrichments")));
    }

    /**
     * An override stored in the legacy format (the list kept) is applied as before and converted: the
     * published or known types missing from the list are recorded as turned off.
     */
    public void testApplyConvertsALegacyOverride() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"policy\":{\"enabled\":false,"
                        + "\"enrichments\":[\"connection\"]},\"filters\":[]}}}",
                1L,
                1L);
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enrichments\":[\"geo\",\"connection\"],\"filters\":[]},"
                        + "\"hash\":{\"sha256\":\"x\"},\"space\":{\"name\":\"standard\"}}");
        stubKnownEnrichmentTypes(Set.of("geo", "connection", "hash_md5"));
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        stubIndexSucceeding(captor);

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.apply("standard", future);
        future.actionGet();

        List<IndexRequest> writes = captor.getAllValues();
        assertEquals("the policy, then the converted registry", 2, writes.size());
        JsonNode policy = MAPPER.readTree(writes.get(0).source().utf8ToString()).path("document");
        assertEquals(List.of("connection"), textValues(policy.path("enrichments")));

        JsonNode stored =
                MAPPER
                        .readTree(writes.get(1).source().utf8ToString())
                        .path("user_overrides")
                        .path("standard")
                        .path("policy");
        assertFalse(stored.has("enrichments"));
        assertEquals(List.of("geo", "hash_md5"), textValues(stored.path("disabled_enrichments")));
        assertFalse("the flags are kept", stored.path("enabled").asBoolean());
    }

    /** A failure storing the conversion does not fail the apply: the policy is already written. */
    public void testApplySucceedsWhenStoringTheConversionFails() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"policy\":"
                        + "{\"enrichments\":[\"connection\"]},\"filters\":[]}}}",
                1L,
                1L);
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enrichments\":[\"geo\",\"connection\"],\"filters\":[]},"
                        + "\"hash\":{\"sha256\":\"x\"},\"space\":{\"name\":\"standard\"}}");
        stubKnownEnrichmentTypes(Set.of("geo"));
        doAnswer(
                        invocation -> {
                            IndexRequest request = invocation.getArgument(0);
                            ActionListener<IndexResponse> l = invocation.getArgument(1);
                            if (Constants.USER_OVERRIDES_DOC_ID.equals(request.id())) {
                                l.onFailure(new RuntimeException("registry unavailable"));
                            } else {
                                l.onResponse(mock(IndexResponse.class));
                            }
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any());

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.apply("standard", future);
        future.actionGet();
    }

    private void stubKnownEnrichmentTypes(Set<String> known) {
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Set<String>>>getArgument(0).onResponse(known);
                            return null;
                        })
                .when(this.spaceService)
                .getKnownEnrichmentTypesAsync(any());
    }

    private static List<String> textValues(JsonNode array) {
        List<String> values = new ArrayList<>();
        array.forEach(entry -> values.add(entry.asText()));
        return values;
    }

    /** A user who never decided keeps CTI's list untouched. */
    public void testApplyLeavesTheEnrichmentsAloneWhenTheUserNeverDecided() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"policy\":{\"enabled\":false},\"filters\":[]}}}",
                1L,
                1L);
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enrichments\":[\"geo\",\"connection\"],\"filters\":[]},"
                        + "\"hash\":{\"sha256\":\"x\"},\"space\":{\"name\":\"standard\"}}");

        String written = applyAndCaptureWrittenPolicy();

        assertTrue(written.contains("\"geo\""));
        assertTrue(written.contains("\"connection\""));
    }

    /** A setting the user never decided is left exactly as CTI published it. */
    public void testApplyLeavesUndecidedSettingsAsCtiPublishedThem() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"policy\":{\"enabled\":false},\"filters\":[]}}}",
                1L,
                1L);
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enabled\":true,\"index_unclassified_events\":true,"
                        + "\"index_discarded_events\":true,\"enrichments\":[],\"filters\":[]},"
                        + "\"hash\":{\"sha256\":\"x\"},\"space\":{\"name\":\"standard\"}}");

        String written = applyAndCaptureWrittenPolicy();

        assertTrue(written.contains("\"enabled\":false"));
        assertTrue(
                "index_unclassified_events was never decided by the user",
                written.contains("\"index_unclassified_events\":true"));
        assertTrue(
                "index_discarded_events was never decided by the user",
                written.contains("\"index_discarded_events\":true"));
    }

    /** The policy write carries a freshly computed hash, not the one the rebuild left. */
    public void testApplyRecomputesThePolicyHash() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"policy\":{\"enabled\":false},\"filters\":[]}}}",
                1L,
                1L);
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enabled\":true,\"enrichments\":[],\"filters\":[]},"
                        + "\"hash\":{\"sha256\":\"stale\"},\"space\":{\"name\":\"standard\"}}");

        String written = applyAndCaptureWrittenPolicy();

        assertFalse("the stale hash must not survive", written.contains("stale"));
        assertTrue(written.contains("\"sha256\""));
    }

    /** A stored filter is recreated under its original id, and its id attached to the policy. */
    public void testApplyRestoresAStoredFilterAndAttachesItsId() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"filters\":"
                        + "[{\"id\":\"f1\",\"document\":\"{\\\"document\\\":{\\\"name\\\":\\\"filter/a/0\\\"}}\"}]}}}",
                1L,
                1L);
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enrichments\":[],\"filters\":[]},"
                        + "\"hash\":{\"sha256\":\"x\"},\"space\":{\"name\":\"standard\"}}");
        ArgumentCaptor<BulkRequest> bulkCaptor = ArgumentCaptor.forClass(BulkRequest.class);
        stubBulkSucceeding(bulkCaptor);

        String written = applyAndCaptureWrittenPolicy();

        assertEquals("one filter must be recreated", 1, bulkCaptor.getValue().numberOfActions());
        assertEquals("f1", bulkCaptor.getValue().requests().get(0).id());
        assertEquals(Constants.INDEX_FILTERS, bulkCaptor.getValue().requests().get(0).index());
        assertTrue("the policy must reference the restored filter", written.contains("\"f1\""));
    }

    /** Applying twice must not duplicate a filter id in the policy's array. */
    public void testApplyIsIdempotentForTheFilterArray() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"filters\":"
                        + "[{\"id\":\"f1\",\"document\":\"{\\\"document\\\":{}}\"}]}}}",
                1L,
                1L);
        // The policy already lists f1, as it would after a previous apply.
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enrichments\":[],\"filters\":[\"f1\"]},"
                        + "\"hash\":{\"sha256\":\"x\"},\"space\":{\"name\":\"standard\"}}");
        stubBulkSucceeding(ArgumentCaptor.forClass(BulkRequest.class));

        String written = applyAndCaptureWrittenPolicy();

        assertEquals("f1 must appear exactly once", 1, written.split("\"f1\"", -1).length - 1);
    }

    /** An unparseable stored filter is skipped, and the rest are still restored. */
    public void testApplySkipsAnUnparseableStoredFilter() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"filters\":"
                        + "[{\"id\":\"bad\",\"document\":\"not json\"},"
                        + "{\"id\":\"good\",\"document\":\"{\\\"document\\\":{}}\"}]}}}",
                1L,
                1L);
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enrichments\":[],\"filters\":[]},"
                        + "\"hash\":{\"sha256\":\"x\"},\"space\":{\"name\":\"standard\"}}");
        ArgumentCaptor<BulkRequest> bulkCaptor = ArgumentCaptor.forClass(BulkRequest.class);
        stubBulkSucceeding(bulkCaptor);

        String written = applyAndCaptureWrittenPolicy();

        assertEquals("only the parseable one is restored", 1, bulkCaptor.getValue().numberOfActions());
        assertEquals("good", bulkCaptor.getValue().requests().get(0).id());
        assertTrue(written.contains("\"good\""));
        assertFalse(written.contains("\"bad\""));
    }

    /**
     * A missing policy is not an error. The registry is durable, so the next sync applies the
     * overrides; failing here would abort a sync for something that self-heals.
     */
    public void testApplyDoesNothingWhenThePolicyIsMissing() {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"policy\":{\"enabled\":false},\"filters\":[]}}}",
                1L,
                1L);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Map<String, Object>>>getArgument(1).onResponse(null);
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(any(), any());

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.apply("standard", future);
        future.actionGet();

        verify(this.client, never()).index(any(IndexRequest.class), any());
    }

    /** The restored policy is written under the real document id, not the logical one. */
    public void testApplyWritesUnderTheRealDocumentId() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"policy\":{\"enabled\":false},\"filters\":[]}}}",
                1L,
                1L);
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enrichments\":[],\"filters\":[]},"
                        + "\"hash\":{\"sha256\":\"x\"},\"space\":{\"name\":\"standard\"}}");

        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        stubIndexSucceeding(captor);

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.apply("standard", future);
        future.actionGet();

        assertEquals("real-policy-id", captor.getValue().id());
        assertEquals(Constants.INDEX_POLICIES, captor.getValue().index());
    }

    /** The space and offset the rebuild wrote must survive the merge untouched. */
    public void testApplyPreservesTheSpaceAndOffset() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"policy\":{\"enabled\":false},\"filters\":[]}}}",
                1L,
                1L);
        stubRebuiltPolicy(
                "{\"document\":{\"id\":\"p1\",\"enrichments\":[],\"filters\":[]},"
                        + "\"hash\":{\"sha256\":\"x\"},\"space\":{\"name\":\"standard\"},\"offset\":640}");

        String written = applyAndCaptureWrittenPolicy();

        assertTrue(written.contains("\"space\""));
        assertTrue(written.contains("\"standard\""));
        assertTrue(written.contains("640"));
    }

    // --- apply: integrations -----------------------------------------------------------------

    private static final String REBUILT_POLICY =
            "{\"document\":{\"id\":\"p1\",\"enrichments\":[],\"filters\":[]},"
                    + "\"hash\":{\"sha256\":\"x\"},\"space\":{\"name\":\"standard\"}}";

    /**
     * Stubs the integration documents, keyed by logical id. Their real {@code _id} is {@code
     * real-<logical id>}, so a test can tell the two apart; an id absent from the map resolves to
     * nothing, as a catalogue that stopped publishing it would.
     *
     * <p>Call after {@link #stubRebuiltPolicy(String)}: it re-stubs {@code findDocumentIdAsync} for
     * both indices.
     */
    @SuppressWarnings("unchecked")
    private void stubIntegrations(Map<String, String> sourcesByLogicalId) {
        doAnswer(
                        invocation -> {
                            String index = invocation.getArgument(0);
                            String logicalId = invocation.getArgument(2);
                            ActionListener<String> l = invocation.getArgument(3);
                            if (!Constants.INDEX_INTEGRATIONS.equals(index)) {
                                l.onResponse("real-policy-id");
                            } else {
                                l.onResponse(
                                        sourcesByLogicalId.containsKey(logicalId) ? "real-" + logicalId : null);
                            }
                            return null;
                        })
                .when(this.spaceService)
                .findDocumentIdAsync(any(), any(), any(), any());

        doAnswer(
                        invocation -> {
                            String realId = invocation.getArgument(1);
                            ActionListener<Map<String, Object>> l = invocation.getArgument(2);
                            String source = sourcesByLogicalId.get(realId.replaceFirst("^real-", ""));
                            l.onResponse(
                                    source == null
                                            ? null
                                            : new ObjectMapper()
                                                    .readValue(source, new TypeReference<Map<String, Object>>() {}));
                            return null;
                        })
                .when(this.spaceService)
                .getDocumentAsync(any(), any(), any(ActionListener.class));
    }

    private static String integrationSource(String id, boolean enabled) {
        return "{\"document\":{\"id\":\""
                + id
                + "\",\"enabled\":"
                + enabled
                + ",\"title\":\"An integration\"},"
                + "\"hash\":{\"sha256\":\"stale\"},\"space\":{\"name\":\"standard\"}}";
    }

    /** The user's choice is written onto the integration document, under its real _id. */
    public void testApplySetsTheIntegrationEnabledFlag() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"integrations\":{\"i1\":{\"enabled\":false}}}}}",
                1L,
                1L);
        stubRebuiltPolicy(REBUILT_POLICY);
        stubIntegrations(Map.of("i1", integrationSource("i1", true)));
        ArgumentCaptor<BulkRequest> bulkCaptor = ArgumentCaptor.forClass(BulkRequest.class);
        stubBulkSucceeding(bulkCaptor);

        applyAndCaptureWrittenPolicy();

        DocWriteRequest<?> write = bulkCaptor.getValue().requests().get(0);
        assertEquals(Constants.INDEX_INTEGRATIONS, write.index());
        assertEquals("real-i1", write.id());
        assertTrue(
                "the user's choice must be materialised on the document",
                ((IndexRequest) write).source().utf8ToString().contains("\"enabled\":false"));
    }

    /**
     * The integration's own hash must be recomputed. The space hash is built from the stored hash of
     * every integration, and the engine reload is gated on the space hash, so leaving a stale one
     * behind can stop peer nodes from ever reloading.
     */
    public void testApplyRecomputesTheIntegrationHash() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"integrations\":{\"i1\":{\"enabled\":false}}}}}",
                1L,
                1L);
        stubRebuiltPolicy(REBUILT_POLICY);
        stubIntegrations(Map.of("i1", integrationSource("i1", true)));
        ArgumentCaptor<BulkRequest> bulkCaptor = ArgumentCaptor.forClass(BulkRequest.class);
        stubBulkSucceeding(bulkCaptor);

        applyAndCaptureWrittenPolicy();

        String written =
                ((IndexRequest) bulkCaptor.getValue().requests().get(0)).source().utf8ToString();
        assertFalse("the stale hash must not survive", written.contains("stale"));
        assertTrue(written.contains("\"sha256\""));
    }

    /** An integration the catalogue no longer publishes is skipped, and the rest still apply. */
    public void testApplySkipsAnIntegrationTheCatalogueNoLongerPublishes() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"integrations\":"
                        + "{\"gone\":{\"enabled\":false},\"i2\":{\"enabled\":false}}}}}",
                1L,
                1L);
        stubRebuiltPolicy(REBUILT_POLICY);
        stubIntegrations(Map.of("i2", integrationSource("i2", true)));
        ArgumentCaptor<BulkRequest> bulkCaptor = ArgumentCaptor.forClass(BulkRequest.class);
        stubBulkSucceeding(bulkCaptor);

        applyAndCaptureWrittenPolicy();

        assertEquals("only the one that still exists", 1, bulkCaptor.getValue().numberOfActions());
        assertEquals("real-i2", bulkCaptor.getValue().requests().get(0).id());
    }

    /** An integration already in the user's state needs no write. */
    public void testApplyLeavesAnIntegrationAlreadyInTheUsersStateAlone() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"integrations\":{\"i1\":{\"enabled\":false}}}}}",
                1L,
                1L);
        stubRebuiltPolicy(REBUILT_POLICY);
        stubIntegrations(Map.of("i1", integrationSource("i1", false)));

        applyAndCaptureWrittenPolicy();

        verify(this.client, never()).bulk(any(BulkRequest.class), any());
    }

    /**
     * Apply must not resolve until the integration write has landed. The sync recomputes the space
     * hash as soon as apply returns, and a hash taken before the write would describe content that
     * never existed on disk.
     */
    public void testApplyDoesNotResolveUntilTheIntegrationsAreWritten() throws Exception {
        stubRegistryPresent(
                "{\"user_overrides\":{\"standard\":{\"integrations\":{\"i1\":{\"enabled\":false}}}}}",
                1L,
                1L);
        stubRebuiltPolicy(REBUILT_POLICY);
        stubIntegrations(Map.of("i1", integrationSource("i1", true)));
        stubIndexSucceeding(ArgumentCaptor.forClass(IndexRequest.class));

        List<ActionListener<BulkResponse>> pending = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            pending.add(invocation.getArgument(1));
                            return null;
                        })
                .when(this.client)
                .bulk(any(BulkRequest.class), any());

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.apply("standard", future);

        assertFalse("apply resolved before the integration write landed", future.isDone());
        pending.get(0).onResponse(mock(BulkResponse.class));
        assertTrue(future.isDone());
    }

    // --- Rules --------------------------------------------------------------------------------

    /** Disabling a rule records it under its id, with the offset it had. */
    public void testSetRuleEnabledFalseRecordsTheRuleWithItsOffset() {
        UserOverrides updated =
                UserOverridesService.setRuleEnabled("r1", false, 42L)
                        .apply(new UserOverrides(null, null, null, null));

        assertEquals(1, updated.getRules().size());
        assertEquals("r1", updated.getRules().get(0).getId());
        assertEquals(Long.valueOf(42L), updated.getRules().get(0).getOffset());
    }

    /**
     * Enabling a rule removes its entry: only disabled rules are recorded, so CTI decides again. The
     * other disabled rules stay.
     */
    public void testSetRuleEnabledTrueRemovesOnlyThatEntry() {
        UserOverrides current =
                new UserOverrides(
                        null,
                        null,
                        null,
                        new ArrayList<>(
                                List.of(
                                        new UserOverrides.RuleOverride("r1", 1L),
                                        new UserOverrides.RuleOverride("r2", 2L))));

        UserOverrides updated = UserOverridesService.setRuleEnabled("r1", true, 9L).apply(current);

        assertEquals(1, updated.getRules().size());
        assertEquals("r2", updated.getRules().get(0).getId());
        assertEquals("the input must not be mutated", 2, current.getRules().size());
    }

    /** Disabling a rule again records the offset it has now, once. */
    public void testSetRuleEnabledFalseReplacesAnExistingEntry() {
        UserOverrides current =
                new UserOverrides(
                        null, null, null, new ArrayList<>(List.of(new UserOverrides.RuleOverride("r1", 1L))));

        UserOverrides updated = UserOverridesService.setRuleEnabled("r1", false, 5L).apply(current);

        assertEquals(1, updated.getRules().size());
        assertEquals(Long.valueOf(5L), updated.getRules().get(0).getOffset());
    }

    /** A rule decision leaves the policy, the filters and the integrations as they were. */
    public void testSetRuleEnabledKeepsTheOtherSections() {
        UserOverrides.PolicySettings policy =
                new UserOverrides.PolicySettings(Boolean.FALSE, null, null, null);
        List<UserOverrides.StoredFilter> filters =
                List.of(new UserOverrides.StoredFilter("f1", "{\"id\":\"f1\"}"));
        List<UserOverrides.IntegrationOverride> integrations =
                List.of(new UserOverrides.IntegrationOverride("i1", Boolean.FALSE, null));

        UserOverrides updated =
                UserOverridesService.setRuleEnabled("r1", false, null)
                        .apply(new UserOverrides(policy, filters, integrations, null));

        assertSame(policy, updated.getPolicy());
        assertEquals(filters, updated.getFilters());
        assertEquals(integrations, updated.getIntegrations());
    }

    /** The other mutators keep the disabled rules: every section shares one registry document. */
    public void testOtherMutatorsKeepTheDisabledRules() {
        UserOverrides current =
                new UserOverrides(
                        null, null, null, new ArrayList<>(List.of(new UserOverrides.RuleOverride("r1", 1L))));

        assertEquals(1, UserOverridesService.storeFilter("f1", "{}").apply(current).getRules().size());
        assertEquals(1, UserOverridesService.removeFilter("f1").apply(current).getRules().size());
        assertEquals(
                1,
                UserOverridesService.setIntegrationEnabled("i1", false).apply(current).getRules().size());
    }

    private static String ruleSource(String id, boolean enabled) {
        return "{\"document\":{\"id\":\""
                + id
                + "\",\"enabled\":"
                + enabled
                + ",\"detection\":{\"condition\":\"selection\"}},"
                + "\"offset\":42,\"hash\":{\"sha256\":\"stale\"},\"space\":{\"name\":\"standard\"}}";
    }

    /**
     * Stubs the rules search of {@code apply} with the given stored rules, keyed by their logical id,
     * each stored under {@code real-<id>}. Returns the captor of the search request.
     */
    private ArgumentCaptor<SearchRequest> stubRules(Map<String, String> sourcesByLogicalId) {
        SearchHit[] hits =
                sourcesByLogicalId.entrySet().stream()
                        .map(
                                entry -> {
                                    SearchHit hit = new SearchHit(0, "real-" + entry.getKey(), null, null);
                                    hit.sourceRef(new BytesArray(entry.getValue()));
                                    return hit;
                                })
                        .toArray(SearchHit[]::new);
        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits())
                .thenReturn(
                        new SearchHits(hits, new TotalHits(hits.length, TotalHits.Relation.EQUAL_TO), 1.0f));
        ArgumentCaptor<SearchRequest> captor = ArgumentCaptor.forClass(SearchRequest.class);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(response);
                            return null;
                        })
                .when(this.client)
                .search(captor.capture(), any());
        return captor;
    }

    private static final String REGISTRY_WITH_DISABLED_RULE =
            "{\"user_overrides\":{\"standard\":{\"rules\":{\"r1\":{\"enabled\":false,\"offset\":7}}}}}";

    /**
     * A recorded rule is disabled again on the document the rebuild wrote, under its real _id. The
     * rest of the stored document, its CTI offset included, passes through, and its hash is
     * recomputed.
     */
    public void testApplyDisablesARecordedRule() throws Exception {
        stubRegistryPresent(REGISTRY_WITH_DISABLED_RULE, 1L, 1L);
        stubRebuiltPolicy(REBUILT_POLICY);
        ArgumentCaptor<SearchRequest> search = stubRules(Map.of("r1", ruleSource("r1", true)));
        ArgumentCaptor<BulkRequest> bulkCaptor = ArgumentCaptor.forClass(BulkRequest.class);
        stubBulkSucceeding(bulkCaptor);

        applyAndCaptureWrittenPolicy();

        assertEquals(Constants.INDEX_RULES, search.getValue().indices()[0]);
        String query = search.getValue().source().query().toString();
        assertTrue("the search must be scoped to the space", query.contains("standard"));
        assertTrue(query.contains("r1"));

        IndexRequest write = (IndexRequest) bulkCaptor.getValue().requests().get(0);
        assertEquals(Constants.INDEX_RULES, write.index());
        assertEquals("real-r1", write.id());
        JsonNode written = MAPPER.readTree(write.source().utf8ToString());
        assertFalse(written.path("document").path("enabled").asBoolean(true));
        assertEquals(
                "selection", written.path("document").path("detection").path("condition").asText());
        assertEquals("the CTI offset of the rule must be kept", 42L, written.path("offset").asLong());
        assertEquals("standard", written.path("space").path("name").asText());
        assertNotEquals("stale", written.path("hash").path("sha256").asText());
    }

    /** A rule whose document already says disabled needs no write. */
    public void testApplyLeavesARuleAlreadyDisabledAlone() throws Exception {
        stubRegistryPresent(REGISTRY_WITH_DISABLED_RULE, 1L, 1L);
        stubRebuiltPolicy(REBUILT_POLICY);
        stubRules(Map.of("r1", ruleSource("r1", false)));

        applyAndCaptureWrittenPolicy();

        verify(this.client, never()).bulk(any(BulkRequest.class), any());
    }

    /**
     * A recorded rule CTI no longer publishes is skipped, and its entry stays in the registry, so it
     * is disabled again if the rule comes back.
     */
    public void testApplyKeepsTheEntryOfARuleCtiNoLongerPublishes() throws Exception {
        stubRegistryPresent(REGISTRY_WITH_DISABLED_RULE, 1L, 1L);
        stubRebuiltPolicy(REBUILT_POLICY);
        stubRules(Map.of());
        ArgumentCaptor<IndexRequest> indexCaptor = ArgumentCaptor.forClass(IndexRequest.class);
        stubIndexSucceeding(indexCaptor);

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.apply("standard", future);
        future.actionGet();

        verify(this.client, never()).bulk(any(BulkRequest.class), any());
        for (IndexRequest write : indexCaptor.getAllValues()) {
            assertNotEquals(
                    "the registry must not be rewritten", Constants.USER_OVERRIDES_DOC_ID, write.id());
        }
    }

    /**
     * Apply must not resolve until the rule writes have landed: the sync sends the rules to Security
     * Analytics right after it, and a rule read before the write would reach the detectors enabled.
     */
    public void testApplyDoesNotResolveUntilTheRulesAreWritten() throws Exception {
        stubRegistryPresent(REGISTRY_WITH_DISABLED_RULE, 1L, 1L);
        stubRebuiltPolicy(REBUILT_POLICY);
        stubRules(Map.of("r1", ruleSource("r1", true)));
        stubIndexSucceeding(ArgumentCaptor.forClass(IndexRequest.class));

        List<ActionListener<BulkResponse>> pending = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            pending.add(invocation.getArgument(1));
                            return null;
                        })
                .when(this.client)
                .bulk(any(BulkRequest.class), any());

        PlainActionFuture<Void> future = PlainActionFuture.newFuture();
        this.service.apply("standard", future);

        assertFalse("apply resolved before the rule write landed", future.isDone());
        pending.get(0).onResponse(mock(BulkResponse.class));
        assertTrue(future.isDone());
    }

    /** Restoring a rule's entry puts back exactly what it had: the entry with its offset, or none. */
    public void testRestoreRulePutsBackThePreviousEntry() {
        UserOverrides current =
                new UserOverrides(
                        null,
                        null,
                        null,
                        new ArrayList<>(
                                List.of(
                                        new UserOverrides.RuleOverride("r1", 9L),
                                        new UserOverrides.RuleOverride("r2", 2L))));

        UserOverrides restored =
                UserOverridesService.restoreRule("r1", new UserOverrides.RuleOverride("r1", 1L))
                        .apply(current);
        UserOverrides removed = UserOverridesService.restoreRule("r1", null).apply(current);

        assertEquals(
                Long.valueOf(1L),
                restored.getRules().stream()
                        .filter(entry -> "r1".equals(entry.getId()))
                        .findFirst()
                        .orElseThrow()
                        .getOffset());
        assertEquals(2, restored.getRules().size());
        assertEquals(
                List.of("r2"), removed.getRules().stream().map(UserOverrides.RuleOverride::getId).toList());
    }
}
