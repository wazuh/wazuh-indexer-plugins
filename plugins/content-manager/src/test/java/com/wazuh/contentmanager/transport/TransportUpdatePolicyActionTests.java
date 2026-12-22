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
package com.wazuh.contentmanager.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.common.SuppressForbidden;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.io.IOException;
import java.lang.reflect.Field;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;

import com.wazuh.contentmanager.action.MessageStatusResponse;
import com.wazuh.contentmanager.action.UpdatePolicyRequest;
import com.wazuh.contentmanager.cti.catalog.model.UserOverrides;
import com.wazuh.contentmanager.cti.catalog.service.SpaceService;
import com.wazuh.contentmanager.cti.catalog.service.UserOverridesService;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import org.mockito.ArgumentCaptor;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link TransportUpdatePolicyAction}'s {@code metadata.date}/{@code
 * metadata.modified} handling: unlike the shared {@code Resource.setCreationTime}/{@code
 * setLastModificationTime} helpers used by other resource types, policy updates merge these fields
 * inline against the existing document rather than through that shared code path.
 */
public class TransportUpdatePolicyActionTests extends OpenSearchTestCase {

    private static final String EXISTING_CREATION_DATE = "2020-01-01T00:00:00.000Z";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private Client client;
    private SpaceService spaceService;
    private UserOverridesService overridesService;
    private TransportUpdatePolicyAction action;
    private IndexResponse indexResponse;

    @SuppressWarnings("unchecked")
    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        clearPluginSettingsInstance();
        PluginSettings.getInstance(Settings.EMPTY);

        this.client = mock(Client.class);
        ThreadPool threadPool = mock(ThreadPool.class);
        // The content writes are sent with the caller's context stashed.
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        when(this.client.threadPool()).thenReturn(threadPool);
        this.spaceService = mock(SpaceService.class);
        this.overridesService = mock(UserOverridesService.class);
        this.indexResponse = mock(IndexResponse.class);

        this.action =
                new TransportUpdatePolicyAction(
                        mock(TransportService.class),
                        mock(ActionFilters.class),
                        this.spaceService,
                        this.client,
                        this.overridesService);

        // Recording an override succeeds by default, so the tests that predate the registry are
        // unaffected by it.
        doAnswer(
                        invocation -> {
                            ActionListener<Void> l = invocation.getArgument(2);
                            l.onResponse(null);
                            return null;
                        })
                .when(this.overridesService)
                .update(any(), any(), any(ActionListener.class));

        when(this.spaceService.getKnownEnrichmentTypes()).thenReturn(Collections.emptySet());
        when(this.indexResponse.getId()).thenReturn("draft-doc-id");

        doAnswer(
                        invocation -> {
                            ActionListener<String> l = invocation.getArgument(3);
                            l.onResponse("draft-doc-id");
                            return null;
                        })
                .when(this.spaceService)
                .findDocumentIdAsync(any(), any(), any(), any(ActionListener.class));

        doAnswer(
                        invocation -> {
                            ActionListener<IndexResponse> l = invocation.getArgument(1);
                            l.onResponse(this.indexResponse);
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any(ActionListener.class));

        doAnswer(
                        invocation -> {
                            ActionListener<Set<String>> l = invocation.getArgument(1);
                            l.onResponse(Collections.emptySet());
                            return null;
                        })
                .when(this.spaceService)
                .calculateAndUpdate(any(), any(ActionListener.class));
    }

    @After
    public void tearDown() throws Exception {
        clearPluginSettingsInstance();
        super.tearDown();
    }

    @SuppressForbidden(reason = "Unit test reset")
    private static void clearPluginSettingsInstance() throws Exception {
        Field instance = PluginSettings.class.getDeclaredField("INSTANCE");
        instance.setAccessible(true);
        instance.set(null, null);
    }

    /** Builds the {@code getPolicy()} return value: a draft policy with a known creation date. */
    private Map<String, Object> currentDraftPolicy() {
        Map<String, Object> metadata = new HashMap<>();
        metadata.put(Constants.KEY_DATE, EXISTING_CREATION_DATE);
        metadata.put(Constants.KEY_TITLE, "Existing policy");
        metadata.put(Constants.KEY_AUTHOR, "Wazuh Inc.");
        metadata.put(Constants.KEY_DESCRIPTION, "Existing description");
        metadata.put(Constants.KEY_DOCUMENTATION, "");
        metadata.put(Constants.KEY_REFERENCES, Collections.emptyList());

        Map<String, Object> document = new HashMap<>();
        document.put(Constants.KEY_ID, "policy-doc-id");
        document.put(Constants.KEY_METADATA, metadata);
        document.put(Constants.KEY_INTEGRATIONS, Collections.emptyList());
        document.put(Constants.KEY_FILTERS, Collections.emptyList());

        Map<String, Object> policy = new HashMap<>();
        policy.put(Constants.KEY_DOCUMENT, document);
        return policy;
    }

    private String draftUpdateBody(String modifiedField) {
        String modifiedLine = modifiedField == null ? "" : "\"modified\": \"" + modifiedField + "\",";
        return "{"
                + "\"type\": \"policy\","
                + "\"resource\": {"
                + "\"root_decoder\": \"\","
                + "\"integrations\": [],"
                + "\"filters\": [],"
                + "\"enrichments\": [],"
                + "\"enabled\": true,"
                + "\"index_unclassified_events\": false,"
                + "\"index_discarded_events\": false,"
                + "\"metadata\": {"
                + "\"title\": \"Updated policy\","
                + modifiedLine
                + "\"author\": \"Test\","
                + "\"description\": \"Updated description\","
                + "\"documentation\": \"\","
                + "\"references\": []"
                + "}"
                + "}"
                + "}";
    }

    /** Captures the {@code document.metadata} node actually sent to the indexing client. */
    private JsonNode capturedIndexedMetadata() throws Exception {
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client).index(captor.capture(), any(ActionListener.class));
        JsonNode source = MAPPER.readTree(captor.getValue().source().utf8ToString());
        return source.path(Constants.KEY_DOCUMENT).path(Constants.KEY_METADATA);
    }

    public void testUpdatePolicy_honorsCallerSuppliedModified() throws Exception {
        doAnswer(
                        invocation -> {
                            ActionListener<Map<String, Object>> l = invocation.getArgument(1);
                            l.onResponse(currentDraftPolicy());
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(any(), any(ActionListener.class));

        String callerModified = "2021-05-05T00:00:00.000Z";
        UpdatePolicyRequest request = new UpdatePolicyRequest("draft", draftUpdateBody(callerModified));

        @SuppressWarnings("unchecked")
        ActionListener<MessageStatusResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.OK, response.getStatus());
                                    return true;
                                }));

        JsonNode metadata = capturedIndexedMetadata();
        Assert.assertEquals(
                "Caller-supplied 'modified' should be honored",
                callerModified,
                metadata.path(Constants.KEY_MODIFIED).asText());
        Assert.assertEquals(
                "'date' should always be preserved from the existing document, never the request body",
                EXISTING_CREATION_DATE,
                metadata.path(Constants.KEY_DATE).asText());
    }

    public void testUpdatePolicy_generatesModifiedWhenAbsent() throws Exception {
        doAnswer(
                        invocation -> {
                            ActionListener<Map<String, Object>> l = invocation.getArgument(1);
                            l.onResponse(currentDraftPolicy());
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(any(), any(ActionListener.class));

        UpdatePolicyRequest request = new UpdatePolicyRequest("draft", draftUpdateBody(null));

        @SuppressWarnings("unchecked")
        ActionListener<MessageStatusResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.OK, response.getStatus());
                                    return true;
                                }));

        JsonNode metadata = capturedIndexedMetadata();
        Assert.assertFalse(
                "'modified' should be generated when absent from the request",
                metadata.path(Constants.KEY_MODIFIED).asText("").isBlank());
        Assert.assertEquals(
                "'date' should always be preserved from the existing document",
                EXISTING_CREATION_DATE,
                metadata.path(Constants.KEY_DATE).asText());
    }

    // --- User overrides registry -------------------------------------------------------------

    private static final List<String> CTI_ENRICHMENTS =
            List.of(
                    "geo", "connection", "url_full", "url_domain", "hash_md5", "hash_sha1", "hash_sha256");

    /** Stubs {@code getPolicy()} with a standard policy holding the given enrichments. */
    @SuppressWarnings("unchecked")
    private void stubStandardPolicy(List<String> storedEnrichments) {
        Map<String, Object> policy = currentDraftPolicy();
        Map<String, Object> document = (Map<String, Object>) policy.get(Constants.KEY_DOCUMENT);
        document.put(Constants.KEY_ENRICHMENTS, storedEnrichments);

        // Any enrichment absent from this set is rejected with 400 before the merge runs.
        when(this.spaceService.getKnownEnrichmentTypes()).thenReturn(Set.copyOf(CTI_ENRICHMENTS));

        doAnswer(
                        invocation -> {
                            ActionListener<Map<String, Object>> l = invocation.getArgument(1);
                            l.onResponse(policy);
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(any(), any(ActionListener.class));
    }

    /** A standard-space update body carrying exactly the given enrichments. */
    private static String standardUpdateBody(List<String> enrichments) {
        String quoted =
                enrichments.stream().map(e -> "\"" + e + "\"").reduce((a, b) -> a + ", " + b).orElse("");
        return "{"
                + "\"type\": \"policy\","
                + "\"resource\": {"
                + "\"root_decoder\": \"\","
                + "\"integrations\": [],"
                + "\"filters\": [],"
                + "\"enrichments\": ["
                + quoted
                + "],"
                + "\"enabled\": true,"
                + "\"index_unclassified_events\": true,"
                + "\"index_discarded_events\": false,"
                + "\"metadata\": {"
                + "\"title\": \"Existing policy\","
                + "\"author\": \"Wazuh Inc.\","
                + "\"description\": \"Existing description\","
                + "\"documentation\": \"\","
                + "\"references\": []"
                + "}"
                + "}"
                + "}";
    }

    /** Runs a standard-space update and returns the mutator handed to the registry. */
    @SuppressWarnings("unchecked")
    private UnaryOperator<UserOverrides> captureRecordedMutator(List<String> incomingEnrichments) {
        this.action.doExecute(
                mock(Task.class),
                new UpdatePolicyRequest("standard", standardUpdateBody(incomingEnrichments)),
                mock(ActionListener.class));

        ArgumentCaptor<UnaryOperator<UserOverrides>> captor =
                ArgumentCaptor.forClass(UnaryOperator.class);
        verify(this.overridesService).update(any(), captor.capture(), any(ActionListener.class));
        return captor.getValue();
    }

    /**
     * Saving the standard policy records all four settings, the enrichments as the types the request
     * left out.
     */
    public void testStandardUpdateRecordsAllFourSettings() {
        stubStandardPolicy(CTI_ENRICHMENTS);

        // The client sends six of the seven, dropping "geo".
        List<String> incoming =
                List.of("connection", "url_full", "url_domain", "hash_md5", "hash_sha1", "hash_sha256");
        UserOverrides recorded =
                captureRecordedMutator(incoming)
                        .apply(
                                new UserOverrides(null, new java.util.ArrayList<>(), new java.util.ArrayList<>()));

        Assert.assertEquals(Boolean.TRUE, recorded.getPolicy().getEnabled());
        Assert.assertEquals(Boolean.TRUE, recorded.getPolicy().getIndexUnclassifiedEvents());
        Assert.assertEquals(Boolean.FALSE, recorded.getPolicy().getIndexDiscardedEvents());
        Assert.assertEquals(List.of("geo"), recorded.getPolicy().getDisabledEnrichments());
    }

    /** Sending a type turned off in an earlier save turns it back on. */
    public void testSendingATypeTurnedOffEarlierTurnsItBackOn() {
        List<String> withoutGeo =
                List.of("connection", "url_full", "url_domain", "hash_md5", "hash_sha1", "hash_sha256");
        stubStandardPolicy(withoutGeo);

        UserOverrides priorState =
                new UserOverrides(
                        new UserOverrides.PolicySettings(
                                Boolean.TRUE, Boolean.TRUE, Boolean.FALSE, List.of("geo")),
                        new java.util.ArrayList<>(),
                        new java.util.ArrayList<>());

        // The user re-checks "geo": the body carries all seven again.
        UserOverrides recorded = captureRecordedMutator(CTI_ENRICHMENTS).apply(priorState);

        Assert.assertEquals(List.of(), recorded.getPolicy().getDisabledEnrichments());
    }

    /**
     * A type turned off in an earlier save is no longer in the stored policy, so the request cannot
     * leave it out; it stays off, next to the one this save turns off.
     */
    public void testATypeTurnedOffEarlierStaysOff() {
        List<String> withoutGeo =
                List.of("connection", "url_full", "url_domain", "hash_md5", "hash_sha1", "hash_sha256");
        stubStandardPolicy(withoutGeo);

        UserOverrides priorState =
                new UserOverrides(
                        new UserOverrides.PolicySettings(
                                Boolean.TRUE, Boolean.TRUE, Boolean.FALSE, List.of("geo")),
                        new java.util.ArrayList<>(),
                        new java.util.ArrayList<>());

        // The user now also unchecks "connection".
        UserOverrides recorded =
                captureRecordedMutator(
                                List.of("url_full", "url_domain", "hash_md5", "hash_sha1", "hash_sha256"))
                        .apply(priorState);

        Assert.assertEquals(
                List.of("connection", "geo"), recorded.getPolicy().getDisabledEnrichments());
    }

    /**
     * A type turned off that CTI no longer publishes stays recorded, so it is still off when CTI
     * publishes it again.
     */
    public void testATypeTurnedOffThatCtiNoLongerPublishesStaysRecorded() {
        stubStandardPolicy(CTI_ENRICHMENTS);

        UserOverrides priorState =
                new UserOverrides(
                        new UserOverrides.PolicySettings(
                                Boolean.TRUE, Boolean.TRUE, Boolean.FALSE, List.of("retired")),
                        new java.util.ArrayList<>(),
                        new java.util.ArrayList<>());

        UserOverrides recorded = captureRecordedMutator(CTI_ENRICHMENTS).apply(priorState);

        Assert.assertEquals(List.of("retired"), recorded.getPolicy().getDisabledEnrichments());
    }

    /**
     * Saving over a legacy override (the list kept) converts it: the known types missing from that
     * list stay off, although the stored policy no longer names them.
     */
    public void testASaveConvertsALegacyOverride() {
        List<String> withoutGeo =
                List.of("connection", "url_full", "url_domain", "hash_md5", "hash_sha1", "hash_sha256");
        stubStandardPolicy(withoutGeo);

        UserOverrides priorState =
                new UserOverrides(
                        UserOverrides.PolicySettings.legacy(
                                Boolean.TRUE, Boolean.TRUE, Boolean.FALSE, withoutGeo),
                        new java.util.ArrayList<>(),
                        new java.util.ArrayList<>());

        UserOverrides recorded = captureRecordedMutator(withoutGeo).apply(priorState);

        Assert.assertFalse(recorded.getPolicy().isLegacy());
        Assert.assertEquals(List.of("geo"), recorded.getPolicy().getDisabledEnrichments());
    }

    /** The filters already stored in the registry survive a policy save untouched. */
    public void testRecordingPolicySettingsKeepsTheStoredFilters() {
        stubStandardPolicy(CTI_ENRICHMENTS);

        UserOverrides priorState =
                new UserOverrides(
                        null,
                        new java.util.ArrayList<>(
                                List.of(new UserOverrides.StoredFilter("f1", "{\"document\":{}}"))),
                        new java.util.ArrayList<>());

        UserOverrides recorded = captureRecordedMutator(CTI_ENRICHMENTS).apply(priorState);

        Assert.assertEquals(1, recorded.getFilters().size());
        Assert.assertEquals("f1", recorded.getFilters().get(0).getId());
    }

    /** A draft-space update records nothing: draft is never rebuilt from CTI. */
    @SuppressWarnings("unchecked")
    public void testDraftUpdateDoesNotTouchTheRegistry() {
        doAnswer(
                        invocation -> {
                            ActionListener<Map<String, Object>> l = invocation.getArgument(1);
                            l.onResponse(currentDraftPolicy());
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(any(), any(ActionListener.class));

        this.action.doExecute(
                mock(Task.class),
                new UpdatePolicyRequest("draft", draftUpdateBody(null)),
                mock(ActionListener.class));

        verify(this.overridesService, never()).update(any(), any(), any(ActionListener.class));
    }

    /**
     * A registry write failure must not fail the user's update: the policy has already been indexed,
     * so the request succeeded. The failure is logged and the response stays OK.
     */
    @SuppressWarnings("unchecked")
    public void testUpdateStillSucceedsWhenRecordingFails() {
        stubStandardPolicy(CTI_ENRICHMENTS);
        doAnswer(
                        invocation -> {
                            ActionListener<Void> l = invocation.getArgument(2);
                            l.onFailure(new RuntimeException("registry unavailable"));
                            return null;
                        })
                .when(this.overridesService)
                .update(any(), any(), any(ActionListener.class));

        ActionListener<MessageStatusResponse> listener = mock(ActionListener.class);
        this.action.doExecute(
                mock(Task.class),
                new UpdatePolicyRequest("standard", standardUpdateBody(CTI_ENRICHMENTS)),
                listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.OK, response.getStatus());
                                    return true;
                                }));
    }

    /** A standard-space update body that changes only the flags and names no list at all. */
    private static final String FLAGS_ONLY_BODY =
            "{\"resource\": {"
                    + "\"enabled\": true,"
                    + "\"index_unclassified_events\": false,"
                    + "\"index_discarded_events\": false"
                    + "}}";

    /** Runs a standard-space update with the given body and returns the mutator it recorded. */
    @SuppressWarnings("unchecked")
    private UnaryOperator<UserOverrides> runStandardUpdate(String body) {
        ActionListener<MessageStatusResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), new UpdatePolicyRequest("standard", body), listener);
        verify(listener).onResponse(argThat(response -> response.getStatus() == RestStatus.OK));

        ArgumentCaptor<UnaryOperator<UserOverrides>> captor =
                ArgumentCaptor.forClass(UnaryOperator.class);
        verify(this.overridesService).update(any(), captor.capture(), any(ActionListener.class));
        return captor.getValue();
    }

    /** The lists of the policy document sent to the indexing client. */
    private JsonNode capturedIndexedDocument() throws Exception {
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client).index(captor.capture(), any(ActionListener.class));
        return MAPPER.readTree(captor.getValue().source().utf8ToString()).path(Constants.KEY_DOCUMENT);
    }

    private static List<String> textValues(JsonNode array) {
        List<String> values = new java.util.ArrayList<>();
        array.forEach(entry -> values.add(entry.asText()));
        return values;
    }

    /**
     * A request without {@code enrichments} keeps the ones the policy has and records no choice for
     * them, so CTI keeps deciding the list.
     */
    public void testOmittedEnrichmentsAreKeptAndNotRecorded() throws Exception {
        stubStandardPolicy(CTI_ENRICHMENTS);

        UserOverrides recorded =
                runStandardUpdate(FLAGS_ONLY_BODY)
                        .apply(
                                new UserOverrides(null, new java.util.ArrayList<>(), new java.util.ArrayList<>()));

        Assert.assertEquals(
                CTI_ENRICHMENTS, textValues(capturedIndexedDocument().path(Constants.KEY_ENRICHMENTS)));
        Assert.assertNull(recorded.getPolicy().getDisabledEnrichments());
        Assert.assertFalse(recorded.getPolicy().isLegacy());
        Assert.assertEquals(Boolean.FALSE, recorded.getPolicy().getIndexUnclassifiedEvents());
    }

    /** A JSON {@code null} is the same as leaving the field out. */
    public void testNullEnrichmentsAreKeptAndNotRecorded() throws Exception {
        stubStandardPolicy(CTI_ENRICHMENTS);

        String body = FLAGS_ONLY_BODY.replace("\"enabled\"", "\"enrichments\": null, \"enabled\"");
        UserOverrides recorded =
                runStandardUpdate(body)
                        .apply(
                                new UserOverrides(null, new java.util.ArrayList<>(), new java.util.ArrayList<>()));

        Assert.assertEquals(
                CTI_ENRICHMENTS, textValues(capturedIndexedDocument().path(Constants.KEY_ENRICHMENTS)));
        Assert.assertNull(recorded.getPolicy().getDisabledEnrichments());
    }

    /** A request without {@code enrichments} leaves an earlier recorded selection in place. */
    public void testOmittedEnrichmentsKeepTheSelectionAlreadyRecorded() {
        List<String> withoutGeo =
                List.of("connection", "url_full", "url_domain", "hash_md5", "hash_sha1", "hash_sha256");
        stubStandardPolicy(withoutGeo);

        UserOverrides priorState =
                new UserOverrides(
                        new UserOverrides.PolicySettings(
                                Boolean.TRUE, Boolean.TRUE, Boolean.FALSE, List.of("geo")),
                        new java.util.ArrayList<>(),
                        new java.util.ArrayList<>());

        UserOverrides recorded = runStandardUpdate(FLAGS_ONLY_BODY).apply(priorState);

        Assert.assertEquals(List.of("geo"), recorded.getPolicy().getDisabledEnrichments());
        Assert.assertEquals(Boolean.FALSE, recorded.getPolicy().getIndexUnclassifiedEvents());
    }

    /**
     * A request without {@code enrichments} leaves a legacy override as it is; it is converted on the
     * next apply or the next save that carries them.
     */
    public void testOmittedEnrichmentsKeepALegacyOverride() {
        List<String> withoutGeo =
                List.of("connection", "url_full", "url_domain", "hash_md5", "hash_sha1", "hash_sha256");
        stubStandardPolicy(withoutGeo);

        UserOverrides priorState =
                new UserOverrides(
                        UserOverrides.PolicySettings.legacy(
                                Boolean.TRUE, Boolean.TRUE, Boolean.FALSE, withoutGeo),
                        new java.util.ArrayList<>(),
                        new java.util.ArrayList<>());

        UserOverrides recorded = runStandardUpdate(FLAGS_ONLY_BODY).apply(priorState);

        Assert.assertTrue(recorded.getPolicy().isLegacy());
        Assert.assertEquals(withoutGeo, recorded.getPolicy().getLegacyEnrichments());
        Assert.assertEquals(Boolean.FALSE, recorded.getPolicy().getIndexUnclassifiedEvents());
    }

    /**
     * An empty list is still a choice: it clears the enrichments and turns off every type published
     * at that moment.
     */
    public void testEmptyEnrichmentsClearTheListAndAreRecorded() throws Exception {
        stubStandardPolicy(CTI_ENRICHMENTS);

        UserOverrides recorded =
                runStandardUpdate(standardUpdateBody(List.of()))
                        .apply(
                                new UserOverrides(null, new java.util.ArrayList<>(), new java.util.ArrayList<>()));

        Assert.assertTrue(capturedIndexedDocument().path(Constants.KEY_ENRICHMENTS).isEmpty());
        Assert.assertEquals(CTI_ENRICHMENTS, recorded.getPolicy().getDisabledEnrichments());
    }

    /** A request without {@code filters} keeps the policy's filters instead of being rejected. */
    @SuppressWarnings("unchecked")
    public void testOmittedFiltersAreKept() throws Exception {
        Map<String, Object> policy = currentDraftPolicy();
        ((Map<String, Object>) policy.get(Constants.KEY_DOCUMENT))
                .put(Constants.KEY_FILTERS, List.of("filter-one", "filter-two"));
        doAnswer(
                        invocation -> {
                            ActionListener<Map<String, Object>> l = invocation.getArgument(1);
                            l.onResponse(policy);
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(any(), any(ActionListener.class));

        runStandardUpdate(FLAGS_ONLY_BODY);

        Assert.assertEquals(
                List.of("filter-one", "filter-two"),
                textValues(capturedIndexedDocument().path(Constants.KEY_FILTERS)));
    }

    /** A draft update without the lists keeps the integrations, filters and enrichments it has. */
    @SuppressWarnings("unchecked")
    public void testDraftUpdateKeepsOmittedLists() throws Exception {
        Map<String, Object> policy = currentDraftPolicy();
        Map<String, Object> document = (Map<String, Object>) policy.get(Constants.KEY_DOCUMENT);
        document.put(Constants.KEY_INTEGRATIONS, List.of("integration-one"));
        document.put(Constants.KEY_FILTERS, List.of("filter-one"));
        document.put(Constants.KEY_ENRICHMENTS, List.of("geo"));
        doAnswer(
                        invocation -> {
                            ActionListener<Map<String, Object>> l = invocation.getArgument(1);
                            l.onResponse(policy);
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(any(), any(ActionListener.class));

        String body =
                draftUpdateBody(null)
                        .replace("\"integrations\": [],", "")
                        .replace("\"filters\": [],", "")
                        .replace("\"enrichments\": [],", "");
        ActionListener<MessageStatusResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), new UpdatePolicyRequest("draft", body), listener);

        verify(listener).onResponse(argThat(response -> response.getStatus() == RestStatus.OK));
        JsonNode indexed = capturedIndexedDocument();
        Assert.assertEquals(
                List.of("integration-one"), textValues(indexed.path(Constants.KEY_INTEGRATIONS)));
        Assert.assertEquals(List.of("filter-one"), textValues(indexed.path(Constants.KEY_FILTERS)));
        Assert.assertEquals(List.of("geo"), textValues(indexed.path(Constants.KEY_ENRICHMENTS)));
    }

    /**
     * A space name in upper case is accepted, and the lookup, the stored document, the document id
     * search and the hash recalculation all use the lowercase name every document is stored with.
     */
    @SuppressWarnings("unchecked")
    public void testUpperCaseDraftSpaceIsUpdatedUnderItsLowercaseName() throws Exception {
        doAnswer(
                        invocation -> {
                            ActionListener<Map<String, Object>> l = invocation.getArgument(1);
                            l.onResponse(this.currentDraftPolicy());
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(any(), any(ActionListener.class));

        ActionListener<MessageStatusResponse> listener = mock(ActionListener.class);
        this.action.doExecute(
                mock(Task.class), new UpdatePolicyRequest("DRAFT", this.draftUpdateBody(null)), listener);

        verify(listener).onResponse(argThat(response -> response.getStatus() == RestStatus.OK));
        verify(this.spaceService).getPolicy(eq("draft"), any(ActionListener.class));
        verify(this.spaceService)
                .findDocumentIdAsync(
                        eq(Constants.INDEX_POLICIES), eq("draft"), any(), any(ActionListener.class));
        verify(this.spaceService).calculateAndUpdate(eq(List.of("draft")), any(ActionListener.class));

        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client).index(captor.capture(), any(ActionListener.class));
        JsonNode indexed = MAPPER.readTree(captor.getValue().source().utf8ToString());
        Assert.assertEquals(
                "draft", indexed.path(Constants.KEY_SPACE).path(Constants.KEY_NAME).asText());
    }

    /**
     * A standard space name in mixed case recalculates the hash of the standard space, the change
     * that reloads it into the Engine.
     */
    @SuppressWarnings("unchecked")
    public void testMixedCaseStandardSpaceRecalculatesTheStandardHash() {
        this.stubStandardPolicy(CTI_ENRICHMENTS);

        ActionListener<MessageStatusResponse> listener = mock(ActionListener.class);
        this.action.doExecute(
                mock(Task.class),
                new UpdatePolicyRequest(
                        "Standard", TransportUpdatePolicyActionTests.standardUpdateBody(CTI_ENRICHMENTS)),
                listener);

        verify(listener).onResponse(argThat(response -> response.getStatus() == RestStatus.OK));
        verify(this.spaceService)
                .calculateAndUpdate(eq(List.of("standard")), any(ActionListener.class));
    }

    /** Runs an update with the given body and returns the single response it answers with. */
    @SuppressWarnings("unchecked")
    private MessageStatusResponse respondTo(String space, String body) {
        ActionListener<MessageStatusResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), new UpdatePolicyRequest(space, body), listener);
        ArgumentCaptor<MessageStatusResponse> captor =
                ArgumentCaptor.forClass(MessageStatusResponse.class);
        verify(listener).onResponse(captor.capture());
        return captor.getValue();
    }

    /**
     * A JSON {@code null} resource is refused as a missing field on both spaces, before anything is
     * read or written.
     */
    @SuppressWarnings("unchecked")
    public void testNullResourceIsAMissingField() {
        for (String space : List.of("draft", "standard")) {
            MessageStatusResponse response = this.respondTo(space, "{\"resource\": null}");
            Assert.assertEquals(space, RestStatus.BAD_REQUEST, response.getStatus());
            Assert.assertEquals(space, "Missing [resource] field.", response.getMessage());
        }
        verify(this.spaceService, never()).getKnownEnrichmentTypes();
        verify(this.spaceService, never()).getPolicy(any(), any(ActionListener.class));
        verify(this.client, never()).index(any(IndexRequest.class), any(ActionListener.class));
    }

    /** A missing resource and a resource that is not an object keep their own answers. */
    public void testOtherResourceChecksKeepTheirAnswers() {
        MessageStatusResponse missing = this.respondTo("draft", "{\"type\": \"policy\"}");
        Assert.assertEquals(RestStatus.BAD_REQUEST, missing.getStatus());
        Assert.assertEquals("Missing [resource] field.", missing.getMessage());

        for (String resource : List.of("7", "\"x\"", "\"\"")) {
            MessageStatusResponse response = this.respondTo("draft", "{\"resource\": " + resource + "}");
            Assert.assertEquals(resource, RestStatus.BAD_REQUEST, response.getStatus());
            Assert.assertEquals(resource, "Invalid request body.", response.getMessage());
        }
    }

    // --- Root decoder ---------------------------------------------------------------------------

    /** Invented decoder id used as the root decoder of the requests below. */
    private static final String ROOT_DECODER_ID = "00000000-0000-4000-8000-000000000001";

    /** Stubs {@code getPolicy()} with a draft policy whose stored root decoder is the given value. */
    @SuppressWarnings("unchecked")
    private void stubDraftPolicyWithRootDecoder(String storedRootDecoder) {
        Map<String, Object> policy = this.currentDraftPolicy();
        ((Map<String, Object>) policy.get(Constants.KEY_DOCUMENT))
                .put(Constants.KEY_ROOT_DECODER, storedRootDecoder);
        doAnswer(
                        invocation -> {
                            ActionListener<Map<String, Object>> l = invocation.getArgument(1);
                            l.onResponse(policy);
                            return null;
                        })
                .when(this.spaceService)
                .getPolicy(any(), any(ActionListener.class));
    }

    /** Answers the decoder lookup with the given {@code _id}, {@code null} meaning not found. */
    @SuppressWarnings("unchecked")
    private void stubDecoderLookup(String decoderDocumentId) {
        doAnswer(
                        invocation -> {
                            ActionListener<String> l = invocation.getArgument(3);
                            l.onResponse(decoderDocumentId);
                            return null;
                        })
                .when(this.spaceService)
                .findDocumentIdAsync(eq(Constants.INDEX_DECODERS), any(), any(), any(ActionListener.class));
    }

    /** A draft update body that sets the given root decoder. */
    private String draftUpdateBodyWithRootDecoder(String rootDecoder) {
        return this.draftUpdateBody(null)
                .replace("\"root_decoder\": \"\"", "\"root_decoder\": \"" + rootDecoder + "\"");
    }

    /**
     * A root decoder that is not a decoder of the draft space is refused with 400 before the policy
     * is written.
     */
    @SuppressWarnings("unchecked")
    public void testRootDecoderNotInDraftSpaceIsRefused() {
        this.stubDraftPolicyWithRootDecoder(null);
        this.stubDecoderLookup(null);

        MessageStatusResponse response =
                this.respondTo("draft", this.draftUpdateBodyWithRootDecoder(ROOT_DECODER_ID));

        Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        Assert.assertEquals(
                "Root decoder [" + ROOT_DECODER_ID + "] must be a decoder of the draft space.",
                response.getMessage());
        verify(this.spaceService)
                .findDocumentIdAsync(
                        eq(Constants.INDEX_DECODERS),
                        eq("draft"),
                        eq(ROOT_DECODER_ID),
                        any(ActionListener.class));
        verify(this.client, never()).index(any(IndexRequest.class), any(ActionListener.class));
        verify(this.spaceService, never()).calculateAndUpdate(any(), any(ActionListener.class));
    }

    /** A decoder of the draft space is looked up there and stored as the root decoder. */
    @SuppressWarnings("unchecked")
    public void testRootDecoderOfTheDraftSpaceIsStored() throws Exception {
        this.stubDraftPolicyWithRootDecoder(null);
        this.stubDecoderLookup("decoder-doc-id");

        MessageStatusResponse response =
                this.respondTo("draft", this.draftUpdateBodyWithRootDecoder(ROOT_DECODER_ID));

        Assert.assertEquals(RestStatus.OK, response.getStatus());
        verify(this.spaceService)
                .findDocumentIdAsync(
                        eq(Constants.INDEX_DECODERS),
                        eq("draft"),
                        eq(ROOT_DECODER_ID),
                        any(ActionListener.class));
        Assert.assertEquals(
                ROOT_DECODER_ID, this.capturedIndexedDocument().path(Constants.KEY_ROOT_DECODER).asText());
    }

    /** A failed decoder lookup answers 500 and writes nothing. */
    @SuppressWarnings("unchecked")
    public void testFailedRootDecoderLookupWritesNothing() {
        this.stubDraftPolicyWithRootDecoder(null);
        doAnswer(
                        invocation -> {
                            ActionListener<String> l = invocation.getArgument(3);
                            l.onFailure(new IOException("decoder lookup failed"));
                            return null;
                        })
                .when(this.spaceService)
                .findDocumentIdAsync(eq(Constants.INDEX_DECODERS), any(), any(), any(ActionListener.class));

        MessageStatusResponse response =
                this.respondTo("draft", this.draftUpdateBodyWithRootDecoder(ROOT_DECODER_ID));

        Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, response.getStatus());
        Assert.assertEquals("Internal Server Error.", response.getMessage());
        verify(this.client, never()).index(any(IndexRequest.class), any(ActionListener.class));
    }

    /**
     * The root decoder the policy already holds is not looked up again, so a policy saved with an
     * invalid one can still be edited; an empty value still clears it without a lookup.
     */
    @SuppressWarnings("unchecked")
    public void testUnchangedOrEmptyRootDecoderIsNotLookedUp() {
        this.stubDraftPolicyWithRootDecoder(ROOT_DECODER_ID);
        this.stubDecoderLookup(null);

        for (String rootDecoder : List.of(ROOT_DECODER_ID, "")) {
            MessageStatusResponse response =
                    this.respondTo("draft", this.draftUpdateBodyWithRootDecoder(rootDecoder));
            Assert.assertEquals(rootDecoder, RestStatus.OK, response.getStatus());
        }
        verify(this.spaceService, never())
                .findDocumentIdAsync(eq(Constants.INDEX_DECODERS), any(), any(), any(ActionListener.class));
    }

    /** The standard space keeps its stored root decoder, so the request's value is not looked up. */
    @SuppressWarnings("unchecked")
    public void testStandardUpdateDoesNotLookUpTheRootDecoder() {
        this.stubStandardPolicy(CTI_ENRICHMENTS);
        this.stubDecoderLookup(null);

        String body =
                TransportUpdatePolicyActionTests.standardUpdateBody(CTI_ENRICHMENTS)
                        .replace("\"root_decoder\": \"\"", "\"root_decoder\": \"" + ROOT_DECODER_ID + "\"");
        MessageStatusResponse response = this.respondTo("standard", body);

        Assert.assertEquals(RestStatus.OK, response.getStatus());
        verify(this.spaceService, never())
                .findDocumentIdAsync(eq(Constants.INDEX_DECODERS), any(), any(), any(ActionListener.class));
    }
}
