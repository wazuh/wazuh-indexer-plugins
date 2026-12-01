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

import org.apache.lucene.search.IndexSearcher;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.search.SearchPhaseExecutionException;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.search.ShardSearchFailure;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;
import org.junit.Assert;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import com.wazuh.contentmanager.action.MessageStatusResponse;
import com.wazuh.contentmanager.action.PostPromoteRequest;
import com.wazuh.contentmanager.action.ReloadEngineContentAction;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.service.DetectorLookupService.DetectorRules;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsService;
import com.wazuh.contentmanager.cti.catalog.service.SpaceService;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.utils.Constants;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link TransportPostPromoteAction}: its detector guard, its request validation,
 * and the Security Analytics sync of the consolidation phase.
 */
public class TransportPostPromoteActionTests extends OpenSearchTestCase {

    /** A test to custom promotion carrying one rule, so the detector guard runs. */
    private static final String TEST_TO_CUSTOM_BODY =
            "{\"space\":\"test\",\"changes\":{\"policy\":[],\"integrations\":[],\"kvdbs\":[],"
                    + "\"decoders\":[],\"filters\":[],\"rules\":[{\"operation\":\"add\",\"id\":\"r1\"}]}}";

    /** Runs a test to custom promotion whose detector lookup fails with {@code failure}. */
    @SuppressWarnings("unchecked")
    private MessageStatusResponse promoteWithFailingDetectorLookup(Exception failure) {
        Client client = mock(Client.class);
        doAnswer(
                        invocation -> {
                            ((ActionListener<SearchResponse>) invocation.getArguments()[1]).onFailure(failure);
                            return null;
                        })
                .when(client)
                .search(any(SearchRequest.class), any(ActionListener.class));
        TransportPostPromoteAction action =
                new TransportPostPromoteAction(
                        mock(TransportService.class),
                        mock(ActionFilters.class),
                        mock(SpaceService.class),
                        mock(EngineService.class),
                        mock(SecurityAnalyticsService.class),
                        client);

        AtomicReference<MessageStatusResponse> response = new AtomicReference<>();
        action.doExecute(
                mock(Task.class),
                new PostPromoteRequest(TEST_TO_CUSTOM_BODY),
                ActionListener.wrap(response::set, e -> fail(e.getMessage())));
        return response.get();
    }

    /**
     * A guard that could not read the detectors refuses the promotion with the root cause named, not
     * with a bare "Internal Server Error." that needs the Indexer logs to diagnose
     * (wazuh-indexer#1945).
     */
    public void testDetectorLookupFailureNamesTheRootCause() {
        MessageStatusResponse response =
                promoteWithFailingDetectorLookup(
                        new SearchPhaseExecutionException(
                                "query",
                                "all shards failed",
                                new ShardSearchFailure[] {
                                    new ShardSearchFailure(new IndexSearcher.TooManyClauses())
                                }));

        assertEquals(RestStatus.INTERNAL_SERVER_ERROR, response.getStatus());
        assertEquals(
                String.format(Locale.ROOT, Constants.E_500_DETECTOR_GUARD_FAILED, "too_many_clauses"),
                response.getMessage());
    }

    /** A permission failure while reading the detectors keeps its own status and message. */
    public void testDetectorLookupSecurityFailureKeepsItsStatus() {
        MessageStatusResponse response =
                promoteWithFailingDetectorLookup(
                        new OpenSearchSecurityException("no permissions", RestStatus.FORBIDDEN));

        assertEquals(RestStatus.FORBIDDEN, response.getStatus());
        assertEquals("no permissions", response.getMessage());
    }

    private static DetectorRules detector(String name, String... ruleIds) {
        return new DetectorRules(name, name, true, List.of(ruleIds));
    }

    /** Nothing would be emptied, so the promotion proceeds. */
    public void testNoRejectionWhenEveryDetectorKeepsARule() {
        String message =
                TransportPostPromoteAction.rejectionMessage(
                        List.of(detector("keeps-one", "a", "b")),
                        Map.of("a", true, "b", true),
                        Map.of("a", false),
                        Set.of());

        assertNull(message);
    }

    /** A single emptied detector keeps the singular wording, naming the rule and the detector. */
    public void testSingleDetectorIsNamedWithItsRule() {
        String message =
                TransportPostPromoteAction.rejectionMessage(
                        List.of(detector("critical", "a")), Map.of("a", true), Map.of("a", false), Set.of());

        assertNotNull(message);
        assertTrue(message, message.contains("detector [critical]"));
        assertTrue(message, message.contains("Rule [a]"));
        assertFalse(message, message.contains("detectors"));
    }

    /**
     * A promotion carrying several rule changes can empty several detectors at once, each through a
     * different rule. All of them must be reported, so the user is not left fixing one per attempt.
     */
    public void testEveryEmptiedDetectorIsReportedWithItsOwnRule() {
        String message =
                TransportPostPromoteAction.rejectionMessage(
                        List.of(detector("config-critical", "a"), detector("audit-critical", "b")),
                        Map.of("a", true, "b", true),
                        Map.of("a", false, "b", false),
                        Set.of());

        assertNotNull(message);
        assertTrue(message, message.contains("2 detectors"));
        assertTrue(message, message.contains("[audit-critical] by disabling rule [b]"));
        assertTrue(message, message.contains("[config-critical] by disabling rule [a]"));
    }

    /** Detectors that survive the promotion are left out of the message. */
    public void testSurvivingDetectorsAreNotReported() {
        String message =
                TransportPostPromoteAction.rejectionMessage(
                        List.of(detector("survives", "a", "b"), detector("emptied", "a")),
                        Map.of("a", true, "b", true),
                        Map.of("a", false),
                        Set.of());

        assertNotNull(message);
        assertTrue(message, message.contains("detector [emptied]"));
        assertFalse(message, message.contains("survives"));
    }

    /**
     * The listing is ordered by detector name, so the same promotion always reports the same text.
     */
    public void testListingIsDeterministic() {
        List<DetectorRules> oneOrder = List.of(detector("zeta", "a"), detector("alpha", "b"));
        List<DetectorRules> otherOrder = List.of(detector("alpha", "b"), detector("zeta", "a"));
        Map<String, Boolean> current = Map.of("a", true, "b", true);
        Map<String, Boolean> incoming = Map.of("a", false, "b", false);

        assertEquals(
                TransportPostPromoteAction.rejectionMessage(oneOrder, current, incoming, Set.of()),
                TransportPostPromoteAction.rejectionMessage(otherOrder, current, incoming, Set.of()));
    }

    /** A removal is reported as the culprit just like a disable. */
    public void testRemovedRuleIsReportedAsTheCulprit() {
        String message =
                TransportPostPromoteAction.rejectionMessage(
                        List.of(detector("critical", "a")), Map.of("a", true), Map.of(), Set.of("a"));

        assertNotNull(message);
        assertTrue(message, message.contains("Rule [a]"));
        assertTrue(message, message.contains("detector [critical]"));
    }

    // ── Policy id validation (wazuh-indexer#2006) ────────────────────────────

    /** The marker failure the stubbed payload build raises once the gathering phase passed. */
    private static final String REACHED_PAYLOAD_BUILD = "reached the payload build";

    /** A draft to test promotion whose only change is the policy update with the given id. */
    private static String draftPolicyUpdateBody(String policyId) {
        return "{\"space\":\"draft\",\"changes\":{\"policy\":[{\"operation\":\"update\",\"id\":\""
                + policyId
                + "\"}],\"integrations\":[],\"kvdbs\":[],\"decoders\":[],\"filters\":[],\"rules\":[]}}";
    }

    /**
     * Runs a draft to test promotion against a space service whose draft policy has {@code
     * document.id} "policy-doc-id". The payload build is stubbed to fail with {@link
     * #REACHED_PAYLOAD_BUILD}, so the response tells whether the gathering phase let the policy
     * update through.
     */
    @SuppressWarnings("unchecked")
    private MessageStatusResponse promotePolicyUpdate(String requestedPolicyId) {
        SpaceService spaceService = mock(SpaceService.class);
        when(spaceService.getIndexForResourceType(anyString())).thenCallRealMethod();
        doAnswer(
                        invocation -> {
                            ((ActionListener<Map<String, Object>>) invocation.getArguments()[1])
                                    .onResponse(
                                            Map.of(
                                                    Constants.KEY_DOCUMENT,
                                                    Map.of(Constants.KEY_ID, "policy-doc-id"),
                                                    Constants.KEY_SPACE,
                                                    Map.of(Constants.KEY_NAME, "draft")));
                            return null;
                        })
                .when(spaceService)
                .getPolicy(anyString(), any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            ((ActionListener<?>) invocation.getArguments()[10])
                                    .onFailure(new IllegalArgumentException(REACHED_PAYLOAD_BUILD));
                            return null;
                        })
                .when(spaceService)
                .buildEnginePayload(
                        any(), anyString(), any(), any(), any(), any(), any(), any(), any(), any(), any());

        TransportPostPromoteAction action =
                new TransportPostPromoteAction(
                        mock(TransportService.class),
                        mock(ActionFilters.class),
                        spaceService,
                        mock(EngineService.class),
                        mock(SecurityAnalyticsService.class),
                        mock(Client.class));

        AtomicReference<MessageStatusResponse> response = new AtomicReference<>();
        action.doExecute(
                mock(Task.class),
                new PostPromoteRequest(draftPolicyUpdateBody(requestedPolicyId)),
                ActionListener.wrap(response::set, e -> fail(e.getMessage())));
        return response.get();
    }

    /**
     * A policy update whose id is not the space policy's document.id is rejected with a 400 naming
     * the expected id, before anything is written. It used to be accepted and indexed as a second
     * policy document for the target space, which the managers' engine content sync then rejected on
     * every cycle (wazuh-indexer#2006).
     */
    public void testPolicyUpdateWithUnknownIdIsRejected() {
        MessageStatusResponse response = promotePolicyUpdate("not-the-policy-id");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_400_POLICY_ID_MISMATCH,
                        "not-the-policy-id",
                        "draft",
                        "policy-doc-id"),
                response.getMessage());
    }

    /** A policy update carrying the space policy's document.id passes the gathering phase. */
    public void testPolicyUpdateWithMatchingIdIsAccepted() {
        MessageStatusResponse response = promotePolicyUpdate("policy-doc-id");

        assertEquals(REACHED_PAYLOAD_BUILD, response.getMessage());
    }

    // ── Request body validation (#1668) ──────────────────────────────────────

    /**
     * Runs a promotion with the given raw body against an action whose services are inert mocks.
     * Every case below is answered synchronously, before any service or client call.
     */
    private MessageStatusResponse promoteBody(String body) {
        TransportPostPromoteAction action =
                new TransportPostPromoteAction(
                        mock(TransportService.class),
                        mock(ActionFilters.class),
                        mock(SpaceService.class),
                        mock(EngineService.class),
                        mock(SecurityAnalyticsService.class),
                        mock(Client.class));

        AtomicReference<MessageStatusResponse> response = new AtomicReference<>();
        action.doExecute(
                mock(Task.class),
                new PostPromoteRequest(body),
                ActionListener.wrap(response::set, e -> fail(e.getMessage())));
        return response.get();
    }

    /**
     * A body without a space, or with a null one, is a 400 naming the missing field — the same answer
     * GET /promote gives. It used to reach {@code Space.promote()} as null and escape as an uncaught
     * NullPointerException, a 500 carrying the Java exception text (#1668).
     */
    public void testMissingSpaceIsRejectedWith400() {
        String missingField =
                String.format(Locale.ROOT, Constants.E_400_MISSING_FIELD, Constants.KEY_SPACE);

        for (String body : new String[] {"{}", "{\"space\":null}"}) {
            MessageStatusResponse response = promoteBody(body);
            assertEquals(body, RestStatus.BAD_REQUEST, response.getStatus());
            assertEquals(body, missingField, response.getMessage());
        }
    }

    /** A changes object with every list empty but the named one, which holds the given items. */
    private static String changesWith(String space, String listName, String items) {
        StringBuilder changes = new StringBuilder();
        for (String name :
                new String[] {"policy", "integrations", "kvdbs", "decoders", "filters", "rules"}) {
            if (changes.length() > 0) {
                changes.append(',');
            }
            changes.append('"').append(name).append("\":");
            changes.append(name.equals(listName) ? items : "[]");
        }
        return "{\"space\":\"" + space + "\",\"changes\":{" + changes + "}}";
    }

    /**
     * A body that is not JSON, carries an unknown key, gives a field the wrong shape, or holds a
     * change item without an operation or an id is a 400 with the generic validation message, never a
     * 500 and never the Jackson or NullPointerException text (#1668).
     */
    public void testMalformedBodyIsRejectedWith400() {
        for (String body :
                new String[] {
                    "null",
                    "not json",
                    "{\"spaces\":\"draft\"}",
                    "{\"space\":\"draft\",\"changes\":{\"integrations\":[\"some-id\"]}}",
                    changesWith("draft", "integrations", "[{\"id\":\"x\"}]"),
                    changesWith("draft", "policy", "[{\"operation\":\"update\"}]"),
                    changesWith("draft", "integrations", "[null]"),
                    changesWith("draft", "policy", "[null]"),
                    changesWith("test", "rules", "[null]")
                }) {
            MessageStatusResponse response = promoteBody(body);
            assertEquals(body, RestStatus.BAD_REQUEST, response.getStatus());
            assertEquals(body, Constants.E_400_INVALID_REQUEST_BODY, response.getMessage());
        }
    }

    /** An unknown space value keeps its specific message, which names the value (#1668). */
    public void testUnknownSpaceKeepsItsMessage() {
        MessageStatusResponse response = promoteBody("{\"space\":\"bogus\"}");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals("Unknown space: [bogus].", response.getMessage());
    }

    /** An unpromotable space keeps its specific message (#1668). */
    public void testUnpromotableSpaceKeepsItsMessage() {
        MessageStatusResponse response = promoteBody("{\"space\":\"standard\"}");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                String.format(Locale.ROOT, Constants.E_400_UNPROMOTABLE_SPACE, "standard"),
                response.getMessage());
    }

    // --- Security Analytics sync ------------------------------------------------------------

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String CALLER_TRANSIENT = "promote_test_caller";
    private static final String CALLER = "the-caller";

    /** A draft to test promotion adding rule {@code r1}. */
    private static final String DRAFT_TO_TEST_ADD_R1 =
            "{\"space\":\"draft\",\"changes\":{\"policy\":[],\"integrations\":[],\"kvdbs\":[],"
                    + "\"decoders\":[],\"filters\":[],\"rules\":[{\"operation\":\"add\",\"id\":\"r1\"}]}}";

    /** A draft to test promotion removing rule {@code r2}, which only the test space holds. */
    private static final String DRAFT_TO_TEST_REMOVE_R2 =
            "{\"space\":\"draft\",\"changes\":{\"policy\":[],\"integrations\":[],\"kvdbs\":[],"
                    + "\"decoders\":[],\"filters\":[],\"rules\":[{\"operation\":\"remove\",\"id\":\"r2\"}]}}";

    /** A draft to test promotion removing rules {@code r2} and {@code r3}. */
    private static final String DRAFT_TO_TEST_REMOVE_R2_R3 =
            "{\"space\":\"draft\",\"changes\":{\"policy\":[],\"integrations\":[],\"kvdbs\":[],"
                    + "\"decoders\":[],\"filters\":[],\"rules\":[{\"operation\":\"remove\",\"id\":\"r2\"},"
                    + "{\"operation\":\"remove\",\"id\":\"r3\"}]}}";

    /** A draft to test promotion adding rule {@code r1} and removing rule {@code r2}. */
    private static final String DRAFT_TO_TEST_ADD_R1_REMOVE_R2 =
            "{\"space\":\"draft\",\"changes\":{\"policy\":[],\"integrations\":[],\"kvdbs\":[],"
                    + "\"decoders\":[],\"filters\":[],\"rules\":[{\"operation\":\"add\",\"id\":\"r1\"},"
                    + "{\"operation\":\"remove\",\"id\":\"r2\"}]}}";

    /** A refusal of the Wazuh rule write action, as the Security plugin raises it. */
    private static final OpenSearchSecurityException RULE_WRITE_REFUSAL =
            new OpenSearchSecurityException(
                    "no permissions for [cluster:admin/wazuh/securityanalytics/rule/custom/write]",
                    RestStatus.FORBIDDEN);

    /** A refusal of the Wazuh rule delete action, as the Security plugin raises it. */
    private static final OpenSearchSecurityException RULE_DELETE_REFUSAL =
            new OpenSearchSecurityException(
                    "no permissions for [cluster:admin/wazuh/securityanalytics/rule/custom/delete]",
                    RestStatus.FORBIDDEN);

    /** What a promotion run against mocked services answered and called. */
    private static final class PromotionRun {
        final List<String> contentCalls = new ArrayList<>();
        final List<String> sapCalls = new ArrayList<>();
        final List<String> engineCalls = new ArrayList<>();
        final AtomicReference<Object> reloadSentWith = new AtomicReference<>("never sent");
        Object callerAfter;
        MessageStatusResponse response;
    }

    private static Map<String, Object> resource(String id, String space) {
        Map<String, Object> doc = new HashMap<>();
        doc.put(Constants.KEY_DOCUMENT, new HashMap<>(Map.of(Constants.KEY_ID, id)));
        doc.put(Constants.KEY_SPACE, new HashMap<>(Map.of(Constants.KEY_NAME, space)));
        return doc;
    }

    /**
     * Promotes {@code body} with a test space that holds no Engine resources, and a Security
     * Analytics that answers every rule upsert with {@code upsertFailure} and every rule delete with
     * {@code deleteFailure} ({@code null} for success).
     */
    private PromotionRun promote(String body, Exception upsertFailure, Exception deleteFailure) {
        return this.promote(body, id -> upsertFailure, id -> deleteFailure, false);
    }

    /**
     * Promotes {@code body} as a caller holding a transient, against a content store that holds
     * {@code r1} in draft and {@code r2} and {@code r3} in test, an Engine that accepts every load,
     * and a Security Analytics that answers the upsert and the delete of each rule with what {@code
     * upsertFailure} and {@code deleteFailure} give for its id ({@code null} for success). Every
     * Security Analytics call is recorded with the caller transient it was sent with.
     *
     * @param engineResources whether the test space holds Engine resources, so that a promotion to it
     *     loads the Engine.
     */
    @SuppressWarnings("unchecked")
    private PromotionRun promote(
            String body,
            Function<String, Exception> upsertFailure,
            Function<String, Exception> deleteFailure,
            boolean engineResources) {
        PromotionRun run = new PromotionRun();
        Map<String, Set<String>> held = Map.of("draft", Set.of("r1"), "test", Set.of("r2", "r3"));
        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);

        SpaceService spaceService =
                mock(
                        SpaceService.class,
                        invocation -> {
                            String method = invocation.getMethod().getName();
                            Object[] args = invocation.getArguments();
                            Object last = args.length > 0 ? args[args.length - 1] : null;
                            switch (method) {
                                case "getIndexForResourceType":
                                    return "wazuh-threatintel-" + args[0];
                                case "getPolicy":
                                    ((ActionListener<Object>) last).onResponse(new HashMap<>());
                                    return null;
                                case "getDocumentAsync":
                                    String space = (String) args[1];
                                    String id = (String) args[2];
                                    boolean exists = held.getOrDefault(space, Set.of()).contains(id);
                                    ((ActionListener<Object>) last)
                                            .onResponse(
                                                    exists ? TransportPostPromoteActionTests.resource(id, space) : null);
                                    return null;
                                case "buildEnginePayload":
                                    // The whole-space payload (space name only) is what a rollback loads back.
                                    Object caller = threadContext.getTransient(CALLER_TRANSIENT);
                                    ((ActionListener<Object>) last)
                                            .onResponse(
                                                    args.length == 2
                                                            ? MAPPER
                                                                    .createObjectNode()
                                                                    .put("space", (String) args[0])
                                                                    .put("as", String.valueOf(caller))
                                                            : MAPPER.createObjectNode().put("promotion", true));
                                    return null;
                                case "hasEngineResourcesAsync":
                                    ((ActionListener<Object>) last).onResponse(engineResources);
                                    return null;
                                case "promoteSpaceAsync":
                                    run.contentCalls.add(
                                            "write "
                                                    + args[0]
                                                    + " "
                                                    + ((Map<String, ?>) args[1]).keySet()
                                                    + " "
                                                    + args[2]);
                                    ((ActionListener<Object>) last).onResponse(null);
                                    return null;
                                case "deleteResourcesAsync":
                                    run.contentCalls.add("delete " + args[0] + " " + args[1] + " " + args[2]);
                                    ((ActionListener<Object>) last).onResponse(null);
                                    return null;
                                case "calculateAndUpdate":
                                    run.contentCalls.add("hash " + args[0]);
                                    ((ActionListener<Object>) last).onResponse(Set.of());
                                    return null;
                                default:
                                    throw new AssertionError("unexpected SpaceService call: " + method);
                            }
                        });

        SecurityAnalyticsService sap = mock(SecurityAnalyticsService.class);
        doAnswer(
                        invocation -> {
                            String id = ((JsonNode) invocation.getArgument(0)).path(Constants.KEY_ID).asText();
                            run.sapCalls.add(
                                    "upsert rule "
                                            + id
                                            + " "
                                            + invocation.getArgument(1)
                                            + " as "
                                            + threadContext.getTransient(CALLER_TRANSIENT));
                            ActionListener<Object> listener = invocation.getArgument(3);
                            Exception failure = upsertFailure.apply(id);
                            if (failure != null) {
                                listener.onFailure(failure);
                            } else {
                                listener.onResponse(null);
                            }
                            return null;
                        })
                .when(sap)
                .upsertRule(any(), any(), any(), any());
        doAnswer(
                        invocation -> {
                            String id = invocation.getArgument(0);
                            run.sapCalls.add(
                                    "delete rule "
                                            + id
                                            + " "
                                            + invocation.getArgument(1)
                                            + " as "
                                            + threadContext.getTransient(CALLER_TRANSIENT));
                            ActionListener<Object> listener = invocation.getArgument(2);
                            Exception failure = deleteFailure.apply(id);
                            if (failure != null) {
                                listener.onFailure(failure);
                            } else {
                                listener.onResponse(null);
                            }
                            return null;
                        })
                .when(sap)
                .deleteRule(anyString(), any(), any());

        EngineService engine = mock(EngineService.class);
        doAnswer(
                        invocation -> {
                            run.engineCalls.add("load " + invocation.getArgument(0));
                            invocation
                                    .<ActionListener<RestResponse>>getArgument(1)
                                    .onResponse(new RestResponse("OK", RestStatus.OK.getStatus()));
                            return null;
                        })
                .when(engine)
                .promoteAsync(any(), any());

        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(threadContext);
        Client client = mock(Client.class);
        when(client.threadPool()).thenReturn(threadPool);
        doAnswer(
                        invocation -> {
                            run.reloadSentWith.set(threadContext.getTransient(CALLER_TRANSIENT));
                            return null;
                        })
                .when(client)
                .execute(eq(ReloadEngineContentAction.INSTANCE), any(), any());

        TransportPostPromoteAction action =
                new TransportPostPromoteAction(
                        mock(TransportService.class),
                        mock(ActionFilters.class),
                        spaceService,
                        engine,
                        sap,
                        client);
        threadContext.putTransient(CALLER_TRANSIENT, CALLER);
        AtomicReference<MessageStatusResponse> response = new AtomicReference<>();
        action.doExecute(
                mock(Task.class),
                new PostPromoteRequest(body),
                ActionListener.wrap(response::set, e -> Assert.fail(e.getMessage())));
        run.response = response.get();
        run.callerAfter = threadContext.getTransient(CALLER_TRANSIENT);
        return run;
    }

    /**
     * A promotion Security Analytics accepts updates the hash and reloads the Engine. The reload is
     * sent as the plugin, so no role needs the internal reload action, and the caller's context is
     * back afterwards.
     */
    public void testAcceptedSyncCompletesAndReloadsAsThePlugin() {
        PromotionRun run = this.promote(DRAFT_TO_TEST_ADD_R1, null, null);

        Assert.assertEquals(RestStatus.OK, run.response.getStatus());
        Assert.assertEquals(
                List.of("write wazuh-threatintel-rules [r1] test", "hash [test]"), run.contentCalls);
        Assert.assertEquals(List.of("upsert rule r1 " + Space.TEST + " as " + CALLER), run.sapCalls);
        Assert.assertNull(
                "the reload must be sent without the caller's context", run.reloadSentWith.get());
        Assert.assertEquals(CALLER, run.callerAfter);
    }

    /**
     * A rule Security Analytics refuses rolls the promotion back and answers with the refusal's
     * status, naming the rule: the test space and Security Analytics stay as they were, and neither
     * the hash update nor the Engine reload runs. It used to answer 200 with the detectors keeping
     * the old rules.
     */
    public void testRefusedRuleRollsBackAndAnswersTheRefusal() {
        PromotionRun run = this.promote(DRAFT_TO_TEST_ADD_R1, RULE_WRITE_REFUSAL, null);

        Assert.assertEquals(RestStatus.FORBIDDEN, run.response.getStatus());
        Assert.assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_PROMOTION_SAP_REFUSED,
                        "rule r1",
                        RULE_WRITE_REFUSAL.getMessage()),
                run.response.getMessage());
        Assert.assertEquals(
                "the rule written to the test space must be removed again",
                List.of(
                        "write wazuh-threatintel-rules [r1] test", "delete wazuh-threatintel-rules [r1] test"),
                run.contentCalls);
        Assert.assertEquals(
                List.of(
                        "upsert rule r1 " + Space.TEST + " as " + CALLER,
                        "delete rule r1 " + Space.TEST + " as null"),
                run.sapCalls);
        Assert.assertEquals("never sent", run.reloadSentWith.get());
        Assert.assertEquals("the Engine was never loaded", List.of(), run.engineCalls);
        Assert.assertEquals(CALLER, run.callerAfter);
    }

    /**
     * A {@code 403} Security Analytics raises itself is a refusal too: here a detector that uses the
     * rule reads event indices the caller cannot read.
     */
    public void testForbiddenStatusFromSecurityAnalyticsIsARefusal() {
        OpenSearchStatusException forbidden =
                new OpenSearchStatusException(
                        "User doesn't have read permissions for one or more configured index [wazuh-events-v5-*]",
                        RestStatus.FORBIDDEN);

        PromotionRun run = this.promote(DRAFT_TO_TEST_ADD_R1, forbidden, null);

        Assert.assertEquals(RestStatus.FORBIDDEN, run.response.getStatus());
        Assert.assertEquals(
                String.format(
                        Locale.ROOT, Constants.E_PROMOTION_SAP_REFUSED, "rule r1", forbidden.getMessage()),
                run.response.getMessage());
        Assert.assertEquals(
                List.of(
                        "write wazuh-threatintel-rules [r1] test", "delete wazuh-threatintel-rules [r1] test"),
                run.contentCalls);
        Assert.assertEquals("never sent", run.reloadSentWith.get());
    }

    /**
     * The rollback undoes in Security Analytics what the caller's promotion did there with the
     * plugin's context, because the caller may lack the permission the undo needs: here the caller
     * may add {@code r1} but not delete rules, so the removal of {@code r2} is refused, and {@code
     * r1} is deleted again as the plugin. The caller's context is back afterwards.
     */
    public void testRollbackUndoesSecurityAnalyticsAsThePlugin() {
        PromotionRun run =
                this.promote(DRAFT_TO_TEST_ADD_R1_REMOVE_R2, id -> null, id -> RULE_DELETE_REFUSAL, false);

        Assert.assertEquals(RestStatus.FORBIDDEN, run.response.getStatus());
        Assert.assertEquals(
                List.of(
                        "delete rule r2 " + Space.TEST + " as " + CALLER,
                        "upsert rule r1 " + Space.TEST + " as " + CALLER,
                        "delete rule r1 " + Space.TEST + " as null"),
                run.sapCalls);
        Assert.assertEquals(CALLER, run.callerAfter);
    }

    /**
     * A promotion that loaded the Engine before Security Analytics refused it loads the restored test
     * space back into the Engine, with the caller's context, so the Engine does not keep content the
     * space no longer holds. The space hash did not change, so the Engine content loader would not.
     */
    public void testRollbackLoadsTheRestoredSpaceIntoTheEngine() {
        PromotionRun run =
                this.promote(DRAFT_TO_TEST_ADD_R1, id -> RULE_WRITE_REFUSAL, id -> null, true);

        Assert.assertEquals(RestStatus.FORBIDDEN, run.response.getStatus());
        Assert.assertEquals(
                List.of("load {\"promotion\":true}", "load {\"space\":\"test\",\"as\":\"" + CALLER + "\"}"),
                run.engineCalls);
        Assert.assertEquals("never sent", run.reloadSentWith.get());
        Assert.assertEquals(CALLER, run.callerAfter);
    }

    /**
     * A failure that is not a permission refusal is only logged, and the promotion completes: here
     * the log type update Security Analytics fails for reasons unrelated to the request.
     */
    public void testOtherSecurityAnalyticsFailuresAreLoggedAndThePromotionCompletes() {
        PromotionRun run =
                this.promote(
                        DRAFT_TO_TEST_ADD_R1,
                        new OpenSearchStatusException(
                                "Log Type with id invented-id cannot be updated", RestStatus.INTERNAL_SERVER_ERROR),
                        null);

        Assert.assertEquals(RestStatus.OK, run.response.getStatus());
        Assert.assertEquals(
                List.of("write wazuh-threatintel-rules [r1] test", "hash [test]"), run.contentCalls);
        Assert.assertNull(run.reloadSentWith.get());
    }

    /** A rule Security Analytics no longer holds is already where its removal wanted it. */
    public void testRemovingARuleSecurityAnalyticsDoesNotHoldCompletes() {
        PromotionRun run =
                this.promote(
                        DRAFT_TO_TEST_REMOVE_R2,
                        null,
                        new OpenSearchStatusException("Rule not found", RestStatus.NOT_FOUND));

        Assert.assertEquals(RestStatus.OK, run.response.getStatus());
        Assert.assertEquals(
                List.of("delete wazuh-threatintel-rules [r2] test", "hash [test]"), run.contentCalls);
    }

    /**
     * A removal Security Analytics refuses rolls back too: the rule is written back to the test
     * space, and Security Analytics, which still holds it, gets no second copy.
     */
    public void testRefusedRemovalRollsBackAndRestoresTheRule() {
        PromotionRun run = this.promote(DRAFT_TO_TEST_REMOVE_R2, null, RULE_DELETE_REFUSAL);

        Assert.assertEquals(RestStatus.FORBIDDEN, run.response.getStatus());
        Assert.assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_PROMOTION_SAP_REFUSED,
                        "rule r2",
                        RULE_DELETE_REFUSAL.getMessage()),
                run.response.getMessage());
        Assert.assertEquals(
                List.of(
                        "delete wazuh-threatintel-rules [r2] test", "write wazuh-threatintel-rules [r2] test"),
                run.contentCalls);
        Assert.assertEquals(List.of("delete rule r2 " + Space.TEST + " as " + CALLER), run.sapCalls);
        Assert.assertEquals("never sent", run.reloadSentWith.get());
    }

    /**
     * When Security Analytics deletes one removed rule and refuses the other, the rollback sends back
     * only the one it deleted, as the plugin.
     */
    public void testRollbackRestoresOnlyTheRulesSecurityAnalyticsDeleted() {
        PromotionRun run =
                this.promote(
                        DRAFT_TO_TEST_REMOVE_R2_R3,
                        id -> null,
                        id -> "r3".equals(id) ? RULE_DELETE_REFUSAL : null,
                        false);

        Assert.assertEquals(RestStatus.FORBIDDEN, run.response.getStatus());
        Assert.assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_PROMOTION_SAP_REFUSED,
                        "rule r3",
                        RULE_DELETE_REFUSAL.getMessage()),
                run.response.getMessage());
        Assert.assertEquals(
                List.of(
                        "delete rule r2 " + Space.TEST + " as " + CALLER,
                        "delete rule r3 " + Space.TEST + " as " + CALLER,
                        "upsert rule r2 " + Space.TEST + " as null"),
                run.sapCalls);
    }
}
