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

import org.apache.lucene.search.IndexSearcher;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.action.search.SearchPhaseExecutionException;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.search.ShardSearchFailure;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.node.NodeClosedException;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import com.wazuh.contentmanager.action.MessageStatusResponse;
import com.wazuh.contentmanager.action.PostPromoteRequest;
import com.wazuh.contentmanager.cti.catalog.service.DetectorLookupService.DetectorRules;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsService;
import com.wazuh.contentmanager.cti.catalog.service.SpaceService;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.utils.Constants;
import org.mockito.ArgumentCaptor;

import static com.wazuh.contentmanager.utils.TransientFailuresTests.allShardsFailed;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link TransportPostPromoteAction}: the detector guard, the policy id check, the
 * check of each change against the spaces, and request body validation.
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

    // ── Changes that do not fit the spaces (#1852) ───────────────────────────

    private static final String DRAFT = "draft";
    private static final String TEST = "test";

    /** Resource types in the order a promotion processes them. */
    private static final List<String> PROCESSING_ORDER =
            List.of(
                    Constants.KEY_POLICY,
                    Constants.KEY_INTEGRATIONS,
                    Constants.KEY_KVDBS,
                    Constants.KEY_DECODERS,
                    Constants.KEY_FILTERS,
                    Constants.KEY_RULES);

    /**
     * A draft and a test space holding the given resources, behind a mocked {@link SpaceService}.
     * Lookups resolve by (index, space, document.id), so an id held under one resource type is not
     * found under another. The payload build is stubbed to fail with {@link #REACHED_PAYLOAD_BUILD},
     * so a promotion that passes the gathering phase answers with that marker and nothing past it
     * runs. Unstubbed {@link SpaceService} methods, the writes among them, never answer.
     */
    private static final class Spaces {
        final SpaceService service = mock(SpaceService.class);
        final EngineService engine = mock(EngineService.class);
        final SecurityAnalyticsService securityAnalytics = mock(SecurityAnalyticsService.class);
        final Client client = mock(Client.class);
        private final Set<String> held = new HashSet<>();
        private Exception lookupFailure;
        private String failingSpace;
        private final Map<String, Exception> failingLookups = new HashMap<>();

        @SuppressWarnings("unchecked")
        Spaces() {
            when(this.service.getIndexForResourceType(anyString())).thenCallRealMethod();
            doAnswer(
                            invocation -> {
                                String space = (String) invocation.getArguments()[0];
                                ((ActionListener<Map<String, Object>>) invocation.getArguments()[1])
                                        .onResponse(resource("policy-doc-id", space));
                                return null;
                            })
                    .when(this.service)
                    .getPolicy(anyString(), any(ActionListener.class));
            doAnswer(
                            invocation -> {
                                Object[] args = invocation.getArguments();
                                ActionListener<Map<String, Object>> listener =
                                        (ActionListener<Map<String, Object>>) args[3];
                                Exception failure = this.failingLookups.get(key(args));
                                if (failure != null) {
                                    listener.onFailure(failure);
                                } else if (this.lookupFailure != null
                                        && (this.failingSpace == null || this.failingSpace.equals(args[1]))) {
                                    listener.onFailure(this.lookupFailure);
                                } else if (this.holds(args)) {
                                    listener.onResponse(resource((String) args[2], (String) args[1]));
                                } else {
                                    listener.onResponse(null);
                                }
                                return null;
                            })
                    .when(this.service)
                    .getDocumentAsync(anyString(), anyString(), anyString(), any(ActionListener.class));
            doAnswer(
                            invocation -> {
                                ((ActionListener<?>) invocation.getArguments()[10])
                                        .onFailure(new IllegalArgumentException(REACHED_PAYLOAD_BUILD));
                                return null;
                            })
                    .when(this.service)
                    .buildEnginePayload(
                            any(), anyString(), any(), any(), any(), any(), any(), any(), any(), any(), any());
        }

        /** Puts resources of {@code type} with the given ids in {@code space}. */
        Spaces hold(String space, String type, String... ids) {
            for (String id : ids) {
                this.held.add(Constants.RESOURCE_INDICES.get(type) + "|" + space + "|" + id);
            }
            return this;
        }

        /** Makes every resource lookup fail with {@code failure}. */
        Spaces failLookups(Exception failure) {
            this.lookupFailure = failure;
            return this;
        }

        /** Makes the resource lookups in {@code space} fail with {@code failure}. */
        Spaces failLookupsIn(String space, Exception failure) {
            this.failingSpace = space;
            return this.failLookups(failure);
        }

        /**
         * Makes the lookup of one resource of {@code type} in {@code space} fail with {@code failure}.
         */
        Spaces failLookup(String space, String type, String id, Exception failure) {
            this.failingLookups.put(
                    Constants.RESOURCE_INDICES.get(type) + "|" + space + "|" + id, failure);
            return this;
        }

        private static String key(Object[] lookupArgs) {
            return lookupArgs[0] + "|" + lookupArgs[1] + "|" + lookupArgs[2];
        }

        private boolean holds(Object[] lookupArgs) {
            return this.held.contains(key(lookupArgs));
        }

        private static Map<String, Object> resource(String id, String space) {
            return Map.of(
                    Constants.KEY_DOCUMENT,
                    Map.of(Constants.KEY_ID, id),
                    Constants.KEY_SPACE,
                    Map.of(Constants.KEY_NAME, space));
        }

        /**
         * Promotes draft to test with the given changes, each written {@code type:operation:id}. The
         * changes object lists the types in the order they first appear, then the remaining ones empty,
         * so a test can order the payload differently from the processing order.
         */
        MessageStatusResponse promote(String... changes) {
            Map<String, List<String>> byType = new LinkedHashMap<>();
            for (String change : changes) {
                String[] parts = change.split(":");
                byType
                        .computeIfAbsent(parts[0], k -> new ArrayList<>())
                        .add("{\"operation\":\"" + parts[1] + "\",\"id\":\"" + parts[2] + "\"}");
            }
            PROCESSING_ORDER.forEach(type -> byType.putIfAbsent(type, List.of()));
            String changesJson =
                    byType.entrySet().stream()
                            .map(e -> "\"" + e.getKey() + "\":[" + String.join(",", e.getValue()) + "]")
                            .collect(Collectors.joining(","));

            TransportPostPromoteAction action =
                    new TransportPostPromoteAction(
                            mock(TransportService.class),
                            mock(ActionFilters.class),
                            this.service,
                            this.engine,
                            this.securityAnalytics,
                            this.client);
            AtomicReference<MessageStatusResponse> response = new AtomicReference<>();
            AtomicInteger answers = new AtomicInteger();
            action.doExecute(
                    mock(Task.class),
                    new PostPromoteRequest("{\"space\":\"draft\",\"changes\":{" + changesJson + "}}"),
                    ActionListener.wrap(
                            r -> {
                                answers.incrementAndGet();
                                response.set(r);
                            },
                            e -> fail(e.getMessage())));
            assertEquals("the promotion must be answered exactly once", 1, answers.get());
            return response.get();
        }

        /**
         * Asserts the promotion stopped in the gathering phase: no payload build, no write to the
         * content indices, and no Engine, Security Analytics or client call.
         */
        @SuppressWarnings("unchecked")
        void assertNothingPromoted() {
            verify(this.service, never())
                    .buildEnginePayload(
                            any(), anyString(), any(), any(), any(), any(), any(), any(), any(), any(), any());
            verify(this.service, never())
                    .promoteSpaceAsync(anyString(), any(Map.class), anyString(), any(ActionListener.class));
            verify(this.service, never())
                    .deleteResourcesAsync(
                            anyString(), any(Set.class), anyString(), any(ActionListener.class));
            verify(this.service, never()).calculateAndUpdate(any(List.class), any(ActionListener.class));
            verifyNoInteractions(this.engine, this.securityAnalytics, this.client);
        }
    }

    /** The 400 answered for the given entries, in order. */
    private static String staleChanges(String... entries) {
        return String.format(
                Locale.ROOT, Constants.E_400_PROMOTION_STALE_CHANGES, String.join("; ", entries));
    }

    /** An add of an id missing from the source space is a 400, not a 500. */
    public void testAddOfIdMissingFromSourceIsRejected() {
        Spaces spaces = new Spaces();

        MessageStatusResponse response = spaces.promote("kvdbs:add:k1");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                staleChanges("[kvdbs] add [k1] is not in the 'draft' space"), response.getMessage());
        spaces.assertNothingPromoted();
    }

    /** An update of an id missing from the source space is a 400, not a 500. */
    public void testUpdateOfIdMissingFromSourceIsRejected() {
        Spaces spaces = new Spaces().hold(TEST, Constants.KEY_DECODERS, "d1");

        MessageStatusResponse response = spaces.promote("decoders:update:d1");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                staleChanges("[decoders] update [d1] is not in the 'draft' space"), response.getMessage());
        spaces.assertNothingPromoted();
    }

    /** An update of an id the target space does not hold is a 400: it used to add the resource. */
    public void testUpdateOfIdMissingFromTargetIsRejected() {
        Spaces spaces = new Spaces().hold(DRAFT, Constants.KEY_RULES, "r1");

        MessageStatusResponse response = spaces.promote("rules:update:r1");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                staleChanges("[rules] update [r1] is not in the 'test' space, use add"),
                response.getMessage());
        spaces.assertNothingPromoted();
    }

    /** A remove of an id the target space does not hold is a 400: it used to pass with warnings. */
    public void testRemoveOfIdMissingFromTargetIsRejected() {
        Spaces spaces = new Spaces();

        MessageStatusResponse response = spaces.promote("integrations:remove:i1");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                staleChanges("[integrations] remove [i1] is not in the 'test' space"),
                response.getMessage());
        spaces.assertNothingPromoted();
    }

    /**
     * Every offending id is named in one message, in processing order (resource type, then payload
     * order) whatever the order of the payload, and the message asks to refresh the preview.
     */
    public void testEveryOffendingIdIsNamedInOneMessage() {
        Spaces spaces =
                new Spaces()
                        .hold(DRAFT, Constants.KEY_RULES, "r1")
                        .hold(DRAFT, Constants.KEY_FILTERS, "f1");

        MessageStatusResponse response =
                spaces.promote(
                        "rules:update:r1",
                        "filters:add:f1",
                        "kvdbs:add:k1",
                        "integrations:remove:i1",
                        "decoders:update:d1",
                        "kvdbs:add:k2");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                "The promotion does not match the content of the spaces: "
                        + "[integrations] remove [i1] is not in the 'test' space; "
                        + "[kvdbs] add [k1] is not in the 'draft' space; "
                        + "[kvdbs] add [k2] is not in the 'draft' space; "
                        + "[decoders] update [d1] is not in the 'draft' space; "
                        + "[rules] update [r1] is not in the 'test' space, use add. "
                        + "Refresh the promotion preview (GET /promote) and try again.",
                response.getMessage());
        spaces.assertNothingPromoted();
    }

    /**
     * Valid changes processed before an offending one are not promoted: the whole promotion is
     * refused before anything is written.
     */
    public void testValidChangesAreNotPromotedWhenOneIdIsMissing() {
        Spaces spaces =
                new Spaces()
                        .hold(DRAFT, Constants.KEY_RULES, "r1", "r2", "r3")
                        .hold(TEST, Constants.KEY_RULES, "r1");

        MessageStatusResponse response =
                spaces.promote("rules:add:r2", "rules:add:r3", "rules:update:r1", "rules:add:r4");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                staleChanges("[rules] add [r4] is not in the 'draft' space"), response.getMessage());
        spaces.assertNothingPromoted();
    }

    /** An id is looked up in its own resource type: a decoder's id does not satisfy a kvdb add. */
    @SuppressWarnings("unchecked")
    public void testIdIsLookedUpInItsOwnResourceType() {
        Spaces spaces = new Spaces().hold(DRAFT, Constants.KEY_DECODERS, "x1");

        MessageStatusResponse response = spaces.promote("kvdbs:add:x1");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                staleChanges("[kvdbs] add [x1] is not in the 'draft' space"), response.getMessage());
        verify(spaces.service)
                .getDocumentAsync(
                        eq(Constants.INDEX_KVDBS), eq(DRAFT), eq("x1"), any(ActionListener.class));
    }

    /** An add of an id the target space already holds keeps its 409 and message. */
    public void testAddOfIdAlreadyInTargetKeepsItsConflict() {
        Spaces spaces =
                new Spaces()
                        .hold(DRAFT, Constants.KEY_INTEGRATIONS, "i1")
                        .hold(TEST, Constants.KEY_INTEGRATIONS, "i1");

        MessageStatusResponse response = spaces.promote("integrations:add:i1");

        assertEquals(RestStatus.CONFLICT, response.getStatus());
        assertEquals(
                "Resource 'i1' already exists in target space 'test', use UPDATE operation instead",
                response.getMessage());
        spaces.assertNothingPromoted();
    }

    /** With several conflicting adds, the first one in processing order is reported, as before. */
    public void testFirstConflictIsReported() {
        Spaces spaces =
                new Spaces()
                        .hold(DRAFT, Constants.KEY_INTEGRATIONS, "i1")
                        .hold(TEST, Constants.KEY_INTEGRATIONS, "i1")
                        .hold(DRAFT, Constants.KEY_RULES, "r1")
                        .hold(TEST, Constants.KEY_RULES, "r1");

        MessageStatusResponse response = spaces.promote("rules:add:r1", "integrations:add:i1");

        assertEquals(RestStatus.CONFLICT, response.getStatus());
        assertEquals(
                "Resource 'i1' already exists in target space 'test', use UPDATE operation instead",
                response.getMessage());

        spaces.hold(DRAFT, Constants.KEY_RULES, "r2").hold(TEST, Constants.KEY_RULES, "r2");
        response = spaces.promote("rules:add:r2", "rules:add:r1");

        assertEquals(RestStatus.CONFLICT, response.getStatus());
        assertEquals(
                "Resource 'r2' already exists in target space 'test', use UPDATE operation instead",
                response.getMessage());
    }

    /**
     * Missing ids win over a conflicting add, whether the conflict is processed before or after them:
     * a fresh preview fixes both.
     */
    public void testMissingIdWinsOverConflict() {
        Spaces conflictFirst =
                new Spaces()
                        .hold(DRAFT, Constants.KEY_INTEGRATIONS, "i1")
                        .hold(TEST, Constants.KEY_INTEGRATIONS, "i1");
        MessageStatusResponse response = conflictFirst.promote("integrations:add:i1", "rules:add:r9");
        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                staleChanges("[rules] add [r9] is not in the 'draft' space"), response.getMessage());
        conflictFirst.assertNothingPromoted();

        Spaces conflictLast =
                new Spaces().hold(DRAFT, Constants.KEY_RULES, "r1").hold(TEST, Constants.KEY_RULES, "r1");
        response = conflictLast.promote("kvdbs:add:k9", "rules:add:r1");
        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                staleChanges("[kvdbs] add [k9] is not in the 'draft' space"), response.getMessage());
        conflictLast.assertNothingPromoted();
    }

    /**
     * An add of an id missing from the source space but present in the target space is a 400: the
     * source is checked first, and "use UPDATE" would fail too.
     */
    public void testAddMissingFromSourceButInTargetIsRejected() {
        Spaces spaces = new Spaces().hold(TEST, Constants.KEY_KVDBS, "k1");

        MessageStatusResponse response = spaces.promote("kvdbs:add:k1");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                staleChanges("[kvdbs] add [k1] is not in the 'draft' space"), response.getMessage());
        spaces.assertNothingPromoted();
    }

    /**
     * A promotion whose every change fits the spaces goes past the gathering phase, with each change
     * staged: adds and updates to apply, removes to delete.
     */
    @SuppressWarnings("unchecked")
    public void testValidPromotionReachesThePayloadBuild() {
        Spaces spaces =
                new Spaces()
                        .hold(DRAFT, Constants.KEY_INTEGRATIONS, "i2")
                        .hold(DRAFT, Constants.KEY_DECODERS, "d1")
                        .hold(TEST, Constants.KEY_DECODERS, "d1")
                        .hold(TEST, Constants.KEY_KVDBS, "k1");

        MessageStatusResponse response =
                spaces.promote(
                        "policy:update:policy-doc-id",
                        "integrations:add:i2",
                        "decoders:update:d1",
                        "kvdbs:remove:k1");

        assertEquals(REACHED_PAYLOAD_BUILD, response.getMessage());
        ArgumentCaptor<Map<String, Map<String, Object>>> integrationsToApply =
                ArgumentCaptor.forClass(Map.class);
        ArgumentCaptor<Map<String, Map<String, Object>>> decodersToApply =
                ArgumentCaptor.forClass(Map.class);
        ArgumentCaptor<Set<String>> kvdbsToDelete = ArgumentCaptor.forClass(Set.class);
        verify(spaces.service)
                .buildEnginePayload(
                        any(),
                        anyString(),
                        integrationsToApply.capture(),
                        any(),
                        decodersToApply.capture(),
                        any(),
                        any(),
                        kvdbsToDelete.capture(),
                        any(),
                        any(),
                        any());
        assertEquals(Set.of("i2"), integrationsToApply.getValue().keySet());
        assertEquals(Set.of("d1"), decodersToApply.getValue().keySet());
        assertEquals(Set.of("k1"), kvdbsToDelete.getValue());
    }

    /** An update missing from both spaces is reported once, as missing from the source space. */
    public void testUpdateMissingFromBothSpacesIsReportedOnce() {
        Spaces spaces = new Spaces();

        MessageStatusResponse response = spaces.promote("rules:update:r1");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                staleChanges("[rules] update [r1] is not in the 'draft' space"), response.getMessage());
        // The target space is not looked at once the source space misses the id.
        verify(spaces.service, never())
                .getDocumentAsync(eq(Constants.INDEX_RULES), eq(TEST), eq("r1"), any(ActionListener.class));
        spaces.assertNothingPromoted();
    }

    /**
     * A policy id that does not match the source policy keeps its own 400 (#2006), answered before
     * any missing id is reported: the policy is processed first and is not part of the check.
     */
    public void testPolicyIdMismatchIsAnsweredBeforeMissingIds() {
        Spaces spaces = new Spaces();

        MessageStatusResponse response =
                spaces.promote("kvdbs:add:k9", "policy:update:not-the-policy-id");

        assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_400_POLICY_ID_MISMATCH,
                        "not-the-policy-id",
                        DRAFT,
                        "policy-doc-id"),
                response.getMessage());
        spaces.assertNothingPromoted();
    }

    /**
     * A lookup that fails is answered as the error it is, not reported as a missing id: an unreadable
     * index says nothing about what the space holds.
     */
    public void testLookupFailureIsNotReportedAsMissingId() {
        Spaces spaces = new Spaces().failLookups(new IOException("search failed"));

        MessageStatusResponse response = spaces.promote("rules:add:r1");

        assertEquals(RestStatus.INTERNAL_SERVER_ERROR, response.getStatus());
        assertEquals(Constants.E_500_INTERNAL_SERVER_ERROR, response.getMessage());
        spaces.assertNothingPromoted();
    }

    /** The same holds for the target-space lookup of an update, which is new with this check. */
    public void testTargetLookupFailureOfUpdateIsNotReportedAsMissingId() {
        Spaces spaces =
                new Spaces()
                        .hold(DRAFT, Constants.KEY_RULES, "r1")
                        .failLookupsIn(TEST, new IOException("search failed"));

        MessageStatusResponse response = spaces.promote("rules:update:r1");

        assertEquals(RestStatus.INTERNAL_SERVER_ERROR, response.getStatus());
        assertEquals(Constants.E_500_INTERNAL_SERVER_ERROR, response.getMessage());
        spaces.assertNothingPromoted();
    }

    /**
     * A lookup that fails after a conflict and a missing id were already found wins over both: the
     * payload could not be checked whole, so neither the 409 nor a 400 naming only part of the
     * offending ids is answered.
     */
    public void testLookupFailureWinsOverFoundConflictAndMissingId() {
        Spaces spaces =
                new Spaces()
                        .hold(DRAFT, Constants.KEY_INTEGRATIONS, "i1")
                        .hold(TEST, Constants.KEY_INTEGRATIONS, "i1")
                        .failLookup(
                                DRAFT,
                                Constants.KEY_RULES,
                                "r1",
                                allShardsFailed(new NodeClosedException((DiscoveryNode) null)));

        MessageStatusResponse response =
                spaces.promote("integrations:add:i1", "kvdbs:add:k9", "rules:add:r1");

        assertEquals(RestStatus.INTERNAL_SERVER_ERROR, response.getStatus());
        assertEquals(Constants.E_500_INTERNAL_SERVER_ERROR, response.getMessage());
        spaces.assertNothingPromoted();
    }

    /**
     * A lookup the cluster rejects for load keeps the status of that rejection: it is a read error,
     * not a missing id, and the client can retry.
     */
    public void testRejectedLookupKeepsItsStatus() {
        Spaces spaces =
                new Spaces()
                        .hold(DRAFT, Constants.KEY_RULES, "r1")
                        .failLookup(
                                TEST,
                                Constants.KEY_RULES,
                                "r1",
                                allShardsFailed(new OpenSearchRejectedExecutionException("search queue full")));

        MessageStatusResponse response = spaces.promote("rules:update:r1");

        assertEquals(RestStatus.TOO_MANY_REQUESTS, response.getStatus());
        assertFalse(response.getMessage().contains("Refresh the promotion preview"));
        spaces.assertNothingPromoted();
    }

    /** A lookup refused for lack of permissions keeps its 403: it is not a missing id either. */
    public void testUnauthorizedLookupKeepsItsStatus() {
        Spaces spaces =
                new Spaces()
                        .failLookup(
                                DRAFT,
                                Constants.KEY_KVDBS,
                                "k1",
                                new OpenSearchSecurityException("no permissions", RestStatus.FORBIDDEN));

        MessageStatusResponse response = spaces.promote("kvdbs:add:k1");

        assertEquals(RestStatus.FORBIDDEN, response.getStatus());
        assertEquals("no permissions", response.getMessage());
        spaces.assertNothingPromoted();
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
}
