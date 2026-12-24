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
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.node.NodeClosedException;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;
import org.junit.Assert;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.stream.Collectors;

import com.wazuh.contentmanager.action.MessageStatusResponse;
import com.wazuh.contentmanager.action.PostPromoteRequest;
import com.wazuh.contentmanager.action.ReloadEngineContentAction;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.service.DetectorLookupService;
import com.wazuh.contentmanager.cti.catalog.service.DetectorLookupService.DetectorRules;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsService;
import com.wazuh.contentmanager.cti.catalog.service.SigmaFilterService;
import com.wazuh.contentmanager.cti.catalog.service.SpaceService;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.securityanalytics.action.WRefreshDetectorsResponse;
import org.mockito.ArgumentCaptor;

import static com.wazuh.contentmanager.utils.TransientFailuresTests.allShardsFailed;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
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
 * check of each change against the spaces, request body validation, and the Security Analytics sync
 * of the consolidation phase.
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

    // ── Renaming a log type detectors use (#1879) ────────────────────────────

    private static Map<String, Object> integrationTitled(String title) {
        return Map.of(
                Constants.KEY_DOCUMENT, Map.of(Constants.KEY_METADATA, Map.of(Constants.KEY_TITLE, title)));
    }

    /**
     * Only integrations the target space already holds under another title are renamed: a new
     * integration and one whose title stays the same are not.
     */
    public void testRenamedIntegrationsLeaveOutNewAndUnchangedOnes() {
        Map<String, Map<String, Object>> current = new HashMap<>();
        current.put("renamed", TransportPostPromoteActionTests.integrationTitled("old"));
        current.put("same", TransportPostPromoteActionTests.integrationTitled("kept"));
        current.put("new", null);

        List<TransportPostPromoteAction.RenamedIntegration> renamed =
                TransportPostPromoteAction.renamedIntegrations(
                        Map.of(
                                "renamed", TransportPostPromoteActionTests.integrationTitled("new title"),
                                "same", TransportPostPromoteActionTests.integrationTitled("kept"),
                                "new", TransportPostPromoteActionTests.integrationTitled("brand new")),
                        current);

        assertEquals(
                List.of(new TransportPostPromoteAction.RenamedIntegration("renamed", "old", "new title")),
                renamed);
    }

    private static List<TransportPostPromoteAction.RenamedIntegration> renamedI1() {
        return List.of(new TransportPostPromoteAction.RenamedIntegration("i1", "old", "new"));
    }

    /**
     * A rename of a log type nothing in the target space uses goes through, and so does one whose
     * rules the promotion removes: removals reach Security Analytics before the rename.
     */
    public void testRenameOfAnUnusedLogTypeIsNotRejected() {
        assertNull(
                TransportPostPromoteAction.renameRejectionMessage(
                        TransportPostPromoteActionTests.renamedI1(),
                        Space.CUSTOM,
                        Map.of("another", List.of("det-a")),
                        Map.of("another", List.of("r1")),
                        Set.of()));
        assertNull(
                TransportPostPromoteAction.renameRejectionMessage(
                        TransportPostPromoteActionTests.renamedI1(),
                        Space.TEST,
                        Map.of(),
                        Map.of("old", List.of("r1", "r2")),
                        Set.of("r1", "r2")));
    }

    /** A rename of a log type detectors use names the integration, both titles and the detectors. */
    public void testRenameOfALogTypeInUseNamesItsDetectors() {
        assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_400_PROMOTION_RENAMES_LOG_TYPE_IN_USE,
                        "i1",
                        "new",
                        "detectors [det-a], [det-b]",
                        Space.CUSTOM,
                        "old",
                        Constants.PROMOTION_RENAME_ADVICE_DETECTORS),
                TransportPostPromoteAction.renameRejectionMessage(
                        TransportPostPromoteActionTests.renamedI1(),
                        Space.CUSTOM,
                        Map.of("old", List.of("det-a", "det-b")),
                        Map.of(),
                        Set.of()));
    }

    /**
     * Rules filed under the current title block the rename unless the promotion removes them, and
     * only those it does not remove are named.
     */
    public void testRenameOfALogTypeRulesStillUseNamesThoseRules() {
        assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_400_PROMOTION_RENAMES_LOG_TYPE_IN_USE,
                        "i1",
                        "new",
                        "rules [r2]",
                        Space.TEST,
                        "old",
                        Constants.PROMOTION_RENAME_ADVICE_RULES),
                TransportPostPromoteAction.renameRejectionMessage(
                        TransportPostPromoteActionTests.renamedI1(),
                        Space.TEST,
                        Map.of(),
                        Map.of("old", List.of("r1", "r2")),
                        Set.of("r1")));
    }

    /** Detectors and rules that both use the current title are named together. */
    public void testRenameOfALogTypeDetectorsAndRulesUseNamesBoth() {
        assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_400_PROMOTION_RENAMES_LOG_TYPE_IN_USE,
                        "i1",
                        "new",
                        "detectors [det-a] and rules [r1]",
                        Space.CUSTOM,
                        "old",
                        Constants.PROMOTION_RENAME_ADVICE_BOTH),
                TransportPostPromoteAction.renameRejectionMessage(
                        TransportPostPromoteActionTests.renamedI1(),
                        Space.CUSTOM,
                        Map.of("old", List.of("det-a")),
                        Map.of("old", List.of("r1")),
                        Set.of()));
    }

    /**
     * Every blocked rename is reported in one message, in the order of the integration ids, and
     * renames nothing blocks are left out.
     */
    public void testEveryRenameOfALogTypeInUseIsReported() {
        String message =
                TransportPostPromoteAction.renameRejectionMessage(
                        List.of(
                                new TransportPostPromoteAction.RenamedIntegration("i1", "one", "uno"),
                                new TransportPostPromoteAction.RenamedIntegration("i2", "free", "libre"),
                                new TransportPostPromoteAction.RenamedIntegration("i3", "three", "tres")),
                        Space.CUSTOM,
                        Map.of("one", List.of("det-1")),
                        Map.of("three", List.of("r3a", "r3b")),
                        Set.of());

        assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_400_PROMOTION_RENAMES_LOG_TYPES_IN_USE,
                        2,
                        Space.CUSTOM,
                        "[i1] from [one] to [uno] (detectors [det-1]), "
                                + "[i3] from [three] to [tres] (rules [r3a], [r3b])",
                        Constants.PROMOTION_RENAME_ADVICE_BOTH),
                message);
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
                    changesWith("test", "rules", "[null]"),
                    // The optional Sigma filter list is validated like the others when present.
                    changesWith("draft", "rules", "[]")
                            .replace("}}", ",\"sigma_filters\":[{\"id\":\"x\"}]}}"),
                    changesWith("draft", "rules", "[]").replace("}}", ",\"sigma_filters\":[null]}}")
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

    /**
     * A test to custom promotion adding rule {@code rt} and removing rule {@code rc}, which only the
     * custom space holds.
     */
    private static final String TEST_TO_CUSTOM_ADD_RT_REMOVE_RC =
            "{\"space\":\"test\",\"changes\":{\"policy\":[],\"integrations\":[],\"kvdbs\":[],"
                    + "\"decoders\":[],\"filters\":[],\"rules\":[{\"operation\":\"add\",\"id\":\"rt\"},"
                    + "{\"operation\":\"remove\",\"id\":\"rc\"}]}}";

    /** A test to custom promotion updating integration {@code i1}, whose title differs per space. */
    private static final String TEST_TO_CUSTOM_UPDATE_I1 =
            "{\"space\":\"test\",\"changes\":{\"policy\":[],\"integrations\":"
                    + "[{\"operation\":\"update\",\"id\":\"i1\"}],\"kvdbs\":[],"
                    + "\"decoders\":[],\"filters\":[],\"rules\":[]}}";

    /** A draft to test promotion updating integration {@code i1}, whose title differs per space. */
    private static final String DRAFT_TO_TEST_UPDATE_I1 =
            "{\"space\":\"draft\",\"changes\":{\"policy\":[],\"integrations\":"
                    + "[{\"operation\":\"update\",\"id\":\"i1\"}],\"kvdbs\":[],"
                    + "\"decoders\":[],\"filters\":[],\"rules\":[]}}";

    /**
     * The detectors of the custom space, by the log type name they use, for the promotion harness.
     */
    private Map<String, List<String>> logTypeDetectors = Map.of();

    /** The rules of the target space, by the log type name they are filed under, for the harness. */
    private Map<String, List<String>> logTypeRules = Map.of();

    /**
     * A draft to test promotion updating integration {@code i1} and removing rule {@code r2}, which
     * only the test space holds.
     */
    private static final String DRAFT_TO_TEST_UPDATE_I1_REMOVE_R2 =
            "{\"space\":\"draft\",\"changes\":{\"policy\":[],\"integrations\":"
                    + "[{\"operation\":\"update\",\"id\":\"i1\"}],\"kvdbs\":[],"
                    + "\"decoders\":[],\"filters\":[],\"rules\":[{\"operation\":\"remove\",\"id\":\"r2\"}]}}";

    /** A refusal of the Wazuh rule write action, as the Security plugin raises it. */
    private static final OpenSearchSecurityException RULE_WRITE_REFUSAL =
            new OpenSearchSecurityException(
                    "no permissions for [cluster:admin/wazuh/securityanalytics/rule/custom/write]",
                    RestStatus.FORBIDDEN);

    /** Security Analytics refusing to store a rule whose query no detector can store. */
    private static final OpenSearchStatusException RULE_TOO_LONG =
            new OpenSearchStatusException(
                    "The rule compiles to a query of about 35096 characters once a detector stores it, more"
                            + " than the 32000 of search.query.max_query_string_length, so it would never match.",
                    RestStatus.BAD_REQUEST);

    /** A refusal of the Wazuh rule delete action, as the Security plugin raises it. */
    private static final OpenSearchSecurityException RULE_DELETE_REFUSAL =
            new OpenSearchSecurityException(
                    "no permissions for [cluster:admin/wazuh/securityanalytics/rule/custom/delete]",
                    RestStatus.FORBIDDEN);

    /**
     * The Sigma filter service of the next promotion run, or {@code null} for one with no filters.
     */
    private SigmaFilterService sigmaFilters;

    /**
     * What Security Analytics answers a detector refresh with in the next run, {@code null} for
     * success.
     */
    private Exception refreshFailure;

    /** Detectors the mocked detector refresh reports it could not rebuild, by id, with the reason. */
    private Map<String, String> refreshFailedDetectors = Map.of();

    /**
     * A test to custom promotion adding the Sigma filter {@code f1}, which targets the Custom rule
     * {@code rc}.
     */
    private static final String TEST_TO_CUSTOM_ADD_F1 =
            "{\"space\":\"test\",\"changes\":{\"policy\":[],\"integrations\":[],\"kvdbs\":[],"
                    + "\"decoders\":[],\"filters\":[],\"rules\":[],"
                    + "\"sigma_filters\":[{\"operation\":\"add\",\"id\":\"f1\"}]}}";

    /**
     * A Sigma filter service that finds no stored filter and the Custom rule {@code rc}, so a
     * promotion of a filter on {@code rc} re-sends that rule.
     */
    @SuppressWarnings("unchecked")
    private static SigmaFilterService sigmaFiltersOnRc() {
        SigmaFilterService service = noSigmaFilters();
        doAnswer(
                        invocation -> {
                            ((ActionListener<Map<String, JsonNode>>) invocation.getArgument(2))
                                    .onResponse(
                                            invocation.getArgument(1) == Space.CUSTOM
                                                    ? Map.of("rc", MAPPER.createObjectNode().put(Constants.KEY_ID, "rc"))
                                                    : Map.of());
                            return null;
                        })
                .when(service)
                .findRulesInSpace(any(), any(), any());
        return service;
    }

    /** A filter-only promotion re-sends the rule it targets, then rebuilds that rule's detectors. */
    public void testSigmaFilterPromotionResendsItsRuleAndRefreshesTheDetectors() {
        this.sigmaFilters = sigmaFiltersOnRc();

        PromotionRun run = this.promote(TEST_TO_CUSTOM_ADD_F1, null, null);

        Assert.assertEquals(RestStatus.OK, run.response.getStatus());
        Assert.assertEquals(
                List.of(
                        "upsert rule rc " + Space.CUSTOM + " as " + CALLER,
                        "refresh detectors of [rc] as " + CALLER),
                run.sapCalls);
    }

    /**
     * A filter-only promotion whose rule Security Analytics refuses rolls back and answers with the
     * refusal, as a promotion of the rule itself does, instead of answering 200 with the rule in
     * Security Analytics unchanged.
     */
    public void testRefusedSigmaFilterRuleRollsBackAndAnswersTheRefusal() {
        this.sigmaFilters = sigmaFiltersOnRc();

        PromotionRun run = this.promote(TEST_TO_CUSTOM_ADD_F1, RULE_WRITE_REFUSAL, null);

        Assert.assertEquals(RestStatus.FORBIDDEN, run.response.getStatus());
        Assert.assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_PROMOTION_SAP_REFUSED,
                        "rule rc",
                        RULE_WRITE_REFUSAL.getMessage()),
                run.response.getMessage());
        Assert.assertEquals(
                "the filter written to the custom space must be removed again, and no hash updated",
                List.of(
                        "write wazuh-threatintel-sigma_filters [f1] custom",
                        "delete wazuh-threatintel-sigma_filters [f1] custom"),
                run.contentCalls);
        Assert.assertEquals(
                "the rollback sends the rule again as the plugin, with the restored filters, and rebuilds"
                        + " its detectors",
                List.of(
                        "upsert rule rc " + Space.CUSTOM + " as " + CALLER,
                        "refresh detectors of [rc] as " + CALLER,
                        "upsert rule rc " + Space.CUSTOM + " as null",
                        "refresh detectors of [rc] as null"),
                run.sapCalls);
        Assert.assertEquals(CALLER, run.callerAfter);
    }

    /**
     * A rule that, with the Custom Sigma filters applied, Security Analytics cannot store rolls the
     * promotion back and answers 400, naming the rule: otherwise the detectors would leave the rule
     * out while the promotion answered 200.
     */
    public void testSigmaFilterRuleTooLongForADetectorRollsBackWithBadRequest() {
        this.sigmaFilters = sigmaFiltersOnRc();

        PromotionRun run = this.promote(TEST_TO_CUSTOM_ADD_F1, RULE_TOO_LONG, null);

        Assert.assertEquals(RestStatus.BAD_REQUEST, run.response.getStatus());
        Assert.assertEquals(
                String.format(
                        Locale.ROOT, Constants.E_PROMOTION_SAP_REFUSED, "rule rc", RULE_TOO_LONG.getMessage()),
                run.response.getMessage());
        Assert.assertEquals(
                "the filter written to the custom space must be removed again, and no hash updated",
                List.of(
                        "write wazuh-threatintel-sigma_filters [f1] custom",
                        "delete wazuh-threatintel-sigma_filters [f1] custom"),
                run.contentCalls);
        Assert.assertEquals(CALLER, run.callerAfter);
    }

    /**
     * A detector rebuild Security Analytics refuses after a filter-only promotion rolls it back too.
     */
    public void testRefusedDetectorRefreshRollsBackASigmaFilterPromotion() {
        this.sigmaFilters = sigmaFiltersOnRc();
        this.refreshFailure =
                new OpenSearchSecurityException(
                        "no permissions for [cluster:admin/wazuh/securityanalytics/detectors/refresh]",
                        RestStatus.FORBIDDEN);

        PromotionRun run = this.promote(TEST_TO_CUSTOM_ADD_F1, null, null);

        Assert.assertEquals(RestStatus.FORBIDDEN, run.response.getStatus());
        Assert.assertTrue(
                run.response.getMessage(),
                run.response.getMessage().contains("the rebuild of the detectors that use them"));
        Assert.assertEquals(
                List.of(
                        "write wazuh-threatintel-sigma_filters [f1] custom",
                        "delete wazuh-threatintel-sigma_filters [f1] custom"),
                run.contentCalls);
        Assert.assertEquals(
                "the rollback sends the rule again as the plugin, with the restored filters, and rebuilds"
                        + " its detectors",
                List.of(
                        "upsert rule rc " + Space.CUSTOM + " as " + CALLER,
                        "refresh detectors of [rc] as " + CALLER,
                        "upsert rule rc " + Space.CUSTOM + " as null",
                        "refresh detectors of [rc] as null"),
                run.sapCalls);
        Assert.assertEquals(CALLER, run.callerAfter);
    }

    /**
     * A detector Security Analytics reports it could not rebuild keeps the queries compiled before
     * the promotion, so the promotion is rolled back and answers 500, naming the detector and why.
     */
    public void testADetectorTheRefreshCouldNotRebuildRollsBackASigmaFilterPromotion() {
        this.sigmaFilters = sigmaFiltersOnRc();
        this.refreshFailedDetectors = Map.of("d-1", "workflow not found");

        PromotionRun run = this.promote(TEST_TO_CUSTOM_ADD_F1, null, null);

        Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, run.response.getStatus());
        Assert.assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_PROMOTION_SAP_REFUSED,
                        "the rebuild of the detectors that use them",
                        String.format(
                                Locale.ROOT, Constants.E_500_DETECTORS_NOT_REBUILT, 1, "d-1 (workflow not found)")),
                run.response.getMessage());
        Assert.assertEquals(
                "the filter written to the custom space must be removed again, and no hash updated",
                List.of(
                        "write wazuh-threatintel-sigma_filters [f1] custom",
                        "delete wazuh-threatintel-sigma_filters [f1] custom"),
                run.contentCalls);
        Assert.assertEquals(CALLER, run.callerAfter);
    }

    /** A refresh that rebuilt every detector lets the promotion through. */
    public void testDetectorsNotRebuiltIsNullWhenEveryDetectorWasRebuilt() {
        Assert.assertNull(
                TransportPostPromoteAction.detectorsNotRebuilt(new WRefreshDetectorsResponse(3)));
        Assert.assertNull(TransportPostPromoteAction.detectorsNotRebuilt(null));
    }

    /** What a promotion run against mocked services answered and called. */
    private static final class PromotionRun {
        final List<String> contentCalls = new ArrayList<>();
        final List<String> sapCalls = new ArrayList<>();
        final List<String> engineCalls = new ArrayList<>();
        final List<String> detectorReads = new ArrayList<>();
        final AtomicReference<Object> reloadSentWith = new AtomicReference<>("never sent");
        Object callerAfter;
        MessageStatusResponse response;
    }

    /**
     * A resource of a space, titled after its id and its space, so that each space's title differs.
     */
    private static Map<String, Object> resource(String id, String space) {
        Map<String, Object> doc = new HashMap<>();
        doc.put(
                Constants.KEY_DOCUMENT,
                new HashMap<>(
                        Map.of(
                                Constants.KEY_ID,
                                id,
                                Constants.KEY_METADATA,
                                Map.of(Constants.KEY_TITLE, id + " " + space))));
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

    /** Promotes {@code body} with no detectors and no failing detector read. */
    private PromotionRun promote(
            String body,
            Function<String, Exception> upsertFailure,
            Function<String, Exception> deleteFailure,
            boolean engineResources) {
        return this.promote(body, upsertFailure, deleteFailure, engineResources, Map.of(), null);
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
     * @param ruleDetectors the detectors that use each rule; the detector guard finds no detector it
     *     would empty.
     * @param detectorReadFailure the failure of reading the detectors of the removed rules, or {@code
     *     null}.
     */
    @SuppressWarnings("unchecked")
    private PromotionRun promote(
            String body,
            Function<String, Exception> upsertFailure,
            Function<String, Exception> deleteFailure,
            boolean engineResources,
            Map<String, List<String>> ruleDetectors,
            Exception detectorReadFailure) {
        PromotionRun run = new PromotionRun();
        Map<String, Set<String>> held =
                Map.of(
                        "draft",
                        Set.of("r1", "i1"),
                        "test",
                        Set.of("r2", "r3", "rt", "i1", "f1"),
                        "custom",
                        Set.of("rc", "i1"));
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
                                    Map<String, Object> found =
                                            exists ? TransportPostPromoteActionTests.resource(id, space) : null;
                                    if (found != null && id.startsWith("f")) {
                                        // A Sigma filter, on the Custom rule rc.
                                        ((Map<String, Object>) found.get(Constants.KEY_DOCUMENT))
                                                .put(Constants.KEY_FILTER, Map.of(Constants.KEY_RULES, List.of("rc")));
                                    }
                                    ((ActionListener<Object>) last).onResponse(found);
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
        // The rule upsert, with or without the Sigma filters' skipDetectorRebuild flag: the listener is
        // the last argument of both overloads.
        org.mockito.stubbing.Answer<Object> upsertRule =
                invocation -> {
                    String id = ((JsonNode) invocation.getArgument(0)).path(Constants.KEY_ID).asText();
                    run.sapCalls.add(
                            "upsert rule "
                                    + id
                                    + " "
                                    + invocation.getArgument(1)
                                    + " as "
                                    + threadContext.getTransient(CALLER_TRANSIENT));
                    ActionListener<Object> listener =
                            invocation.getArgument(invocation.getArguments().length - 1);
                    Exception failure = upsertFailure.apply(id);
                    if (failure != null) {
                        listener.onFailure(failure);
                    } else {
                        listener.onResponse(null);
                    }
                    return null;
                };
        doAnswer(upsertRule).when(sap).upsertRule(any(), any(), any(), any());
        doAnswer(upsertRule).when(sap).upsertRule(any(), any(), any(), anyBoolean(), any());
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
        doAnswer(
                        invocation -> {
                            String id = ((JsonNode) invocation.getArgument(0)).path(Constants.KEY_ID).asText();
                            run.sapCalls.add(
                                    "upsert integration "
                                            + id
                                            + " "
                                            + invocation.getArgument(1)
                                            + " "
                                            + invocation.getArgument(2)
                                            + " as "
                                            + threadContext.getTransient(CALLER_TRANSIENT));
                            invocation.<ActionListener<Object>>getArgument(3).onResponse(null);
                            return null;
                        })
                .when(sap)
                .upsertIntegration(any(), any(), any(), any());
        doAnswer(
                        invocation -> {
                            run.sapCalls.add(
                                    "add rule "
                                            + invocation.getArgument(0)
                                            + " to "
                                            + invocation.getArgument(1)
                                            + " as "
                                            + threadContext.getTransient(CALLER_TRANSIENT));
                            invocation.<ActionListener<Object>>getArgument(2).onResponse(null);
                            return null;
                        })
                .when(sap)
                .addRuleToDetectors(anyString(), any(), any());
        doAnswer(
                        invocation -> {
                            run.sapCalls.add(
                                    "refresh detectors of "
                                            + new TreeSet<>((List<String>) invocation.getArgument(0))
                                            + " as "
                                            + threadContext.getTransient(CALLER_TRANSIENT));
                            ActionListener<Object> listener = invocation.getArgument(1);
                            if (this.refreshFailure != null) {
                                listener.onFailure(this.refreshFailure);
                            } else {
                                listener.onResponse(
                                        new WRefreshDetectorsResponse(
                                                this.refreshFailedDetectors.isEmpty() ? 1 : 0,
                                                this.refreshFailedDetectors));
                            }
                            return null;
                        })
                .when(sap)
                .refreshDetectors(any(), any());

        DetectorLookupService detectorLookup = mock(DetectorLookupService.class);
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<List<DetectorLookupService.DetectorRules>>>getArgument(1)
                                    .onResponse(List.of());
                            return null;
                        })
                .when(detectorLookup)
                .findDetectorsUsingRules(any(), any());
        doAnswer(
                        invocation -> {
                            Set<String> ruleIds = invocation.getArgument(0);
                            run.detectorReads.add(
                                    "detectors of "
                                            + new TreeSet<>(ruleIds)
                                            + " as "
                                            + threadContext.getTransient(CALLER_TRANSIENT));
                            ActionListener<List<DetectorLookupService.DetectorRules>> listener =
                                    invocation.getArgument(1);
                            if (detectorReadFailure != null) {
                                listener.onFailure(detectorReadFailure);
                                return null;
                            }
                            Map<String, List<String>> rulesOfDetector = new TreeMap<>();
                            ruleDetectors.forEach(
                                    (rule, detectors) ->
                                            detectors.forEach(
                                                    detector ->
                                                            rulesOfDetector
                                                                    .computeIfAbsent(detector, k -> new ArrayList<>())
                                                                    .add(rule)));
                            List<DetectorLookupService.DetectorRules> found = new ArrayList<>();
                            rulesOfDetector.forEach(
                                    (detector, rules) ->
                                            found.add(
                                                    new DetectorLookupService.DetectorRules(
                                                            detector, detector, true, rules)));
                            listener.onResponse(found);
                            return null;
                        })
                .when(detectorLookup)
                .findAllDetectorsUsingRules(any(), any());
        doAnswer(
                        invocation -> {
                            Set<String> logTypes = invocation.getArgument(0);
                            run.detectorReads.add(
                                    "detectors of log types "
                                            + new TreeSet<>(logTypes)
                                            + " in "
                                            + invocation.getArgument(1)
                                            + " as "
                                            + threadContext.getTransient(CALLER_TRANSIENT));
                            Map<String, List<String>> found = new TreeMap<>(this.logTypeDetectors);
                            found.keySet().retainAll(logTypes);
                            invocation
                                    .<ActionListener<Map<String, List<String>>>>getArgument(2)
                                    .onResponse(found);
                            return null;
                        })
                .when(detectorLookup)
                .findDetectorsOfLogTypes(any(), any(), any());
        doAnswer(
                        invocation -> {
                            Set<String> logTypes = invocation.getArgument(0);
                            run.detectorReads.add(
                                    "rules of log types "
                                            + new TreeSet<>(logTypes)
                                            + " in "
                                            + invocation.getArgument(1)
                                            + " as "
                                            + threadContext.getTransient(CALLER_TRANSIENT));
                            Map<String, List<String>> found = new TreeMap<>(this.logTypeRules);
                            found.keySet().retainAll(logTypes);
                            invocation
                                    .<ActionListener<Map<String, List<String>>>>getArgument(2)
                                    .onResponse(found);
                            return null;
                        })
                .when(detectorLookup)
                .findRulesOfLogTypes(any(), any(), any());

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
                        client,
                        detectorLookup);
        action.setSigmaFilterService(this.sigmaFilters != null ? this.sigmaFilters : noSigmaFilters());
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
    /** A Sigma filter service that finds no filter, so every rule is sent as it is. */
    @SuppressWarnings("unchecked")
    private static SigmaFilterService noSigmaFilters() {
        SigmaFilterService service = mock(SigmaFilterService.class);
        doAnswer(
                        invocation -> {
                            ((ActionListener<Map<String, List<JsonNode>>>) invocation.getArgument(2))
                                    .onResponse(Map.of());
                            return null;
                        })
                .when(service)
                .filtersByRule(any(), any(), any());
        return service;
    }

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
     * A promoted rule Security Analytics cannot store, answered with a {@code 400}, rolls the
     * promotion back too: the detectors would keep the old rule.
     */
    public void testRuleSecurityAnalyticsCannotStoreRollsBackWithBadRequest() {
        PromotionRun run = this.promote(DRAFT_TO_TEST_ADD_R1, RULE_TOO_LONG, null);

        Assert.assertEquals(RestStatus.BAD_REQUEST, run.response.getStatus());
        Assert.assertEquals(
                String.format(
                        Locale.ROOT, Constants.E_PROMOTION_SAP_REFUSED, "rule r1", RULE_TOO_LONG.getMessage()),
                run.response.getMessage());
        Assert.assertEquals(
                List.of(
                        "write wazuh-threatintel-rules [r1] test", "delete wazuh-threatintel-rules [r1] test"),
                run.contentCalls);
        Assert.assertEquals("never sent", run.reloadSentWith.get());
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

    /**
     * Security Analytics removes a rule from every detector that uses it when it deletes the custom
     * copy. A rolled-back promotion into custom creates the rule again and adds it back to those
     * detectors, read as the caller before the delete. The undo runs as the plugin, like the rest of
     * the reconciliation.
     */
    public void testRollbackAddsARemovedRuleBackToItsDetectors() {
        PromotionRun run =
                this.promote(
                        TEST_TO_CUSTOM_ADD_RT_REMOVE_RC,
                        id -> "rt".equals(id) ? RULE_WRITE_REFUSAL : null,
                        id -> null,
                        false,
                        Map.of("rc", List.of("det-1", "det-2"), "other", List.of("det-3")),
                        null);

        Assert.assertEquals(RestStatus.FORBIDDEN, run.response.getStatus());
        Assert.assertEquals(List.of("detectors of [rc] as " + CALLER), run.detectorReads);
        Assert.assertEquals(
                List.of(
                        "delete rule rc " + Space.CUSTOM + " as " + CALLER,
                        "upsert rule rt " + Space.CUSTOM + " as " + CALLER,
                        "delete rule rt " + Space.CUSTOM + " as null",
                        "upsert rule rc " + Space.CUSTOM + " as null",
                        "add rule rc to [det-1, det-2] as null"),
                run.sapCalls);
        Assert.assertEquals(CALLER, run.callerAfter);
    }

    /**
     * A rule delete that Security Analytics refuses can still have removed the rule from some of its
     * detectors: the delete updates the detectors before it deletes the rule. The rollback adds the
     * rule back to the detectors read before the delete, as the plugin, even though the rule was not
     * deleted and so is not created again.
     */
    public void testRollbackAddsARuleWhoseDeleteWasRefusedBackToItsDetectors() {
        PromotionRun run =
                this.promote(
                        TEST_TO_CUSTOM_ADD_RT_REMOVE_RC,
                        id -> null,
                        id -> "rc".equals(id) ? RULE_DELETE_REFUSAL : null,
                        false,
                        Map.of("rc", List.of("det-1", "det-2")),
                        null);

        Assert.assertEquals(RestStatus.FORBIDDEN, run.response.getStatus());
        Assert.assertEquals(
                List.of(
                        "delete rule rc " + Space.CUSTOM + " as " + CALLER,
                        "upsert rule rt " + Space.CUSTOM + " as " + CALLER,
                        "delete rule rt " + Space.CUSTOM + " as null",
                        "add rule rc to [det-1, det-2] as null"),
                run.sapCalls);
        Assert.assertEquals(CALLER, run.callerAfter);
    }

    /** A promotion that completes leaves the detectors as Security Analytics left them. */
    public void testCompletedPromotionDoesNotTouchDetectors() {
        PromotionRun run =
                this.promote(
                        TEST_TO_CUSTOM_ADD_RT_REMOVE_RC,
                        id -> null,
                        id -> null,
                        false,
                        Map.of("rc", List.of("det-1")),
                        null);

        Assert.assertEquals(RestStatus.OK, run.response.getStatus());
        Assert.assertEquals(
                List.of(
                        "delete rule rc " + Space.CUSTOM + " as " + CALLER,
                        "upsert rule rt " + Space.CUSTOM + " as " + CALLER),
                run.sapCalls);
    }

    /**
     * A promotion whose detectors cannot be read fails before anything is sent to Security Analytics
     * as the caller. The rollback's reconciliation still undoes the add as the plugin, a delete of a
     * rule Security Analytics never got.
     */
    public void testDetectorReadFailureFailsBeforeSecurityAnalyticsChanges() {
        PromotionRun run =
                this.promote(
                        TEST_TO_CUSTOM_ADD_RT_REMOVE_RC,
                        id -> null,
                        id -> null,
                        false,
                        Map.of(),
                        new OpenSearchSecurityException(
                                "no permissions for [indices:data/read/search]", RestStatus.FORBIDDEN));

        Assert.assertEquals(RestStatus.FORBIDDEN, run.response.getStatus());
        Assert.assertEquals(List.of("delete rule rt " + Space.CUSTOM + " as null"), run.sapCalls);
        Assert.assertEquals(
                "custom must be back as it was",
                List.of(
                        "write wazuh-threatintel-rules [rt] custom",
                        "delete wazuh-threatintel-rules [rc] custom",
                        "write wazuh-threatintel-rules [rc] custom",
                        "delete wazuh-threatintel-rules [rt] custom"),
                run.contentCalls);
    }

    /** Detectors only use the custom copies of rules, so other promotions do not read them. */
    public void testPromotionsOutsideCustomDoNotReadDetectors() {
        PromotionRun run =
                this.promote(
                        DRAFT_TO_TEST_REMOVE_R2,
                        id -> null,
                        id -> RULE_DELETE_REFUSAL,
                        false,
                        Map.of("r2", List.of("det-1")),
                        null);

        Assert.assertEquals(RestStatus.FORBIDDEN, run.response.getStatus());
        Assert.assertEquals(List.of(), run.detectorReads);
        Assert.assertEquals(List.of("delete rule r2 " + Space.TEST + " as " + CALLER), run.sapCalls);
    }

    /**
     * A promotion into custom that changes the title of an integration whose log type a detector uses
     * is refused with a 400 before anything is written: Security Analytics would refuse the rename
     * after the content is written, and the promotion would answer 200 with the custom space half
     * renamed.
     */
    public void testRenameOfALogTypeInUseIsRefusedBeforeAnyWrite() {
        this.logTypeDetectors = Map.of("i1 custom", List.of("det-a"));

        PromotionRun run = this.promote(TEST_TO_CUSTOM_UPDATE_I1, null, null);

        Assert.assertEquals(RestStatus.BAD_REQUEST, run.response.getStatus());
        Assert.assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_400_PROMOTION_RENAMES_LOG_TYPE_IN_USE,
                        "i1",
                        "i1 test",
                        "detectors [det-a]",
                        Space.CUSTOM,
                        "i1 custom",
                        Constants.PROMOTION_RENAME_ADVICE_DETECTORS),
                run.response.getMessage());
        Assert.assertEquals(
                List.of(
                        "rules of log types [i1 custom] in " + Space.CUSTOM + " as " + CALLER,
                        "detectors of log types [i1 custom] in " + Space.CUSTOM + " as " + CALLER),
                run.detectorReads);
        Assert.assertEquals(List.of(), run.contentCalls);
        Assert.assertEquals(List.of(), run.sapCalls);
        Assert.assertEquals(List.of(), run.engineCalls);
    }

    /** A rename into custom that nothing blocks is promoted, the log type update included. */
    public void testRenameOfAnUnusedLogTypeIsPromoted() {
        this.logTypeDetectors = Map.of("another title", List.of("det-a"));
        this.logTypeRules = Map.of("another title", List.of("rc"));

        PromotionRun run = this.promote(TEST_TO_CUSTOM_UPDATE_I1, null, null);

        Assert.assertEquals(RestStatus.OK, run.response.getStatus());
        Assert.assertEquals(
                List.of("upsert integration i1 " + Space.CUSTOM + " PUT as " + CALLER), run.sapCalls);
    }

    /**
     * A rename into test while a rule of test is still filed under the current title is refused
     * before anything is written. Test holds no detectors, so they are not read.
     */
    public void testRenameIntoTestWhileRulesUseTheTitleIsRefused() {
        this.logTypeRules = Map.of("i1 test", List.of("r3"));

        PromotionRun run = this.promote(DRAFT_TO_TEST_UPDATE_I1, null, null);

        Assert.assertEquals(RestStatus.BAD_REQUEST, run.response.getStatus());
        Assert.assertEquals(
                String.format(
                        Locale.ROOT,
                        Constants.E_400_PROMOTION_RENAMES_LOG_TYPE_IN_USE,
                        "i1",
                        "i1 draft",
                        "rules [r3]",
                        Space.TEST,
                        "i1 test",
                        Constants.PROMOTION_RENAME_ADVICE_RULES),
                run.response.getMessage());
        Assert.assertEquals(
                List.of("rules of log types [i1 test] in " + Space.TEST + " as " + CALLER),
                run.detectorReads);
        Assert.assertEquals(List.of(), run.contentCalls);
        Assert.assertEquals(List.of(), run.sapCalls);
    }

    /**
     * A rename into test whose rules the same promotion removes is promoted: the removal reaches
     * Security Analytics before the rename.
     */
    public void testRenameWhoseRulesAreRemovedInTheSamePromotionIsPromoted() {
        this.logTypeRules = Map.of("i1 test", List.of("r2"));

        PromotionRun run = this.promote(DRAFT_TO_TEST_UPDATE_I1_REMOVE_R2, null, null);

        Assert.assertEquals(RestStatus.OK, run.response.getStatus());
        Assert.assertEquals(
                List.of(
                        "delete rule r2 " + Space.TEST + " as " + CALLER,
                        "upsert integration i1 " + Space.TEST + " PUT as " + CALLER),
                run.sapCalls);
    }
}
