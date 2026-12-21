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

import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.TransportService;
import org.junit.Before;

import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.wazuh.contentmanager.action.GetEffectiveRuleRequest;
import com.wazuh.contentmanager.action.GetEffectiveRuleResponse;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsService;
import com.wazuh.contentmanager.cti.catalog.service.SigmaFilterService;
import com.wazuh.contentmanager.cti.catalog.utils.SigmaFilterComposer;
import com.wazuh.contentmanager.utils.Constants;
import org.mockito.ArgumentCaptor;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/** Tests for {@link TransportGetEffectiveRuleAction}. */
public class TransportGetEffectiveRuleActionTests extends OpenSearchTestCase {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String RULE_ID = "26a8d32e-0838-5589-948c-501b5a301cf5";

    private SigmaFilterService sigmaFilterService;
    private SecurityAnalyticsService securityAnalyticsService;

    /** Sigma filter documents by space, as the Sigma filters index holds them. */
    private Map<Space, List<JsonNode>> filtersBySpace;

    private TransportGetEffectiveRuleAction action;

    /** Rule documents by space, as the rules index holds them. */
    private Map<Space, Map<String, JsonNode>> rulesBySpace;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.sigmaFilterService = mock(SigmaFilterService.class);
        this.securityAnalyticsService = mock(SecurityAnalyticsService.class);
        this.rulesBySpace = new HashMap<>();
        this.filtersBySpace = new HashMap<>();
        this.action =
                new TransportGetEffectiveRuleAction(
                        mock(TransportService.class),
                        mock(ActionFilters.class),
                        this.sigmaFilterService,
                        this.securityAnalyticsService);
        this.stubFindRules();
        this.stubFiltersByRule();
        this.stubValidation(null);
    }

    private static JsonNode json(String s) throws Exception {
        return MAPPER.readTree(s.replace('\'', '"'));
    }

    private static JsonNode rule(String id, boolean enabled) throws Exception {
        return json(
                "{'id':'"
                        + id
                        + "','enabled':"
                        + enabled
                        + ",'metadata':{'title':'Git folder access'},"
                        + "'logsource':{'category':'webserver','product':'apache-http'},"
                        + "'detection':{'selection':{'url.original|contains':['.git/']},"
                        + "'condition':'selection'}}");
    }

    private void putRule(Space space, JsonNode document) {
        Map<String, Object> source =
                Map.of(
                        Constants.KEY_DOCUMENT,
                        document,
                        Constants.KEY_SPACE,
                        Map.of("name", space.toString()));
        this.rulesBySpace
                .computeIfAbsent(space, k -> new HashMap<>())
                .put(document.path(Constants.KEY_ID).asText(), MAPPER.valueToTree(source));
    }

    /** Answers {@code findRules} as the service does: the space's rule, else the Standard one. */
    @SuppressWarnings("unchecked")
    private void stubFindRules() {
        doAnswer(
                        invocation -> {
                            Collection<String> ids = invocation.getArgument(0);
                            Space space = invocation.getArgument(1);
                            ActionListener<Map<String, JsonNode>> listener = invocation.getArgument(2);
                            Map<String, JsonNode> found = new HashMap<>();
                            for (String id : ids) {
                                JsonNode rule =
                                        this.rulesBySpace.getOrDefault(space, Map.of()).get(id) != null
                                                ? this.rulesBySpace.get(space).get(id)
                                                : this.rulesBySpace.getOrDefault(Space.STANDARD, Map.of()).get(id);
                                if (rule != null) {
                                    found.put(id, rule);
                                }
                            }
                            listener.onResponse(found);
                            return null;
                        })
                .when(this.sigmaFilterService)
                .findRules(anyCollection(), any(Space.class), any(ActionListener.class));
    }

    /** Answers {@code filtersByRule} as the service does: the space's filters, by target rule. */
    @SuppressWarnings("unchecked")
    private void stubFiltersByRule() {
        doAnswer(
                        invocation -> {
                            Space space = invocation.getArgument(0);
                            Collection<String> ids = invocation.getArgument(1);
                            ActionListener<Map<String, List<JsonNode>>> listener = invocation.getArgument(2);
                            Map<String, List<JsonNode>> byRule = new HashMap<>();
                            for (JsonNode filter : this.filtersBySpace.getOrDefault(space, List.of())) {
                                for (JsonNode target : filter.at("/filter/rules")) {
                                    if (ids.contains(target.asText())) {
                                        byRule
                                                .computeIfAbsent(target.asText(), k -> new java.util.ArrayList<>())
                                                .add(filter);
                                    }
                                }
                            }
                            listener.onResponse(byRule);
                            return null;
                        })
                .when(this.sigmaFilterService)
                .filtersByRule(any(Space.class), anyCollection(), any(ActionListener.class));
    }

    /**
     * Makes Security Analytics refuse, with {@code failure}, any rule with a Sigma filter applied, or
     * accept every rule when {@code failure} is {@code null}.
     */
    @SuppressWarnings("unchecked")
    private void stubValidation(Exception failure) {
        doAnswer(
                        invocation -> {
                            JsonNode rule = invocation.getArgument(0);
                            ActionListener<?> listener = invocation.getArgument(2);
                            if (failure != null && rule.at("/detection/condition").asText().contains("_filt_")) {
                                listener.onFailure(failure);
                            } else {
                                listener.onResponse(null);
                            }
                            return null;
                        })
                .when(this.securityAnalyticsService)
                .validateRule(any(), any(Space.class), any(ActionListener.class));
    }

    private static JsonNode filter(String id, String logsource, boolean enabled, String body)
            throws Exception {
        return json(
                "{'id':'"
                        + id
                        + "','enabled':"
                        + enabled
                        + ",'metadata':{'title':'Filter "
                        + id.substring(0, 4)
                        + "'},'logsource':"
                        + logsource
                        + ",'filter':{'rules':['"
                        + RULE_ID
                        + "'],"
                        + body
                        + "}}");
    }

    private static JsonNode scannerFilter(String id) throws Exception {
        return filter(
                id,
                "{'product':'apache-http'}",
                true,
                "'selection':{'user_agent.original|startswith':'internal-scanner'},"
                        + "'condition':'not selection'");
    }

    private void putFilter(Space space, JsonNode filter) {
        this.filtersBySpace.computeIfAbsent(space, k -> new java.util.ArrayList<>()).add(filter);
    }

    @SuppressWarnings("unchecked")
    private GetEffectiveRuleResponse execute(String id, String space) {
        ActionListener<GetEffectiveRuleResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), new GetEffectiveRuleRequest(id, space), listener);
        ArgumentCaptor<GetEffectiveRuleResponse> captor =
                ArgumentCaptor.forClass(GetEffectiveRuleResponse.class);
        verify(listener).onResponse(captor.capture());
        return captor.getValue();
    }

    private static JsonNode toJson(GetEffectiveRuleResponse response) throws Exception {
        try (XContentBuilder builder = XContentFactory.jsonBuilder()) {
            response.toXContent(builder, ToXContent.EMPTY_PARAMS);
            return MAPPER.readTree(BytesReference.bytes(builder).utf8ToString());
        }
    }

    /** A rule without filters comes back as it is, with its YAML and an empty filter list. */
    public void testStandardRuleWithoutFilters() throws Exception {
        JsonNode document = rule(RULE_ID, true);
        this.putRule(Space.STANDARD, document);

        GetEffectiveRuleResponse response = this.execute(RULE_ID, "standard");

        assertEquals(RestStatus.OK, response.getStatus());
        JsonNode body = toJson(response);
        assertEquals(RULE_ID, body.path("id").asText());
        assertEquals("standard", body.path("space").asText());
        assertTrue(body.path("enabled").asBoolean());
        assertEquals(document, body.path("rule"));
        assertTrue(body.path("yaml").asText().contains("condition: \"selection\""));
        assertTrue(body.path("sigma_filters").isArray());
        assertEquals(0, body.path("sigma_filters").size());
        assertFalse(body.has("filters"));
        assertEquals(200, body.path("status").asInt());
    }

    /** A disabled rule is still returned, with its state. */
    public void testDisabledRuleIsReturned() throws Exception {
        this.putRule(Space.STANDARD, rule(RULE_ID, false));

        JsonNode body = toJson(this.execute(RULE_ID, "standard"));

        assertFalse(body.path("enabled").asBoolean());
        assertFalse(body.path("rule").path("enabled").asBoolean());
    }

    /** Draft, test and custom read a Standard rule when the space has no rule with that id. */
    public void testOtherSpacesFallBackToTheStandardRule() throws Exception {
        JsonNode document = rule(RULE_ID, true);
        this.putRule(Space.STANDARD, document);

        for (String space : List.of("draft", "test", "custom")) {
            GetEffectiveRuleResponse response = this.execute(RULE_ID, space);
            assertEquals(space, RestStatus.OK, response.getStatus());
            JsonNode body = toJson(response);
            assertEquals(space, body.path("space").asText());
            assertEquals(document, body.path("rule"));
        }
    }

    /** A space's own rule is read from that space. */
    public void testCustomRuleIsReadFromItsSpace() throws Exception {
        String id = "c0ffee00-0000-4000-8000-000000000001";
        JsonNode document = rule(id, true);
        this.putRule(Space.CUSTOM, document);

        JsonNode body = toJson(this.execute(id, "custom"));

        assertEquals(document, body.path("rule"));
        verify(this.sigmaFilterService).findRules(eq(List.of(id)), eq(Space.CUSTOM), any());
    }

    /** A Custom rule asked for in the standard space is not found. */
    public void testCustomRuleInTheStandardSpaceIsNotFound() throws Exception {
        String id = "c0ffee00-0000-4000-8000-000000000001";
        this.putRule(Space.CUSTOM, rule(id, true));

        GetEffectiveRuleResponse response = this.execute(id, "standard");

        assertEquals(RestStatus.NOT_FOUND, response.getStatus());
        assertEquals(
                "Rule [" + id + "] not found for the standard space.",
                toJson(response).path("message").asText());
    }

    /** An unknown id is not found, in every space. */
    public void testUnknownRuleIsNotFound() {
        for (String space : List.of("standard", "custom", "test", "draft")) {
            assertEquals(space, RestStatus.NOT_FOUND, this.execute("unknown", space).getStatus());
        }
    }

    /** The space is required and must be one of the four. Nothing is read otherwise. */
    @SuppressWarnings("unchecked")
    public void testMissingOrInvalidSpaceIsRejected() throws Exception {
        GetEffectiveRuleResponse missing = this.execute(RULE_ID, null);
        assertEquals(RestStatus.BAD_REQUEST, missing.getStatus());
        assertEquals("Missing [space] field.", missing.getMessage());
        assertEquals(RestStatus.BAD_REQUEST, this.execute(RULE_ID, " ").getStatus());

        GetEffectiveRuleResponse invalid = this.execute(RULE_ID, "production");
        assertEquals(RestStatus.BAD_REQUEST, invalid.getStatus());
        assertEquals(
                "Invalid 'space' value [production]. Must be one of: standard, custom, test, draft.",
                toJson(invalid).path("message").asText());

        verify(this.sigmaFilterService, never())
                .findRules(anyCollection(), any(Space.class), any(ActionListener.class));
    }

    /** A failed read is passed on. */
    @SuppressWarnings("unchecked")
    public void testReadFailureIsPassedOn() {
        RuntimeException failure = new RuntimeException("boom");
        doAnswer(
                        invocation -> {
                            ActionListener<Map<String, JsonNode>> listener = invocation.getArgument(2);
                            listener.onFailure(failure);
                            return null;
                        })
                .when(this.sigmaFilterService)
                .findRules(anyCollection(), any(Space.class), any(ActionListener.class));
        ActionListener<GetEffectiveRuleResponse> listener = mock(ActionListener.class);

        this.action.doExecute(
                mock(Task.class), new GetEffectiveRuleRequest(RULE_ID, "standard"), listener);

        verify(listener).onFailure(failure);
    }

    /**
     * Each space shows the rule with the filters it runs with: Custom for standard and custom (the
     * detectors), Test for test (the log test) and Draft for draft (a preview). The rule is the one
     * the shared function composes.
     */
    public void testEachSpaceAppliesTheFiltersItRunsWith() throws Exception {
        JsonNode document = rule(RULE_ID, true);
        this.putRule(Space.STANDARD, document);
        JsonNode draft = scannerFilter("d0000000-0000-4000-8000-000000000001");
        JsonNode test = scannerFilter("e0000000-0000-4000-8000-000000000001");
        JsonNode custom = scannerFilter("f0000000-0000-4000-8000-000000000001");
        this.putFilter(Space.DRAFT, draft);
        this.putFilter(Space.TEST, test);
        this.putFilter(Space.CUSTOM, custom);
        Map<String, JsonNode> expected =
                Map.of("standard", custom, "custom", custom, "test", test, "draft", draft);
        Map<String, String> filterSpace =
                Map.of("standard", "custom", "custom", "custom", "test", "test", "draft", "draft");

        for (Map.Entry<String, JsonNode> e : expected.entrySet()) {
            JsonNode body = toJson(this.execute(RULE_ID, e.getKey()));
            JsonNode filter = e.getValue();
            String filterId = filter.path("id").asText();
            assertEquals(
                    e.getKey(),
                    SigmaFilterComposer.applyOrKeep(document, Map.of(RULE_ID, List.of(filter))),
                    body.path("rule"));
            assertEquals(
                    e.getKey(),
                    "(selection) and (not " + SigmaFilterComposer.prefix(filterId) + "selection)",
                    body.at("/rule/detection/condition").asText());
            assertEquals(1, body.path("sigma_filters").size());
            JsonNode entry = body.path("sigma_filters").get(0);
            assertEquals(filterId, entry.path("id").asText());
            assertEquals("Filter " + filterId.substring(0, 4), entry.path("title").asText());
            assertEquals(filterSpace.get(e.getKey()), entry.path("space").asText());
            assertTrue(entry.path("applied").asBoolean());
            assertFalse(entry.has("reason"));
            assertTrue(body.path("yaml").asText().contains(SigmaFilterComposer.prefix(filterId)));
        }
        // The rule document itself is never changed.
        assertEquals("selection", document.at("/detection/condition").asText());
    }

    /** A Draft filter is a preview: the detectors (standard) do not run it. */
    public void testDraftFilterIsNotInTheStandardView() throws Exception {
        this.putRule(Space.STANDARD, rule(RULE_ID, true));
        this.putFilter(Space.DRAFT, scannerFilter("d0000000-0000-4000-8000-000000000001"));

        JsonNode standard = toJson(this.execute(RULE_ID, "standard"));
        JsonNode draft = toJson(this.execute(RULE_ID, "draft"));

        assertEquals("selection", standard.at("/rule/detection/condition").asText());
        assertEquals(0, standard.path("sigma_filters").size());
        assertEquals(1, draft.path("sigma_filters").size());
    }

    /** A disabled filter and a filter whose logsource no longer fits are listed, not applied. */
    public void testFiltersNotAppliedAreListedWithTheReason() throws Exception {
        JsonNode document = rule(RULE_ID, true);
        this.putRule(Space.STANDARD, document);
        JsonNode applied = scannerFilter("a0000000-0000-4000-8000-000000000001");
        JsonNode disabled =
                filter(
                        "b0000000-0000-4000-8000-000000000001",
                        "{'product':'apache-http'}",
                        false,
                        "'selection':{'user.name':'a'},'condition':'not selection'");
        JsonNode drifted =
                filter(
                        "c0000000-0000-4000-8000-000000000001",
                        "{'product':'nginx'}",
                        true,
                        "'selection':{'user.name':'a'},'condition':'not selection'");
        this.putFilter(Space.CUSTOM, drifted);
        this.putFilter(Space.CUSTOM, disabled);
        this.putFilter(Space.CUSTOM, applied);

        JsonNode body = toJson(this.execute(RULE_ID, "standard"));

        assertEquals(
                "(selection) and (not _filt_a000000000_selection)",
                body.at("/rule/detection/condition").asText());
        JsonNode entries = body.path("sigma_filters");
        assertEquals(3, entries.size());
        // Listed in the order of their ids, as they are applied.
        assertTrue(entries.get(0).path("applied").asBoolean());
        assertEquals("b0000000-0000-4000-8000-000000000001", entries.get(1).path("id").asText());
        assertFalse(entries.get(1).path("applied").asBoolean());
        assertEquals(Constants.S_200_SIGMA_FILTER_DISABLED, entries.get(1).path("reason").asText());
        assertEquals("c0000000-0000-4000-8000-000000000001", entries.get(2).path("id").asText());
        assertFalse(entries.get(2).path("applied").asBoolean());
        assertTrue(entries.get(2).path("reason").asText().contains("does not match the logsource"));
    }

    /**
     * A Standard rule that Security Analytics cannot store with its Custom filters runs without them
     * (the CTI sync resends it alone), so the view shows it alone, with the reason.
     */
    public void testStandardRuleThatDoesNotFitWithItsFiltersIsShownWithout() throws Exception {
        JsonNode document = rule(RULE_ID, true);
        this.putRule(Space.STANDARD, document);
        this.putFilter(Space.CUSTOM, scannerFilter("a0000000-0000-4000-8000-000000000001"));
        this.stubValidation(
                new OpenSearchStatusException(
                        "The rule compiles to a query of about 35096 characters once a detector stores it",
                        RestStatus.BAD_REQUEST));

        for (String space : List.of("standard", "custom")) {
            JsonNode body = toJson(this.execute(RULE_ID, space));

            assertEquals(space, document, body.path("rule"));
            JsonNode entry = body.path("sigma_filters").get(0);
            assertFalse(entry.path("applied").asBoolean());
            assertEquals(
                    String.format(
                            java.util.Locale.ROOT,
                            Constants.S_200_SIGMA_FILTERS_DO_NOT_FIT,
                            "The rule compiles to a query of about 35096 characters once a detector stores it"),
                    entry.path("reason").asText());
        }
        verify(this.securityAnalyticsService, org.mockito.Mockito.times(2))
                .validateRule(any(), eq(Space.STANDARD), any(ActionListener.class));
    }

    /** Test and Draft compose without validating, as the log test does. */
    public void testTestAndDraftComposeWithoutValidating() throws Exception {
        this.putRule(Space.STANDARD, rule(RULE_ID, true));
        this.putFilter(Space.TEST, scannerFilter("e0000000-0000-4000-8000-000000000001"));
        this.putFilter(Space.DRAFT, scannerFilter("d0000000-0000-4000-8000-000000000001"));
        this.stubValidation(new OpenSearchStatusException("too long", RestStatus.BAD_REQUEST));

        for (String space : List.of("test", "draft")) {
            JsonNode body = toJson(this.execute(RULE_ID, space));
            assertTrue(space, body.path("sigma_filters").get(0).path("applied").asBoolean());
        }
        verify(this.securityAnalyticsService, never())
                .validateRule(any(), any(Space.class), any(ActionListener.class));
    }

    /**
     * A Custom rule is not validated: a promotion that Security Analytics refuses is rolled back, so
     * its Security Analytics copy is always the composition.
     */
    public void testCustomRuleIsNotValidated() throws Exception {
        String id = "c0ffee00-0000-4000-8000-000000000001";
        this.putRule(Space.CUSTOM, rule(id, true));
        JsonNode filter =
                json(
                        "{'id':'a0000000-0000-4000-8000-000000000001','enabled':true,"
                                + "'metadata':{'title':'f'},'logsource':{'product':'apache-http'},"
                                + "'filter':{'rules':['"
                                + id
                                + "'],'selection':{'user.name':'a'},'condition':'not selection'}}");
        this.putFilter(Space.CUSTOM, filter);
        this.stubValidation(new OpenSearchStatusException("too long", RestStatus.BAD_REQUEST));

        JsonNode body = toJson(this.execute(id, "custom"));

        assertTrue(body.path("sigma_filters").get(0).path("applied").asBoolean());
        verify(this.securityAnalyticsService, never())
                .validateRule(any(), any(Space.class), any(ActionListener.class));
    }

    /** Any other failure of the validation, a 403 included, is passed on. */
    @SuppressWarnings("unchecked")
    public void testValidationFailureOtherThanBadRequestIsPassedOn() throws Exception {
        this.putRule(Space.STANDARD, rule(RULE_ID, true));
        this.putFilter(Space.CUSTOM, scannerFilter("a0000000-0000-4000-8000-000000000001"));
        OpenSearchStatusException forbidden =
                new OpenSearchStatusException("no permissions", RestStatus.FORBIDDEN);
        this.stubValidation(forbidden);
        ActionListener<GetEffectiveRuleResponse> listener = mock(ActionListener.class);

        this.action.doExecute(
                mock(Task.class), new GetEffectiveRuleRequest(RULE_ID, "standard"), listener);

        verify(listener).onFailure(forbidden);
        verify(listener, never()).onResponse(any());
    }

    /**
     * Rules of the shipped ruleset whose own identifiers start with {@code filter_} (33 of the 354
     * Standard rules) or that select {@code all of selection_*}: the filter's selections are prefixed
     * and stay outside the rule's selectors, and the rule's own identifiers are kept.
     */
    public void testIdentifierCollisionsWithShippedRules() throws Exception {
        // Standard 15ae4a03 (apache-http), its detection shortened.
        JsonNode sqli =
                json(
                        "{'id':'15ae4a03-9a19-554d-8c3b-272ead9e7b40','enabled':true,"
                                + "'metadata':{'title':'SQL injection strings in URL'},"
                                + "'logsource':{'category':'webserver','product':'apache-http'},"
                                + "'detection':{'condition':'selection and selection_1 and not 1 of filter_main_*',"
                                + "'filter_main_status':{'http.response.status_code':404},"
                                + "'selection':{'http.request.method':'GET'},"
                                + "'selection_1':{'url.original|contains':['@@version','=select ']}}}");
        // Standard 54ba3c6f (apache-http), its detection shortened.
        JsonNode webshell =
                json(
                        "{'id':'54ba3c6f-0f51-5d7b-b762-5b37a19af08c','enabled':true,"
                                + "'metadata':{'title':'Webshell keywords in URL'},"
                                + "'logsource':{'category':'webserver','product':'apache-http'},"
                                + "'detection':{'condition':'all of selection_*',"
                                + "'selection_keywords':{'url.original|contains':['=whoami','=net%20user']},"
                                + "'selection_method':{'http.request.method':'GET'}}}");
        this.putRule(Space.STANDARD, sqli);
        this.putRule(Space.STANDARD, webshell);
        String f1 = "a0000000-0000-4000-8000-000000000001";
        String f2 = "b0000000-0000-4000-8000-000000000001";
        this.putFilter(
                Space.CUSTOM,
                json(
                        "{'id':'"
                                + f1
                                + "','enabled':true,'metadata':{'title':'f1'},'logsource':{'product':'apache-http'},"
                                + "'filter':{'rules':['15ae4a03-9a19-554d-8c3b-272ead9e7b40'],"
                                + "'filter_main_scanner':{'user_agent.original|startswith':'internal-scanner'},"
                                + "'condition':'not filter_main_scanner'}}"));
        this.putFilter(
                Space.CUSTOM,
                json(
                        "{'id':'"
                                + f2
                                + "','enabled':true,'metadata':{'title':'f2'},'logsource':{'product':'apache-http'},"
                                + "'filter':{'rules':['54ba3c6f-0f51-5d7b-b762-5b37a19af08c'],"
                                + "'selection_ua':{'user_agent.original|startswith':'internal-scanner'},"
                                + "'condition':'not selection_ua'}}"));

        JsonNode a = toJson(this.execute("15ae4a03-9a19-554d-8c3b-272ead9e7b40", "standard"));
        JsonNode b = toJson(this.execute("54ba3c6f-0f51-5d7b-b762-5b37a19af08c", "standard"));

        assertEquals(
                "(selection and selection_1 and not 1 of filter_main_*)"
                        + " and (not _filt_a000000000_filter_main_scanner)",
                a.at("/rule/detection/condition").asText());
        assertEquals(404, a.at("/rule/detection/filter_main_status/http.response.status_code").asInt());
        assertTrue(a.at("/rule/detection").has("_filt_a000000000_filter_main_scanner"));
        assertFalse(a.at("/rule/detection").has("filter_main_scanner"));
        assertEquals(
                "(all of selection_*) and (not _filt_b000000000_selection_ua)",
                b.at("/rule/detection/condition").asText());
        assertTrue(b.at("/rule/detection").has("_filt_b000000000_selection_ua"));
        assertFalse(b.at("/rule/detection").has("selection_ua"));
        assertTrue(a.path("sigma_filters").get(0).path("applied").asBoolean());
        assertTrue(b.path("sigma_filters").get(0).path("applied").asBoolean());
    }
}
