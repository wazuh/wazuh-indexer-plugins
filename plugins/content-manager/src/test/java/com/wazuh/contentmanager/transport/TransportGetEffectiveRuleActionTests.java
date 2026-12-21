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
import com.wazuh.contentmanager.cti.catalog.service.SigmaFilterService;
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
    private TransportGetEffectiveRuleAction action;

    /** Rule documents by space, as the rules index holds them. */
    private Map<Space, Map<String, JsonNode>> rulesBySpace;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.sigmaFilterService = mock(SigmaFilterService.class);
        this.rulesBySpace = new HashMap<>();
        this.action =
                new TransportGetEffectiveRuleAction(
                        mock(TransportService.class), mock(ActionFilters.class), this.sigmaFilterService);
        this.stubFindRules();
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
}
