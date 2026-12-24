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
package com.wazuh.contentmanager.cti.catalog.utils;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.opensearch.test.OpenSearchTestCase;

import java.util.List;
import java.util.Map;

import com.wazuh.contentmanager.cti.catalog.utils.SigmaFilterComposer.ComposeException;

/** Tests for {@link SigmaFilterComposer}. */
public class SigmaFilterComposerTests extends OpenSearchTestCase {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String RULE_ID = "26a8d32e-0838-5589-948c-501b5a301cf5";
    private static final String F1 = "a1776000-0000-4000-8000-000000000001";
    private static final String F2 = "b2776000-0000-4000-8000-000000000002";
    private static final String P1 = "_filt_a177600000_";
    private static final String P2 = "_filt_b277600000_";
    private static final String LS = "{'product':'apache-http'}";
    private static final String GIT =
            "{'selection':{'url.original|contains':['.git/']},'condition':'selection'}";

    private static JsonNode json(String s) throws Exception {
        return MAPPER.readTree(s.replace('\'', '"'));
    }

    private static JsonNode rule(String detection) throws Exception {
        return json(
                "{'id':'"
                        + RULE_ID
                        + "','metadata':{'title':'r'},"
                        + "'logsource':{'category':'webserver','product':'apache-http'},"
                        + "'detection':"
                        + detection
                        + "}");
    }

    private static JsonNode filter(String id, String logsource, String body) throws Exception {
        return json(
                "{'id':'"
                        + id
                        + "','enabled':true,'logsource':"
                        + logsource
                        + ",'filter':{'rules':['"
                        + RULE_ID
                        + "'],"
                        + body
                        + "}}");
    }

    private static String condition(JsonNode rule) {
        return rule.at("/detection/condition").asText();
    }

    public void testPrefixTakesTheFirstTenHexDigitsOfTheId() {
        assertEquals(P1, SigmaFilterComposer.prefix(F1));
        assertEquals(
                "_filt_0123456789_", SigmaFilterComposer.prefix("01234567-89AB-4CDE-8F01-23456789ABCD"));
    }

    public void testOneFilterIsAppendedAndPrefixed() throws Exception {
        JsonNode rule = rule(GIT);
        JsonNode f =
                filter(
                        F1,
                        LS,
                        "'selection':{'user_agent.original|startswith':'internal-scanner'},"
                                + "'condition':'not selection'");

        JsonNode out = SigmaFilterComposer.compose(rule, List.of(f));

        assertEquals("(selection) and (not " + P1 + "selection)", condition(out));
        assertEquals(
                "internal-scanner",
                out.at("/detection/" + P1 + "selection/user_agent.original|startswith").asText());
        // The rule is never modified.
        assertEquals("selection", condition(rule));
        assertFalse(rule.at("/detection").has(P1 + "selection"));
    }

    public void testFiltersAreAppliedInTheOrderOfTheirIds() throws Exception {
        JsonNode rule = rule(GIT);
        JsonNode f2 =
                filter(
                        F2,
                        LS,
                        "'selection_dc':{'host.name':['DC-01']},'selection_svc':{'user.name|endswith':'$'},"
                                + "'condition':'not 1 of selection*'");
        JsonNode f1 = filter(F1, LS, "'selection':{'user.name':'x'},'condition':'not selection'");

        String c1 = condition(SigmaFilterComposer.compose(rule, List.of(f2, f1)));
        String c2 = condition(SigmaFilterComposer.compose(rule, List.of(f1, f2)));

        assertEquals(c1, c2);
        assertEquals(
                "(selection) and (not " + P1 + "selection) and (not 1 of " + P2 + "selection*)", c1);
    }

    public void testThemAndGroupsInTheFilterConditionArePrefixed() throws Exception {
        JsonNode rule = rule(GIT);
        JsonNode them =
                filter(F1, LS, "'a':{'user.name':'x'},'b':{'host.name':'y'},'condition':'not all of them'");
        JsonNode group =
                filter(F2, LS, "'a':{'user.name':'x'},'b':{'host.name':'y'},'condition':'not (a or b)'");

        assertEquals(
                "(selection) and (not all of " + P1 + "*)",
                condition(SigmaFilterComposer.compose(rule, List.of(them))));
        assertEquals(
                "(selection) and (not (" + P2 + "a or " + P2 + "b))",
                condition(SigmaFilterComposer.compose(rule, List.of(group))));
    }

    /**
     * The filter's condition is appended as written, as pySigma does: without a {@code not} the
     * filter keeps only the events that match its selections.
     */
    public void testAConditionWithoutNotRestrictsTheRule() throws Exception {
        JsonNode rule = rule(GIT);
        JsonNode f = filter(F1, LS, "'selection':{'user.name':'adm'},'condition':'selection'");

        assertEquals(
                "(selection) and (" + P1 + "selection)",
                condition(SigmaFilterComposer.compose(rule, List.of(f))));
    }

    /** Any well-formed condition over the filter's selections is accepted and kept as written. */
    public void testAnyWellFormedConditionIsAppendedAsWritten() throws Exception {
        JsonNode rule = rule(GIT);
        String ab = "'a':{'user.name':'a'},'b':{'host.name':'b'},";
        String[][] cases = {
            {"not a and not b", "not " + P1 + "a and not " + P1 + "b"},
            {"not a and b", "not " + P1 + "a and " + P1 + "b"},
            {"not (a and not b)", "not (" + P1 + "a and not " + P1 + "b)"},
            {"a or b", P1 + "a or " + P1 + "b"},
            {"1 of them", "1 of " + P1 + "*"},
            {"not not a", "not not " + P1 + "a"},
            {"((a) and (b))", "((" + P1 + "a) and (" + P1 + "b))"},
        };
        for (String[] c : cases) {
            JsonNode f = filter(F1, LS, ab + "'condition':'" + c[0] + "'");
            assertEquals(
                    c[0],
                    "(selection) and (" + c[1] + ")",
                    condition(SigmaFilterComposer.compose(rule, List.of(f))));
        }
    }

    /**
     * A condition is bounded before it is parsed: the parser recurses per parenthesis, so 20,000
     * nested ones overflowed the stack of the thread serving the request and stopped the node.
     */
    public void testAConditionTooLongOrTooDeepIsRejectedBeforeParsing() throws Exception {
        JsonNode rule = rule(GIT);
        int depth = SigmaFilterComposer.MAX_CONDITION_DEPTH;
        String deepest = "(".repeat(depth) + "selection" + ")".repeat(depth);
        JsonNode atTheLimit =
                filter(F1, LS, "'selection':{'user.name':'a'},'condition':'" + deepest + "'");
        assertEquals(
                "(selection) and (" + deepest.replace("selection", P1 + "selection") + ")",
                condition(SigmaFilterComposer.compose(rule, List.of(atTheLimit))));

        String tooDeep = "(" + deepest + ")";
        String tooLong =
                "selection" + " or selection".repeat(SigmaFilterComposer.MAX_CONDITION_LENGTH / 13 + 1);
        String overflow = "(".repeat(20000) + "selection" + ")".repeat(20000);
        for (String c : List.of(tooDeep, tooLong, overflow)) {
            JsonNode f = filter(F1, LS, "'selection':{'user.name':'a'},'condition':'" + c + "'");
            ComposeException e =
                    expectThrows(ComposeException.class, () -> SigmaFilterComposer.validateFilter(f));
            assertTrue(e.getMessage(), e.getMessage().contains("levels are accepted"));
        }
    }

    /**
     * Security Analytics' Sigma parser drops a number that does not fit an int, so such a value is
     * refused instead of leaving the selection matching more than written.
     */
    public void testANumberSecurityAnalyticsCannotRepresentIsRejected() throws Exception {
        JsonNode rule = rule(GIT);
        String scanner = "'user_agent.original|startswith':'internal-scanner',";
        for (String value :
                List.of(
                        "3000000000",
                        "-2147483649",
                        "1.5",
                        "[404, 3000000000]",
                        "[{'http.response.body.bytes':1.5}]")) {
            JsonNode f =
                    filter(
                            F1,
                            LS,
                            "'selection':{"
                                    + scanner
                                    + "'http.response.body.bytes':"
                                    + value
                                    + "},'condition':'not selection'");
            ComposeException e =
                    expectThrows(ComposeException.class, value, () -> SigmaFilterComposer.validateFilter(f));
            assertTrue(e.getMessage(), e.getMessage().contains("selection [selection]"));
        }
        for (String value :
                List.of("404", "2147483647", "-2147483648", "'3000000000'", "true", "null")) {
            JsonNode f =
                    filter(
                            F1,
                            LS,
                            "'selection':{"
                                    + scanner
                                    + "'http.response.body.bytes':"
                                    + value
                                    + "},'condition':'not selection'");
            SigmaFilterComposer.compose(rule, List.of(f));
        }
    }

    /** More target rules than one search window can look up are refused before the lookup. */
    public void testAFilterTargetsAtMostMaxRules() throws Exception {
        for (int count : new int[] {SigmaFilterComposer.MAX_RULES, SigmaFilterComposer.MAX_RULES + 1}) {
            StringBuilder ids = new StringBuilder("'" + RULE_ID + "'");
            for (int i = 1; i < count; i++) {
                ids.append(",'r").append(i).append("'");
            }
            JsonNode f =
                    json(
                            "{'id':'"
                                    + F1
                                    + "','logsource':"
                                    + LS
                                    + ",'filter':{'rules':["
                                    + ids
                                    + "],'selection':{'user.name':'a'},'condition':'not selection'}}");
            if (count == SigmaFilterComposer.MAX_RULES) {
                assertEquals(List.of("selection"), SigmaFilterComposer.validateFilter(f));
            } else {
                ComposeException e =
                        expectThrows(ComposeException.class, () -> SigmaFilterComposer.validateFilter(f));
                assertTrue(e.getMessage(), e.getMessage().contains("at most 5000"));
            }
        }
    }

    public void testGlobMatchesAsTheSelectorPatternSays() {
        assertTrue(SigmaFilterComposer.globMatches("*", ""));
        assertTrue(SigmaFilterComposer.globMatches("sel*", "selection"));
        assertTrue(SigmaFilterComposer.globMatches("*tion", "selection"));
        assertTrue(SigmaFilterComposer.globMatches("s*l*n", "selection"));
        assertTrue(SigmaFilterComposer.globMatches("selection", "selection"));
        assertTrue(SigmaFilterComposer.globMatches("**sel**", "sel"));
        assertFalse(SigmaFilterComposer.globMatches("sel", "selection"));
        assertFalse(SigmaFilterComposer.globMatches("sel*x", "selection"));
        assertFalse(SigmaFilterComposer.globMatches("*a", "selection"));
        assertFalse(SigmaFilterComposer.globMatches("", "s"));
    }

    /**
     * A run of stars over a long name it does not match is answered at once. Compiled to a
     * backtracking regex, eight stars over a 60-character name took 51 s and ten pinned the thread.
     */
    public void testARunOfStarsOverALongSelectionNameIsAnsweredAtOnce() throws Exception {
        JsonNode rule = rule(GIT);
        String name = "s".repeat(60);
        JsonNode f =
                filter(
                        F1, LS, "'" + name + "':{'user.name':'a'},'condition':'1 of " + "*".repeat(30) + "z'");
        long start = System.nanoTime();
        expectThrows(ComposeException.class, () -> SigmaFilterComposer.compose(rule, List.of(f)));
        assertTrue(System.nanoTime() - start < 1_000_000_000L);
    }

    public void testFilterSelectorsSkipUnderscoreSelectionsAsSigmaDoes() throws Exception {
        JsonNode rule = rule(GIT);
        JsonNode mixed =
                filter(
                        F1,
                        LS,
                        "'a':{'user.name':'x'},'_helper':{'host.name':'y'},'b':{'source.ip':'10.0.0.1'},"
                                + "'condition':'not all of them'");
        JsonNode anyOfThem =
                filter(
                        F1,
                        LS,
                        "'a':{'user.name':'x'},'_helper':{'host.name':'y'},'condition':'not 1 of them'");
        JsonNode underscorePattern =
                filter(
                        F1, LS, "'a':{'user.name':'x'},'_helper':{'host.name':'y'},'condition':'not 1 of _h*'");

        // `them` skips `_helper`: the selector is written out as the selections it selects.
        assertEquals(
                "(selection) and (not (" + P1 + "a and " + P1 + "b))",
                condition(SigmaFilterComposer.compose(rule, List.of(mixed))));
        assertEquals(
                "(selection) and (not (" + P1 + "a))",
                condition(SigmaFilterComposer.compose(rule, List.of(anyOfThem))));
        // A pattern that starts with an underscore selects the underscore selections.
        assertEquals(
                "(selection) and (not 1 of " + P1 + "_h*)",
                condition(SigmaFilterComposer.compose(rule, List.of(underscorePattern))));
    }

    public void testFilterSelectorOverUnderscoreSelectionsOnlyIsRejected() throws Exception {
        JsonNode rule = rule(GIT);
        JsonNode f =
                filter(F1, LS, "'_sel':{'host.name':'qa1777-h-skip4x'},'condition':'not all of them'");

        ComposeException e =
                expectThrows(ComposeException.class, () -> SigmaFilterComposer.compose(rule, List.of(f)));

        assertTrue(e.getMessage(), e.getMessage().contains("matches none of the filter's selections"));
    }

    public void testTheRuleSelectorsAreKeptAsTheyAre() throws Exception {
        // Security Analytics skips the composed identifiers in `them`: nothing is expanded.
        JsonNode rule =
                rule(
                        "{'sel_a':{'process.name':'nc'},'sel_b':{'process.args':'-e'},"
                                + "'condition':'all of them'}");
        JsonNode f = filter(F1, LS, "'selection':{'user.name':'x'},'condition':'not selection'");

        assertEquals(
                "(all of them) and (not " + P1 + "selection)",
                condition(SigmaFilterComposer.compose(rule, List.of(f))));
    }

    public void testNoFiltersReturnTheRule() throws Exception {
        JsonNode rule = rule(GIT);

        assertSame(rule, SigmaFilterComposer.compose(rule, List.of()));
    }

    public void testFilterRejections() throws Exception {
        JsonNode rule = rule(GIT);
        String[][] bad = {
            // Not a well-formed condition.
            {LS, "'selection':{'user.name':'a'},'condition':'selection and'"},
            {LS, "'selection':{'user.name':'a'},'condition':'and selection'"},
            {LS, "'selection':{'user.name':'a'},'condition':'not'"},
            {LS, "'selection':{'user.name':'a'},'condition':'(selection'"},
            {LS, "'selection':{'user.name':'a'},'condition':'selection)'"},
            {LS, "'selection':{'user.name':'a'},'condition':'()'"},
            {LS, "'selection':{'user.name':'a'},'condition':'selection selection'"},
            {LS, "'selection':{'user.name':'a'},'condition':''"},
            // A logsource key the filter sets differs from the rule's.
            {"{'product':'windows'}", "'selection':{'user.name':'a'},'condition':'not selection'"},
            // The condition refers to a selection the filter does not define.
            {LS, "'selection':{'user.name':'a'},'condition':'not other'"},
            {LS, "'selection':{'user.name':'a'},'condition':'not 1 of other*'"},
            // Not a valid condition, or not a valid identifier for Security Analytics.
            {LS, "'selection':{'user.name':'a'},'condition':'not selection |'"},
            {LS, "'sel-1':{'user.name':'a'},'condition':'not sel-1'"},
            {LS, "'selection':{'user.name':'a'},'condition':'NOT selection'"},
            // No selection.
            {LS, "'condition':'not selection'"},
            // A filter applies to each event: it has no time window.
            {LS, "'selection':{'user.name':'a'},'timeframe':'5m','condition':'not selection'"},
        };
        for (String[] b : bad) {
            JsonNode f = filter(F1, b[0], b[1]);
            expectThrows(
                    ComposeException.class,
                    "filter " + b[1],
                    () -> SigmaFilterComposer.compose(rule, List.of(f)));
        }
        for (String rules : List.of("'any'", "[]", "[1]", "['" + RULE_ID + "','" + RULE_ID + "']")) {
            JsonNode f =
                    json(
                            "{'id':'"
                                    + F1
                                    + "','logsource':"
                                    + LS
                                    + ",'filter':{'rules':"
                                    + rules
                                    + ",'selection':{'user.name':'a'},'condition':'not selection'}}");
            expectThrows(ComposeException.class, () -> SigmaFilterComposer.compose(rule, List.of(f)));
        }
        JsonNode noLogsource =
                json(
                        "{'id':'"
                                + F1
                                + "','filter':{'rules':['"
                                + RULE_ID
                                + "'],'selection':{'user.name':'a'},'condition':'not selection'}}");
        expectThrows(ComposeException.class, () -> SigmaFilterComposer.validateFilter(noLogsource));
    }

    public void testRuleRejections() throws Exception {
        JsonNode f = filter(F1, LS, "'selection':{'user.name':'x'},'condition':'not selection'");
        String[] bad = {
            // Aggregations.
            "{'selection':{'user.name':'a'},'condition':'selection | count() by host.name > 5'}",
            "{'selection':{'user.name':'a'},'timeframe':'5m','condition':'selection'}",
            // A condition list.
            "{'selection':{'user.name':'a'},'condition':['selection']}",
            // The composed identifier exists in the rule already.
            "{'selection':{'user.name':'a'},'"
                    + P1
                    + "selection':{'host.name':'b'},'condition':'selection'}",
            // A rule selector starting with '_' would select the composed identifiers.
            "{'selection':{'user.name':'a'},'_x':{'host.name':'b'},'condition':'selection and not 1 of _*'}",
        };
        for (String detection : bad) {
            JsonNode rule = rule(detection);
            expectThrows(
                    ComposeException.class,
                    "rule " + detection,
                    () -> SigmaFilterComposer.compose(rule, List.of(f)));
        }
    }

    public void testValidateFilterReturnsTheSelections() throws Exception {
        JsonNode f =
                filter(
                        F1,
                        LS,
                        "'sel_a':{'user.name':'x'},'sel_b':{'host.name':'y'},'condition':'not 1 of sel_*'");

        assertEquals(List.of("sel_a", "sel_b"), SigmaFilterComposer.validateFilter(f));
    }

    public void testLogsourceIsMatchedOnTheKeysTheFilterSets() throws Exception {
        JsonNode ruleLogsource = json("{'category':'process_creation','product':'windows'}");

        assertTrue(
                SigmaFilterComposer.logsourceContained(json("{'product':'windows'}"), ruleLogsource));
        assertTrue(SigmaFilterComposer.logsourceContained(json("{}"), ruleLogsource));
        assertFalse(SigmaFilterComposer.logsourceContained(json("{'product':'linux'}"), ruleLogsource));
        assertFalse(
                SigmaFilterComposer.logsourceContained(json("{'service':'sysmon'}"), ruleLogsource));
    }

    public void testApplyOrKeepReturnsTheRuleWhenNoFilterFits() throws Exception {
        JsonNode rule = rule(GIT);
        JsonNode mismatch =
                filter(
                        F1,
                        "{'product':'windows'}",
                        "'selection':{'user.name':'a'},'condition':'not selection'");

        assertSame(rule, SigmaFilterComposer.applyOrKeep(rule, Map.of(RULE_ID, List.of(mismatch))));
        assertSame(rule, SigmaFilterComposer.applyOrKeep(rule, Map.of()));
    }

    public void testApplyOrKeepSkipsOnlyTheFilterThatNoLongerFits() throws Exception {
        JsonNode rule = rule(GIT);
        JsonNode fits =
                filter(
                        F1,
                        LS,
                        "'selection':{'user_agent.original|startswith':'scanner'},'condition':'not selection'");
        JsonNode mismatch =
                filter(
                        F2,
                        "{'product':'windows'}",
                        "'selection':{'user.name':'a'},'condition':'not selection'");

        JsonNode out = SigmaFilterComposer.applyOrKeep(rule, Map.of(RULE_ID, List.of(mismatch, fits)));

        assertEquals("(selection) and (not " + P1 + "selection)", condition(out));
        assertFalse(out.at("/detection").has(P2 + "selection"));
    }

    public void testApplyOrKeepSkipsDisabledFilters() throws Exception {
        JsonNode rule = rule(GIT);
        JsonNode disabled =
                json(
                        "{'id':'"
                                + F1
                                + "','enabled':false,'logsource':"
                                + LS
                                + ",'filter':{'rules':['"
                                + RULE_ID
                                + "'],'selection':{'user.name':'a'},'condition':'not selection'}}");

        assertSame(rule, SigmaFilterComposer.applyOrKeep(rule, Map.of(RULE_ID, List.of(disabled))));
    }
}
