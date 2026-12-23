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

import org.opensearch.test.OpenSearchTestCase;

/** Tests for {@link CompiledQueries}. The queries are those Security Analytics compiles. */
public class CompiledQueriesTests extends OpenSearchTestCase {

    /** The CTI sync and the view compile the same rule with its keys in another order. */
    public void testOperandsInAnotherOrderAreEquivalent() {
        assertTrue(
                CompiledQueries.equivalent(
                        "(event.severity: 3) AND (cloud.service.name: \"macie\") AND (event.kind: \"alert\")",
                        "(cloud.service.name: \"macie\") AND (event.kind: \"alert\") AND (event.severity: 3)"));
        assertTrue(
                CompiledQueries.equivalent(
                        "(process.name: \"ps\") AND (event.code: \"SYSCALL\") AND ((process.args: *aux*) OR"
                                + " (process.args: *\\-ef*) OR (process.args: *\\-e*))",
                        "(event.code: \"SYSCALL\") AND ((process.args: *\\-e*) OR (process.args: *aux*) OR"
                                + " (process.args: *\\-ef*)) AND (process.name: \"ps\")"));
    }

    /** Operands are sorted at every depth, negations and escaped spaces included. */
    public void testNestedOperandsAreSorted() {
        String deployed =
                "(((wazuh.integration.name: \"suricata\") AND (event.kind: \"alert\") AND ((message:"
                        + " *Trojan*) OR (message: *Malware*))) AND ((((NOT message: *Command\\ and\\"
                        + " Control*) AND (NOT message: *Botnet*))))) AND ((((NOT rule.name: *CnC*))))";
        String compiled =
                "(((event.kind: \"alert\") AND ((message: *Malware*) OR (message: *Trojan*)) AND"
                        + " (wazuh.integration.name: \"suricata\")) AND ((((NOT message: *Botnet*) AND (NOT"
                        + " message: *Command\\ and\\ Control*))))) AND ((((NOT rule.name: *CnC*))))";
        assertTrue(CompiledQueries.equivalent(compiled, deployed));
        assertEquals(CompiledQueries.canonical(compiled), CompiledQueries.canonical(deployed));
    }

    /** A different value, field, operator or negation is a difference. */
    public void testDifferencesAreNotEquivalent() {
        String query = "(event.kind: \"alert\") AND (event.severity: 3)";
        assertFalse(
                CompiledQueries.equivalent(query, "(event.kind: \"alert\") AND (event.severity: 4)"));
        assertFalse(
                CompiledQueries.equivalent(query, "(event.kind: \"alert\") OR (event.severity: 3)"));
        assertFalse(
                CompiledQueries.equivalent(query, "(event.kind: \"alert\") AND (NOT event.severity: 3)"));
        assertFalse(CompiledQueries.equivalent(query, "(event.kind: \"alert\")"));
        // A query compiled before the cased fields existed.
        assertFalse(
                CompiledQueries.equivalent(
                        "(user_agent.original.cased: Scanner*)", "(user_agent.original: Scanner*)"));
    }

    /** A run that mixes AND and OR keeps its order: moving an operand would change the meaning. */
    public void testMixedOperatorsKeepTheirOrder() {
        assertFalse(
                CompiledQueries.equivalent("(a: 1) AND (b: 2) OR (c: 3)", "(c: 3) AND (b: 2) OR (a: 1)"));
        assertTrue(
                CompiledQueries.equivalent("(a: 1) AND (b: 2) OR (c: 3)", "(a: 1) AND (b: 2) OR (c: 3)"));
    }

    /** Quoted values and regular expressions are read whole, parentheses and operators included. */
    public void testQuotedValuesAndRegexesAreOneOperand() {
        assertTrue(
                CompiledQueries.equivalent(
                        "(message: \"a AND (b)\") AND (url.original: /.*\\/(x|y)/)",
                        "(url.original: /.*\\/(x|y)/) AND (message: \"a AND (b)\")"));
        assertFalse(
                CompiledQueries.equivalent(
                        "(message: \"a AND (b)\") AND (url.original: /x/)",
                        "(message: \"(b) AND a\") AND (url.original: /x/)"));
    }

    /** A query that cannot be read is compared as text; null is equal only to null. */
    public void testUnreadableQueriesAreComparedAsText() {
        assertNull(CompiledQueries.canonical("(a: 1"));
        assertNull(CompiledQueries.canonical("a: 1)"));
        assertFalse(CompiledQueries.equivalent("(a: 1", "(a: 1 "));
        assertTrue(CompiledQueries.equivalent("(a: 1", "(a: 1"));
        assertTrue(CompiledQueries.equivalent(null, null));
        assertFalse(CompiledQueries.equivalent("a: 1", null));
        assertFalse(CompiledQueries.equivalent(null, "a: 1"));
    }
}
