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

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Compares the queries Security Analytics compiles from a rule.
 *
 * <p>The compiler writes the operands of an {@code AND} or an {@code OR} in the order it reads the
 * rule's detection keys, and that order depends on how the rule was read: the CTI sync reads it as
 * a map, the promotion and the effective rule view as the stored JSON. Two queries are equivalent
 * when they are equal after sorting the operands of every run of the same operator, at every depth.
 * Nothing else is normalized: a different field, value, modifier or operator is a difference.
 */
public final class CompiledQueries {
    private static final Pattern TOKEN =
            Pattern.compile(
                    "\"(?:\\\\.|[^\"\\\\])*\"|/(?:\\\\.|[^/\\\\])*/|\\(|\\)|\\s+|(?:\\\\.|[^\\s()\"/])+");
    private static final String AND = "AND";
    private static final String OR = "OR";
    private static final String NOT = "NOT";

    private CompiledQueries() {}

    /**
     * Whether two compiled queries match the same events, comparing the operands of {@code AND} and
     * {@code OR} without their order. A query that cannot be read is compared as text.
     *
     * @param a a compiled query, or null.
     * @param b another compiled query, or null.
     * @return true when both are null, equal, or equal once their operands are sorted.
     */
    public static boolean equivalent(String a, String b) {
        if (Objects.equals(a, b)) {
            return true;
        }
        if (a == null || b == null) {
            return false;
        }
        String left = canonical(a);
        return left != null && left.equals(canonical(b));
    }

    /**
     * The query with the operands of every run of the same operator sorted.
     *
     * @param query a compiled query.
     * @return the canonical form, or null when the query cannot be read.
     */
    static String canonical(String query) {
        List<String> tokens = new ArrayList<>();
        Matcher matcher = TOKEN.matcher(query);
        int end = 0;
        while (matcher.find()) {
            if (matcher.start() != end) {
                return null;
            }
            end = matcher.end();
            if (!matcher.group().isBlank()) {
                tokens.add(matcher.group());
            }
        }
        if (end != query.length() || tokens.isEmpty()) {
            return null;
        }
        Parser parser = new Parser(tokens);
        String canonical = parser.expression();
        return canonical != null && parser.position == tokens.size() ? canonical : null;
    }

    /** Reads the tokens of a query into its canonical form; null on a token it does not expect. */
    private static final class Parser {
        private final List<String> tokens;
        private int position;

        private Parser(List<String> tokens) {
            this.tokens = tokens;
        }

        private String peek() {
            return this.position < this.tokens.size() ? this.tokens.get(this.position) : null;
        }

        private String expression() {
            List<String> operands = new ArrayList<>();
            List<String> operators = new ArrayList<>();
            String operand = this.unary();
            if (operand == null) {
                return null;
            }
            operands.add(operand);
            while (AND.equals(this.peek()) || OR.equals(this.peek())) {
                operators.add(this.tokens.get(this.position++));
                operand = this.unary();
                if (operand == null) {
                    return null;
                }
                operands.add(operand);
            }
            if (!operators.isEmpty() && operators.stream().distinct().count() == 1) {
                operands.sort(null);
                return String.join(" " + operators.get(0) + " ", operands);
            }
            StringBuilder mixed = new StringBuilder(operands.get(0));
            for (int i = 0; i < operators.size(); i++) {
                mixed.append(' ').append(operators.get(i)).append(' ').append(operands.get(i + 1));
            }
            return mixed.toString();
        }

        private String unary() {
            String token = this.peek();
            if (token == null || ")".equals(token) || AND.equals(token) || OR.equals(token)) {
                return null;
            }
            if (NOT.equals(token)) {
                this.position++;
                String operand = this.unary();
                return operand == null ? null : NOT + " " + operand;
            }
            if ("(".equals(token)) {
                this.position++;
                String inner = this.expression();
                if (inner == null || !")".equals(this.peek())) {
                    return null;
                }
                this.position++;
                return "(" + inner + ")";
            }
            List<String> term = new ArrayList<>();
            while ((token = this.peek()) != null
                    && !"(".equals(token)
                    && !")".equals(token)
                    && !AND.equals(token)
                    && !OR.equals(token)
                    && !NOT.equals(token)) {
                term.add(token);
                this.position++;
            }
            return String.join(" ", term);
        }
    }
}
