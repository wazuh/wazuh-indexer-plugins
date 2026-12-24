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
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import com.wazuh.contentmanager.utils.Constants;

/**
 * Applies Sigma filters to a rule, the way pySigma does: each filter's selections are added to the
 * rule's detection under a prefix, and its condition is appended as written, as {@code (<rule
 * condition>) and (<filter condition>)}. The filter's condition decides the effect: {@code not
 * selection} excludes the events that match the selection, and {@code selection} keeps only those.
 *
 * <p>The prefix is {@code _filt_} and the first ten hexadecimal digits of the filter id, so the
 * composed rule is the same every time and each composed selection can be traced to its filter. A
 * leading underscore keeps the composed selections out of the rule's own selectors ({@code all of
 * them}, {@code 1 of sel*}), as the Sigma specification prescribes and Security Analytics applies.
 *
 * <p>The rule document is never modified: composition returns a copy.
 */
public final class SigmaFilterComposer {

    private static final Logger log = LogManager.getLogger(SigmaFilterComposer.class);

    /** Prefix of the identifiers a filter adds to a rule. */
    public static final String PREFIX = "_filt_";

    /** Hexadecimal digits of the filter id the prefix takes. */
    private static final int PREFIX_ID_LENGTH = 10;

    private static final String KEY_DETECTION = "detection";
    private static final String KEY_CONDITION = "condition";
    private static final String KEY_TIMEFRAME = "timeframe";
    private static final String KEY_FILTER = "filter";
    private static final String KEY_RULES = "rules";
    private static final String KEY_LOGSOURCE = "logsource";
    private static final String KEY_ID = "id";
    private static final String KEY_ENABLED = "enabled";
    private static final String NOT = "not";
    private static final String THEM = "them";

    /** The logsource keys a filter is matched on, as pySigma does. */
    private static final List<String> LOGSOURCE_KEYS = List.of("category", "product", "service");

    private static final Set<String> OPERATORS = Set.of("and", "or", NOT);

    /** Longest filter condition accepted, in characters. */
    static final int MAX_CONDITION_LENGTH = 1000;

    /**
     * Most rules a filter can target. Its target rules are looked up with two hits per id, the
     * Standard copy and the copy in the filter's space, in one search window.
     */
    static final int MAX_RULES = Constants.MAX_RESULT_WINDOW / 2;

    /** Deepest nesting of parentheses accepted in a filter condition. */
    static final int MAX_CONDITION_DEPTH = 32;

    /** The tokens of Security Analytics' condition grammar ({@code Condition.g4}). */
    private static final Pattern TOKEN =
            Pattern.compile(
                    "(?<selector>(?<quantifier>1|any|all) of (?<pattern>[A-Za-z_0-9*]+))"
                            + "|(?<identifier>[a-zA-Z_][a-zA-Z_0-9]*)"
                            + "|(?<paren>[()])"
                            + "|(?<space>[ \\r\\n\\t]+)");

    private static final Pattern IDENTIFIER = Pattern.compile("[a-zA-Z_][a-zA-Z_0-9]*");

    private static final Pattern RULE_SELECTOR = Pattern.compile("(?:1|any|all) of ([A-Za-z_0-9*]+)");

    private SigmaFilterComposer() {}

    /** A filter that cannot be applied to a rule. The message is safe to return to the user. */
    public static class ComposeException extends Exception {
        /**
         * Creates the exception.
         *
         * @param message why the filter cannot be applied.
         */
        public ComposeException(String message) {
            super(message);
        }
    }

    /** A token of a condition: its kind and its text. */
    private record Token(String kind, String text, String quantifier, String pattern) {}

    /**
     * Returns the prefix of the identifiers a filter adds to a rule.
     *
     * @param filterId the filter id.
     * @return {@code _filt_} followed by the first ten hexadecimal digits of the id and {@code _}.
     */
    public static String prefix(String filterId) {
        String digits = filterId.replaceAll("[^0-9A-Fa-f]", "").toLowerCase(Locale.ROOT);
        return PREFIX + digits.substring(0, Math.min(PREFIX_ID_LENGTH, digits.length())) + "_";
    }

    /**
     * Checks a filter on its own: its structure and its condition, which must be a well-formed Sigma
     * condition over its selections, without aggregations.
     *
     * @param filter the filter document ({@code logsource}, {@code filter}).
     * @return the names of the filter's selections.
     * @throws ComposeException if the filter is malformed.
     */
    public static List<String> validateFilter(JsonNode filter) throws ComposeException {
        if (!filter.path(KEY_LOGSOURCE).isObject()) {
            throw new ComposeException(Constants.E_400_SIGMA_FILTER_MISSING_LOGSOURCE);
        }
        JsonNode body = filter.path(KEY_FILTER);
        if (!body.isObject()) {
            throw new ComposeException(Constants.E_400_SIGMA_FILTER_MISSING_FILTER);
        }
        JsonNode rules = body.path(KEY_RULES);
        if (!rules.isArray() || rules.isEmpty()) {
            throw new ComposeException(Constants.E_400_SIGMA_FILTER_RULES);
        }
        if (rules.size() > MAX_RULES) {
            throw new ComposeException(
                    String.format(
                            Locale.ROOT, Constants.E_400_SIGMA_FILTER_TOO_MANY_RULES, rules.size(), MAX_RULES));
        }
        Set<String> ruleIds = new HashSet<>();
        for (JsonNode rule : rules) {
            if (!rule.isTextual() || rule.asText().isBlank()) {
                throw new ComposeException(Constants.E_400_SIGMA_FILTER_RULES);
            }
            if (!ruleIds.add(rule.asText())) {
                throw new ComposeException(
                        String.format(Locale.ROOT, Constants.E_400_SIGMA_FILTER_RULE_REPEATED, rule.asText()));
            }
        }
        if (body.has(KEY_TIMEFRAME)) {
            throw new ComposeException(Constants.E_400_SIGMA_FILTER_TIMEFRAME);
        }
        JsonNode condition = body.path(KEY_CONDITION);
        if (!condition.isTextual()) {
            throw new ComposeException(Constants.E_400_SIGMA_FILTER_CONDITION_NOT_STRING);
        }
        List<String> selections = new ArrayList<>();
        for (Iterator<String> it = body.fieldNames(); it.hasNext(); ) {
            String key = it.next();
            if (KEY_RULES.equals(key) || KEY_CONDITION.equals(key)) {
                continue;
            }
            if (!IDENTIFIER.matcher(key).matches()) {
                throw new ComposeException(
                        String.format(Locale.ROOT, Constants.E_400_SIGMA_FILTER_SELECTION_NAME, key));
            }
            requireRepresentable(key, body.get(key));
            selections.add(key);
        }
        if (selections.isEmpty()) {
            throw new ComposeException(Constants.E_400_SIGMA_FILTER_NO_SELECTION);
        }
        requireBounded(condition.asText());
        List<Token> tokens = tokenize(condition.asText());
        requireWellFormed(condition.asText(), tokens);
        renameCondition(condition.asText(), tokens, selections, "");
        return selections;
    }

    /**
     * Returns a copy of the rule with the filters applied.
     *
     * @param rule the rule document ({@code id}, {@code logsource}, {@code detection}).
     * @param filters the filter documents to apply. They are applied in the order of their ids.
     * @return the composed rule, or the rule itself when there are no filters.
     * @throws ComposeException if one of the filters cannot be applied to this rule.
     */
    public static JsonNode compose(JsonNode rule, List<JsonNode> filters) throws ComposeException {
        if (filters == null || filters.isEmpty()) {
            return rule;
        }
        String ruleId = rule.path(KEY_ID).asText();
        JsonNode detection = rule.path(KEY_DETECTION);
        JsonNode ruleCondition = detection.path(KEY_CONDITION);
        if (!ruleCondition.isTextual()) {
            throw new ComposeException(
                    String.format(Locale.ROOT, Constants.E_400_SIGMA_FILTER_RULE_CONDITION, ruleId));
        }
        if (ruleCondition.asText().contains("|") || detection.has(KEY_TIMEFRAME)) {
            throw new ComposeException(
                    String.format(Locale.ROOT, Constants.E_400_SIGMA_FILTER_RULE_AGGREGATES, ruleId));
        }

        ObjectNode composed = rule.deepCopy();
        ObjectNode composedDetection = (ObjectNode) composed.get(KEY_DETECTION);
        List<String> composedIdentifiers = new ArrayList<>();
        StringBuilder condition = new StringBuilder("(").append(ruleCondition.asText()).append(")");

        List<JsonNode> sorted = new ArrayList<>(filters);
        sorted.sort(Comparator.comparing(f -> f.path(KEY_ID).asText()));
        for (JsonNode filter : sorted) {
            String filterId = filter.path(KEY_ID).asText();
            if (!logsourceContained(filter.path(KEY_LOGSOURCE), rule.path(KEY_LOGSOURCE))) {
                throw new ComposeException(
                        String.format(
                                Locale.ROOT,
                                Constants.E_400_SIGMA_FILTER_LOGSOURCE_MISMATCH,
                                filter.path(KEY_LOGSOURCE),
                                rule.path(KEY_LOGSOURCE),
                                ruleId));
            }
            List<String> selections = validateFilter(filter);
            String prefix = prefix(filterId);
            for (String selection : selections) {
                String identifier = prefix + selection;
                if (composedDetection.has(identifier)) {
                    throw new ComposeException(
                            String.format(
                                    Locale.ROOT, Constants.E_400_SIGMA_FILTER_IDENTIFIER_TAKEN, ruleId, identifier));
                }
                composedDetection.set(identifier, filter.path(KEY_FILTER).get(selection).deepCopy());
                composedIdentifiers.add(identifier);
            }
            String filterCondition = filter.path(KEY_FILTER).path(KEY_CONDITION).asText();
            condition
                    .append(" and (")
                    .append(renameCondition(filterCondition, tokenize(filterCondition), selections, prefix))
                    .append(")");
        }
        requireRuleSelectorsSkip(ruleId, ruleCondition.asText(), composedIdentifiers);
        composedDetection.put(KEY_CONDITION, condition.toString());
        return composed;
    }

    /**
     * Applies to a rule the enabled filters that target it. A filter that cannot be applied, for
     * example because CTI changed the rule's logsource after the filter was written, is skipped with
     * a warning and the others still apply: a filter never blocks the rule it targets.
     *
     * @param rule the rule document.
     * @param filtersByRule filter documents by the id of each rule they target.
     * @return the rule with its applicable filters applied, or the rule itself if none applies.
     */
    public static JsonNode applyOrKeep(JsonNode rule, Map<String, List<JsonNode>> filtersByRule) {
        String ruleId = rule.path(KEY_ID).asText();
        List<JsonNode> filters = filtersByRule.get(ruleId);
        if (filters == null || filters.isEmpty()) {
            return rule;
        }
        List<JsonNode> applicable = new ArrayList<>();
        for (JsonNode filter : filters) {
            if (!filter.path(KEY_ENABLED).asBoolean(true)) {
                continue;
            }
            try {
                compose(rule, List.of(filter));
                applicable.add(filter);
            } catch (ComposeException e) {
                log.warn(
                        Constants.W_LOG_SIGMA_FILTER_NOT_APPLIED,
                        filter.path(KEY_ID).asText(),
                        ruleId,
                        e.getMessage());
            }
        }
        try {
            return compose(rule, applicable);
        } catch (ComposeException e) {
            // Each filter applies alone but not together: two filter ids share their prefix.
            log.warn(
                    Constants.W_LOG_SIGMA_FILTER_NOT_APPLIED,
                    applicable.stream().map(f -> f.path(KEY_ID).asText()).toList(),
                    ruleId,
                    e.getMessage());
            return rule;
        }
    }

    /**
     * Whether a filter fits a rule's logsource: every key among category, product and service that
     * the filter sets has the rule's value, as in pySigma.
     *
     * @param filterLogsource the filter's logsource.
     * @param ruleLogsource the rule's logsource.
     * @return true if the filter fits the rule.
     */
    static boolean logsourceContained(JsonNode filterLogsource, JsonNode ruleLogsource) {
        for (String key : LOGSOURCE_KEYS) {
            JsonNode value = filterLogsource.path(key);
            if (!value.isMissingNode()
                    && !value.isNull()
                    && !value.asText().equals(ruleLogsource.path(key).asText(null))) {
                return false;
            }
        }
        return true;
    }

    /**
     * Refuses a number Security Analytics cannot represent. Its Sigma parser keeps whole numbers that
     * fit an {@code int} and drops any other number without an error: a selection item with {@code
     * 3000000000} or {@code 1.5} is left out, so a filter excluded every event its other items
     * matched.
     */
    private static void requireRepresentable(String selection, JsonNode value)
            throws ComposeException {
        if (value.isNumber() && !(value.isIntegralNumber() && value.canConvertToInt())) {
            throw new ComposeException(
                    String.format(Locale.ROOT, Constants.E_400_SIGMA_FILTER_NUMBER, value, selection));
        }
        for (JsonNode child : value) {
            requireRepresentable(selection, child);
        }
    }

    /**
     * Bounds the length and the nesting of a filter condition before it is parsed. The parser
     * recurses once per parenthesis and per {@code not}, on the thread that serves the request, so an
     * unbounded condition could exhaust its stack.
     */
    private static void requireBounded(String condition) throws ComposeException {
        int depth = 0;
        int deepest = 0;
        for (int i = 0; i < condition.length(); i++) {
            char c = condition.charAt(i);
            if (c == '(') {
                deepest = Math.max(deepest, ++depth);
            } else if (c == ')') {
                depth--;
            }
        }
        if (condition.length() > MAX_CONDITION_LENGTH || deepest > MAX_CONDITION_DEPTH) {
            throw new ComposeException(
                    String.format(
                            Locale.ROOT,
                            Constants.E_400_SIGMA_FILTER_CONDITION_TOO_COMPLEX,
                            condition.length(),
                            deepest,
                            MAX_CONDITION_LENGTH,
                            MAX_CONDITION_DEPTH));
        }
    }

    /** Splits a condition into the tokens of Security Analytics' grammar. */
    private static List<Token> tokenize(String condition) throws ComposeException {
        List<Token> tokens = new ArrayList<>();
        Matcher m = TOKEN.matcher(condition);
        int position = 0;
        while (position < condition.length()) {
            if (!m.find(position) || m.start() != position) {
                throw new ComposeException(
                        String.format(Locale.ROOT, Constants.E_400_SIGMA_FILTER_CONDITION_SYNTAX, condition));
            }
            if (m.group("selector") != null) {
                tokens.add(new Token("selector", m.group(), m.group("quantifier"), m.group("pattern")));
            } else if (m.group("identifier") != null) {
                tokens.add(new Token("identifier", m.group(), null, null));
            } else if (m.group("paren") != null) {
                tokens.add(new Token("paren", m.group(), null, null));
            } else {
                tokens.add(new Token("space", m.group(), null, null));
            }
            position = m.end();
        }
        return tokens;
    }

    /**
     * Requires the condition to follow Security Analytics' condition grammar: operands (a selection
     * or a selector) joined by {@code and} and {@code or}, each optionally negated with {@code not},
     * grouped with balanced parentheses.
     */
    private static void requireWellFormed(String condition, List<Token> tokens)
            throws ComposeException {
        List<Token> significant = tokens.stream().filter(t -> !"space".equals(t.kind())).toList();
        int end = parseExpression(significant, 0);
        if (end != significant.size()) {
            throw new ComposeException(
                    String.format(Locale.ROOT, Constants.E_400_SIGMA_FILTER_CONDITION_SYNTAX, condition));
        }
    }

    /**
     * Parses {@code term (('and' | 'or') term)*} from {@code idx}.
     *
     * @return the index after the expression, or -1 when there is none.
     */
    private static int parseExpression(List<Token> tokens, int idx) {
        int next = parseTerm(tokens, idx);
        while (next > 0
                && next < tokens.size()
                && ("and".equals(tokens.get(next).text()) || "or".equals(tokens.get(next).text()))) {
            next = parseTerm(tokens, next + 1);
        }
        return next;
    }

    /**
     * Parses {@code 'not' term | '(' expression ')' | operand} from {@code idx}.
     *
     * @return the index after the term, or -1 when there is none.
     */
    private static int parseTerm(List<Token> tokens, int idx) {
        if (idx < 0 || idx >= tokens.size()) {
            return -1;
        }
        Token token = tokens.get(idx);
        if (NOT.equals(token.text())) {
            return parseTerm(tokens, idx + 1);
        }
        if ("(".equals(token.text())) {
            int end = parseExpression(tokens, idx + 1);
            return end > 0 && end < tokens.size() && ")".equals(tokens.get(end).text()) ? end + 1 : -1;
        }
        boolean operand =
                "selector".equals(token.kind())
                        || ("identifier".equals(token.kind()) && !OPERATORS.contains(token.text()));
        return operand ? idx + 1 : -1;
    }

    /**
     * Prefixes every selection and selector pattern of a filter condition. Each name must refer to
     * the filter's selections.
     *
     * <p>A selector selects as the Sigma specification prescribes within the filter: {@code them}
     * skips the selections whose name starts with an underscore, and so does a pattern that does not
     * start with one. Once prefixed, every pattern starts with an underscore and would select those
     * too, so a selector that must skip one is written out as the selections it selects.
     */
    private static String renameCondition(
            String condition, List<Token> tokens, List<String> selections, String prefix)
            throws ComposeException {
        StringBuilder out = new StringBuilder();
        for (Token token : tokens) {
            switch (token.kind()) {
                case "identifier" -> {
                    if (OPERATORS.contains(token.text())) {
                        out.append(token.text());
                    } else if (selections.contains(token.text())) {
                        out.append(prefix).append(token.text());
                    } else {
                        throw new ComposeException(
                                String.format(
                                        Locale.ROOT,
                                        Constants.E_400_SIGMA_FILTER_UNDEFINED_SELECTION,
                                        condition,
                                        token.text()));
                    }
                }
                case "selector" -> {
                    String pattern = THEM.equals(token.pattern()) ? "*" : token.pattern();
                    List<String> matching = selections.stream().filter(s -> globMatches(pattern, s)).toList();
                    List<String> selected =
                            pattern.startsWith("_")
                                    ? matching
                                    : matching.stream().filter(s -> !s.startsWith("_")).toList();
                    if (selected.isEmpty()) {
                        throw new ComposeException(
                                String.format(
                                        Locale.ROOT,
                                        Constants.E_400_SIGMA_FILTER_UNDEFINED_SELECTION,
                                        condition,
                                        token.pattern()));
                    }
                    if (selected.size() == matching.size()) {
                        out.append(token.quantifier()).append(" of ").append(prefix).append(pattern);
                    } else {
                        String operator = "all".equals(token.quantifier()) ? " and " : " or ";
                        out.append(
                                selected.stream()
                                        .map(s -> prefix + s)
                                        .collect(Collectors.joining(operator, "(", ")")));
                    }
                }
                default -> out.append(token.text());
            }
        }
        return out.toString();
    }

    /**
     * Whether a selector pattern matches a name, {@code *} standing for any run of characters. The
     * pattern is user text, so it is matched without a regular expression: compiled to one, a run of
     * stars backtracked for minutes over a long name that it did not match, on the thread serving the
     * request. This walk takes at most the product of the two lengths.
     *
     * @param pattern the selector pattern, such as {@code sel*}.
     * @param name the selection name.
     * @return true if the pattern matches the whole name.
     */
    static boolean globMatches(String pattern, String name) {
        int p = 0;
        int n = 0;
        int star = -1;
        int resume = 0;
        while (n < name.length()) {
            if (p < pattern.length() && pattern.charAt(p) == '*') {
                star = p++;
                resume = n;
            } else if (p < pattern.length() && pattern.charAt(p) == name.charAt(n)) {
                p++;
                n++;
            } else if (star >= 0) {
                p = star + 1;
                n = ++resume;
            } else {
                return false;
            }
        }
        while (p < pattern.length() && pattern.charAt(p) == '*') {
            p++;
        }
        return p == pattern.length();
    }

    /**
     * Rejects a rule selector that would also select the composed identifiers. Security Analytics
     * skips identifiers that start with an underscore unless the selector pattern starts with one, so
     * only those patterns can.
     */
    private static void requireRuleSelectorsSkip(
            String ruleId, String ruleCondition, List<String> composedIdentifiers)
            throws ComposeException {
        Matcher m = RULE_SELECTOR.matcher(ruleCondition);
        while (m.find()) {
            String pattern = m.group(1);
            if (!pattern.startsWith("_")) {
                continue;
            }
            if (composedIdentifiers.stream().anyMatch(id -> globMatches(pattern, id))) {
                throw new ComposeException(
                        String.format(
                                Locale.ROOT, Constants.E_400_SIGMA_FILTER_RULE_SELECTOR, m.group(), ruleId));
            }
        }
    }
}
