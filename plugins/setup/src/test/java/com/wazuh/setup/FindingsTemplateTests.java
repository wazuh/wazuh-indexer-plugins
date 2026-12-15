/*
 * Copyright (C) 2024-2026, Wazuh Inc.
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
package com.wazuh.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.opensearch.test.OpenSearchTestCase;
import org.junit.Assert;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/**
 * Unit tests for the findings index template bundled in the plugin.
 *
 * <p>A finding is the matched event, copied unchanged, with the rule added. The findings template
 * must therefore map every field the events template maps, with the same mapping: both use {@code
 * dynamic: strict_allow_templates}, so a field the events stream accepts and the findings stream
 * does not makes every finding of an event that carries it be rejected. The findings template may
 * map more fields, such as {@code wazuh.rule.*}.
 */
public class FindingsTemplateTests extends OpenSearchTestCase {

    private static final String EVENTS_TEMPLATE = "templates/streams/events.json";
    private static final String FINDINGS_TEMPLATE = "templates/streams/findings.json";

    /**
     * Every dynamic template of the events template is in the findings template, under the same name
     * and with the same match and mapping.
     *
     * @throws IOException if a template cannot be read.
     */
    public void testFindingsHaveEveryDynamicTemplateOfEvents() throws IOException {
        Map<String, JsonNode> events =
                FindingsTemplateTests.dynamicTemplates(FindingsTemplateTests.mappings(EVENTS_TEMPLATE));
        Map<String, JsonNode> findings =
                FindingsTemplateTests.dynamicTemplates(FindingsTemplateTests.mappings(FINDINGS_TEMPLATE));

        Assert.assertFalse("The events template has no dynamic templates", events.isEmpty());
        Assert.assertEquals(
                "Dynamic templates of the events template missing from or different in the findings template",
                List.of(),
                FindingsTemplateTests.missingOrDifferent(events, findings));
    }

    /**
     * Every field the events template declares in its properties is declared in the findings template
     * too, with the same mapping parameters.
     *
     * @throws IOException if a template cannot be read.
     */
    public void testFindingsHaveEveryPropertyOfEvents() throws IOException {
        Map<String, JsonNode> events = new HashMap<>();
        FindingsTemplateTests.properties(FindingsTemplateTests.mappings(EVENTS_TEMPLATE), "", events);
        Map<String, JsonNode> findings = new HashMap<>();
        FindingsTemplateTests.properties(
                FindingsTemplateTests.mappings(FINDINGS_TEMPLATE), "", findings);

        Assert.assertFalse("The events template has no properties", events.isEmpty());
        Assert.assertEquals(
                "Properties of the events template missing from or different in the findings template",
                List.of(),
                FindingsTemplateTests.missingOrDifferent(events, findings));
    }

    /**
     * Reads the mappings of an index template bundled in the plugin.
     *
     * @param template resource path of the template.
     * @return the {@code template.mappings} object.
     * @throws IOException if the resource cannot be read.
     */
    private static JsonNode mappings(String template) throws IOException {
        try (InputStream is =
                FindingsTemplateTests.class.getClassLoader().getResourceAsStream(template)) {
            Assert.assertNotNull("The plugin does not bundle [" + template + "]", is);
            JsonNode mappings = new ObjectMapper().readTree(is).path("template").path("mappings");
            Assert.assertTrue("[" + template + "] has no mappings", mappings.isObject());
            return mappings;
        }
    }

    /**
     * Indexes the dynamic templates of some mappings by name.
     *
     * @param mappings the mappings.
     * @return every dynamic template, by name.
     */
    private static Map<String, JsonNode> dynamicTemplates(JsonNode mappings) {
        Map<String, JsonNode> templates = new HashMap<>();
        for (JsonNode entry : mappings.path("dynamic_templates")) {
            Iterator<Map.Entry<String, JsonNode>> fields = entry.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> template = fields.next();
                templates.put(template.getKey(), template.getValue());
            }
        }
        return templates;
    }

    /**
     * Collects the properties of an object mapping, at every depth, by flat field name. The
     * parameters of an object are kept without its own properties, which are collected apart.
     *
     * @param mapping the object mapping.
     * @param prefix flat name of the object, followed by a dot, or empty for the root.
     * @param collected where to put the properties found.
     */
    private static void properties(JsonNode mapping, String prefix, Map<String, JsonNode> collected) {
        Iterator<Map.Entry<String, JsonNode>> fields = mapping.path("properties").fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            String name = prefix + field.getKey();
            ObjectNode parameters = field.getValue().deepCopy();
            parameters.remove("properties");
            collected.put(name, parameters);
            FindingsTemplateTests.properties(field.getValue(), name + ".", collected);
        }
    }

    /**
     * Lists the entries of the events template that the findings template lacks or maps differently.
     *
     * @param events the entries of the events template.
     * @param findings the entries of the findings template.
     * @return the names of those entries, sorted.
     */
    private static List<String> missingOrDifferent(
            Map<String, JsonNode> events, Map<String, JsonNode> findings) {
        List<String> names = new ArrayList<>();
        for (Map.Entry<String, JsonNode> entry : events.entrySet()) {
            if (!entry.getValue().equals(findings.get(entry.getKey()))) {
                names.add(entry.getKey());
            }
        }
        names.sort(null);
        return names;
    }
}
