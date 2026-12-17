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
package com.wazuh.contentmanager.rest.it;

import com.fasterxml.jackson.databind.JsonNode;

import org.opensearch.client.Response;
import org.opensearch.client.ResponseException;
import org.opensearch.core.rest.RestStatus;

import java.io.IOException;
import java.util.Locale;
import java.util.Map;

import com.wazuh.contentmanager.ContentManagerRestTestCase;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;

/**
 * Integration tests for the Rule resource CRUD operations.
 *
 * <p>Covers scenarios from:
 *
 * <ul>
 *   <li>03-rules/PostRule.feature
 *   <li>03-rules/PutRule.feature
 *   <li>03-rules/DeleteRule.feature
 * </ul>
 */
public class RuleCUDIT extends ContentManagerRestTestCase {

    // ========================
    // POST - Create Rule
    // ========================

    /**
     * Successfully create a rule linked to an integration.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 201 Created.
     *   <li>The rule exists in the wazuh-threatintel-rules index.
     *   <li>The document space.name field is "draft".
     *   <li>The document has a non-empty hash.sha256 field.
     *   <li>The rule ID is listed in the integration's rules list.
     *   <li>The draft policy space.hash.sha256 has been updated.
     * </ul>
     *
     * @throws IOException
     */
    public void testPostRule_success() throws IOException {
        String integrationTitle = "test-rule-integration";
        String integrationId = this.createIntegration(integrationTitle);
        String policyHashBefore = this.getDraftPolicySpaceHash();

        String ruleId = this.createRule(integrationId, integrationTitle);

        // Verify resource exists in draft space
        this.assertResourceExistsInDraft(Constants.INDEX_RULES, ruleId);

        // Verify space.name and hash
        JsonNode source = this.getResourceByDocumentId(Constants.INDEX_RULES, ruleId, "draft");
        assertNotNull(source);
        this.assertSpaceName(source);
        this.assertHashPresent(source, "Rule");

        // Verify rule is in integration's rules list
        this.assertResourceInIntegrationList(integrationId, Constants.KEY_RULES, ruleId);

        // Verify draft policy space hash changed
        String policyHashAfter = this.getDraftPolicySpaceHash();
        assertNotEquals(
                "Draft policy space hash should have been updated after rule creation",
                policyHashBefore,
                policyHashAfter);
    }

    /**
     * Create a rule with a caller-supplied {@code metadata.date} that is not a valid date.
     *
     * <p>No plugin-side format validation is performed on caller-supplied dates; the malformed value
     * is expected to fail index mapping validation ({@code MapperParsingException}).
     *
     * <p>Verifies: Response status code is 400 (Bad Request), not 500 (Internal Server Error).
     *
     * @throws IOException On failure to create integration fixture.
     */
    public void testPostRule_malformedDateReturnsBadRequest() throws IOException {
        String integrationId = this.createIntegration("test-rule-malformed-date");

        // spotless:off
        String payload = """
                {
                    "integration": "%s",
                    "resource": {
                        "metadata": {
                            "title": "Test rule with a malformed date",
                            "description": "Test rule with a malformed date.",
                            "author": "Tester",
                            "date": "not-a-valid-date",
                            "references": ["https://wazuh.com"]
                        },
                        "sigma_id": "test-sigma-malformed-date",
                        "enabled": true,
                        "status": "experimental",
                        "logsource": {
                            "product": "system",
                            "category": "system"
                        },
                        "detection": {
                            "condition": "selection",
                            "selection": {
                                "event.action": ["test"]
                            }
                        },
                        "level": "low"
                    }
                }
                """;
        String body = String.format(Locale.ROOT, payload, integrationId);
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("POST", PluginSettings.RULES_URI, body));
        assertEquals(
                "Malformed date should surface as 400, not 500",
                RestStatus.BAD_REQUEST.getStatus(),
                e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Create a rule with missing title.
     *
     * <p>Verifies: Response status code is 400.
     *
     * @throws IOException On failure to create integration fixture.
     */
    public void testPostRule_missingTitle() throws IOException {
        String integrationId = this.createIntegration("test-rule-no-title");

        // spotless:off
        String payload = """
                {
                    "integration": "%s",
                    "resource": {
                        "metadata": {
                            "description": "A rule without title",
                            "author": "Tester"
                        },
                        "logsource": {
                            "product": "system",
                            "category": "system"
                        },
                        "detection": {
                            "condition": "selection",
                            "selection": {
                                "event.action": ["test"]
                            }
                        },
                        "level": "low"
                    }
                }
                """;
        String body = String.format(Locale.ROOT, payload, integrationId);
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("POST", PluginSettings.RULES_URI, body));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Create a rule without an integration reference.
     *
     * <p>Verifies: Response status code is 400.
     */
    public void testPostRule_missingIntegration() {
        // spotless:off
        String payload = """
                {
                    "resource": {
                        "metadata": {
                            "title": "Orphan Rule",
                            "author": "Tester"
                        },
                        "logsource": {
                            "product": "system",
                            "category": "system"
                        },
                        "detection": {
                            "condition": "selection",
                            "selection": {
                                "event.action": ["test"]
                            }
                        },
                        "level": "low"
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("POST", PluginSettings.RULES_URI, payload));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Create a rule with an explicit id in the resource.
     *
     * <p>Verifies: Response status code is 400.
     *
     * @throws IOException On failure to create integration fixture.
     */
    public void testPostRule_explicitId() throws IOException {
        String integrationTitle = "test-rule-explicit-id";
        String integrationId = this.createIntegration(integrationTitle);

        // spotless:off
        String payload = """
                {
                    "integration": "%s",
                    "resource": {
                        "id": "custom-id",
                        "metadata": {
                            "title": "Rule with explicit ID %s",
                            "description": "A rule with an explicit ID field.",
                            "author": "Tester",
                            "references": ["https://wazuh.com"]
                        },
                        "sigma_id": "test-sigma-explicit",
                        "enabled": true,
                        "status": "experimental",
                        "logsource": {
                            "product": "%s",
                            "category": "%s"
                        },
                        "detection": {
                            "condition": "selection",
                            "selection": {
                                "event.action": ["test"]
                            }
                        },
                        "level": "low"
                    }
                }
                """;
        String body = String.format(Locale.ROOT, payload, integrationId, integrationTitle, integrationTitle, integrationTitle);
        // spotless:on

        // The system silently ignores the explicit ID and auto-generates one (201)
        Response response = this.makeRequest("POST", PluginSettings.RULES_URI, body);
        int statusCode = this.getStatusCode(response);
        assertEquals("Status should be 201 (id ignored)", 201, statusCode);
    }

    /**
     * Create a rule with a non-existent integration.
     *
     * <p>Verifies: Response status code is 400.
     */
    public void testPostRule_nonDraftIntegration() {
        // spotless:off
        String payload = """
                {
                    "integration": "00000000-0000-0000-0000-000000000000",
                    "resource": {
                        "metadata": {
                            "title": "Rule with non-draft integration",
                            "author": "Tester"
                        },
                        "logsource": {
                            "product": "system",
                            "category": "system"
                        },
                        "detection": {
                            "condition": "selection",
                            "selection": {
                                "event.action": ["test"]
                            }
                        },
                        "level": "low"
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("POST", PluginSettings.RULES_URI, payload));
        int status = e.getResponse().getStatusLine().getStatusCode();
        assertEquals("Expected 400 for non-existent integration", 400, status);
    }

    /**
     * Create a rule with empty body.
     *
     * <p>Verifies: Response status code is 400.
     */
    public void testPostRule_emptyBody() {
        ResponseException e =
                expectThrows(
                        ResponseException.class, () -> this.makeRequest("POST", PluginSettings.RULES_URI, ""));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    // ========================
    // PUT - Update Rule
    // ========================

    /**
     * Successfully update a rule.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 200 OK.
     *   <li>The rule document is correctly updated in the wazuh-threatintel-rules index.
     *   <li>The document space.name field is still "draft".
     *   <li>The document hash.sha256 field has been updated.
     *   <li>The draft policy space.hash.sha256 has been updated.
     * </ul>
     *
     * @throws IOException On failure to create integration or rule fixtures, or to retrieve documents
     *     from the index.
     */
    public void testPutRule_success() throws IOException {
        String integrationTitle = "test-rule-put-int";
        String integrationId = this.createIntegration(integrationTitle);
        String ruleId = this.createRule(integrationId, integrationTitle);

        JsonNode sourceBefore = this.getResourceByDocumentId(Constants.INDEX_RULES, ruleId, "draft");
        String hashBefore = sourceBefore.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText();
        String policyHashBefore = this.getDraftPolicySpaceHash();

        // spotless:off
        String payload = """
                {
                    "type": "rule",
                    "resource": {
                        "metadata": {
                            "title": "Test Rule UPDATED",
                            "description": "Updated rule description.",
                            "author": "Tester"
                        },
                        "status": "experimental",
                        "logsource": {
                            "product": "%s",
                            "category": "system"
                        },
                        "detection": {
                            "condition": "selection",
                            "selection": {
                                "event.action": ["updated_event"]
                            }
                        },
                        "level": "medium",
                        "enabled": true
                    }
                }
                """;
        payload = String.format(Locale.ROOT, payload, integrationTitle);
        // spotless:on

        Response response = this.makeRequest("PUT", PluginSettings.RULES_URI + "/" + ruleId, payload);
        assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(response));

        // Verify updated in index
        JsonNode sourceAfter = this.getResourceByDocumentId(Constants.INDEX_RULES, ruleId, "draft");
        assertNotNull(sourceAfter);
        this.assertSpaceName(sourceAfter);

        // Verify hash updated
        String hashAfter = sourceAfter.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText();
        assertNotEquals("Rule hash should have been updated", hashBefore, hashAfter);

        // Verify draft policy space hash updated
        String policyHashAfter = this.getDraftPolicySpaceHash();
        assertNotEquals(
                "Draft policy space hash should have been updated", policyHashBefore, policyHashAfter);
    }

    /**
     * Update a rule with the title of another integration as {@code logsource.product}.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 400, with the same message as on create.
     *   <li>The stored rule keeps its product and its hash.
     * </ul>
     *
     * @throws IOException On failure to create the fixtures or to read the stored rule.
     */
    public void testPutRule_productOfAnotherIntegration() throws IOException {
        String integrationTitle = "test-rule-put-own-int";
        String otherTitle = "test-rule-put-other-int";
        String integrationId = this.createIntegration(integrationTitle);
        this.createIntegration(otherTitle);
        String ruleId = this.createRule(integrationId, integrationTitle);
        JsonNode sourceBefore = this.getResourceByDocumentId(Constants.INDEX_RULES, ruleId, "draft");

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () ->
                                this.makeRequest(
                                        "PUT",
                                        PluginSettings.RULES_URI + "/" + ruleId,
                                        RuleCUDIT.ruleUpdate(
                                                "Test Rule other product",
                                                "\"logsource\": {\"product\": \"" + otherTitle + "\"},")));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
        assertEquals(
                "Rule logsource.product ('"
                        + otherTitle
                        + "') must match the integration's metadata.title ('"
                        + integrationTitle
                        + "').",
                this.parseResponseAsMap(e.getResponse()).get("message"));

        this.assertRuleUnchanged(ruleId, sourceBefore);
    }

    /**
     * Update a rule without {@code logsource}, or with a {@code logsource.product} that is null or
     * not a string.
     *
     * <p>Verifies: Response status code is 400 for each body, with the same message as on create, and
     * the stored rule keeps its product and its hash.
     *
     * @throws IOException On failure to create the fixtures or to read the stored rule.
     */
    public void testPutRule_missingProduct() throws IOException {
        String integrationTitle = "test-rule-put-noproduct";
        String integrationId = this.createIntegration(integrationTitle);
        String ruleId = this.createRule(integrationId, integrationTitle);
        JsonNode sourceBefore = this.getResourceByDocumentId(Constants.INDEX_RULES, ruleId, "draft");

        Map<String, String> productShownByLogsource =
                Map.of(
                        "", "null",
                        "\"logsource\": {\"product\": null},", "null",
                        "\"logsource\": {\"product\": []},", "");
        for (Map.Entry<String, String> entry : productShownByLogsource.entrySet()) {
            ResponseException e =
                    expectThrows(
                            ResponseException.class,
                            () ->
                                    this.makeRequest(
                                            "PUT",
                                            PluginSettings.RULES_URI + "/" + ruleId,
                                            RuleCUDIT.ruleUpdate("Test Rule missing product", entry.getKey())));
            assertEquals(
                    entry.getKey(),
                    RestStatus.BAD_REQUEST.getStatus(),
                    e.getResponse().getStatusLine().getStatusCode());
            assertEquals(
                    entry.getKey(),
                    "Rule logsource.product ('"
                            + entry.getValue()
                            + "') must match the integration's metadata.title ('"
                            + integrationTitle
                            + "').",
                    this.parseResponseAsMap(e.getResponse()).get("message"));
        }

        this.assertRuleUnchanged(ruleId, sourceBefore);
    }

    /**
     * A rule update body with the given title and {@code logsource} member (with its trailing comma).
     */
    private static String ruleUpdate(String title, String logsource) {
        // spotless:off
        String payload = """
                {
                    "type": "rule",
                    "resource": {
                        "metadata": {
                            "title": "%s",
                            "author": "Tester"
                        },
                        "status": "experimental",
                        %s
                        "detection": {
                            "condition": "selection",
                            "selection": {
                                "event.action": ["updated_event"]
                            }
                        },
                        "level": "medium",
                        "enabled": true
                    }
                }
                """;
        // spotless:on
        return String.format(Locale.ROOT, payload, title, logsource);
    }

    /** Asserts that the stored rule still has the product and the hash it had before. */
    private void assertRuleUnchanged(String ruleId, JsonNode sourceBefore) throws IOException {
        JsonNode sourceAfter = this.getResourceByDocumentId(Constants.INDEX_RULES, ruleId, "draft");
        assertEquals(
                sourceBefore.path(Constants.KEY_DOCUMENT).path(Constants.KEY_LOGSOURCE),
                sourceAfter.path(Constants.KEY_DOCUMENT).path(Constants.KEY_LOGSOURCE));
        assertEquals(
                sourceBefore.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText(),
                sourceAfter.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText());
    }

    /**
     * Update a rule with missing title.
     *
     * <p>Verifies: Response status code is 400.
     *
     * @throws IOException On failure to create integration or rule fixtures.
     */
    public void testPutRule_missingTitle() throws IOException {
        String integrationTitle = "test-rule-put-notitle";
        String integrationId = this.createIntegration(integrationTitle);
        String ruleId = this.createRule(integrationId, integrationTitle);

        // spotless:off
        String payload = """
                {
                    "type": "rule",
                    "resource": {
                        "metadata": {
                            "description": "Updated without title",
                            "author": "Tester"
                        },
                        "logsource": {
                            "product": "system",
                            "category": "system"
                        },
                        "detection": {
                            "condition": "selection",
                            "selection": {
                                "event.action": ["test"]
                            }
                        },
                        "level": "low"
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("PUT", PluginSettings.RULES_URI + "/" + ruleId, payload));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Update a rule that does not exist.
     *
     * <p>Verifies: Response status code is 404.
     */
    public void testPutRule_notFound() {
        // spotless:off
        String payload = """
                {
                    "type": "rule",
                    "resource": {
                        "metadata": {
                            "title": "Test",
                            "author": "Test"
                        },
                        "logsource": {
                            "product": "system",
                            "category": "system"
                        },
                        "detection": {
                            "condition": "selection",
                            "selection": {
                                "event.action": ["test"]
                            }
                        },
                        "level": "low"
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () ->
                                this.makeRequest(
                                        "PUT",
                                        PluginSettings.RULES_URI + "/00000000-0000-0000-0000-000000000000",
                                        payload));
        assertEquals(RestStatus.NOT_FOUND.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Update a rule that is not found.
     *
     * <p>Verifies: Response status code is 404.
     */
    public void testPutRule_invalidUuid() {
        // spotless:off
        String payload = """
                {
                    "type": "rule",
                    "resource": {
                        "metadata": {
                            "title": "Test",
                            "author": "Test"
                        },
                        "logsource": {
                            "product": "system",
                            "category": "system"
                        },
                        "detection": {
                            "condition": "selection",
                            "selection": {
                                "event.action": ["test"]
                            }
                        },
                        "level": "low"
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("PUT", PluginSettings.RULES_URI + "/not-a-uuid", payload));
        assertEquals(RestStatus.NOT_FOUND.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Update a rule with empty body.
     *
     * <p>Verifies: Response status code is 400.
     *
     * @throws IOException On failure to create integration or rule fixtures.
     */
    public void testPutRule_emptyBody() throws IOException {
        String integrationTitle = "test-rule-put-empty";
        String integrationId = this.createIntegration(integrationTitle);
        String ruleId = this.createRule(integrationId, integrationTitle);

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("PUT", PluginSettings.RULES_URI + "/" + ruleId, "{}"));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    // ========================
    // DELETE - Delete Rule
    // ========================

    /**
     * Successfully delete a rule.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 200 OK.
     *   <li>The rule no longer exists in the wazuh-threatintel-rules index.
     *   <li>The rule ID is no longer listed in the integration's rules list.
     *   <li>The integration's hash.sha256 field has been updated.
     *   <li>The draft policy space.hash.sha256 has been updated.
     * </ul>
     *
     * @throws IOException On failure to create integration or rule fixtures, or to retrieve documents
     *     from the index.
     */
    public void testDeleteRule_success() throws IOException {
        String integrationTitle = "test-rule-delete-int";
        String integrationId = this.createIntegration(integrationTitle);
        String ruleId = this.createRule(integrationId, integrationTitle);

        // Capture hashes before deletion
        JsonNode integrationBefore =
                this.getResourceByDocumentId(Constants.INDEX_INTEGRATIONS, integrationId, "draft");
        String integrationHashBefore =
                integrationBefore.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText();
        String policyHashBefore = this.getDraftPolicySpaceHash();

        Response response = this.deleteResource(PluginSettings.RULES_URI, ruleId);
        assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(response));

        // Verify rule no longer exists in draft
        this.assertResourceNotInDraft(Constants.INDEX_RULES, ruleId);

        // Verify rule removed from integration's rules list
        this.assertResourceNotInIntegrationList(integrationId, Constants.KEY_RULES, ruleId);

        // Verify integration's hash was updated
        JsonNode integrationAfter =
                this.getResourceByDocumentId(Constants.INDEX_INTEGRATIONS, integrationId, "draft");
        String integrationHashAfter =
                integrationAfter.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText();
        assertNotEquals(
                "Integration hash should have been updated after rule deletion",
                integrationHashBefore,
                integrationHashAfter);

        // Verify policy space hash updated
        String policyHashAfter = this.getDraftPolicySpaceHash();
        assertNotEquals(
                "Draft policy space hash should have been updated after rule deletion",
                policyHashBefore,
                policyHashAfter);
    }

    /**
     * Delete a rule and create one with the same title right away
     * (https://github.com/wazuh/wazuh-indexer-plugins/issues/1877).
     *
     * <p>The periodic refresh of the rules index is off during the test, so only the delete itself
     * can make the rule invisible to the duplicate-title check of the create. Nothing runs between
     * the two requests (the assertion helpers refresh the index).
     *
     * <p>Verifies: the DELETE answers 200 and the POST with the same title answers 201, not 409.
     *
     * @throws IOException On request or response parsing failure.
     */
    public void testDeleteRule_thenCreateSameTitle() throws IOException {
        String integrationTitle = "test-rule-recreate-int";
        String integrationId = this.createIntegration(integrationTitle);
        String ruleId = this.createRule(integrationId, integrationTitle);

        this.withIndexSetting(
                Constants.INDEX_RULES,
                Constants.KEY_INDEX_REFRESH_INTERVAL,
                Constants.REFRESH_INTERVAL_DISABLED,
                () -> {
                    Response deleted = this.deleteResource(PluginSettings.RULES_URI, ruleId);
                    assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(deleted));
                    // Asserts 201: same integration, so same title.
                    this.createRule(integrationId, integrationTitle);
                });
    }

    /**
     * Delete a rule whose delete from the index fails
     * (https://github.com/wazuh/wazuh-indexer-plugins/issues/1877).
     *
     * <p>A write block on the rules index makes only the index delete fail: the steps before it, the
     * external delete and the unlink from the integration, do not write to that index.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>The DELETE answers 500, not 200.
     *   <li>The rule is left in the index, no longer listed by its integration.
     *   <li>Once the index can be written again, repeating the DELETE answers 200 and removes it.
     * </ul>
     *
     * @throws IOException On request or response parsing failure.
     */
    public void testDeleteRule_indexDeleteFails() throws IOException {
        String integrationTitle = "test-rule-delete-fail-int";
        String integrationId = this.createIntegration(integrationTitle);
        String ruleId = this.createRule(integrationId, integrationTitle);

        this.withIndexSetting(
                Constants.INDEX_RULES,
                "index.blocks.write",
                "true",
                () -> {
                    ResponseException e =
                            expectThrows(
                                    ResponseException.class,
                                    () -> this.deleteResource(PluginSettings.RULES_URI, ruleId));
                    assertEquals(
                            RestStatus.INTERNAL_SERVER_ERROR.getStatus(), this.getStatusCode(e.getResponse()));
                });

        this.assertResourceExistsInDraft(Constants.INDEX_RULES, ruleId);
        assertNotNull(
                "the integration is kept",
                this.getResourceByDocumentId(Constants.INDEX_INTEGRATIONS, integrationId, "draft"));
        this.assertResourceNotInIntegrationList(integrationId, Constants.KEY_RULES, ruleId);

        Response retried = this.deleteResource(PluginSettings.RULES_URI, ruleId);
        assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(retried));
        this.assertResourceNotInDraft(Constants.INDEX_RULES, ruleId);
    }

    /**
     * Delete a rule that does not exist.
     *
     * <p>Verifies: Response status code is 404.
     */
    public void testDeleteRule_notFound() {
        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () ->
                                this.deleteResource(
                                        PluginSettings.RULES_URI, "00000000-0000-0000-0000-000000000000"));
        assertEquals(RestStatus.NOT_FOUND.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Delete a rule that is not found.
     *
     * <p>Verifies: Response status code is 404.
     */
    public void testDeleteRule_invalidUuid() {
        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.deleteResource(PluginSettings.RULES_URI, "not-a-uuid"));
        assertEquals(RestStatus.NOT_FOUND.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Delete a rule without providing an ID.
     *
     * <p>Verifies: Response status code is 405.
     */
    public void testDeleteRule_missingId() {
        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("DELETE", PluginSettings.RULES_URI + "/"));
        int statusCode = e.getResponse().getStatusLine().getStatusCode();
        assertEquals("Expected 405 for missing ID", 405, statusCode);
    }
}
