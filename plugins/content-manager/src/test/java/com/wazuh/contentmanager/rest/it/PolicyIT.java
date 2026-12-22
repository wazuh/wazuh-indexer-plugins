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

import org.apache.lucene.tests.util.LuceneTestCase;
import org.opensearch.client.Response;
import org.opensearch.client.ResponseException;
import org.opensearch.core.rest.RestStatus;
import org.junit.Assert;

import java.io.IOException;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.wazuh.contentmanager.ContentManagerRestTestCase;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;

/**
 * Integration tests for the Policy resource operations and initialization.
 *
 * <p>Covers scenarios from:
 *
 * <ul>
 *   <li>05-policy/PolicyInitialization.feature
 *   <li>05-policy/PutPolicy.feature
 * </ul>
 */
public class PolicyIT extends ContentManagerRestTestCase {

    // ========================
    // Policy Initialization
    // ========================

    /**
     * The wazuh-threatintel-policies index exists.
     *
     * <p>Verifies: Response status code is 200 when querying the index.
     *
     * @throws IOException On parsing or request error.
     */
    public void testPoliciesIndexExists() throws IOException {
        Response response = this.makeRequest("GET", Constants.INDEX_POLICIES);
        assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(response));
    }

    /**
     * Exactly four policy documents exist, one per space.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Total number of hits is 4.
     *   <li>There is one document for each space: draft, test, custom, standard.
     * </ul>
     *
     * @throws IOException On parsing or request error.
     */
    public void testPoliciesExactlyFour() throws IOException {
        JsonNode result = this.getAllPolicies();
        long totalHits = result.path("hits").path("total").path("value").asLong(0);
        assertEquals("There should be exactly 4 policy documents", 4, totalHits);

        // Verify one policy per space
        JsonNode hits = result.path("hits").path("hits");
        boolean hasDraft = false;
        boolean hasTest = false;
        boolean hasCustom = false;
        boolean hasStandard = false;

        for (JsonNode hit : hits) {
            String spaceName =
                    hit.path("_source").path(Constants.KEY_SPACE).path(Constants.KEY_NAME).asText();
            switch (spaceName) {
                case "draft" -> hasDraft = true;
                case "test" -> hasTest = true;
                case "custom" -> hasCustom = true;
                case "standard" -> hasStandard = true;
            }
        }
        assertTrue("Draft policy should exist", hasDraft);
        assertTrue("Test policy should exist", hasTest);
        assertTrue("Custom policy should exist", hasCustom);
        assertTrue("Standard policy should exist", hasStandard);
    }

    /**
     * Draft, test, and custom policies start with empty integrations and root_decoder.
     *
     * <p>Verifies: The document.integrations list is empty and document.root_decoder is empty for
     * draft, test, and custom spaces.
     *
     * @throws IOException On parsing or request error.
     */
    public void testNonStandardPoliciesStartEmpty() throws IOException {
        for (String space : new String[] {"draft", "test", "custom"}) {
            JsonNode policy = this.getPolicy(space);
            JsonNode integrations = policy.path(Constants.KEY_DOCUMENT).path(Constants.KEY_INTEGRATIONS);
            assertTrue(
                    space + " policy integrations should be empty. Got: " + integrations,
                    integrations.isArray() && integrations.isEmpty());
            String rootDecoder = policy.path(Constants.KEY_DOCUMENT).path("root_decoder").asText("");
            assertTrue(space + " policy root_decoder should be empty", rootDecoder.isEmpty());
        }
    }

    /**
     * Each policy document contains the expected structure.
     *
     * <p>Verifies: The draft policy contains all required fields: id, title, date, modified,
     * root_decoder, integrations, filters, enrichments, author, description, documentation,
     * references, space.name, space.hash.sha256, hash.sha256.
     *
     * @throws IOException On parsing or request error.
     */
    public void testPolicyDocumentStructure() throws IOException {
        JsonNode policy = this.getDraftPolicy();

        JsonNode doc = policy.path(Constants.KEY_DOCUMENT);
        assertFalse("document.id should exist", doc.path("id").isMissingNode());
        assertFalse("document.root_decoder should exist", doc.path("root_decoder").isMissingNode());
        assertFalse("document.integrations should exist", doc.path("integrations").isMissingNode());
        assertFalse("document.filters should exist", doc.path("filters").isMissingNode());
        assertFalse("document.enrichments should exist", doc.path("enrichments").isMissingNode());

        // Validate metadata structure
        JsonNode metadata = doc.path("metadata");
        assertFalse("document.metadata should exist", metadata.isMissingNode());
        assertFalse("document.metadata.title should exist", metadata.path("title").isMissingNode());
        assertFalse("document.metadata.date should exist", metadata.path("date").isMissingNode());
        assertFalse(
                "document.metadata.modified should exist", metadata.path("modified").isMissingNode());
        assertFalse("document.metadata.author should exist", metadata.path("author").isMissingNode());
        assertFalse(
                "document.metadata.description should exist", metadata.path("description").isMissingNode());
        assertFalse(
                "document.metadata.documentation should exist",
                metadata.path("documentation").isMissingNode());
        assertFalse(
                "document.metadata.references should exist", metadata.path("references").isMissingNode());

        assertFalse(
                "space.name should exist",
                policy.path(Constants.KEY_SPACE).path(Constants.KEY_NAME).isMissingNode());
        assertFalse(
                "space.hash.sha256 should exist",
                policy
                        .path(Constants.KEY_SPACE)
                        .path(Constants.KEY_HASH)
                        .path(Constants.KEY_SHA256)
                        .isMissingNode());
        assertFalse(
                "hash.sha256 should exist",
                policy.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).isMissingNode());
    }

    /**
     * Each policy has a valid SHA-256 hash.
     *
     * <p>Verifies: Every policy document has non-empty hash.sha256 and space.hash.sha256 fields.
     *
     * @throws IOException On parsing or request error.
     */
    public void testPoliciesHaveValidHashes() throws IOException {
        JsonNode result = this.getAllPolicies();
        JsonNode hits = result.path("hits").path("hits");

        for (JsonNode hit : hits) {
            JsonNode source = hit.path("_source");
            String spaceName = source.path(Constants.KEY_SPACE).path(Constants.KEY_NAME).asText();

            String docHash = source.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText("");
            assertFalse(spaceName + " policy should have a non-empty hash.sha256", docHash.isEmpty());

            String spaceHash =
                    source
                            .path(Constants.KEY_SPACE)
                            .path(Constants.KEY_HASH)
                            .path(Constants.KEY_SHA256)
                            .asText("");
            assertFalse(
                    spaceName + " policy should have a non-empty space.hash.sha256", spaceHash.isEmpty());
        }
    }

    // ========================
    // PUT - Update Draft Policy
    // ========================

    /**
     * Successfully update the draft policy.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 200 OK.
     *   <li>The draft policy in wazuh-threatintel-policies is updated.
     *   <li>Its space.hash.sha256 field is updated.
     *   <li>The caller-supplied {@code modified} timestamp is honored.
     *   <li>The caller-supplied {@code date} is ignored; the original creation date is preserved.
     * </ul>
     *
     * @throws IOException On parsing or request error.
     */
    public void testPutPolicy_success() throws IOException {
        // Create an integration and decoder for the policy payload
        String integrationId = this.createIntegration("test-policy-update-int");
        String decoderId = this.createDecoder(integrationId);

        String policyHashBefore = this.getDraftPolicySpaceHash();
        String creationDateBefore =
                this.getDraftPolicy()
                        .path(Constants.KEY_DOCUMENT)
                        .path(Constants.KEY_METADATA)
                        .path(Constants.KEY_DATE)
                        .asText();

        // Get current integrations list (it should have the new integration)
        List<String> currentIntegrations = this.getDraftPolicyIntegrations();

        // Build integrations JSON array
        StringBuilder intListJson = new StringBuilder("[");
        for (int i = 0; i < currentIntegrations.size(); i++) {
            if (i > 0) intListJson.append(",");
            intListJson.append("\"").append(currentIntegrations.get(i)).append("\"");
        }
        intListJson.append("]");

        String payload = PolicyIT.getString(decoderId, intListJson);

        Response response = this.makeRequest("PUT", PluginSettings.POLICY_URI + "/draft", payload);
        assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(response));

        // Verify draft policy space hash updated
        String policyHashAfter = this.getDraftPolicySpaceHash();
        assertNotEquals(
                "Draft policy space hash should have been updated", policyHashBefore, policyHashAfter);

        // The caller-supplied "modified" timestamp should be honored, while "date" stays immutable
        JsonNode updatedMetadata =
                this.getDraftPolicy().path(Constants.KEY_DOCUMENT).path(Constants.KEY_METADATA);
        assertEquals(
                "Caller-supplied 'modified' timestamp should be honored",
                "2026-02-03T18:57:33.931731040Z",
                updatedMetadata.path(Constants.KEY_MODIFIED).asText());
        assertEquals(
                "Original creation 'date' should be preserved, not overwritten by the request body",
                creationDateBefore,
                updatedMetadata.path(Constants.KEY_DATE).asText());
    }

    /**
     * Update the draft policy with the space name in upper case.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 200 OK.
     *   <li>The draft policy is still found under its lowercase space name, with the update.
     * </ul>
     *
     * @throws IOException On parsing or request error.
     */
    public void testPutPolicy_upperCaseSpace() throws IOException {
        String integrationId = this.createIntegration("test-policy-update-upper-case-int");
        String decoderId = this.createDecoder(integrationId);

        List<String> currentIntegrations = this.getDraftPolicyIntegrations();
        StringBuilder intListJson = new StringBuilder("[");
        for (int i = 0; i < currentIntegrations.size(); i++) {
            if (i > 0) intListJson.append(",");
            intListJson.append("\"").append(currentIntegrations.get(i)).append("\"");
        }
        intListJson.append("]");

        String payload = PolicyIT.getString(decoderId, intListJson);

        Response response = this.makeRequest("PUT", PluginSettings.POLICY_URI + "/DRAFT", payload);
        Assert.assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(response));

        JsonNode draftPolicy = this.getPolicy("draft");
        Assert.assertEquals(
                decoderId, draftPolicy.path(Constants.KEY_DOCUMENT).path("root_decoder").asText());
    }

    /**
     * Update the draft policy with a root decoder that is not a decoder of the draft space: an id no
     * decoder has, and the id of a decoder of the standard space.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 400, with a message naming the id.
     *   <li>The draft policy keeps the root decoder it had.
     * </ul>
     *
     * @throws IOException On parsing or request error.
     */
    public void testPutPolicy_rootDecoderNotInDraftSpace() throws IOException {
        String integrationId = this.createIntegration("test-policy-root-decoder-int");
        String decoderId = this.createDecoder(integrationId);

        List<String> currentIntegrations = this.getDraftPolicyIntegrations();
        StringBuilder intListJson = new StringBuilder("[");
        for (int i = 0; i < currentIntegrations.size(); i++) {
            if (i > 0) intListJson.append(",");
            intListJson.append("\"").append(currentIntegrations.get(i)).append("\"");
        }
        intListJson.append("]");

        Response response =
                this.makeRequest(
                        "PUT",
                        PluginSettings.POLICY_URI + "/draft",
                        PolicyIT.getString(decoderId, intListJson));
        Assert.assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(response));

        String standardDecoderId = this.indexStandardDecoder();
        try {
            for (String rootDecoder :
                    List.of("00000000-0000-4000-8000-000000000000", standardDecoderId)) {
                String payload = PolicyIT.getString(rootDecoder, intListJson);
                ResponseException e =
                        LuceneTestCase.expectThrows(
                                ResponseException.class,
                                () -> this.makeRequest("PUT", PluginSettings.POLICY_URI + "/draft", payload));
                Assert.assertEquals(
                        RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
                Assert.assertEquals(
                        "Root decoder [" + rootDecoder + "] must be a decoder of the draft space.",
                        this.responseAsJson(e.getResponse()).path("message").asText());
                Assert.assertEquals(
                        decoderId,
                        this.getDraftPolicy()
                                .path(Constants.KEY_DOCUMENT)
                                .path(Constants.KEY_ROOT_DECODER)
                                .asText());
            }
        } finally {
            this.makeRequest(
                    "DELETE", Constants.INDEX_DECODERS + "/_doc/" + standardDecoderId + "?refresh=true");
        }
    }

    /**
     * Indexes a decoder document directly into the standard space, which normally only receives
     * decoders from CTI content.
     *
     * @return the decoder id.
     * @throws IOException On request error.
     */
    private String indexStandardDecoder() throws IOException {
        String id = UUID.randomUUID().toString();
        // spotless:off
        String doc = """
                {
                    "document": {
                        "id": "%s",
                        "name": "decoder/standard-test/0"
                    },
                    "hash": {"sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
                    "space": {"name": "standard"}
                }
                """;
        // spotless:on
        doc = String.format(Locale.ROOT, doc, id);
        this.makeRequest("PUT", Constants.INDEX_DECODERS + "/_doc/" + id + "?refresh=true", doc);
        return id;
    }

    private static String getString(String decoderId, StringBuilder intListJson) {
        // spotless:off
        String payload = """
                {
                    "type": "policy",
                    "resource": {
                        "root_decoder": "%s",
                        "integrations": %s,
                        "filters": [],
                        "enrichments": [],
                        "enabled": true,
                        "index_unclassified_events": false,
                        "index_discarded_events": false,
                        "metadata": {
                            "title": "Updated policy",
                            "date": "2026-02-03T18:57:33.931731040Z",
                            "modified": "2026-02-03T18:57:33.931731040Z",
                            "author": "Test",
                            "description": "Updated policy description",
                            "documentation": "",
                            "references": []
                        }
                    }
                }
                """;
        // spotless:on
        payload = String.format(Locale.ROOT, payload, decoderId, intListJson);
        return payload;
    }

    /**
     * Update policy with a caller-supplied {@code metadata.modified} that is not a valid date.
     *
     * <p>No plugin-side format validation is performed on caller-supplied dates; the malformed value
     * is expected to fail index mapping validation ({@code MapperParsingException}). Note: {@code
     * metadata.date} is always overwritten with the existing policy's creation date on update (see
     * {@link #testPutPolicy_success}), so a malformed {@code date} would never reach indexing —
     * {@code modified} is used here instead since it is the field actually honored from the request.
     *
     * <p>Verifies: Response status code is 400 (Bad Request), not 500 (Internal Server Error).
     */
    public void testPutPolicy_malformedModifiedReturnsBadRequest() {
        // spotless:off
        String payload = """
                {
                    "type": "policy",
                    "resource": {
                        "root_decoder": "",
                        "integrations": [],
                        "filters": [],
                        "enrichments": [],
                        "enabled": true,
                        "index_unclassified_events": false,
                        "index_discarded_events": false,
                        "metadata": {
                            "title": "Policy with malformed modified",
                            "modified": "not-a-valid-date",
                            "author": "Test",
                            "description": "Policy with a malformed modified timestamp.",
                            "documentation": "",
                            "references": []
                        }
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("PUT", PluginSettings.POLICY_URI + "/draft", payload));
        assertEquals(
                "Malformed modified timestamp should surface as 400, not 500",
                RestStatus.BAD_REQUEST.getStatus(),
                e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Update policy with missing required boolean fields.
     *
     * <p>Verifies: Response status code is 400. The plugin validates the required fields are present.
     */
    public void testPutPolicy_missingBooleanFields() {
        // spotless:off
        String payload = """
                {
                    "resource": {
                        "metadata": {
                            "title": "Custom policy",
                            "author": "Test",
                            "description": "Custom policy",
                            "documentation": "",
                            "references": []
                        }
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("PUT", PluginSettings.POLICY_URI + "/draft", payload));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Update policy with invalid space path parameter.
     *
     * <p>Verifies: Response status code is 400. The plugin validates the space must be draft or
     * standard.
     */
    public void testPutPolicy_invalidSpace() {
        // spotless:off
        String payload = """
                {
                    "resource": {
                        "metadata": {
                            "title": "Custom policy",
                            "author": "Test",
                            "description": "Custom policy",
                            "documentation": "",
                            "references": []
                        },
                        "integrations": [],
                        "filters": [],
                        "enrichments": [],
                        "enabled": true,
                        "index_unclassified_events": false,
                        "index_discarded_events": false
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("PUT", PluginSettings.POLICY_URI + "/custom", payload));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Update policy with missing resource object.
     *
     * <p>Verifies: Response status code is 400.
     */
    public void testPutPolicy_missingResource() {
        // spotless:off
        String payload = """
                {
                    "type": "policy"
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("PUT", PluginSettings.POLICY_URI + "/draft", payload));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Update policy with a null resource, in the draft and the standard space.
     *
     * <p>Verifies: Response status code is 400 and the message names the missing resource field.
     *
     * @throws IOException On parsing or request error.
     */
    public void testPutPolicy_nullResource() throws IOException {
        for (String space : List.of("draft", "standard")) {
            ResponseException e =
                    LuceneTestCase.expectThrows(
                            ResponseException.class,
                            () ->
                                    this.makeRequest(
                                            "PUT", PluginSettings.POLICY_URI + "/" + space, "{\"resource\": null}"));
            Assert.assertEquals(
                    RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
            Assert.assertEquals(
                    "Missing [resource] field.",
                    this.responseAsJson(e.getResponse()).path("message").asText());
        }
    }

    /**
     * Update policy with missing required fields in resource.
     *
     * <p>Verifies: Response status code is 400.
     */
    public void testPutPolicy_missingRequiredFields() {
        // spotless:off
        String payload = """
                {
                    "type": "policy",
                    "resource": {
                        "metadata": {
                            "title": "Custom policy"
                        }
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("PUT", PluginSettings.POLICY_URI + "/draft", payload));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Update policy with empty body.
     *
     * <p>Verifies: Response status code is 400.
     */
    public void testPutPolicy_emptyBody() {
        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("PUT", PluginSettings.POLICY_URI + "/draft", ""));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Verify policy changes are NOT reflected in test space until promotion.
     *
     * <p>Verifies: After updating the draft policy, the test policy remains unchanged.
     *
     * @throws IOException On parsing or request error.
     */
    public void testPolicyChangesNotReflectedInTestBeforePromotion() throws IOException {
        // Get current test policy state
        JsonNode testPolicyBefore = this.getPolicy("test");
        String testHashBefore =
                testPolicyBefore
                        .path(Constants.KEY_SPACE)
                        .path(Constants.KEY_HASH)
                        .path(Constants.KEY_SHA256)
                        .asText();

        // Create integration to modify draft policy
        this.createIntegration("test-policy-no-reflect");

        // Verify test policy is unchanged
        JsonNode testPolicyAfter = this.getPolicy("test");
        String testHashAfter =
                testPolicyAfter
                        .path(Constants.KEY_SPACE)
                        .path(Constants.KEY_HASH)
                        .path(Constants.KEY_SHA256)
                        .asText();
        assertEquals(
                "Test policy space hash should NOT change when only draft is modified",
                testHashBefore,
                testHashAfter);
    }
}
