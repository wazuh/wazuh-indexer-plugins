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
import org.junit.Assert;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import com.wazuh.contentmanager.ContentManagerRestTestCase;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;

/**
 * Integration tests for the Filter resource CRUD operations.
 *
 * <p>Covers scenarios for:
 *
 * <ul>
 *   <li>RestPostFilterAction
 *   <li>RestPutFilterAction
 *   <li>RestDeleteFilterAction
 * </ul>
 */
public class FilterCUDIT extends ContentManagerRestTestCase {

    // ========================
    // POST - Create Filter
    // ========================

    /**
     * Successfully create a filter in draft space.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 201 Created.
     *   <li>The filter exists in the wazuh-threatintel-filters index.
     *   <li>The document space.name field is "draft".
     *   <li>The document has a non-empty hash.sha256 field.
     *   <li>The filter ID is listed in the draft policy's filters list.
     *   <li>The draft policy space.hash.sha256 has been updated.
     * </ul>
     *
     * @throws IOException On failure to communicate with OpenSearch or parse responses.
     */
    public void testPostFilter_draftSuccess() throws IOException {
        String policyHashBefore = this.getDraftPolicySpaceHash();

        String filterId = this.createFilter("draft");

        // Verify resource exists in draft space
        this.assertResourceExistsInDraft(Constants.INDEX_FILTERS, filterId);

        // Verify space.name and hash
        JsonNode source = this.getResourceByDocumentId(Constants.INDEX_FILTERS, filterId, "draft");
        assertNotNull(source);
        this.assertSpaceName(source);
        this.assertHashPresent(source, "Filter");

        // Verify filter is in draft policy's filters list
        this.assertFilterInPolicyList(filterId, "draft");

        // Verify draft policy space hash changed
        String policyHashAfter = this.getDraftPolicySpaceHash();
        assertNotEquals(
                "Draft policy space hash should have been updated after filter creation",
                policyHashBefore,
                policyHashAfter);
    }

    /**
     * Successfully create a filter in standard space.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 201 Created.
     *   <li>The filter exists in the wazuh-threatintel-filters index in standard space.
     *   <li>The document space.name field is "standard".
     *   <li>The document has a non-empty hash.sha256 field.
     *   <li>The filter ID is listed in the standard policy's filters list.
     *   <li>The standard policy space.hash.sha256 has been updated.
     * </ul>
     *
     * @throws IOException On failure to communicate with OpenSearch or parse responses.
     */
    public void testPostFilter_standardSuccess() throws IOException {
        String policyHashBefore = this.getPolicySpaceHash("standard");

        String filterId = this.createFilter("standard");

        // Verify resource exists in standard space
        this.assertResourceExistsInSpace(Constants.INDEX_FILTERS, filterId, "standard");

        // Verify space.name and hash
        JsonNode source = this.getResourceByDocumentId(Constants.INDEX_FILTERS, filterId, "standard");
        assertNotNull(source);
        assertEquals("standard", source.path(Constants.KEY_SPACE).path(Constants.KEY_NAME).asText());
        this.assertHashPresent(source, "Filter");

        // Verify filter is in standard policy's filters list
        this.assertFilterInPolicyList(filterId, "standard");

        // Verify standard policy space hash changed
        String policyHashAfter = this.getPolicySpaceHash("standard");
        assertNotEquals(
                "Standard policy space hash should have been updated after filter creation",
                policyHashBefore,
                policyHashAfter);
    }

    /**
     * Create a filter with the space name in upper case.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 201 Created.
     *   <li>The filter is stored under the lowercase space name "draft".
     *   <li>The filter ID is listed in the draft policy's filters list.
     * </ul>
     *
     * @throws IOException On failure to communicate with OpenSearch or parse responses.
     */
    public void testPostFilter_upperCaseSpace() throws IOException {
        String filterId = this.createFilter("DRAFT");

        Assert.assertNotNull(this.getResourceByDocumentId(Constants.INDEX_FILTERS, filterId, "draft"));
        this.assertFilterInPolicyList(filterId, "draft");
    }

    /**
     * Create a filter with a caller-supplied {@code metadata.date} that is not a valid date.
     *
     * <p>No plugin-side format validation is performed on caller-supplied dates; the malformed value
     * is expected to fail index mapping validation ({@code MapperParsingException}).
     *
     * <p>Verifies: Response status code is 400 (Bad Request), not 500 (Internal Server Error).
     */
    public void testPostFilter_malformedDateReturnsBadRequest() {
        // spotless:off
        String payload = """
                {
                    "space": "draft",
                    "resource": {
                        "name": "filter/test-filter-malformed-date/0",
                        "enabled": true,
                        "metadata": {
                            "title": "Test filter with a malformed date",
                            "description": "Test filter with a malformed date.",
                            "author": "Wazuh, Inc.",
                            "date": "not-a-valid-date"
                        },
                        "check": "$host.os.platform == 'ubuntu'",
                        "type": "pre-filter"
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("POST", PluginSettings.FILTERS_URI, payload));
        assertEquals(
                "Malformed date should surface as 400, not 500",
                RestStatus.BAD_REQUEST.getStatus(),
                e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Create a filter with an explicit id in the resource.
     *
     * <p>Verifies: Response status code is 400.
     */
    public void testPostFilter_explicitId() {
        // spotless:off
        String payload = """
                {
                    "space": "draft",
                    "resource": {
                        "id": "custom-id",
                        "name": "filter/test/0",
                        "enabled": true,
                        "metadata": {
                            "title": "Test filter",
                            "description": "Test filter",
                            "author": "Wazuh, Inc."
                        },
                        "check": "$host.os.platform == 'ubuntu'",
                        "type": "pre-filter"
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("POST", PluginSettings.FILTERS_URI, payload));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Create a filter with invalid space value.
     *
     * <p>Verifies: Response status code is 400.
     */
    public void testPostFilter_invalidSpace() {
        // spotless:off
        String payload = """
                {
                    "space": "invalid",
                    "resource": {
                        "name": "filter/test/0",
                        "enabled": true,
                        "metadata": {
                            "title": "Test filter",
                            "description": "Test filter",
                            "author": "Wazuh, Inc."
                        },
                        "check": "$host.os.platform == 'ubuntu'",
                        "type": "pre-filter"
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("POST", PluginSettings.FILTERS_URI, payload));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Create a filter with missing space field.
     *
     * <p>Verifies: Response status code is 400.
     */
    public void testPostFilter_missingSpace() {
        // spotless:off
        String payload = """
                {
                    "resource": {
                        "name": "filter/test/0",
                        "enabled": true,
                        "metadata": {
                            "title": "Test filter",
                            "description": "Test filter",
                            "author": "Wazuh, Inc."
                        },
                        "check": "$host.os.platform == 'ubuntu'",
                        "type": "pre-filter"
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("POST", PluginSettings.FILTERS_URI, payload));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Create a filter with missing resource object.
     *
     * <p>Verifies: Response status code is 400.
     */
    public void testPostFilter_missingResourceObject() {
        // spotless:off
        String payload = """
                {
                    "space": "draft"
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("POST", PluginSettings.FILTERS_URI, payload));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Create a filter with empty body.
     *
     * <p>Verifies: Response status code is 400.
     */
    public void testPostFilter_emptyBody() {
        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("POST", PluginSettings.FILTERS_URI, ""));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    // ========================
    // PUT - Update Filter
    // ========================

    /**
     * Successfully update a filter in draft space.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 200 OK.
     *   <li>The filter document is correctly updated in the wazuh-threatintel-filters index.
     *   <li>The document space.name field is still "draft".
     *   <li>The document hash.sha256 field has been updated.
     *   <li>The draft policy space.hash.sha256 has been updated.
     * </ul>
     *
     * @throws IOException On failure to communicate with OpenSearch or parse responses.
     */
    public void testPutFilter_draftSuccess() throws IOException {
        String filterId = this.createFilter("draft");

        JsonNode sourceBefore =
                this.getResourceByDocumentId(Constants.INDEX_FILTERS, filterId, "draft");
        String hashBefore = sourceBefore.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText();
        String policyHashBefore = this.getDraftPolicySpaceHash();

        // spotless:off
        String payload = """
                {
                    "type": "filter",
                    "space" : "draft",
                    "resource": {
                        "name": "filter/test-filter-updated/0",
                        "enabled": false,
                        "metadata": {
                            "title": "Updated Filter Title",
                            "description": "Updated filter description",
                            "author": "Updated Author"
                        },
                        "check": "$host.os.platform == 'windows'",
                        "type": "post-filter"
                    }
                }
                """;
        // spotless:on

        Response response =
                this.makeRequest("PUT", PluginSettings.FILTERS_URI + "/" + filterId, payload);
        assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(response));

        // Verify updated in index
        JsonNode sourceAfter = this.getResourceByDocumentId(Constants.INDEX_FILTERS, filterId, "draft");
        assertNotNull(sourceAfter);
        this.assertSpaceName(sourceAfter);

        // Verify hash updated
        String hashAfter = sourceAfter.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText();
        assertNotEquals("Filter hash should have been updated", hashBefore, hashAfter);

        // Verify draft policy space hash updated
        String policyHashAfter = this.getDraftPolicySpaceHash();
        assertNotEquals(
                "Draft policy space hash should have been updated", policyHashBefore, policyHashAfter);
    }

    /**
     * Update a draft filter with the space name in upper case.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 200 OK.
     *   <li>The filter is still stored under the lowercase space name "draft".
     * </ul>
     *
     * @throws IOException On failure to communicate with OpenSearch or parse responses.
     */
    public void testPutFilter_upperCaseSpaceStaysInItsSpace() throws IOException {
        String filterId = this.createFilter("draft");

        // spotless:off
        String payload = """
                {
                    "type": "filter",
                    "space" : "DRAFT",
                    "resource": {
                        "name": "filter/test-filter-updated/0",
                        "enabled": false,
                        "metadata": {
                            "title": "Updated Filter Title",
                            "description": "Updated filter description",
                            "author": "Updated Author"
                        },
                        "check": "$host.os.platform == 'windows'",
                        "type": "post-filter"
                    }
                }
                """;
        // spotless:on

        Response response =
                this.makeRequest("PUT", PluginSettings.FILTERS_URI + "/" + filterId, payload);
        Assert.assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(response));

        Assert.assertNotNull(
                "Filter should still be stored in the draft space",
                this.getResourceByDocumentId(Constants.INDEX_FILTERS, filterId, "draft"));
    }

    /**
     * Successfully update a filter in standard space.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 200 OK.
     *   <li>The filter document is correctly updated in the wazuh-threatintel-filters index.
     *   <li>The document space.name field is still "standard".
     *   <li>The document hash.sha256 field has been updated.
     *   <li>The standard policy space.hash.sha256 has been updated.
     * </ul>
     *
     * @throws IOException On failure to communicate with OpenSearch or parse responses.
     */
    public void testPutFilter_standardSuccess() throws IOException {
        String filterId = this.createFilter("standard");

        JsonNode sourceBefore =
                this.getResourceByDocumentId(Constants.INDEX_FILTERS, filterId, "standard");
        String hashBefore = sourceBefore.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText();
        String policyHashBefore = this.getPolicySpaceHash("standard");

        // spotless:off
        String payload = """
                {
                    "type": "filter",
                    "space" : "standard",
                    "resource": {
                        "name": "filter/test-filter-updated/0",
                        "enabled": false,
                        "metadata": {
                            "title": "Updated Filter Title",
                            "description": "Updated filter description",
                            "author": "Updated Author"
                        },
                        "check": "$host.os.platform == 'windows'",
                        "type": "post-filter"
                    }
                }
                """;
        // spotless:on

        Response response =
                this.makeRequest("PUT", PluginSettings.FILTERS_URI + "/" + filterId, payload);
        assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(response));

        // Verify updated in index
        JsonNode sourceAfter =
                this.getResourceByDocumentId(Constants.INDEX_FILTERS, filterId, "standard");
        assertNotNull(sourceAfter);
        assertEquals(
                "standard", sourceAfter.path(Constants.KEY_SPACE).path(Constants.KEY_NAME).asText());

        // Verify hash updated
        String hashAfter = sourceAfter.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText();
        assertNotEquals("Filter hash should have been updated", hashBefore, hashAfter);

        // Verify standard policy space hash updated
        String policyHashAfter = this.getPolicySpaceHash("standard");
        assertNotEquals(
                "Standard policy space hash should have been updated", policyHashBefore, policyHashAfter);
    }

    /**
     * Update a filter that does not exist.
     *
     * <p>Verifies: Response status code is 404.
     */
    public void testPutFilter_notFound() {
        // spotless:off
        String payload = """
                {
                    "type": "filter",
                    "resource": {
                        "name": "filter/test/0",
                        "enabled": true,
                        "metadata": {
                            "title": "Test filter",
                            "description": "Test filter",
                            "author": "Wazuh, Inc."
                        },
                        "check": "$host.os.platform == 'ubuntu'",
                        "type": "pre-filter"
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
                                        PluginSettings.FILTERS_URI + "/00000000-0000-0000-0000-000000000000",
                                        payload));
        assertEquals(RestStatus.NOT_FOUND.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Update a filter with invalid UUID.
     *
     * <p>Verifies: Response status code is 404.
     */
    public void testPutFilter_invalidUuid() {
        // spotless:off
        String payload = """
                {
                    "type": "filter",
                    "resource": {
                        "name": "filter/test/0",
                        "enabled": true
                    }
                }
                """;
        // spotless:on

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("PUT", PluginSettings.FILTERS_URI + "/not-a-uuid", payload));
        assertEquals(RestStatus.NOT_FOUND.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Update a filter with missing resource object (empty body).
     *
     * <p>Verifies: Response status code is 400.
     *
     * @throws IOException On failure to communicate with OpenSearch or parse responses.
     */
    public void testPutFilter_emptyBody() throws IOException {
        String filterId = this.createFilter("draft");

        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("PUT", PluginSettings.FILTERS_URI + "/" + filterId, "{}"));
        assertEquals(
                RestStatus.BAD_REQUEST.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    // ========================
    // DELETE - Delete Filter
    // ========================

    /**
     * Successfully delete a filter from draft space.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 200 OK.
     *   <li>The filter no longer exists in the wazuh-threatintel-filters index.
     *   <li>The filter ID is no longer listed in the draft policy's filters list.
     *   <li>The draft policy space.hash.sha256 has been updated.
     * </ul>
     *
     * @throws IOException On failure to communicate with OpenSearch or parse responses.
     */
    public void testDeleteFilter_draftSuccess() throws IOException {
        String filterId = this.createFilter("draft");

        String policyHashBefore = this.getDraftPolicySpaceHash();

        Response response = this.deleteResource(PluginSettings.FILTERS_URI, filterId);
        assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(response));

        // Verify filter no longer exists in draft
        this.assertResourceNotInDraft(Constants.INDEX_FILTERS, filterId);

        // Verify filter removed from draft policy's filters list
        this.assertFilterNotInPolicyList(filterId, "draft");

        // Verify policy space hash updated
        String policyHashAfter = this.getDraftPolicySpaceHash();
        assertNotEquals(
                "Draft policy space hash should have been updated after filter deletion",
                policyHashBefore,
                policyHashAfter);
    }

    /**
     * Successfully delete a filter from standard space.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Response status code is 200 OK.
     *   <li>The filter no longer exists in the wazuh-threatintel-filters index.
     *   <li>The filter ID is no longer listed in the standard policy's filters list.
     *   <li>The standard policy space.hash.sha256 has been updated.
     * </ul>
     *
     * @throws IOException On failure to communicate with OpenSearch or parse responses.
     */
    public void testDeleteFilter_standardSuccess() throws IOException {
        String filterId = this.createFilter("standard");

        String policyHashBefore = this.getPolicySpaceHash("standard");

        Response response = this.deleteResource(PluginSettings.FILTERS_URI, filterId);
        assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(response));

        // Verify filter no longer exists in standard space
        JsonNode filterAfter =
                this.getResourceByDocumentId(Constants.INDEX_FILTERS, filterId, "standard");
        assertNull("Filter should no longer exist in standard space", filterAfter);

        // Verify filter removed from standard policy's filters list
        this.assertFilterNotInPolicyList(filterId, "standard");

        // Verify policy space hash updated
        String policyHashAfter = this.getPolicySpaceHash("standard");
        assertNotEquals(
                "Standard policy space hash should have been updated after filter deletion",
                policyHashBefore,
                policyHashAfter);
    }

    /**
     * Concurrent filter creates and deletes in the draft and standard spaces.
     *
     * <p>Each round creates one filter in each space at the same time; the creates do not contend for
     * the per-space resource lock. Then every filter is deleted at once, so the deletes of each space
     * race on that space's policy.
     *
     * <p>Verifies:
     *
     * <ul>
     *   <li>Every created filter is listed in its own space's policy and not in the other's.
     *   <li>No deleted filter is left listed in either policy.
     * </ul>
     *
     * @throws Exception On failure to communicate with OpenSearch or parse responses.
     */
    public void testFilters_concurrentInBothSpacesStayInTheirOwnPolicy() throws Exception {
        Map<String, String> spaceById = new HashMap<>();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            for (int round = 0; round < 8; round++) {
                Future<String> draft = pool.submit(() -> this.createFilter("draft"));
                Future<String> standard = pool.submit(() -> this.createFilter("standard"));
                spaceById.put(draft.get(), "draft");
                spaceById.put(standard.get(), "standard");
            }

            List<String> draftPolicy = this.getPolicyFilterIds("draft");
            List<String> standardPolicy = this.getPolicyFilterIds("standard");
            for (Map.Entry<String, String> filter : spaceById.entrySet()) {
                boolean isDraft = "draft".equals(filter.getValue());
                String id = filter.getKey();
                assertTrue(
                        filter.getValue() + " filter " + id + " missing from its own policy",
                        (isDraft ? draftPolicy : standardPolicy).contains(id));
                assertFalse(
                        filter.getValue() + " filter " + id + " listed in the other space's policy",
                        (isDraft ? standardPolicy : draftPolicy).contains(id));
            }

            List<Future<Response>> deletes = new ArrayList<>();
            for (String id : spaceById.keySet()) {
                deletes.add(pool.submit(() -> this.deleteResource(PluginSettings.FILTERS_URI, id)));
            }
            for (Future<Response> delete : deletes) {
                assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(delete.get()));
            }
        } finally {
            pool.shutdownNow();
        }

        List<String> remaining = new ArrayList<>(this.getPolicyFilterIds("draft"));
        remaining.addAll(this.getPolicyFilterIds("standard"));
        remaining.retainAll(spaceById.keySet());
        assertTrue("deleted filters still listed in a policy: " + remaining, remaining.isEmpty());
    }

    /**
     * Filter creates in draft while integrations are created and deleted in draft.
     *
     * <p>Both write the draft policy document, one its {@code filters} list and the other its {@code
     * integrations} list, so an integration write that rewrites the whole document from a stale copy
     * drops a filter linked meanwhile.
     *
     * <p>Verifies: every created filter is listed in the draft policy, and every deleted integration
     * is gone from it.
     *
     * @throws Exception On failure to communicate with OpenSearch or parse responses.
     */
    public void testFilters_concurrentWithIntegrationsStayInDraftPolicy() throws Exception {
        List<String> filterIds = new ArrayList<>();
        List<String> integrationIds = new ArrayList<>();
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<?> integrations =
                    pool.submit(
                            () -> {
                                for (int i = 0; i < 8; i++) {
                                    String id =
                                            this.createIntegration("concurrent-filters-" + randomAlphaOfLength(8));
                                    integrationIds.add(id);
                                    assertEquals(
                                            RestStatus.OK.getStatus(),
                                            this.getStatusCode(this.deleteResource(PluginSettings.INTEGRATIONS_URI, id)));
                                }
                                return null;
                            });
            Future<?> filters =
                    pool.submit(
                            () -> {
                                for (int i = 0; i < 8; i++) {
                                    filterIds.add(this.createFilter("draft"));
                                }
                                return null;
                            });
            integrations.get();
            filters.get();
        } finally {
            pool.shutdownNow();
        }

        JsonNode document = this.getPolicy("draft").path(Constants.KEY_DOCUMENT);
        List<String> listedFilters = this.getPolicyFilterIds("draft");
        List<String> missing = new ArrayList<>(filterIds);
        missing.removeAll(listedFilters);
        assertTrue("filters missing from the draft policy: " + missing, missing.isEmpty());
        for (JsonNode integration : document.path(Constants.KEY_INTEGRATIONS)) {
            assertFalse(
                    "deleted integration still listed: " + integration.asText(),
                    integrationIds.contains(integration.asText()));
        }

        for (String id : filterIds) {
            this.deleteResource(PluginSettings.FILTERS_URI, id);
        }
    }

    /**
     * A burst of concurrent filter and integration deletes in draft, all rewriting the draft policy.
     *
     * <p>Verifies: every delete answers 200, and none of the deleted ids is left in the draft policy.
     *
     * @throws Exception On failure to communicate with OpenSearch or parse responses.
     */
    public void testDeletes_burstInDraftAllSucceedAndLeaveNoOrphans() throws Exception {
        List<String> filterIds = new ArrayList<>();
        List<String> integrationIds = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            filterIds.add(this.createFilter("draft"));
        }
        for (int i = 0; i < 8; i++) {
            integrationIds.add(this.createIntegration("burst-deletes-" + randomAlphaOfLength(8)));
        }

        ExecutorService pool = Executors.newFixedThreadPool(28);
        try {
            List<Future<Response>> deletes = new ArrayList<>();
            for (String id : filterIds) {
                deletes.add(pool.submit(() -> this.deleteResource(PluginSettings.FILTERS_URI, id)));
            }
            for (String id : integrationIds) {
                deletes.add(pool.submit(() -> this.deleteResource(PluginSettings.INTEGRATIONS_URI, id)));
            }
            for (Future<Response> delete : deletes) {
                assertEquals(RestStatus.OK.getStatus(), this.getStatusCode(delete.get()));
            }
        } finally {
            pool.shutdownNow();
        }

        JsonNode document = this.getPolicy("draft").path(Constants.KEY_DOCUMENT);
        List<String> orphans = new ArrayList<>();
        document.path(Constants.KEY_FILTERS).forEach(n -> orphans.add(n.asText()));
        document.path(Constants.KEY_INTEGRATIONS).forEach(n -> orphans.add(n.asText()));
        List<String> deleted = new ArrayList<>(filterIds);
        deleted.addAll(integrationIds);
        orphans.retainAll(deleted);
        assertTrue("deleted ids still listed in the draft policy: " + orphans, orphans.isEmpty());
    }

    /**
     * Delete a filter that does not exist.
     *
     * <p>Verifies: Response status code is 404.
     */
    public void testDeleteFilter_notFound() {
        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () ->
                                this.deleteResource(
                                        PluginSettings.FILTERS_URI, "00000000-0000-0000-0000-000000000000"));
        assertEquals(RestStatus.NOT_FOUND.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Delete a filter with invalid UUID.
     *
     * <p>Verifies: Response status code is 404.
     */
    public void testDeleteFilter_invalidUuid() {
        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.deleteResource(PluginSettings.FILTERS_URI, "not-a-uuid"));
        assertEquals(RestStatus.NOT_FOUND.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * Delete a filter without providing an ID.
     *
     * <p>Verifies: Response status code is 405.
     */
    public void testDeleteFilter_missingId() {
        ResponseException e =
                expectThrows(
                        ResponseException.class,
                        () -> this.makeRequest("DELETE", PluginSettings.FILTERS_URI + "/"));
        int statusCode = e.getResponse().getStatusLine().getStatusCode();
        assertEquals("Expected 405 for missing ID", 405, statusCode);
    }

    // ========================
    // Helper Methods
    // ========================

    /**
     * Creates a filter in the specified space and returns its generated ID.
     *
     * @param spaceName the space name ("draft" or "standard")
     * @return the generated filter ID
     * @throws IOException on communication error
     */
    protected String createFilter(String spaceName) throws IOException {
        // spotless:off
        String payload = """
                {
                    "space": "%s",
                    "resource": {
                        "name": "filter/test-filter/0",
                        "enabled": true,
                        "metadata": {
                            "title": "Test filter",
                            "description": "Test filter for integration tests",
                            "author": "Wazuh, Inc."
                        },
                        "check": "$host.os.platform == 'ubuntu'",
                        "type": "pre-filter"
                    }
                }
                """;
        payload = String.format(Locale.ROOT, payload, spaceName);
        // spotless:on

        Response response = this.makeRequest("POST", PluginSettings.FILTERS_URI, payload);
        assertEquals(RestStatus.CREATED.getStatus(), this.getStatusCode(response));

        Map<String, Object> body = this.parseResponseAsMap(response);
        String id = (String) body.get("message");
        assertNotNull("Filter ID should not be null", id);
        return id;
    }

    /**
     * Gets the policy space hash for a given space.
     *
     * @param spaceName space name (draft, test, custom, standard)
     * @return the SHA-256 space hash string
     * @throws IOException on communication error
     */
    protected String getPolicySpaceHash(String spaceName) throws IOException {
        JsonNode policy = this.getPolicy(spaceName);
        return policy
                .path(Constants.KEY_SPACE)
                .path(Constants.KEY_HASH)
                .path(Constants.KEY_SHA256)
                .asText();
    }

    /**
     * Returns the filter ids listed in a space's policy.
     *
     * @param spaceName the space to read (draft, test, custom, standard)
     * @return the ids in the policy's filters list
     * @throws IOException on communication error
     */
    protected List<String> getPolicyFilterIds(String spaceName) throws IOException {
        List<String> ids = new ArrayList<>();
        this.getPolicy(spaceName)
                .path(Constants.KEY_DOCUMENT)
                .path(Constants.KEY_FILTERS)
                .forEach(element -> ids.add(element.asText()));
        return ids;
    }

    /**
     * Asserts that a filter ID exists in a policy's filters list.
     *
     * @param filterId the filter document.id
     * @param spaceName the space to check (draft, test, custom, standard)
     * @throws IOException on communication error
     */
    protected void assertFilterInPolicyList(String filterId, String spaceName) throws IOException {
        JsonNode policy = this.getPolicy(spaceName);
        assertNotNull("Policy for space '" + spaceName + "' should exist", policy);
        JsonNode filters = policy.path(Constants.KEY_DOCUMENT).path(Constants.KEY_FILTERS);
        assertTrue("Filters list should be an array", filters.isArray());
        boolean found = false;
        for (JsonNode element : filters) {
            if (element.asText().equals(filterId)) {
                found = true;
                break;
            }
        }
        assertTrue("Filter " + filterId + " should be in policy's filters list in " + spaceName, found);
    }

    /**
     * Asserts that a filter ID does NOT exist in a policy's filters list.
     *
     * @param filterId the filter document.id that should be absent
     * @param spaceName the space to check (draft, test, custom, standard)
     * @throws IOException on communication error
     */
    protected void assertFilterNotInPolicyList(String filterId, String spaceName) throws IOException {
        JsonNode policy = this.getPolicy(spaceName);
        if (policy == null) return; // Policy was deleted, filter is implicitly unlinked
        JsonNode filters = policy.path(Constants.KEY_DOCUMENT).path(Constants.KEY_FILTERS);
        if (!filters.isArray()) return;
        for (JsonNode element : filters) {
            assertNotEquals(
                    "Filter " + filterId + " should NOT be in policy's filters list in " + spaceName,
                    filterId,
                    element.asText());
        }
    }
}
