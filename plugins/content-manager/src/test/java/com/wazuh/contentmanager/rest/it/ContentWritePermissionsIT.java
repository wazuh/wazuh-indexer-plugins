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
package com.wazuh.contentmanager.rest.it;

import com.fasterxml.jackson.databind.JsonNode;

import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.ParseException;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.opensearch.client.Request;
import org.opensearch.client.RequestOptions;
import org.opensearch.client.Response;
import org.opensearch.client.ResponseException;
import org.opensearch.client.RestClient;
import org.opensearch.client.WarningsHandler;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.test.rest.OpenSearchRestTestCase;
import org.junit.After;
import org.junit.Assert;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

import com.wazuh.contentmanager.ContentManagerRestTestCase;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;

/**
 * Integration tests for the permissions a role needs to change content through the Content Manager
 * API: the Content Manager action and {@code read} on {@code wazuh-threatintel-*}. The Content
 * Manager writes those indices with its own permissions, so the role needs no write privilege on
 * them, and the index API stays closed to it.
 *
 * <p>The roles hold the raw Content Manager actions: the integTest cluster has the upstream
 * security configuration, without the Wazuh action groups. The tests need the security plugin and
 * run only with {@code -Dsecurity=true}.
 */
public class ContentWritePermissionsIT extends ContentManagerRestTestCase {
    private static final String SECURITY_API = "/_plugins/_security/api/";
    private static final String USER_PASSWORD = "Invented-Passw0rd-2";
    private static final String SKIP_REASON = "Needs the security plugin: run with -Dsecurity=true";

    /** Holds the decoder create and delete actions, and {@code read} on the content indices. */
    private static final String DECODER_EDITOR = "cm_decoder_editor";

    /** Holds only {@code read} on the content indices. */
    private static final String CONTENT_READER = "cm_content_reader";

    private static final String READ_CONTENT =
            "\"index_permissions\":[{\"index_patterns\":[\"wazuh-threatintel-*\"],\"allowed_actions\":[\"read\"]}]";

    private final List<String> createdUsers = new ArrayList<>();
    private final List<String> createdDecoders = new ArrayList<>();
    private final List<String> createdIntegrations = new ArrayList<>();

    @After
    public void removeCreatedContentAndUsers() throws IOException {
        RestClient admin = OpenSearchRestTestCase.client();
        for (String decoderId : this.createdDecoders) {
            ContentWritePermissionsIT.send(
                    admin, "DELETE", PluginSettings.DECODERS_URI + "/" + decoderId, null);
        }
        for (String integrationId : this.createdIntegrations) {
            ContentWritePermissionsIT.send(
                    admin, "DELETE", PluginSettings.INTEGRATIONS_URI + "/" + integrationId, null);
        }
        for (String user : this.createdUsers) {
            ContentWritePermissionsIT.send(admin, "DELETE", SECURITY_API + "rolesmapping/" + user, null);
            ContentWritePermissionsIT.send(admin, "DELETE", SECURITY_API + "internalusers/" + user, null);
            ContentWritePermissionsIT.send(admin, "DELETE", SECURITY_API + "roles/" + user, null);
        }
    }

    /**
     * A role with the decoder create action and {@code read} creates a decoder: it is stored in
     * draft, its integration lists it, and the draft space hash is recomputed, which proves the hash
     * bulk ran without the role holding {@code indices:data/write/bulk}.
     */
    public void testCreateDecoder_withTheActionAndRead_writesTheDecoder() throws IOException {
        OpenSearchTestCase.assumeTrue(SKIP_REASON, ContentManagerRestTestCase.isSecurityEnabled());
        String integrationId = this.createDraftIntegration();
        String hashBefore = this.getDraftPolicySpaceHash();

        Response response;
        try (RestClient editor = this.decoderEditor()) {
            response =
                    ContentWritePermissionsIT.send(
                            editor,
                            "POST",
                            PluginSettings.DECODERS_URI,
                            ContentWritePermissionsIT.decoderPayload(integrationId, "Decoder of an editor"));
        }

        Assert.assertEquals(
                ContentWritePermissionsIT.describe(response), 201, this.getStatusCode(response));
        String decoderId = (String) this.parseResponseAsMap(response).get(Constants.KEY_MESSAGE);
        this.createdDecoders.add(decoderId);
        this.assertResourceExistsInDraft(Constants.INDEX_DECODERS, decoderId);
        this.assertResourceInIntegrationList(integrationId, Constants.KEY_DECODERS, decoderId);
        Assert.assertNotEquals(
                "The draft space hash was not recomputed", hashBefore, this.getDraftPolicySpaceHash());
    }

    /** The same role can't write the content indices through the index API. */
    public void testIndexApiWrite_withTheActionAndRead_isRefused() throws IOException {
        OpenSearchTestCase.assumeTrue(SKIP_REASON, ContentManagerRestTestCase.isSecurityEnabled());
        String documentId = "an-invented-decoder-id";

        Response response;
        try (RestClient editor = this.decoderEditor()) {
            response =
                    ContentWritePermissionsIT.send(
                            editor,
                            "PUT",
                            "/" + Constants.INDEX_DECODERS + "/_doc/" + documentId,
                            "{\"document\":{\"id\":\""
                                    + documentId
                                    + "\",\"metadata\":{\"title\":\"Invented decoder\"}},\"space\":{\"name\":\"standard\"}}");
        }

        Assert.assertEquals(
                ContentWritePermissionsIT.describe(response), 403, this.getStatusCode(response));
        JsonNode found =
                this.searchIndex(
                        Constants.INDEX_DECODERS,
                        "{\"query\":{\"ids\":{\"values\":[\"" + documentId + "\"]}}}");
        Assert.assertEquals(
                "The refused write stored a document",
                0,
                found.path("hits").path("total").path("value").asLong(0));
    }

    /**
     * A role with the decoder delete action and {@code read} deletes a decoder: the document is gone,
     * its integration no longer lists it, and the draft space hash is recomputed.
     */
    public void testDeleteDecoder_withTheActionAndRead_removesAndUnlinksIt() throws IOException {
        OpenSearchTestCase.assumeTrue(SKIP_REASON, ContentManagerRestTestCase.isSecurityEnabled());
        String integrationId = this.createDraftIntegration();
        String decoderId = this.createDecoder(integrationId);
        this.createdDecoders.add(decoderId);
        String hashBefore = this.getDraftPolicySpaceHash();

        Response response;
        try (RestClient editor = this.decoderEditor()) {
            response =
                    ContentWritePermissionsIT.send(
                            editor, "DELETE", PluginSettings.DECODERS_URI + "/" + decoderId, null);
        }

        Assert.assertEquals(
                ContentWritePermissionsIT.describe(response), 200, this.getStatusCode(response));
        this.assertResourceNotInDraft(Constants.INDEX_DECODERS, decoderId);
        this.assertResourceNotInIntegrationList(integrationId, Constants.KEY_DECODERS, decoderId);
        Assert.assertNotEquals(
                "The draft space hash was not recomputed", hashBefore, this.getDraftPolicySpaceHash());
    }

    /** A role with only {@code read} can't create a decoder, and nothing is written. */
    public void testCreateDecoder_withReadOnly_isRefused() throws IOException {
        OpenSearchTestCase.assumeTrue(SKIP_REASON, ContentManagerRestTestCase.isSecurityEnabled());
        String integrationId = this.createDraftIntegration();
        String hashBefore = this.getDraftPolicySpaceHash();
        String title = "Decoder of a reader";

        Response response;
        try (RestClient reader = this.contentReader()) {
            response =
                    ContentWritePermissionsIT.send(
                            reader,
                            "POST",
                            PluginSettings.DECODERS_URI,
                            ContentWritePermissionsIT.decoderPayload(integrationId, title));
        }

        Assert.assertEquals(
                ContentWritePermissionsIT.describe(response), 403, this.getStatusCode(response));
        JsonNode found =
                this.searchIndex(
                        Constants.INDEX_DECODERS,
                        "{\"query\":{\"term\":{\"" + Constants.Q_DOCUMENT_TITLE + "\":\"" + title + "\"}}}");
        Assert.assertEquals(
                "The refused create stored a decoder",
                0,
                found.path("hits").path("total").path("value").asLong(0));
        JsonNode integration =
                this.getResourceByDocumentId(Constants.INDEX_INTEGRATIONS, integrationId, "draft");
        Assert.assertTrue(
                "The refused create linked a decoder",
                integration.path(Constants.KEY_DOCUMENT).path(Constants.KEY_DECODERS).isEmpty());
        Assert.assertEquals(
                "The refused create changed the draft space hash",
                hashBefore,
                this.getDraftPolicySpaceHash());
    }

    // --- helpers -----------------------------------------------------------------

    private String createDraftIntegration() throws IOException {
        String integrationId =
                this.createIntegration(
                        "write-permissions-"
                                + OpenSearchTestCase.randomAlphaOfLength(8).toLowerCase(Locale.ROOT));
        this.createdIntegrations.add(integrationId);
        return integrationId;
    }

    private RestClient decoderEditor() throws IOException {
        return this.userClient(
                DECODER_EDITOR,
                "{\"cluster_permissions\":[\"cluster:admin/content_manager/decoder/create\","
                        + "\"cluster:admin/content_manager/decoder/delete\"],"
                        + READ_CONTENT
                        + "}");
    }

    private RestClient contentReader() throws IOException {
        return this.userClient(CONTENT_READER, "{" + READ_CONTENT + "}");
    }

    /** Creates a user whose only role is the given one, and a client that sends requests as it. */
    private RestClient userClient(String name, String role) throws IOException {
        RestClient admin = OpenSearchRestTestCase.client();
        if (!this.createdUsers.contains(name)) {
            this.createdUsers.add(name);
        }
        ContentWritePermissionsIT.assertCreated(
                ContentWritePermissionsIT.send(admin, "PUT", SECURITY_API + "roles/" + name, role));
        ContentWritePermissionsIT.assertCreated(
                ContentWritePermissionsIT.send(
                        admin,
                        "PUT",
                        SECURITY_API + "internalusers/" + name,
                        "{\"password\":\"" + USER_PASSWORD + "\"}"));
        ContentWritePermissionsIT.assertCreated(
                ContentWritePermissionsIT.send(
                        admin, "PUT", SECURITY_API + "rolesmapping/" + name, "{\"users\":[\"" + name + "\"]}"));

        String credentials =
                Base64.getEncoder()
                        .encodeToString((name + ":" + USER_PASSWORD).getBytes(StandardCharsets.UTF_8));
        Settings settings =
                Settings.builder()
                        .put(ThreadContext.PREFIX + ".Authorization", "Basic " + credentials)
                        .build();
        return this.buildClient(settings, this.getClusterHosts().toArray(new HttpHost[0]));
    }

    private static void assertCreated(Response response) throws IOException {
        int status = response.getStatusLine().getStatusCode();
        Assert.assertTrue(ContentWritePermissionsIT.describe(response), status == 200 || status == 201);
    }

    private static String decoderPayload(String integrationId, String title) {
        // spotless:off
        String payload = """
                {
                    "integration": "%s",
                    "resource": {
                        "enabled": true,
                        "metadata": {
                            "author": "Example Author",
                            "compatibility": "All events.",
                            "description": "Decoder for the content write permission tests.",
                            "module": "test",
                            "references": ["https://example.com/decoders"],
                            "title": "%s",
                            "versions": ["Wazuh 5.*"]
                        },
                        "name": "decoder/write-permissions/0",
                        "check": [{"_tmp_json.event.action": "string_eq(\\"test\\")"}],
                        "normalize": [{"map": [{"@timestamp": "now()"}]}]
                    }
                }
                """;
        // spotless:on
        return String.format(Locale.ROOT, payload, integrationId, title);
    }

    /** Sends a request and returns its response, also when it answers an error status. */
    private static Response send(RestClient client, String method, String endpoint, String body)
            throws IOException {
        Request request = new Request(method, endpoint);
        RequestOptions.Builder options = RequestOptions.DEFAULT.toBuilder();
        options.setWarningsHandler(WarningsHandler.PERMISSIVE);
        request.setOptions(options);
        if (body != null) {
            request.setJsonEntity(body);
        }
        try {
            return client.performRequest(request);
        } catch (ResponseException e) {
            return e.getResponse();
        }
    }

    private static String describe(Response response) throws IOException {
        try {
            return response.getRequestLine()
                    + " answered "
                    + response.getStatusLine().getStatusCode()
                    + ": "
                    + EntityUtils.toString(response.getEntity());
        } catch (ParseException e) {
            throw new IOException(e);
        }
    }
}
