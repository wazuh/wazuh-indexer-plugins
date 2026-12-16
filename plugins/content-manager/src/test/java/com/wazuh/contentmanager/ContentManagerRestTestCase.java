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
package com.wazuh.contentmanager;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.apache.hc.client5.http.impl.nio.PoolingAsyncClientConnectionManager;
import org.apache.hc.client5.http.impl.nio.PoolingAsyncClientConnectionManagerBuilder;
import org.apache.hc.client5.http.ssl.ClientTlsStrategyBuilder;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.ssl.SSLContextBuilder;
import org.opensearch.client.Request;
import org.opensearch.client.RequestOptions;
import org.opensearch.client.Response;
import org.opensearch.client.ResponseException;
import org.opensearch.client.RestClient;
import org.opensearch.client.RestClientBuilder;
import org.opensearch.client.WarningsHandler;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.test.rest.OpenSearchRestTestCase;
import org.junit.Assert;
import org.junit.Before;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;

/**
 * Base class for Content Manager REST integration tests.
 *
 * <p>Provides shared helper methods for making REST requests, parsing responses, managing test
 * resources, and making assertions on Content Manager index documents.
 *
 * <p>Follows the OpenSearch plugin integration test pattern using {@link OpenSearchRestTestCase}.
 * Each test class extending this base runs against a real OpenSearch test cluster with the Content
 * Manager plugin installed.
 */
public abstract class ContentManagerRestTestCase extends OpenSearchRestTestCase {

    protected static final ObjectMapper MAPPER = new ObjectMapper();

    /**
     * Prevents the test framework from deleting all indices after each test. The Content Manager
     * plugin requires persistent indices (in particular {@code wazuh-threatintel-policies}) to
     * function. The default behavior would wipe them between tests, forcing costly re-creation and
     * causing race conditions with the plugin's internal validation.
     */
    @Override
    protected boolean preserveIndicesUponCompletion() {
        return true;
    }

    /**
     * True when the integTest cluster was started with {@code -Dsecurity=true}. Set by build.gradle,
     * which forwards the flag to the test JVM as the {@code https} system property.
     */
    private static final boolean SECURITY_ENABLED = Boolean.parseBoolean(System.getProperty("https"));

    /** Password of the in-memory keystore that holds the super-admin certificate. */
    private static final char[] SUPER_ADMIN_KEYSTORE_PASSWORD = "test-keystore".toCharArray();

    /**
     * @return whether the integTest cluster was started with {@code -Dsecurity=true}
     */
    protected static boolean isSecurityEnabled() {
        return SECURITY_ENABLED;
    }

    /**
     * {@link OpenSearchRestTestCase} defaults to plain HTTP. When the cluster is secured, the HTTP
     * layer is TLS-only, so the test client must speak HTTPS instead.
     */
    @Override
    protected String getProtocol() {
        return SECURITY_ENABLED ? "https" : "http";
    }

    /**
     * Adds HTTP Basic auth credentials so the test client can authenticate against a security-enabled
     * cluster. No-op when security is disabled.
     */
    @Override
    protected Settings restClientSettings() {
        if (!SECURITY_ENABLED) {
            return super.restClientSettings();
        }
        String user = System.getProperty("user", "admin");
        String password = System.getProperty("password", "admin");
        String token =
                Base64.getEncoder()
                        .encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
        return Settings.builder()
                .put(super.restClientSettings())
                .put(ThreadContext.PREFIX + ".Authorization", "Basic " + token)
                .build();
    }

    /**
     * Trusts the demo certificates used by the integTest cluster's TLS setup. No-op when security is
     * disabled.
     */
    @Override
    protected RestClient buildClient(Settings settings, HttpHost[] hosts) throws IOException {
        if (!SECURITY_ENABLED) {
            return super.buildClient(settings, hosts);
        }
        RestClientBuilder builder = RestClient.builder(hosts);
        OpenSearchRestTestCase.configureClient(builder, settings);
        try {
            ContentManagerRestTestCase.setTrustAllSslContext(
                    builder, SSLContextBuilder.create().loadTrustMaterial(null, (chain, authType) -> true));
        } catch (GeneralSecurityException e) {
            throw new IOException("Failed to configure trust-all SSL context for tests", e);
        }
        return builder.build();
    }

    /**
     * Builds a client that authenticates with the demo super-admin certificate ({@code CN=kirk}),
     * whose PEM files build.gradle passes base64-encoded as the {@code admin.cert} and {@code
     * admin.key} system properties. Needed to read a protected system index such as {@code
     * .wazuh-internal-state}: the security plugin answers any other user, {@code all_access}
     * included, as if it were empty. Security-enabled clusters only.
     *
     * @param hosts the nodes the client sends requests to
     * @return a client acting as the super admin
     * @throws IOException if the certificate cannot be loaded
     */
    protected RestClient buildSuperAdminClient(HttpHost[] hosts) throws IOException {
        RestClientBuilder builder = RestClient.builder(hosts);
        try {
            ContentManagerRestTestCase.setTrustAllSslContext(
                    builder,
                    SSLContextBuilder.create()
                            .loadTrustMaterial(null, (chain, authType) -> true)
                            .loadKeyMaterial(
                                    ContentManagerRestTestCase.superAdminKeyStore(), SUPER_ADMIN_KEYSTORE_PASSWORD));
        } catch (GeneralSecurityException e) {
            throw new IOException("Failed to load the super-admin certificate", e);
        }
        return builder.build();
    }

    private static void setTrustAllSslContext(RestClientBuilder builder, SSLContextBuilder sslContext)
            throws GeneralSecurityException {
        PoolingAsyncClientConnectionManager connectionManager =
                PoolingAsyncClientConnectionManagerBuilder.create()
                        .setTlsStrategy(
                                ClientTlsStrategyBuilder.create()
                                        .setSslContext(sslContext.build())
                                        .setHostnameVerifier((hostname, session) -> true)
                                        .build())
                        .build();
        builder.setHttpClientConfigCallback(
                httpClientBuilder -> httpClientBuilder.setConnectionManager(connectionManager));
    }

    private static KeyStore superAdminKeyStore() throws IOException, GeneralSecurityException {
        Certificate certificate;
        try (InputStream in =
                new ByteArrayInputStream(ContentManagerRestTestCase.decodeProperty("admin.cert"))) {
            certificate = CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
        String keyPem =
                new String(
                        ContentManagerRestTestCase.decodeProperty("admin.key"), StandardCharsets.US_ASCII);
        byte[] keyDer =
                Base64.getMimeDecoder().decode(keyPem.replaceAll("-----(BEGIN|END) PRIVATE KEY-----", ""));
        PrivateKey key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(keyDer));

        KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        keyStore.load(null, null);
        keyStore.setKeyEntry(
                "super-admin", key, SUPER_ADMIN_KEYSTORE_PASSWORD, new Certificate[] {certificate});
        return keyStore;
    }

    private static byte[] decodeProperty(String name) {
        String value = System.getProperty(name);
        if (value == null) {
            throw new IllegalStateException("System property [" + name + "] is not set");
        }
        return Base64.getDecoder().decode(value);
    }

    // ========================
    // Test Setup
    // ========================

    /**
     * Seeds the test environment by ensuring the policies index exists.
     *
     * <p>The Content Manager plugin requires the {@code wazuh-threatintel-policies} index with policy
     * documents for all spaces before any REST endpoint can be used. In production this index is
     * created by the CTI synchronization process, but in test clusters we must seed it manually.
     *
     * <p>This method is a separate {@code @Before} method (not a {@code setUp()} override) to
     * guarantee it runs after the parent's {@code initClient()} has initialized the REST client.
     *
     * @throws IOException if the setup requests fail
     */
    @Before
    public void seedPoliciesIndex() throws Exception {
        this.waitForSetupPlugin();
        this.ensureRequiredIndicesExist();
    }

    /** Setup plugin marker that reports whether it has finished initializing its indices. */
    private static final String SETUP_STATUS_URI = "/.wazuh-setup-status/_doc/setup-status";

    /**
     * Composable index template of {@code .wazuh-settings}, the last index the setup plugin
     * initializes (SetupPlugin#createComponents registers it after every content index).
     */
    private static final String SETUP_LAST_INDEX_TEMPLATE = "settings";

    /** Upper bound for the setup plugin to initialize its indices after the cluster starts. */
    private static final long SETUP_READY_TIMEOUT_SECONDS = 120;

    /**
     * Whether the setup plugin has already been seen ready. It initializes once per cluster start,
     * and every test class in this JVM runs against the same cluster, so only the first one waits.
     */
    private static volatile boolean setupPluginReady = false;

    /**
     * Waits until the setup plugin reports its indices as initialized.
     *
     * <p>While initializing, the setup plugin deletes any concrete index that holds the name of one
     * of its public aliases (e.g. {@code wazuh-threatintel-rules}) and replaces it with the alias. A
     * test that runs in that window writes into an index that is then deleted under it, and fails
     * with errors unrelated to what it tests ("no such index", "all shards failed", resources not
     * found). Waiting for the marker keeps every test out of that window.
     *
     * <p>The marker is written only once per cluster start, and the {@code OpenSearchIntegTestCase}
     * classes that share this cluster wipe every index (and every data stream and legacy template)
     * when they finish, the marker and the public aliases included. A missing marker therefore only
     * means "not started yet" while the index template of the last index setup initializes is missing
     * too: composable templates survive the wipe, and setup creates that one only after every public
     * alias is in place.
     *
     * @throws Exception if the setup plugin reports a failure or does not finish in time
     */
    private void waitForSetupPlugin() throws Exception {
        if (setupPluginReady) {
            return;
        }
        OpenSearchTestCase.assertBusy(
                () -> {
                    String status;
                    try {
                        status =
                                this.responseAsJson(this.makeRequest("GET", SETUP_STATUS_URI))
                                        .path("_source")
                                        .path("status")
                                        .asText();
                    } catch (ResponseException e) {
                        if (e.getResponse().getStatusLine().getStatusCode() == 404
                                && ContentManagerRestTestCase.indexTemplateExists(SETUP_LAST_INDEX_TEMPLATE)) {
                            return;
                        }
                        throw new AssertionError("The setup status marker is not written yet", e);
                    }
                    if ("failed".equals(status)) {
                        throw new IllegalStateException("The setup plugin failed to initialize its indices");
                    }
                    Assert.assertEquals("Setup plugin initialization status", "ready", status);
                },
                SETUP_READY_TIMEOUT_SECONDS,
                TimeUnit.SECONDS);
        setupPluginReady = true;
    }

    /**
     * Returns whether a composable index template exists.
     *
     * @param name template name
     * @return true if the template exists
     * @throws IOException if the request fails
     */
    private static boolean indexTemplateExists(String name) throws IOException {
        Response response =
                OpenSearchRestTestCase.client()
                        .performRequest(new Request("HEAD", "/_index_template/" + name));
        return response.getStatusLine().getStatusCode() == 200;
    }

    /**
     * Creates a resource index with the hidden setting if it does not already exist. These indices
     * are normally created during CTI catalog sync but the plugin's validation code requires them.
     * Mappings ensure that key fields are of type {@code keyword} so that term queries work correctly
     * (dynamic mapping would otherwise create {@code text} fields).
     */
    private void ensureIndexExists(String indexName) throws IOException {
        // spotless:off
        String body = """
                {
                    "settings": {"index": {"hidden": true, "number_of_replicas": 0}},
                    "mappings": {
                        "dynamic": "true",
                        "properties": {
                            "document": {
                                "properties": {
                                    "id":       {"type": "keyword"},
                                    "title":    {"type": "keyword"},
                                    "metadata": {
                                        "type": "object",
                                        "properties": {
                                            "title":    {"type": "keyword"},
                                            "author":   {"type": "keyword"},
                                            "date":     {"type": "date"},
                                            "modified": {"type": "date"},
                                            "description": {"type": "text"},
                                            "references":  {"type": "keyword"},
                                            "documentation": {"type": "keyword"}
                                        }
                                    },
                                    "decoders": {"type": "keyword"},
                                    "rules":    {"type": "keyword"},
                                    "kvdbs":    {"type": "keyword"}
                                }
                            },
                            "space": {
                                "properties": {
                                    "name": {"type": "keyword"},
                                    "hash": {
                                        "properties": {
                                            "sha256": {"type": "keyword"}
                                        }
                                    }
                                }
                            },
                            "hash": {
                                "properties": {
                                    "sha256": {"type": "keyword"}
                                }
                            }
                        }
                    }
                }
                """;
        // spotless:on
        try {
            this.makeRequest("PUT", "/" + indexName, body);
        } catch (ResponseException e) {
            // 400 resource_already_exists_exception is expected on subsequent tests
            if (e.getResponse().getStatusLine().getStatusCode() != 400) {
                throw e;
            }
        }
    }

    /**
     * Creates all required indices and seeds policy documents. Policy documents are always re-seeded
     * using deterministic document IDs so that tests which modify the draft policy (e.g. PUT policy
     * tests) do not corrupt state for tests that read initial values.
     */
    private void ensureRequiredIndicesExist() throws IOException {
        // Ensure resource indices exist (plugin validation needs them)
        this.ensureIndexExists(Constants.INDEX_INTEGRATIONS);
        this.ensureIndexExists(Constants.INDEX_DECODERS);
        this.ensureIndexExists(Constants.INDEX_RULES);
        this.ensureIndexExists(Constants.INDEX_KVDBS);
        this.ensureIndexExists(Constants.INDEX_IOCS);
        this.ensureIndexExists(Constants.INDEX_FILTERS);

        // Create the policies index if it does not exist
        // spotless:off
        String indexBody = """
                {
                    "mappings": {
                        "dynamic": "true",
                        "properties": {
                            "document": {
                                "properties": {
                                    "id": { "type": "keyword" },
                                    "root_decoder": { "type": "keyword" },
                                    "metadata": {
                                        "type": "object",
                                        "properties": {
                                            "title": { "type": "keyword" },
                                            "author": { "type": "keyword" },
                                            "date": { "type": "date" },
                                            "modified": { "type": "date" },
                                            "description": { "type": "text" },
                                            "references": { "type": "keyword" },
                                            "documentation": { "type": "keyword" },
                                            "compatibility": { "type": "keyword" }
                                        }
                                    },
                                    "integrations": { "type": "keyword" },
                                    "filters": { "type": "keyword" },
                                    "enrichments": { "type": "keyword" },
                                    "enabled": { "type": "boolean" },
                                    "index_unclassified_events": { "type": "boolean" },
                                    "index_discarded_events": { "type": "boolean" }
                                }
                            },
                            "hash": {
                                "type": "object",
                                "properties": {
                                    "sha256": { "type": "keyword" }
                                }
                            },
                            "offset": {
                                "type": "unsigned_long"
                            },
                            "space": {
                                "type": "object",
                                "properties": {
                                    "name": { "type": "keyword" },
                                    "hash": {
                                        "type": "object",
                                        "properties": {
                                            "sha256": { "type": "keyword" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                """;
        // spotless:on
        try {
            this.makeRequest("PUT", Constants.INDEX_POLICIES, indexBody);
        } catch (ResponseException e) {
            // Index may already exist — 400 resource_already_exists_exception is OK
            if (e.getResponse().getStatusLine().getStatusCode() != 400) {
                throw e;
            }
        }

        // Always re-seed policy documents using deterministic IDs so they overwrite
        // any modifications made by prior tests (e.g. PUT policy tests). The IDs are the ones the
        // plugin itself creates its default space policies with (SpaceService#initializeSpace), so
        // each space keeps a single policy whichever of the two writes first: a second policy for
        // the same space makes getPolicy return either one, and promotions and hash checks then
        // read a different policy than the one they changed.
        String documentId = "00000000-0000-0000-0000-000000000000";
        String date = "2025-01-01T00:00:00Z";
        String hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        String[] spaces = {"draft", "test", "custom", "standard"};

        for (String space : spaces) {
            // spotless:off
            String doc = String.format(Locale.ROOT, """
                    {
                        "document": {
                            "id": "%s",
                            "root_decoder": "",
                            "integrations": [],
                            "filters": [],
                            "enrichments": [],
                            "metadata": {
                                "title": "Custom policy",
                                "author": "Wazuh Inc.",
                                "date": "%s",
                                "modified": "%s",
                                "description": "Custom policy",
                                "documentation": "",
                                "references": ["https://wazuh.com"]
                            }
                        },
                        "hash": {
                            "sha256": "%s"
                        },
                        "space": {
                            "name": "%s",
                            "hash": {
                                "sha256": "%s"
                            }
                        }
                    }
                    """, documentId, date, date, hash, space, hash);
            // spotless:on
            this.makeRequest(
                    "PUT",
                    String.format(
                            Locale.ROOT,
                            "%s/_doc/%s?refresh=true",
                            Constants.INDEX_POLICIES,
                            UUID.nameUUIDFromBytes(("wazuh-space-" + space).getBytes(StandardCharsets.UTF_8))),
                    doc);
        }
    }

    // ========================
    // REST Request Helpers
    // ========================

    /**
     * Makes a REST request with a JSON entity body.
     *
     * @param method HTTP method (GET, POST, PUT, DELETE)
     * @param endpoint Target endpoint URI
     * @param jsonEntity JSON string for the request body (may be null)
     * @param params Query parameters
     * @return the HTTP Response
     * @throws IOException on communication error
     */
    protected Response makeRequest(
            String method, String endpoint, String jsonEntity, Map<String, String> params)
            throws IOException {
        Request request = new Request(method, endpoint);
        RequestOptions.Builder options = RequestOptions.DEFAULT.toBuilder();
        options.setWarningsHandler(WarningsHandler.PERMISSIVE);
        request.setOptions(options);

        if (params != null) {
            params.forEach(request::addParameter);
        }

        if (jsonEntity != null) {
            request.setJsonEntity(jsonEntity);
        }

        return OpenSearchRestTestCase.client().performRequest(request);
    }

    /**
     * Makes a REST request with default empty params.
     *
     * @param method HTTP method
     * @param endpoint Target endpoint URI
     * @param jsonEntity JSON string for the request body
     * @return the HTTP Response
     * @throws IOException on communication error
     */
    protected Response makeRequest(String method, String endpoint, String jsonEntity)
            throws IOException {
        return this.makeRequest(method, endpoint, jsonEntity, Collections.emptyMap());
    }

    /**
     * Makes a REST request without body.
     *
     * @param method HTTP method
     * @param endpoint Target endpoint URI
     * @return the HTTP Response
     * @throws IOException on communication error
     */
    protected Response makeRequest(String method, String endpoint) throws IOException {
        return this.makeRequest(method, endpoint, null, Collections.emptyMap());
    }

    /**
     * Makes a REST request with a YAML entity body ({@code Content-Type: application/yaml}).
     *
     * @param method HTTP method (POST or PUT)
     * @param endpoint Target endpoint URI
     * @param yamlEntity YAML string for the request body
     * @param params Query parameters (e.g. {@code integration=<uuid>} or {@code space=draft})
     * @return the HTTP Response
     * @throws IOException on communication error
     */
    protected Response makeYamlRequest(
            String method, String endpoint, String yamlEntity, Map<String, String> params)
            throws IOException {
        Request request = new Request(method, endpoint);
        RequestOptions.Builder options = RequestOptions.DEFAULT.toBuilder();
        options.setWarningsHandler(WarningsHandler.PERMISSIVE);
        request.setOptions(options);

        if (params != null) {
            params.forEach(request::addParameter);
        }

        if (yamlEntity != null) {
            request.setEntity(
                    new StringEntity(
                            yamlEntity, ContentType.create("application/yaml", StandardCharsets.UTF_8)));
        }

        return OpenSearchRestTestCase.client().performRequest(request);
    }

    // ========================
    // Response Parsing Helpers
    // ========================

    /**
     * Parses the HTTP response body as a JSON map using Jackson.
     *
     * @param response the HTTP response
     * @return parsed JSON as Map
     * @throws IOException on parsing error
     */
    protected Map<String, Object> parseResponseAsMap(Response response) throws IOException {
        try (InputStream is = response.getEntity().getContent()) {
            return MAPPER.readValue(is, new TypeReference<>() {});
        }
    }

    /**
     * Parses the HTTP response body as a Jackson JsonNode.
     *
     * @param response the HTTP response
     * @return parsed JSON node
     * @throws IOException on parsing error
     */
    protected JsonNode responseAsJson(Response response) throws IOException {
        try (InputStream is = response.getEntity().getContent()) {
            return MAPPER.readTree(is);
        }
    }

    /**
     * Gets the HTTP status code from a response.
     *
     * @param response the HTTP response
     * @return integer status code
     */
    protected int getStatusCode(Response response) {
        return response.getStatusLine().getStatusCode();
    }

    // ========================
    // Index Operations
    // ========================

    /**
     * Refreshes an index to make recently indexed documents searchable.
     *
     * @param indexName name of the index to refresh
     * @throws IOException on communication error
     */
    protected void refreshIndex(String indexName) throws IOException {
        this.makeRequest("POST", indexName + "/_refresh");
    }

    /** A step of a test that talks to the cluster. */
    @FunctionalInterface
    protected interface ClusterStep {
        void run() throws IOException;
    }

    /**
     * Runs {@code step} with an index setting changed, and puts the previous value back afterwards,
     * also when the step fails. The indices preserve their settings between tests.
     *
     * @param indexName the index, or the alias of one.
     * @param setting the setting, e.g. {@code index.refresh_interval}.
     * @param value the value during the step.
     * @param step what to run.
     * @throws IOException on communication error
     */
    protected void withIndexSetting(String indexName, String setting, String value, ClusterStep step)
            throws IOException {
        JsonNode current =
                this.responseAsJson(
                        this.makeRequest("GET", indexName + "/_settings/" + setting + "?flat_settings=true"));
        // An index without the setting is left out of the response: an empty one means "not set".
        Assert.assertTrue("at most one index behind " + indexName, current.size() <= 1);
        JsonNode previous =
                current.isEmpty()
                        ? MAPPER.missingNode()
                        : current.elements().next().path("settings").path(setting);
        String restore =
                previous.isMissingNode() ? "null" : MAPPER.writeValueAsString(previous.asText());
        this.makeRequest(
                "PUT",
                indexName + "/_settings",
                "{\"" + setting + "\":" + MAPPER.writeValueAsString(value) + "}");
        try {
            step.run();
        } finally {
            this.makeRequest("PUT", indexName + "/_settings", "{\"" + setting + "\":" + restore + "}");
        }
    }

    /**
     * Searches an index with the given query JSON.
     *
     * @param indexName target index
     * @param queryJson JSON query (full search body)
     * @return search response as JsonNode
     * @throws IOException on communication error
     */
    protected JsonNode searchIndex(String indexName, String queryJson) throws IOException {
        this.refreshIndex(indexName);
        Response response = this.makeRequest("GET", indexName + "/_search", queryJson);
        return this.responseAsJson(response);
    }

    /**
     * Searches an index for documents matching a term query.
     *
     * @param value expected value
     * @return search response as JsonNode
     * @throws IOException on communication error
     */
    protected JsonNode searchByTerm(String value) throws IOException {
        // spotless:off
        String query = """
                {
                    "query": {
                        "term": {
                            "%s": "%s"
                        }
                    }
                }
                """;
        query = String.format(Locale.ROOT, query, "space.name", value);
        // spotless:on
        return this.searchIndex(Constants.INDEX_POLICIES, query);
    }

    /**
     * Gets every policy document. Requiring {@code space.name} keeps documents that merely live in
     * this index from being treated as policies: the user overrides registry is one of them, and it
     * deliberately carries no space. This is the same filter the production scan uses.
     *
     * @return search response as JsonNode
     * @throws IOException on communication error
     */
    protected JsonNode getAllPolicies() throws IOException {
        return this.searchIndex(
                Constants.INDEX_POLICIES,
                "{\"query\":{\"bool\":{\"filter\":{\"exists\":{\"field\":\"space.name\"}}}}}");
    }

    // ========================
    // Draft Policy Helpers
    // ========================

    /**
     * Retrieves the draft space policy document.
     *
     * @return the draft policy document source as JsonNode
     * @throws IOException on communication error
     */
    protected JsonNode getDraftPolicy() throws IOException {
        JsonNode searchResult = this.searchByTerm("draft");
        JsonNode hits = searchResult.path("hits").path("hits");
        Assert.assertFalse("Draft policy should exist", hits.isEmpty());
        return hits.get(0).path("_source");
    }

    /**
     * Retrieves the policy document for a given space.
     *
     * @param spaceName space name (draft, test, custom, standard)
     * @return the policy document source as JsonNode
     * @throws IOException on communication error
     */
    protected JsonNode getPolicy(String spaceName) throws IOException {
        JsonNode searchResult = this.searchByTerm(spaceName);
        JsonNode hits = searchResult.path("hits").path("hits");
        Assert.assertFalse("Policy for space '" + spaceName + "' should exist", hits.isEmpty());
        return hits.get(0).path("_source");
    }

    /**
     * Gets the draft policy's space hash.
     *
     * @return the SHA-256 space hash string
     * @throws IOException on communication error
     */
    protected String getDraftPolicySpaceHash() throws IOException {
        JsonNode policy = this.getDraftPolicy();
        return policy
                .path(Constants.KEY_SPACE)
                .path(Constants.KEY_HASH)
                .path(Constants.KEY_SHA256)
                .asText();
    }

    /**
     * Gets the draft policy's document hash.
     *
     * @return the SHA-256 document hash string
     * @throws IOException on communication error
     */
    protected String getDraftPolicyDocumentHash() throws IOException {
        JsonNode policy = this.getDraftPolicy();
        return policy.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText();
    }

    /**
     * Gets the list of integration IDs from the draft policy.
     *
     * @return list of integration ID strings
     * @throws IOException on communication error
     */
    protected List<String> getDraftPolicyIntegrations() throws IOException {
        JsonNode policy = this.getDraftPolicy();
        JsonNode integrations = policy.path(Constants.KEY_DOCUMENT).path(Constants.KEY_INTEGRATIONS);
        return MAPPER.convertValue(integrations, new TypeReference<>() {});
    }

    // ========================
    // Resource Creation Helpers
    // ========================

    /**
     * Creates an integration in draft space and returns its generated ID.
     *
     * @param title the integration title
     * @return the generated integration ID
     * @throws IOException on communication error
     */
    protected String createIntegration(String title) throws IOException {
        // spotless:off
        String payload = ContentManagerRestTestCase.getString(title);
        // spotless:on

        Response response = this.makeRequest("POST", PluginSettings.INTEGRATIONS_URI, payload);
        Assert.assertEquals(RestStatus.CREATED.getStatus(), this.getStatusCode(response));

        Map<String, Object> body = this.parseResponseAsMap(response);
        String id = (String) body.get("message");
        Assert.assertNotNull("Integration ID should not be null", id);
        return id;
    }

    private static String getString(String title) {
        // spotless:off
        String payload = """
                {
                    "resource": {
                        "category": "cloud-services",
                        "enabled": true,
                        "metadata": {
                            "title": "%s",
                            "author": "Wazuh Inc.",
                            "description": "Integration test resource.",
                            "documentation": "test-doc",
                            "references": ["https://wazuh.com"]
                        }
                    }
                }
                """;
        // spotless:on
        payload = String.format(Locale.ROOT, payload, title);
        return payload;
    }

    /**
     * Creates a decoder linked to an integration in draft space and returns its generated ID.
     *
     * @param integrationId the parent integration ID
     * @return the generated decoder ID
     * @throws IOException on communication error
     */
    protected String createDecoder(String integrationId) throws IOException {
        // spotless:off
        String payload = """
                {
                    "integration": "%s",
                    "resource": {
                        "enabled": true,
                        "metadata": {
                            "author": "Wazuh, Inc.",
                            "compatibility": "All wazuh events.",
                            "description": "Test decoder for integration tests.",
                            "module": "test",
                            "references": ["https://wazuh.com"],
                            "title": "Test decoder",
                            "versions": ["Wazuh 5.*"]
                        },
                        "name": "decoder/test-decoder/0",
                        "check": [{"_tmp_json.event.action": "string_eq(\\"test\\")"}],
                        "normalize": [{"map": [{"@timestamp": "now()"}]}]
                    }
                }
                """;
        payload = String.format(Locale.ROOT, payload, integrationId);
        // spotless:on

        Response response = this.makeRequest("POST", PluginSettings.DECODERS_URI, payload);
        Assert.assertEquals(RestStatus.CREATED.getStatus(), this.getStatusCode(response));

        Map<String, Object> body = this.parseResponseAsMap(response);
        String id = (String) body.get("message");
        Assert.assertNotNull("Decoder ID should not be null", id);
        return id;
    }

    /**
     * Creates a rule linked to an integration in draft space and returns its generated ID.
     *
     * @param integrationId the parent integration ID
     * @param integrationTitle the integration title (used as SAP log type category)
     * @return the generated rule ID
     * @throws IOException on communication error
     */
    protected String createRule(String integrationId, String integrationTitle) throws IOException {
        // spotless:off
        String payload = """
                {
                    "integration": "%s",
                    "resource": {
                        "metadata": {
                            "title": "Test Rule %s",
                            "description": "A rule for integration tests.",
                            "author": "Tester",
                            "references": ["https://wazuh.com"]
                        },
                        "sigma_id": "test-sigma",
                        "enabled": true,
                        "status": "experimental",
                        "logsource": {
                            "product": "%s",
                            "category": "%s"
                        },
                        "detection": {
                            "condition": "selection",
                            "selection": {
                                "event.action": ["test_event"]
                            }
                        },
                        "level": "low"
                    }
                }
                """;
        payload = String.format(Locale.ROOT, payload, integrationId, integrationTitle, integrationTitle, integrationTitle);
        // spotless:on

        Response response = this.makeRequest("POST", PluginSettings.RULES_URI, payload);
        Assert.assertEquals(RestStatus.CREATED.getStatus(), this.getStatusCode(response));

        Map<String, Object> body = this.parseResponseAsMap(response);
        String id = (String) body.get("message");
        Assert.assertNotNull("Rule ID should not be null", id);
        return id;
    }

    /**
     * Creates a KVDB linked to an integration in draft space and returns its generated ID.
     *
     * @param integrationId the parent integration ID
     * @return the generated KVDB ID
     * @throws IOException on communication error
     */
    protected String createKvdb(String integrationId) throws IOException {
        // spotless:off
        String payload = """
                {
                    "integration": "%s",
                    "resource": {
                        "name": "test-kvdb",
                        "enabled": true,
                        "content": {"key1": "value1", "key2": "value2"},
                        "metadata": {
                            "title": "Test KVDB",
                            "author": "Wazuh Inc.",
                            "description": "KVDB for integration tests.",
                            "documentation": "test-doc",
                            "references": ["https://wazuh.com"]
                        }
                    }
                }
                """;
        payload = String.format(Locale.ROOT, payload, integrationId);
        // spotless:on

        Response response = this.makeRequest("POST", PluginSettings.KVDBS_URI, payload);
        Assert.assertEquals(RestStatus.CREATED.getStatus(), this.getStatusCode(response));

        Map<String, Object> body = this.parseResponseAsMap(response);
        String id = (String) body.get("message");
        Assert.assertNotNull("KVDB ID should not be null", id);
        return id;
    }

    // ========================
    // Cleanup Helpers
    // ========================

    /**
     * Deletes a single resource via the Content Manager API.
     *
     * @param endpoint resource endpoint (e.g. INTEGRATIONS_URI)
     * @param resourceId the resource ID
     * @return the response
     * @throws IOException on communication error
     */
    protected Response deleteResource(String endpoint, String resourceId) throws IOException {
        return this.makeRequest("DELETE", endpoint + "/" + resourceId);
    }

    // ========================
    // Assertion Helpers
    // ========================

    /**
     * Asserts that a document exists in the given index and is in draft space.
     *
     * @param indexName target index
     * @param resourceId resource ID (document.id field)
     * @throws IOException on communication error
     */
    protected void assertResourceExistsInDraft(String indexName, String resourceId)
            throws IOException {
        this.refreshIndex(indexName);
        // spotless:off
        String query = """
                {
                    "query": {
                        "bool": {
                            "must": [
                                {"term": {"document.id": "%s"}},
                                {"term": {"space.name": "draft"}}
                            ]
                        }
                    }
                }
                """;
        query = String.format(Locale.ROOT, query, resourceId);
        // spotless:on
        JsonNode result = this.searchIndex(indexName, query);
        long totalHits = result.path("hits").path("total").path("value").asLong(0);
        Assert.assertTrue(
                "Resource " + resourceId + " should exist in draft space of " + indexName, totalHits > 0);
    }

    /**
     * Asserts that a document does NOT exist in the given index (in draft space).
     *
     * @param indexName target index
     * @param resourceId resource ID (document.id field)
     * @throws IOException on communication error
     */
    protected void assertResourceNotInDraft(String indexName, String resourceId) throws IOException {
        this.refreshIndex(indexName);
        // spotless:off
        String query = """
                {
                    "query": {
                        "bool": {
                            "must": [
                                {"term": {"document.id": "%s"}},
                                {"term": {"space.name": "draft"}}
                            ]
                        }
                    }
                }
                """;
        query = String.format(Locale.ROOT, query, resourceId);
        // spotless:on
        JsonNode result = this.searchIndex(indexName, query);
        long totalHits = result.path("hits").path("total").path("value").asLong(0);
        Assert.assertEquals(
                "Resource " + resourceId + " should NOT exist in draft space of " + indexName,
                0,
                totalHits);
    }

    /**
     * Gets the source document for a resource by its document.id and space.
     *
     * @param indexName target index
     * @param resourceId the document.id value
     * @param spaceName the space name
     * @return the _source as JsonNode, or null if not found
     * @throws IOException on communication error
     */
    protected JsonNode getResourceByDocumentId(String indexName, String resourceId, String spaceName)
            throws IOException {
        this.refreshIndex(indexName);
        // spotless:off
        String query = """
                {
                    "query": {
                        "bool": {
                            "must": [
                                {"term": {"document.id": "%s"}},
                                {"term": {"space.name": "%s"}}
                            ]
                        }
                    }
                }
                """;
        query = String.format(Locale.ROOT, query, resourceId, spaceName);
        // spotless:on
        JsonNode result = this.searchIndex(indexName, query);
        JsonNode hits = result.path("hits").path("hits");
        if (hits.isEmpty()) {
            return null;
        }
        return hits.get(0).path("_source");
    }

    /**
     * Asserts a document has a non-empty hash.sha256 field.
     *
     * @param source the document _source as JsonNode
     * @param resourceDescription description for the assertion message
     */
    protected void assertHashPresent(JsonNode source, String resourceDescription) {
        String hash = source.path(Constants.KEY_HASH).path(Constants.KEY_SHA256).asText("");
        Assert.assertFalse(
                resourceDescription + " should have a non-empty hash.sha256 field", hash.isEmpty());
    }

    /**
     * Asserts that the space.name field matches the expected value.
     *
     * @param source the document _source as JsonNode
     */
    protected void assertSpaceName(JsonNode source) {
        Assert.assertEquals(
                "draft", source.path(Constants.KEY_SPACE).path(Constants.KEY_NAME).asText());
    }

    /**
     * Asserts that a resource ID exists in an integration's sub-resource list (draft space).
     *
     * @param integrationId the integration document.id
     * @param listField field name (decoders, rules, or kvdbs)
     * @param resourceId resource ID to look for
     * @throws IOException on communication error
     */
    protected void assertResourceInIntegrationList(
            String integrationId, String listField, String resourceId) throws IOException {
        this.assertResourceInIntegrationList(integrationId, listField, resourceId, "draft");
    }

    /**
     * Asserts that a resource ID exists in an integration's sub-resource list in a given space.
     *
     * @param integrationId the integration document.id
     * @param listField field name (decoders, rules, or kvdbs)
     * @param resourceId resource ID to look for
     * @param spaceName the space to check (draft, test, custom)
     * @throws IOException on communication error
     */
    protected void assertResourceInIntegrationList(
            String integrationId, String listField, String resourceId, String spaceName)
            throws IOException {
        JsonNode integration =
                this.getResourceByDocumentId(Constants.INDEX_INTEGRATIONS, integrationId, spaceName);
        Assert.assertNotNull(
                "Integration " + integrationId + " should exist in " + spaceName, integration);
        JsonNode list = integration.path(Constants.KEY_DOCUMENT).path(listField);
        Assert.assertTrue("List '" + listField + "' should be an array", list.isArray());
        boolean found = false;
        for (JsonNode element : list) {
            if (element.asText().equals(resourceId)) {
                found = true;
                break;
            }
        }
        Assert.assertTrue(
                "Resource "
                        + resourceId
                        + " should be in integration's "
                        + listField
                        + " list in "
                        + spaceName,
                found);
    }

    /**
     * Asserts that a resource ID does NOT exist in an integration's sub-resource list.
     *
     * @param integrationId the integration document.id
     * @param listField field name (decoders, rules, or kvdbs)
     * @param resourceId resource ID that should be absent
     * @throws IOException on communication error
     */
    protected void assertResourceNotInIntegrationList(
            String integrationId, String listField, String resourceId) throws IOException {
        JsonNode integration =
                this.getResourceByDocumentId(Constants.INDEX_INTEGRATIONS, integrationId, "draft");
        if (integration == null) return; // Integration was deleted, resource is implicitly unlinked
        JsonNode list = integration.path(Constants.KEY_DOCUMENT).path(listField);
        if (!list.isArray()) return;
        for (JsonNode element : list) {
            Assert.assertNotEquals(
                    "Resource " + resourceId + " should NOT be in integration's " + listField + " list",
                    resourceId,
                    element.asText());
        }
    }

    /**
     * Asserts that a resource exists in a given space.
     *
     * @param indexName target index
     * @param resourceId the document.id
     * @param spaceName the expected space name
     * @throws IOException on communication error
     */
    protected void assertResourceExistsInSpace(String indexName, String resourceId, String spaceName)
            throws IOException {
        JsonNode source = this.getResourceByDocumentId(indexName, resourceId, spaceName);
        Assert.assertNotNull(
                "Resource " + resourceId + " should exist in space '" + spaceName + "'", source);
    }
}
