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
package com.wazuh.contentmanager.cti.catalog.index;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.apache.logging.log4j.Level;
import org.apache.lucene.tests.util.LuceneTestCase;
import org.apache.lucene.util.BytesRef;
import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.UnavailableShardsException;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.admin.indices.create.CreateIndexResponse;
import org.opensearch.action.admin.indices.delete.DeleteIndexRequestBuilder;
import org.opensearch.action.bulk.BulkItemResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.delete.DeleteRequest;
import org.opensearch.action.delete.DeleteResponse;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.get.MultiGetItemResponse;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.get.MultiGetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.support.PlainActionFuture;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.common.action.ActionFuture;
import org.opensearch.common.lifecycle.AbstractLifecycleComponent;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.breaker.CircuitBreaker;
import org.opensearch.core.common.breaker.CircuitBreakingException;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.mapper.MapperParsingException;
import org.opensearch.node.NodeClosedException;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.SendRequestTransportException;
import org.opensearch.transport.client.Client;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

import com.wazuh.contentmanager.cti.catalog.model.Operation;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.CapturingAppender;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.NodeShutdown;
import com.wazuh.contentmanager.utils.NodeShutdownTests;
import org.mockito.Answers;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.mockito.stubbing.OngoingStubbing;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for the {@link ContentIndex} class. This test suite validates content index operations
 * including document creation, updates via JSON Patch operations, deletion, and retrieval.
 *
 * <p>Tests verify the correct handling of content documents, application of RFC 6902 JSON Patch
 * operations for incremental updates, and proper interaction with OpenSearch indices. Mock objects
 * simulate OpenSearch client behavior to enable testing without a live cluster.
 */
public class ContentIndexTests extends OpenSearchTestCase {

    private ContentIndex contentIndex;
    private AutoCloseable closeable;
    private Client client;
    private ObjectMapper mapper;
    private ThreadContext threadContext;

    @Mock private IndexResponse indexResponse;
    @Mock private GetResponse getResponse;

    private static final String INDEX_NAME = ".test-index";
    private static final String MAPPINGS_PATH = "/mappings/test-mapping.json";
    // A mappings resource that exists, for the tests that create an index.
    private static final String RULES_MAPPINGS_PATH = "/mappings/cti-rules-mappings.json";
    private static final String CALLER = "caller";

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.closeable = MockitoAnnotations.openMocks(this);
        this.client = mock(Client.class, Answers.RETURNS_DEEP_STUBS);
        this.threadContext = new ThreadContext(Settings.EMPTY);
        when(this.client.threadPool().getThreadContext()).thenReturn(this.threadContext);
        this.mapper = new ObjectMapper();

        Settings settings = Settings.builder().build();
        PluginSettings.getInstance(settings);

        this.contentIndex = new ContentIndex(this.client, INDEX_NAME, MAPPINGS_PATH);
        NodeShutdown.watch(NodeShutdownTests.idleComponent());
    }

    @After
    @Override
    public void tearDown() throws Exception {
        if (this.closeable != null) {
            this.closeable.close();
        }
        // Reset the JVM-wide NodeShutdown.stopping flag so it does not leak to the next test class.
        NodeShutdown.watch(NodeShutdownTests.idleComponent());
        super.tearDown();
    }

    /** Test creating an Integration. Validates that fields are removed during preprocessing. */
    public void testCreate_Integration_Processing() throws IOException {
        // Mock
        PlainActionFuture<IndexResponse> future = PlainActionFuture.newFuture();
        future.onResponse(this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(future);

        String jsonPayload =
                "{"
                        + "\"type\": \"integration\","
                        + "\"document\": {"
                        + "  \"id\": \"f0c91fac-d749-4ef0-bdfa-0b3632adf32d\","
                        + "  \"date\": \"2025-11-26\","
                        + "  \"kvdbs\": [],"
                        + "  \"title\": \"wazuh-fim\","
                        + "  \"author\": \"Wazuh Inc.\","
                        + "  \"category\": \"System Activity\","
                        + "  \"enable_decoders\": true"
                        + "}"
                        + "}";
        JsonNode payload = this.mapper.readTree(jsonPayload);
        String id = "f0c91fac-d749-4ef0-bdfa-0b3632adf32d";

        // Act
        this.contentIndex.create(id, payload, ActionListener.wrap(r -> {}, e -> {}));

        // Assert
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client).index(captor.capture(), any());

        IndexRequest request = captor.getValue();
        Assert.assertEquals(INDEX_NAME, request.index());
        Assert.assertEquals(id, request.id());

        JsonNode source = this.mapper.readTree(request.source().utf8ToString());
        JsonNode doc = source.get("document");
        Assert.assertTrue("Metadata should exist", doc.has("metadata"));
        Assert.assertTrue("Title should exist in metadata", doc.get("metadata").has("title"));
    }

    /** Test creating a Decoder. Validates that the YAML enrichment is generated. */
    /** Test creating a Decoder. Validates that the YAML enrichment is generated. */
    public void testCreate_Decoder_YamlEnrichment() throws IOException {
        // Mock
        PlainActionFuture<IndexResponse> future = PlainActionFuture.newFuture();
        future.onResponse(this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(future);

        String jsonPayload =
                "{"
                        + "\"type\": \"decoder\","
                        + "\"document\": {"
                        + "  \"id\": \"2ebb3a6b-c4a3-47fb-aae5-a0d9bd8cbfed\","
                        + "  \"name\": \"decoder/wazuh-fim/0\","
                        + "  \"check\": \"starts_with($event.original, \\\"8:syscheck:\\\")\","
                        + "  \"enabled\": true,"
                        + "  \"parents\": [\"decoder/integrations/0\"]"
                        + "}"
                        + "}";
        JsonNode payload = this.mapper.readTree(jsonPayload);
        String id = "2ebb3a6b-c4a3-47fb-aae5-a0d9bd8cbfed";

        // Act
        ContentIndex contentIndex1 =
                new ContentIndex(this.client, Constants.INDEX_DECODERS, MAPPINGS_PATH);
        contentIndex1.create(id, payload, ActionListener.wrap(r -> {}, e -> {}));

        // Assert
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client).index(captor.capture(), any());

        JsonNode source = this.mapper.readTree(captor.getValue().source().utf8ToString());

        Assert.assertTrue("Should contain 'yaml' field", source.has(Constants.KEY_YAML));
        String yaml = source.get(Constants.KEY_YAML).asText();
        Assert.assertTrue(yaml.contains("name: \"decoder/wazuh-fim/0\""));
        Assert.assertTrue(
                yaml.contains("check: \"starts_with($event.original, \\\"8:syscheck:\\\")\""));
    }

    /**
     * Test creating a Rule with Sigma ID. Validates that sigma_id is renamed to id in related object.
     */
    public void testCreate_Rule_SigmaIdProcessing() throws IOException {
        // Mock
        PlainActionFuture<IndexResponse> future = PlainActionFuture.newFuture();
        future.onResponse(this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(future);

        String jsonPayload =
                "{"
                        + "\"type\": \"rule\","
                        + "\"document\": {"
                        + "  \"id\": \"R1\","
                        + "  \"related\": {"
                        + "    \"sigma_id\": \"S-123\","
                        + "    \"type\": \"test-value\""
                        + "  }"
                        + "}"
                        + "}";
        JsonNode payload = this.mapper.readTree(jsonPayload);
        String id = "R1";

        // Act
        this.contentIndex.create(id, payload, ActionListener.wrap(r -> {}, e -> {}));

        // Assert
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client).index(captor.capture(), any());

        JsonNode source = this.mapper.readTree(captor.getValue().source().utf8ToString());
        JsonNode related = source.get("document").get("related");

        Assert.assertFalse("Should not contain sigma_id", related.has("sigma_id"));
        Assert.assertTrue("Should contain id", related.has("id"));
        Assert.assertEquals("S-123", related.get("id").asText());
    }

    /**
     * Test creating a Rule with Sigma ID in related array. Validates that sigma_id is renamed to id
     * in related array objects.
     */
    public void testCreate_Rule_SigmaIdArrayProcessing() throws IOException {
        // Mock
        PlainActionFuture<IndexResponse> future = PlainActionFuture.newFuture();
        future.onResponse(this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(future);

        String jsonPayload =
                "{"
                        + "\"type\": \"rule\","
                        + "\"document\": {"
                        + "  \"id\": \"R2\","
                        + "  \"related\": [{"
                        + "    \"sigma_id\": \"999\""
                        + "  }]"
                        + "}"
                        + "}";
        JsonNode payload = this.mapper.readTree(jsonPayload);
        String id = "R2";

        // Act
        this.contentIndex.create(id, payload, ActionListener.wrap(r -> {}, e -> {}));

        // Assert
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client).index(captor.capture(), any());

        JsonNode source = this.mapper.readTree(captor.getValue().source().utf8ToString());
        JsonNode relatedItem = source.get("document").get("related").get(0);

        Assert.assertFalse("Should not contain sigma_id", relatedItem.has("sigma_id"));
        Assert.assertTrue("Should contain id", relatedItem.has("id"));
        Assert.assertEquals("999", relatedItem.get("id").asText());
    }

    /**
     * Test updating a document. Simulates fetching an existing document, applying operations, and
     * re-indexing.
     */
    public void testUpdate_Operations() throws Exception {
        String id = "58dc8e10-0b69-4b81-a851-7a767e831fff";

        // Mock
        String originalDocJson =
                "{"
                        + "\"type\": \"decoder\","
                        + "\"document\": {"
                        + "  \"normalize\": [{"
                        + "    \"map\": ["
                        + "       { \"springboot.gc.last_info.time.start\": \"old_value\" }"
                        + "    ]"
                        + "  }]"
                        + "}"
                        + "}";

        PlainActionFuture<GetResponse> getFuture = PlainActionFuture.newFuture();
        getFuture.onResponse(this.getResponse);
        when(this.client.get(any(GetRequest.class))).thenReturn(getFuture);
        when(this.getResponse.isExists()).thenReturn(true);
        when(this.getResponse.getSourceAsBytesRef()).thenReturn(new BytesArray(originalDocJson));

        PlainActionFuture<IndexResponse> indexFuture = PlainActionFuture.newFuture();
        indexFuture.onResponse(this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(indexFuture);

        List<Operation> operations = new ArrayList<>();
        operations.add(
                new Operation(
                        "add",
                        "/document/normalize/0/map/0/springboot.gc.last_info.time.duration",
                        null,
                        "new_duration"));

        // Act
        this.contentIndex.update(id, operations);

        // Assert
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client).index(captor.capture());

        JsonNode updatedDoc = this.mapper.readTree(captor.getValue().source().utf8ToString());

        JsonNode mapItem = updatedDoc.get("document").get("normalize").get(0).get("map").get(0);

        Assert.assertTrue(
                "New field should be added", mapItem.has("springboot.gc.last_info.time.duration"));
        Assert.assertEquals(
                "new_duration", mapItem.get("springboot.gc.last_info.time.duration").asText());
    }

    /** Test delete operation. */
    public void testDelete() {
        String id = "test-id";

        // Act
        this.contentIndex.delete(id);

        // Assert
        ArgumentCaptor<DeleteRequest> captor = ArgumentCaptor.forClass(DeleteRequest.class);
        verify(this.client).delete(captor.capture(), any());

        Assert.assertEquals(INDEX_NAME, captor.getValue().index());
        Assert.assertEquals(id, captor.getValue().id());
        // The catalog sync's delete: not refreshed, the sync refreshes the indices once it is done.
        Assert.assertEquals(WriteRequest.RefreshPolicy.NONE, captor.getValue().getRefreshPolicy());
    }

    /**
     * The delete with a listener sends the given refresh policy and hands the outcome to the caller:
     * the response once the delete has completed, or the failure.
     */
    @SuppressWarnings("unchecked")
    public void testDeleteWithListener_PassesRefreshPolicyAndOutcome() {
        String id = "test-id";
        DeleteResponse deleted = mock(DeleteResponse.class);
        RuntimeException failure = new RuntimeException("blocked");
        doAnswer(
                        invocation -> {
                            ActionListener<DeleteResponse> l = invocation.getArgument(1);
                            l.onResponse(deleted);
                            return null;
                        })
                .doAnswer(
                        invocation -> {
                            ActionListener<DeleteResponse> l = invocation.getArgument(1);
                            l.onFailure(failure);
                            return null;
                        })
                .when(this.client)
                .delete(any(DeleteRequest.class), any(ActionListener.class));

        List<Object> outcomes = new ArrayList<>();
        ActionListener<DeleteResponse> listener = ActionListener.wrap(outcomes::add, outcomes::add);
        this.contentIndex.delete(id, listener, WriteRequest.RefreshPolicy.IMMEDIATE);
        this.contentIndex.delete(id, listener, WriteRequest.RefreshPolicy.IMMEDIATE);

        ArgumentCaptor<DeleteRequest> captor = ArgumentCaptor.forClass(DeleteRequest.class);
        verify(this.client, times(2)).delete(captor.capture(), any(ActionListener.class));
        for (DeleteRequest request : captor.getAllValues()) {
            Assert.assertEquals(INDEX_NAME, request.index());
            Assert.assertEquals(id, request.id());
            Assert.assertEquals(WriteRequest.RefreshPolicy.IMMEDIATE, request.getRefreshPolicy());
        }
        Assert.assertEquals(List.of(deleted, failure), outcomes);
    }

    /**
     * The document write of a create is sent as the plugin, not as the caller, and its answer reaches
     * the caller's listener in the caller's context.
     */
    @SuppressWarnings("unchecked")
    public void testCreate_WritesAsThePluginAndAnswersAsTheCaller() throws IOException {
        List<String> seen = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            seen.add("index:" + this.threadContext.getTransient(CALLER));
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onResponse(this.indexResponse);
                            return null;
                        })
                .when(this.client)
                .index(any(IndexRequest.class), any(ActionListener.class));
        JsonNode payload =
                this.mapper.readTree(
                        "{\"document\":{\"id\":\"an-invented-id\"},\"space\":{\"name\":\"draft\"},"
                                + "\"hash\":{\"sha256\":\"an-invented-hash\"}}");

        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "alice");
            this.contentIndex.create(
                    "an-invented-id",
                    payload,
                    ActionListener.wrap(
                            r -> seen.add("listener:" + this.threadContext.getTransient(CALLER)),
                            e -> Assert.fail(e.getMessage())));
        }

        Assert.assertEquals(List.of("index:null", "listener:alice"), seen);
    }

    /**
     * The delete is sent as the plugin, not as the caller, and its answer reaches the caller's
     * listener in the caller's context.
     */
    @SuppressWarnings("unchecked")
    public void testDelete_DeletesAsThePluginAndAnswersAsTheCaller() {
        List<String> seen = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            seen.add("delete:" + this.threadContext.getTransient(CALLER));
                            invocation
                                    .<ActionListener<DeleteResponse>>getArgument(1)
                                    .onResponse(mock(DeleteResponse.class));
                            return null;
                        })
                .when(this.client)
                .delete(any(DeleteRequest.class), any(ActionListener.class));

        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "alice");
            this.contentIndex.delete(
                    "an-invented-id",
                    ActionListener.wrap(
                            r -> seen.add("listener:" + this.threadContext.getTransient(CALLER)),
                            e -> Assert.fail(e.getMessage())),
                    WriteRequest.RefreshPolicy.IMMEDIATE);
        }

        Assert.assertEquals(List.of("delete:null", "listener:alice"), seen);
    }

    /** Test exists method when document exists. */
    public void testExists_DocumentExists() {
        // Arrange
        String id = "existing-id";
        when(this.client.prepareGet(INDEX_NAME, id).setFetchSource(false).get().isExists())
                .thenReturn(true);

        // Act
        boolean exists = this.contentIndex.exists(id);

        // Assert
        Assert.assertTrue(exists);
    }

    /** Test exists method when document does not exist. */
    public void testExists_DocumentNotExists() {
        // Arrange
        String id = "non-existing-id";
        when(this.client.prepareGet(INDEX_NAME, id).setFetchSource(false).get().isExists())
                .thenReturn(false);

        // Act
        boolean exists = this.contentIndex.exists(id);

        // Assert
        Assert.assertFalse(exists);
    }

    /** Test getIndexName method. */
    public void testGetIndexName() {
        // Act
        String indexName = this.contentIndex.getIndexName();

        // Assert
        Assert.assertEquals(INDEX_NAME, indexName);
    }

    /** Test that the default constructor sets physicalName to indexName + SUFFIX_A. */
    public void testDefaultPhysicalName() {
        ContentIndex idx = new ContentIndex(this.client, "test-alias", MAPPINGS_PATH);
        Assert.assertEquals("test-alias", idx.getIndexName());
        Assert.assertEquals("test-alias" + ContentIndex.SUFFIX_A, idx.getPhysicalName());
    }

    /** Test that the 4-arg constructor allows targeting a specific physical name. */
    public void testCustomPhysicalName() {
        ContentIndex idx = new ContentIndex(this.client, "test-alias", "test-alias-b", MAPPINGS_PATH);
        Assert.assertEquals("test-alias", idx.getIndexName());
        Assert.assertEquals("test-alias-b", idx.getPhysicalName());
    }

    /** Test that getWriteIndex returns the alias for normal (default) instances. */
    public void testGetWriteIndex_Normal() {
        ContentIndex idx = new ContentIndex(this.client, "test-alias", MAPPINGS_PATH);
        Assert.assertEquals("test-alias", idx.getWriteIndex());
    }

    /** Test that getWriteIndex returns the physical name for shadow instances. */
    public void testGetWriteIndex_Shadow() {
        ContentIndex idx = new ContentIndex(this.client, "test-alias", "test-alias-b", MAPPINGS_PATH);
        Assert.assertEquals("test-alias-b", idx.getWriteIndex());
    }

    /**
     * Regression: when a shadow swap targets the {@code -a} suffix (i.e., the live alias currently
     * points at {@code -b}), the shadow instance must still write to its physical name. Inferring
     * shadow-vs-normal from the suffix alone would incorrectly route writes through the alias and
     * land them in the old live index.
     */
    public void testGetWriteIndex_Shadow_TargetingSuffixA() {
        ContentIndex idx = new ContentIndex(this.client, "test-alias", "test-alias-a", MAPPINGS_PATH);
        Assert.assertEquals("test-alias-a", idx.getWriteIndex());
    }

    /**
     * Test that creating a resource produces the expected JSON schema. Validates that the indexed
     * document contains the required keys: document, hash, and space.
     */
    public void testCreate_Resource_ExpectedSchema() throws IOException {
        // Mock
        PlainActionFuture<IndexResponse> future = PlainActionFuture.newFuture();
        future.onResponse(this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(future);

        String jsonPayload =
                "{"
                        + "\"type\": \"test\","
                        + "\"document\": {"
                        + "  \"id\": \"test-resource-id\","
                        + "  \"title\": \"Test Resource\","
                        + "  \"enabled\": true"
                        + "}"
                        + "}";
        JsonNode payload = this.mapper.readTree(jsonPayload);
        String id = "test-resource-id";

        // Act
        this.contentIndex.create(id, payload, ActionListener.wrap(r -> {}, e -> {}));

        // Assert
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client).index(captor.capture(), any());

        IndexRequest request = captor.getValue();
        Assert.assertEquals(INDEX_NAME, request.index());
        Assert.assertEquals(id, request.id());

        JsonNode source = this.mapper.readTree(request.source().utf8ToString());
        Assert.assertTrue("Should contain 'document' key", source.has("document"));
        Assert.assertTrue("Should contain 'space' key", source.has("space"));
    }

    /**
     * A change is applied in place on the tree parsed from the stored source; when one of its
     * operations fails after others were applied, the partly patched tree is discarded and nothing is
     * indexed.
     */
    public void testUpdate_FailedChangeIndexesNothing() throws Exception {
        PlainActionFuture<GetResponse> getFuture = PlainActionFuture.newFuture();
        getFuture.onResponse(this.getResponse);
        when(this.client.get(any(GetRequest.class))).thenReturn(getFuture);
        when(this.getResponse.isExists()).thenReturn(true);
        when(this.getResponse.getSourceAsBytesRef())
                .thenReturn(
                        new BytesArray(
                                "{\"type\":\"rule\",\"document\":{\"id\":\"R1\",\"title\":\"Rule 1\"}}"));

        ContentIndex.PatchException e =
                expectThrows(
                        ContentIndex.PatchException.class,
                        () ->
                                this.contentIndex.update(
                                        "R1",
                                        List.of(
                                                new Operation("replace", "/document/title", null, "Changed"),
                                                new Operation("remove", "/document/missing", null, null)),
                                        101L));

        Assert.assertTrue(
                e.getMessage(), e.getMessage().startsWith("operation 1 (remove /document/missing): "));
        verify(this.client, times(0)).index(any(IndexRequest.class));
    }

    /** Test update when document does not exist. */
    public void testUpdate_DocumentNotFound() {
        // Arrange
        String id = "non-existing-id";

        PlainActionFuture<GetResponse> getFuture = PlainActionFuture.newFuture();
        getFuture.onResponse(this.getResponse);
        when(this.client.get(any(GetRequest.class))).thenReturn(getFuture);
        when(this.getResponse.isExists()).thenReturn(false);

        List<Operation> operations = new ArrayList<>();
        operations.add(new Operation("add", "/field", null, "value"));

        // Act & Assert
        Exception exception = null;
        try {
            this.contentIndex.update(id, operations);
        } catch (Exception e) {
            exception = e;
        }

        Assert.assertNotNull("Should throw exception when document not found", exception);
        Assert.assertTrue(exception.getMessage().contains("not found"));
    }

    /** Test CVE payload normalization preserves explicit top-level `type`. */
    public void testProcessPayload_CveTypeFromTopLevelType() throws IOException {
        ContentIndex cveIndex = new ContentIndex(this.client, Constants.INDEX_CVES, MAPPINGS_PATH);
        JsonNode payload =
                this.mapper.readTree("{\"type\":\"CVE\",\"document\":{\"dataType\":\"CVE_RECORD\"}}");

        JsonNode processed = cveIndex.processPayload(payload);

        Assert.assertEquals("CVE", processed.get("type").asText());
        Assert.assertEquals("CVE_RECORD", processed.get("document").get("dataType").asText());
    }

    /** Test that update with offset injects the offset value into the indexed document. */
    public void testUpdate_WithOffset() throws Exception {
        String id = "offset-test-id";
        long expectedOffset = 55L;

        // Mock - existing document
        String originalDocJson =
                "{"
                        + "\"type\": \"rule\","
                        + "\"document\": {"
                        + "  \"id\": \"R1\","
                        + "  \"title\": \"Test Rule\""
                        + "}"
                        + "}";

        PlainActionFuture<GetResponse> getFuture = PlainActionFuture.newFuture();
        getFuture.onResponse(this.getResponse);
        when(this.client.get(any(GetRequest.class))).thenReturn(getFuture);
        when(this.getResponse.isExists()).thenReturn(true);
        when(this.getResponse.getSourceAsBytesRef()).thenReturn(new BytesArray(originalDocJson));

        PlainActionFuture<IndexResponse> indexFuture = PlainActionFuture.newFuture();
        indexFuture.onResponse(this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(indexFuture);

        List<Operation> operations = new ArrayList<>();
        operations.add(new Operation("replace", "/document/title", null, "Updated Rule"));

        // Act
        this.contentIndex.update(id, operations, expectedOffset);

        // Assert
        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client).index(captor.capture());

        JsonNode updatedDoc = this.mapper.readTree(captor.getValue().source().utf8ToString());
        Assert.assertTrue("Should contain 'offset'", updatedDoc.has("offset"));
        Assert.assertEquals(expectedOffset, updatedDoc.get("offset").asLong());
    }

    /** Test that batchUpdate uses a single MultiGet + BulkRequest for multiple documents. */
    public void testBatchUpdate_MultiGetAndBulk() throws Exception {
        String doc1Json = "{\"type\":\"rule\",\"document\":{\"id\":\"R1\",\"title\":\"Rule 1\"}}";
        String doc2Json = "{\"type\":\"rule\",\"document\":{\"id\":\"R2\",\"title\":\"Rule 2\"}}";

        GetResponse getResp1 = mock(GetResponse.class);
        when(getResp1.isExists()).thenReturn(true);
        when(getResp1.getSourceAsBytesRef()).thenReturn(new BytesArray(doc1Json));

        GetResponse getResp2 = mock(GetResponse.class);
        when(getResp2.isExists()).thenReturn(true);
        when(getResp2.getSourceAsBytesRef()).thenReturn(new BytesArray(doc2Json));

        MultiGetItemResponse item1 = mock(MultiGetItemResponse.class);
        when(item1.isFailed()).thenReturn(false);
        when(item1.getResponse()).thenReturn(getResp1);

        MultiGetItemResponse item2 = mock(MultiGetItemResponse.class);
        when(item2.isFailed()).thenReturn(false);
        when(item2.getResponse()).thenReturn(getResp2);

        MultiGetResponse mgetResponse = mock(MultiGetResponse.class);
        when(mgetResponse.getResponses()).thenReturn(new MultiGetItemResponse[] {item1, item2});

        PlainActionFuture<MultiGetResponse> mgetFuture = PlainActionFuture.newFuture();
        mgetFuture.onResponse(mgetResponse);
        when(this.client.multiGet(any(MultiGetRequest.class))).thenReturn(mgetFuture);

        BulkResponse bulkResponse = mock(BulkResponse.class);
        when(bulkResponse.hasFailures()).thenReturn(false);

        PlainActionFuture<BulkResponse> bulkFuture = PlainActionFuture.newFuture();
        bulkFuture.onResponse(bulkResponse);
        when(this.client.bulk(any(BulkRequest.class))).thenReturn(bulkFuture);

        List<ContentIndex.UpdateTask> tasks =
                List.of(
                        new ContentIndex.UpdateTask(
                                "R1",
                                List.of(new Operation("replace", "/document/title", null, "Updated 1")),
                                101L),
                        new ContentIndex.UpdateTask(
                                "R2",
                                List.of(new Operation("replace", "/document/title", null, "Updated 2")),
                                102L));

        long result = this.contentIndex.batchUpdate(tasks);

        Assert.assertEquals(102L, result);
        verify(this.client).multiGet(any(MultiGetRequest.class));
        verify(this.client).bulk(any(BulkRequest.class));
    }

    /** Test that batchUpdate skips documents whose stored offset already matches the target. */
    public void testBatchUpdate_SkipsAlreadyAppliedOffset() throws Exception {
        String docJson =
                "{\"type\":\"rule\",\"document\":{\"id\":\"R1\",\"title\":\"Rule 1\"},\"offset\":101}";

        GetResponse getResp = mock(GetResponse.class);
        when(getResp.isExists()).thenReturn(true);
        when(getResp.getSourceAsBytesRef()).thenReturn(new BytesArray(docJson));

        MultiGetItemResponse item = mock(MultiGetItemResponse.class);
        when(item.isFailed()).thenReturn(false);
        when(item.getResponse()).thenReturn(getResp);

        MultiGetResponse mgetResponse = mock(MultiGetResponse.class);
        when(mgetResponse.getResponses()).thenReturn(new MultiGetItemResponse[] {item});

        PlainActionFuture<MultiGetResponse> mgetFuture = PlainActionFuture.newFuture();
        mgetFuture.onResponse(mgetResponse);
        when(this.client.multiGet(any(MultiGetRequest.class))).thenReturn(mgetFuture);

        List<ContentIndex.UpdateTask> tasks =
                List.of(
                        new ContentIndex.UpdateTask(
                                "R1", List.of(new Operation("replace", "/document/title", null, "Updated")), 101L));

        long result = this.contentIndex.batchUpdate(tasks);

        Assert.assertEquals(101L, result);
        verify(this.client).multiGet(any(MultiGetRequest.class));
        verify(this.client, times(0)).bulk(any(BulkRequest.class));
    }

    /**
     * A MultiGet item failed by this node stopping keeps its failure as the cause, so the update
     * running batchUpdate can tell the stop apart from a real failure without relying on having seen
     * the stop start.
     */
    public void testBatchUpdate_FailedMultiGetItemKeepsItsCause() throws Exception {
        Exception nodeClosed =
                new SendRequestTransportException(
                        null,
                        "indices:data/read/mget[shard][s]",
                        new NodeClosedException((DiscoveryNode) null));
        MultiGetResponse mgetResponse =
                new MultiGetResponse(
                        new MultiGetItemResponse[] {
                            new MultiGetItemResponse(
                                    null, new MultiGetResponse.Failure(INDEX_NAME, "R1", nodeClosed))
                        });
        PlainActionFuture<MultiGetResponse> mgetFuture = PlainActionFuture.newFuture();
        mgetFuture.onResponse(mgetResponse);
        when(this.client.multiGet(any(MultiGetRequest.class))).thenReturn(mgetFuture);
        List<ContentIndex.UpdateTask> tasks =
                List.of(
                        new ContentIndex.UpdateTask(
                                "R1", List.of(new Operation("replace", "/document/title", null, "Updated")), 101L));

        IOException e =
                LuceneTestCase.expectThrows(IOException.class, () -> this.contentIndex.batchUpdate(tasks));

        Assert.assertSame(nodeClosed, e.getCause());
        Assert.assertTrue(NodeShutdown.isShutdownFailure(e));
        verify(this.client, never()).bulk(any(BulkRequest.class));
    }

    /** Stubs the MultiGet that opens batchUpdate with one stored source per distinct document. */
    private void stubMultiGetSources(String... sources) {
        MultiGetItemResponse[] items = new MultiGetItemResponse[sources.length];
        for (int i = 0; i < sources.length; i++) {
            GetResponse getResp = mock(GetResponse.class);
            when(getResp.isExists()).thenReturn(true);
            when(getResp.getSourceAsBytesRef()).thenReturn(new BytesArray(sources[i]));
            MultiGetItemResponse item = mock(MultiGetItemResponse.class);
            when(item.isFailed()).thenReturn(false);
            when(item.getResponse()).thenReturn(getResp);
            items[i] = item;
        }
        MultiGetResponse mgetResponse = mock(MultiGetResponse.class);
        when(mgetResponse.getResponses()).thenReturn(items);
        PlainActionFuture<MultiGetResponse> future = PlainActionFuture.newFuture();
        future.onResponse(mgetResponse);
        when(this.client.multiGet(any(MultiGetRequest.class))).thenReturn(future);
    }

    private JsonNode indexedSource(BulkRequest bulk, int item) throws IOException {
        return this.mapper.readTree(((IndexRequest) bulk.requests().get(item)).source().utf8ToString());
    }

    /**
     * Two changes of the same document in one batch (issue #1632): the second applies on top of the
     * first instead of on the version fetched before the batch, and the document is fetched and
     * indexed once, with its last offset.
     */
    public void testBatchUpdate_SameDocumentTwice_AppliesChangesInOrder() throws Exception {
        this.stubMultiGetSources(
                "{\"type\":\"rule\",\"document\":{\"id\":\"R1\",\"tags\":[\"a\"]}}",
                "{\"type\":\"rule\",\"document\":{\"id\":\"R2\",\"title\":\"Rule 2\"}}");
        List<BulkRequest> sent =
                this.stubSyncBulkResponses(bulkResponseWith(successItem(0), successItem(1)));

        long result =
                this.contentIndex.batchUpdate(
                        List.of(
                                new ContentIndex.UpdateTask(
                                        "R1", List.of(new Operation("add", "/document/tags/1", null, "b")), 101L),
                                new ContentIndex.UpdateTask(
                                        "R2",
                                        List.of(new Operation("replace", "/document/title", null, "Updated")),
                                        102L),
                                new ContentIndex.UpdateTask(
                                        "R1", List.of(new Operation("add", "/document/tags/2", null, "c")), 103L)));

        Assert.assertEquals(103L, result);
        ArgumentCaptor<MultiGetRequest> mget = ArgumentCaptor.forClass(MultiGetRequest.class);
        verify(this.client).multiGet(mget.capture());
        Assert.assertEquals(2, mget.getValue().getItems().size());

        Assert.assertEquals(1, sent.size());
        Assert.assertEquals(2, sent.get(0).numberOfActions());
        // R1 is indexed after its last change, so after R2.
        Assert.assertEquals("R2", sent.get(0).requests().get(0).id());
        Assert.assertEquals("R1", sent.get(0).requests().get(1).id());
        JsonNode r1 = this.indexedSource(sent.get(0), 1);
        Assert.assertEquals(
                this.mapper.readTree("[\"a\",\"b\",\"c\"]"), r1.get("document").get("tags"));
        Assert.assertEquals(103L, r1.get("offset").asLong());
    }

    /**
     * A change that does not fit its document fails the batch with that change's offset and document,
     * not the last task's, and nothing is indexed.
     */
    public void testBatchUpdate_PatchFailureReportsTheFailingChange() throws Exception {
        this.stubMultiGetSources(
                "{\"type\":\"rule\",\"document\":{\"id\":\"R1\",\"title\":\"Rule 1\"}}",
                "{\"type\":\"rule\",\"document\":{\"id\":\"R2\",\"title\":\"Rule 2\"}}");
        List<BulkRequest> sent = this.stubSyncBulkResponses(bulkResponseWith(successItem(0)));

        ContentIndex.PatchException e =
                expectThrows(
                        ContentIndex.PatchException.class,
                        () ->
                                this.contentIndex.batchUpdate(
                                        List.of(
                                                new ContentIndex.UpdateTask(
                                                        "R1",
                                                        List.of(new Operation("replace", "/document/title", null, "U")),
                                                        101L),
                                                new ContentIndex.UpdateTask(
                                                        "R2",
                                                        List.of(new Operation("add", "/document/missing/child", null, "x")),
                                                        102L),
                                                new ContentIndex.UpdateTask(
                                                        "R1",
                                                        List.of(new Operation("replace", "/document/title", null, "V")),
                                                        103L))));

        Assert.assertEquals("R2", e.getId());
        Assert.assertEquals(Long.valueOf(102L), e.getOffset());
        Assert.assertEquals(
                "operation 0 (add /document/missing/child): Missing field \"missing\"", e.getMessage());
        Assert.assertTrue(sent.isEmpty());
    }

    /**
     * A change to a document that does not exist is a content error too: it fails with the first
     * change of that document, and nothing is indexed.
     */
    public void testBatchUpdate_MissingDocumentReportsItsFirstChange() throws Exception {
        GetResponse missing = mock(GetResponse.class);
        when(missing.isExists()).thenReturn(false);
        MultiGetItemResponse item = mock(MultiGetItemResponse.class);
        when(item.isFailed()).thenReturn(false);
        when(item.getResponse()).thenReturn(missing);
        MultiGetResponse mgetResponse = mock(MultiGetResponse.class);
        when(mgetResponse.getResponses()).thenReturn(new MultiGetItemResponse[] {item});
        PlainActionFuture<MultiGetResponse> future = PlainActionFuture.newFuture();
        future.onResponse(mgetResponse);
        when(this.client.multiGet(any(MultiGetRequest.class))).thenReturn(future);

        ContentIndex.PatchException e =
                expectThrows(
                        ContentIndex.PatchException.class,
                        () -> this.contentIndex.batchUpdate(updateTasks("R1", "R1")));

        Assert.assertEquals("R1", e.getId());
        Assert.assertEquals(Long.valueOf(100L), e.getOffset());
        Assert.assertEquals("the document was not found", e.getMessage());
        verify(this.client, times(0)).bulk(any(BulkRequest.class));
    }

    /** A change at or below the stored offset is already in the document and is skipped. */
    public void testBatchUpdate_SkipsChangesOlderThanTheStoredOffset() throws Exception {
        this.stubMultiGetSources(
                "{\"type\":\"rule\",\"document\":{\"id\":\"R1\",\"title\":\"Rule 1\"},\"offset\":105}");

        long result =
                this.contentIndex.batchUpdate(
                        List.of(
                                new ContentIndex.UpdateTask(
                                        "R1",
                                        // Would fail if applied: the document has no "missing" field.
                                        List.of(new Operation("remove", "/document/missing", null, null)),
                                        101L)));

        Assert.assertEquals(101L, result);
        verify(this.client, times(0)).bulk(any(BulkRequest.class));
    }

    /**
     * A CVE change patches the CTI content under {@code document}, and the stored document keeps the
     * {@code type} and {@code offset} at its root, as a snapshot load stores them.
     */
    public void testBatchUpdate_CveKeepsTypeAtRoot() throws Exception {
        ContentIndex cveIndex = new ContentIndex(this.client, Constants.INDEX_CVES, MAPPINGS_PATH);
        this.stubMultiGetSources(
                "{\"document\":{\"cveMetadata\":{\"cveId\":\"CVE-2026-0001\",\"state\":\"PUBLISHED\"}},"
                        + "\"offset\":900,\"type\":\"CVE\"}");
        List<BulkRequest> sent = this.stubSyncBulkResponses(bulkResponseWith(successItem(0)));

        cveIndex.batchUpdate(
                List.of(
                        new ContentIndex.UpdateTask(
                                "CVE-2026-0001",
                                List.of(new Operation("replace", "/cveMetadata/state", null, "REJECTED")),
                                1001L)));

        Assert.assertEquals(
                this.mapper.readTree(
                        "{\"document\":{\"cveMetadata\":{\"cveId\":\"CVE-2026-0001\",\"state\":\"REJECTED\"}},"
                                + "\"offset\":1001,\"type\":\"CVE\"}"),
                this.indexedSource(sent.get(0), 0));
    }

    /** A CVE that lost its {@code type} to an earlier update gets it back from its ID. */
    public void testBatchUpdate_CveWithoutTypeGetsItFromItsId() throws Exception {
        ContentIndex cveIndex = new ContentIndex(this.client, Constants.INDEX_CVES, MAPPINGS_PATH);
        this.stubMultiGetSources(
                "{\"document\":{\"cveMetadata\":{\"state\":\"PUBLISHED\"}},\"offset\":900}");
        List<BulkRequest> sent = this.stubSyncBulkResponses(bulkResponseWith(successItem(0)));

        cveIndex.batchUpdate(
                List.of(
                        new ContentIndex.UpdateTask(
                                "TID-0001",
                                List.of(new Operation("replace", "/cveMetadata/state", null, "REJECTED")),
                                1001L)));

        Assert.assertEquals("TID", this.indexedSource(sent.get(0), 0).get("type").asText());
    }

    /** A long CVE description with text outside ASCII, as CTI publishes some of them. */
    private static final String LONG_DESCRIPTION = "Café ’quoted’ 漢字 😀 " + "x".repeat(200_000);

    /** Asserts the source is backed by an array of exactly its own length. */
    private static void assertExactlySized(IndexRequest request) {
        BytesRef ref = request.source().toBytesRef();
        Assert.assertEquals("source offset", 0, ref.offset);
        Assert.assertEquals("source array length", ref.length, ref.bytes.length);
    }

    /**
     * A batch indexes each document as UTF-8 bytes of its own length. A string source was re-encoded
     * into an array of three bytes per character, so every document over about 175,000 characters
     * became an allocation of more than half a G1 region of a 2 GB heap. Text outside ASCII keeps its
     * value through the update.
     */
    public void testBatchUpdate_IndexesExactlySizedSources() throws Exception {
        ContentIndex cveIndex = new ContentIndex(this.client, Constants.INDEX_CVES, MAPPINGS_PATH);
        ObjectNode stored =
                (ObjectNode)
                        this.mapper.readTree(
                                "{\"document\":{\"cveMetadata\":{\"state\":\"PUBLISHED\"},"
                                        + "\"containers\":{\"cna\":{\"descriptions\":[{\"value\":\"\"}]}}},"
                                        + "\"offset\":900,\"type\":\"CVE\"}");
        ((ObjectNode) stored.at("/document/containers/cna/descriptions/0"))
                .put("value", LONG_DESCRIPTION);
        this.stubMultiGetSources(stored.toString());
        List<BulkRequest> sent = this.stubSyncBulkResponses(bulkResponseWith(successItem(0)));

        cveIndex.batchUpdate(
                List.of(
                        new ContentIndex.UpdateTask(
                                "CVE-2026-0002",
                                List.of(new Operation("replace", "/cveMetadata/state", null, "REJECTED")),
                                1001L)));

        IndexRequest request = (IndexRequest) sent.get(0).requests().get(0);
        assertExactlySized(request);
        JsonNode indexed = this.indexedSource(sent.get(0), 0);
        Assert.assertEquals(
                LONG_DESCRIPTION, indexed.at("/document/containers/cna/descriptions/0/value").asText());
        Assert.assertEquals("REJECTED", indexed.at("/document/cveMetadata/state").asText());
    }

    /** A document created by an incremental update is indexed as UTF-8 bytes of its own length. */
    public void testCreate_IndexesExactlySizedSource() throws Exception {
        ContentIndex cveIndex = new ContentIndex(this.client, Constants.INDEX_CVES, MAPPINGS_PATH);
        ObjectNode payload =
                (ObjectNode)
                        this.mapper.readTree(
                                "{\"type\":\"CVE\",\"offset\":1001,\"document\":{\"dataType\":\"CVE_RECORD\"}}");
        ((ObjectNode) payload.get(Constants.KEY_DOCUMENT)).put("description", LONG_DESCRIPTION);
        PlainActionFuture<IndexResponse> indexFuture = PlainActionFuture.newFuture();
        indexFuture.onResponse(this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(indexFuture);

        cveIndex.create("CVE-2026-0003", payload);

        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client).index(captor.capture());
        assertExactlySized(captor.getValue());
        JsonNode indexed = this.mapper.readTree(captor.getValue().source().utf8ToString());
        Assert.assertEquals(LONG_DESCRIPTION, indexed.at("/document/description").asText());
    }

    /** An IoC as the catalog sync creates it. */
    private static final String CREATED_IOC =
            "{\"type\":\"ioc\",\"document\":{\"id\":\"ioc-a\",\"name\":\"203.0.113.7\"}}";

    /**
     * The write of a document the catalog sync creates is waited for again when it has not answered
     * in time, and sent once, without a refresh.
     */
    public void testCreate_WaitsAgainForAWriteThatHasNotAnswered() throws Exception {
        ActionFuture<IndexResponse> indexFuture = ContentIndexTests.lateFuture(1, this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(indexFuture);

        this.contentIndex.create("ioc-a", this.mapper.readTree(CREATED_IOC));

        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client).index(captor.capture());
        IndexRequest request = captor.getValue();
        Assert.assertEquals(INDEX_NAME, request.index());
        Assert.assertEquals("ioc-a", request.id());
        Assert.assertEquals(WriteRequest.RefreshPolicy.NONE, request.getRefreshPolicy());
        verify(indexFuture, times(2)).get(anyLong(), any(TimeUnit.class));
    }

    /**
     * A create the cluster shed under load is re-submitted, as an update is, with a request built for
     * the new attempt.
     */
    public void testCreate_ResubmitsAWriteTheClusterShed() throws Exception {
        PlainActionFuture<IndexResponse> shed = PlainActionFuture.newFuture();
        shed.onFailure(ContentIndexTests.parentBreakerTrip());
        PlainActionFuture<IndexResponse> indexed = PlainActionFuture.newFuture();
        indexed.onResponse(this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(shed).thenReturn(indexed);

        this.contentIndex.create("ioc-a", this.mapper.readTree(CREATED_IOC));

        ArgumentCaptor<IndexRequest> captor = ArgumentCaptor.forClass(IndexRequest.class);
        verify(this.client, times(2)).index(captor.capture());
        Assert.assertNotSame(captor.getAllValues().get(0), captor.getAllValues().get(1));
        Assert.assertEquals("ioc-a", captor.getAllValues().get(1).id());
    }

    /** A create the cluster rejects for its content fails at once: sending it again cannot help. */
    public void testCreate_DoesNotRetryAFailureOfTheRequestItself() throws Exception {
        PlainActionFuture<IndexResponse> rejected = PlainActionFuture.newFuture();
        rejected.onFailure(new MapperParsingException("failed to parse field [document.name]"));
        when(this.client.index(any(IndexRequest.class))).thenReturn(rejected);
        JsonNode payload = this.mapper.readTree(CREATED_IOC);

        ExecutionException e =
                LuceneTestCase.expectThrows(
                        ExecutionException.class, () -> this.contentIndex.create("ioc-a", payload));

        Assert.assertTrue(e.getCause() instanceof MapperParsingException);
        verify(this.client).index(any(IndexRequest.class));
    }

    /**
     * Documents whose last change is done are written when the bulk reaches the size limit, before a
     * later change of the batch fails; the retry then skips them through the offset guard.
     */
    public void testBatchUpdate_FlushesFinishedDocumentsBeforeALaterFailure() throws Exception {
        PluginSettings.resetForTesting();
        PluginSettings.getInstance(
                Settings.builder().put("plugins.content_manager.max_bulk_bytes", 1024 * 1024).build());
        try {
            ContentIndex index = new ContentIndex(this.client, INDEX_NAME, MAPPINGS_PATH);
            String big = "x".repeat(1100 * 1024);
            this.stubMultiGetSources(
                    "{\"type\":\"rule\",\"document\":{\"id\":\"R1\",\"blob\":\"" + big + "\"}}",
                    "{\"type\":\"rule\",\"document\":{\"id\":\"R2\",\"blob\":\"" + big + "\"}}",
                    "{\"type\":\"rule\",\"document\":{\"id\":\"R3\",\"title\":\"Rule 3\"}}");
            List<BulkRequest> sent = this.stubSyncBulkResponses(bulkResponseWith(successItem(0)));

            ContentIndex.PatchException e =
                    expectThrows(
                            ContentIndex.PatchException.class,
                            () ->
                                    index.batchUpdate(
                                            List.of(
                                                    new ContentIndex.UpdateTask(
                                                            "R1", List.of(new Operation("add", "/document/v", null, 1)), 101L),
                                                    new ContentIndex.UpdateTask(
                                                            "R2", List.of(new Operation("add", "/document/v", null, 2)), 102L),
                                                    new ContentIndex.UpdateTask(
                                                            "R3",
                                                            List.of(new Operation("remove", "/document/missing", null, null)),
                                                            103L))));

            Assert.assertEquals(Long.valueOf(103L), e.getOffset());
            Assert.assertEquals(2, sent.size());
            Assert.assertEquals("R1", sent.get(0).requests().get(0).id());
            Assert.assertEquals("R2", sent.get(1).requests().get(0).id());
            Assert.assertEquals(101L, this.indexedSource(sent.get(0), 0).get("offset").asLong());
        } finally {
            PluginSettings.resetForTesting();
            PluginSettings.getInstance(Settings.EMPTY);
        }
    }

    /**
     * After a blue/green swap the alias points at the "-b" slot: clearing deletes and recreates that
     * index, not the default "-a" one, which would leave the alias with two write indices.
     */
    public void testClear_RecreatesTheIndexBehindTheAlias() throws Exception {
        ContentIndex index = new ContentIndex(this.client, "test-alias", RULES_MAPPINGS_PATH);
        when(this.client
                        .admin()
                        .indices()
                        .prepareGetIndex()
                        .setIndices("test-alias")
                        .get()
                        .getIndices())
                .thenReturn(new String[] {"test-alias-b"});
        when(this.client.admin().indices().prepareExists(anyString()).get().isExists())
                .thenReturn(true);
        when(this.client.admin().indices().prepareDelete(anyString()))
                .thenReturn(mock(DeleteIndexRequestBuilder.class));

        index.clear();

        verify(this.client.admin().indices()).prepareDelete("test-alias-b");
        verify(this.client.admin().indices(), times(0)).prepareDelete("test-alias-a");
        ArgumentCaptor<CreateIndexRequest> created = ArgumentCaptor.forClass(CreateIndexRequest.class);
        verify(this.client.admin().indices()).create(created.capture());
        Assert.assertEquals("test-alias-b", created.getValue().index());
    }

    /** Without an alias to resolve, clearing recreates the default "-a" slot. */
    public void testClear_DefaultsToTheFirstSlotWithoutAlias() throws Exception {
        ContentIndex index = new ContentIndex(this.client, "test-alias", RULES_MAPPINGS_PATH);
        when(this.client.admin().indices().prepareGetIndex().setIndices("test-alias").get())
                .thenThrow(new IndexNotFoundException("test-alias"));
        when(this.client.admin().indices().prepareExists(anyString()).get().isExists())
                .thenReturn(false);
        when(this.client.admin().indices().prepareDelete(anyString()))
                .thenReturn(mock(DeleteIndexRequestBuilder.class));

        index.clear();

        ArgumentCaptor<CreateIndexRequest> created = ArgumentCaptor.forClass(CreateIndexRequest.class);
        verify(this.client.admin().indices()).create(created.capture());
        Assert.assertEquals("test-alias-a", created.getValue().index());
    }

    /**
     * The vulnerabilities index, live or shadow, is created with {@code best_compression}: the {@code
     * zstd} stored-fields writer copies each chunk it compresses into a new array, and the large CVE
     * documents make many of those copies humongous on a 2 GB heap. Other content indices keep {@code
     * zstd}.
     */
    public void testCreateIndex_VulnerabilitiesUseBestCompression() throws Exception {
        PlainActionFuture<CreateIndexResponse> response = PlainActionFuture.newFuture();
        response.onResponse(new CreateIndexResponse(false, false, Constants.INDEX_CVES));
        when(this.client.admin().indices().create(any(CreateIndexRequest.class))).thenReturn(response);
        String cveMappings = "/mappings/cti-cve-mappings.json";
        new ContentIndex(this.client, Constants.INDEX_CVES, cveMappings).createIndex();
        new ContentIndex(this.client, Constants.INDEX_CVES, Constants.INDEX_CVES + "-b", cveMappings)
                .createShadowIndex();
        new ContentIndex(this.client, Constants.INDEX_RULES, RULES_MAPPINGS_PATH).createIndex();

        ArgumentCaptor<CreateIndexRequest> created = ArgumentCaptor.forClass(CreateIndexRequest.class);
        verify(this.client.admin().indices(), times(3)).create(created.capture());
        List<CreateIndexRequest> requests = created.getAllValues();
        Assert.assertEquals("best_compression", requests.get(0).settings().get("index.codec"));
        Assert.assertEquals("best_compression", requests.get(1).settings().get("index.codec"));
        Assert.assertEquals("zstd", requests.get(2).settings().get("index.codec"));
    }

    /** Test that update retries on CircuitBreakingException from GET and succeeds. */
    public void testUpdate_RetriesOnCircuitBreakerException() throws Exception {
        String id = "retry-test-id";

        String originalDocJson =
                "{"
                        + "\"type\": \"rule\","
                        + "\"document\": {"
                        + "  \"id\": \"R1\","
                        + "  \"title\": \"Test Rule\""
                        + "}"
                        + "}";

        // First GET fails with CircuitBreakingException, second succeeds
        PlainActionFuture<GetResponse> failFuture = PlainActionFuture.newFuture();
        failFuture.onFailure(
                new CircuitBreakingException(
                        "Data too large", 100, 50, CircuitBreaker.Durability.TRANSIENT));

        PlainActionFuture<GetResponse> successFuture = PlainActionFuture.newFuture();
        successFuture.onResponse(this.getResponse);

        when(this.client.get(any(GetRequest.class))).thenReturn(failFuture).thenReturn(successFuture);
        when(this.getResponse.isExists()).thenReturn(true);
        when(this.getResponse.getSourceAsBytesRef()).thenReturn(new BytesArray(originalDocJson));

        PlainActionFuture<IndexResponse> indexFuture = PlainActionFuture.newFuture();
        indexFuture.onResponse(this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(indexFuture);

        List<Operation> operations = new ArrayList<>();
        operations.add(new Operation("replace", "/document/title", null, "Updated"));

        this.contentIndex.update(id, operations, 10L);

        verify(this.client, times(2)).get(any(GetRequest.class));
        verify(this.client).index(any(IndexRequest.class));
    }

    // ---------------------------------------------------------------------
    // executeBulk: load shedding must be retried, never silently dropped.
    // ---------------------------------------------------------------------

    /**
     * Delays the code asked the scheduler for, in order, recorded by {@link
     * #runScheduledTasksInline()}.
     */
    private final List<Long> scheduledDelaysMs = new ArrayList<>();

    /** Makes the scheduler run the retry inline, so backoff does not slow the tests down. */
    private void runScheduledTasksInline() {
        when(this.client.threadPool().schedule(any(Runnable.class), any(TimeValue.class), anyString()))
                .thenAnswer(
                        invocation -> {
                            ContentIndexTests.this.scheduledDelaysMs.add(
                                    invocation.getArgument(1, TimeValue.class).millis());
                            invocation.getArgument(0, Runnable.class).run();
                            return null;
                        });
    }

    private static BulkResponse bulkResponseWith(BulkItemResponse... items) {
        return new BulkResponse(items, 1L);
    }

    private static BulkItemResponse successItem(int id) {
        return new BulkItemResponse(id, DocWriteRequest.OpType.INDEX, mock(IndexResponse.class));
    }

    private static BulkItemResponse shedItem(int id, String docId) {
        return new BulkItemResponse(
                id,
                DocWriteRequest.OpType.INDEX,
                new BulkItemResponse.Failure(
                        INDEX_NAME,
                        docId,
                        new CircuitBreakingException(
                                "Data too large", 100, 50, CircuitBreaker.Durability.TRANSIENT)));
    }

    private static BulkItemResponse rejectedItem(int id, String docId) {
        return new BulkItemResponse(
                id,
                DocWriteRequest.OpType.INDEX,
                new BulkItemResponse.Failure(
                        INDEX_NAME,
                        docId,
                        new IllegalArgumentException("mapper error"),
                        RestStatus.BAD_REQUEST));
    }

    private static BulkRequest bulkOf(String... ids) {
        BulkRequest request = new BulkRequest();
        for (String id : ids) {
            request.add(new IndexRequest(INDEX_NAME).id(id).source("{}", XContentType.JSON));
        }
        return request;
    }

    /** Answers client.bulk() with the given responses in order, capturing each request. */
    private List<BulkRequest> stubBulkResponses(BulkResponse... responses) {
        List<BulkRequest> captured = new ArrayList<>();
        AtomicInteger call = new AtomicInteger();
        doAnswer(
                        invocation -> {
                            captured.add(invocation.getArgument(0, BulkRequest.class));
                            int index = Math.min(call.getAndIncrement(), responses.length - 1);
                            invocation.getArgument(1, ActionListener.class).onResponse(responses[index]);
                            return null;
                        })
                .when(this.client)
                .bulk(any(BulkRequest.class), any(ActionListener.class));
        return captured;
    }

    /**
     * A circuit breaker trip is the cluster shedding load, not a bad document: only the shed item is
     * re-submitted, and nothing is reported as dropped once the retry lands.
     */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_RetriesShedItemsAndKeepsThem() throws Exception {
        this.runScheduledTasksInline();
        List<BulkRequest> sent =
                this.stubBulkResponses(
                        bulkResponseWith(successItem(0), shedItem(1, "CVE-2024-7295")),
                        bulkResponseWith(successItem(0)));

        this.contentIndex.executeBulk(bulkOf("CVE-2024-0001", "CVE-2024-7295"));

        Assert.assertEquals(2, sent.size());
        // Only the shed document is retried, not the whole batch.
        Assert.assertEquals(1, sent.get(1).numberOfActions());
        Assert.assertEquals("CVE-2024-7295", sent.get(1).requests().get(0).id());
        Assert.assertEquals(0L, this.contentIndex.getDroppedDocuments());
    }

    /** Once the retry budget is spent the documents are counted, so callers can refuse to commit. */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_CountsDroppedDocumentsWhenRetriesExhausted() throws Exception {
        this.runScheduledTasksInline();
        List<BulkRequest> sent = this.stubBulkResponses(bulkResponseWith(shedItem(0, "CVE-2024-7295")));

        this.contentIndex.executeBulk(bulkOf("CVE-2024-7295"));

        // Initial attempt plus MAX_BULK_RETRIES.
        Assert.assertEquals(4, sent.size());
        Assert.assertEquals(1L, this.contentIndex.getDroppedDocuments());
    }

    /** A rejected document is not load shedding: retrying cannot help, so it is dropped at once. */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_DoesNotRetryNonRetryableFailures() throws Exception {
        this.runScheduledTasksInline();
        List<BulkRequest> sent =
                this.stubBulkResponses(bulkResponseWith(rejectedItem(0, "CVE-2024-7295")));

        this.contentIndex.executeBulk(bulkOf("CVE-2024-7295"));

        Assert.assertEquals(1, sent.size());
        Assert.assertEquals(1L, this.contentIndex.getDroppedDocuments());
    }

    /**
     * The concurrency permit must be released on every terminal path, otherwise {@code
     * waitForPendingUpdates} deadlocks and the snapshot load never finishes.
     */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_ReleasesPermitAfterRetriesExhausted() throws Exception {
        this.runScheduledTasksInline();
        this.stubBulkResponses(bulkResponseWith(shedItem(0, "CVE-2024-7295")));

        this.contentIndex.executeBulk(bulkOf("CVE-2024-7295"));
        this.contentIndex.waitForPendingUpdates();

        Assert.assertEquals(1L, this.contentIndex.getDroppedDocuments());
    }

    /** The counter is per-load, so a fresh snapshot run starts from a clean tally. */
    @SuppressWarnings("unchecked")
    public void testResetDroppedDocuments() throws Exception {
        this.runScheduledTasksInline();
        this.stubBulkResponses(bulkResponseWith(rejectedItem(0, "CVE-2024-7295")));

        this.contentIndex.executeBulk(bulkOf("CVE-2024-7295"));
        Assert.assertEquals(1L, this.contentIndex.getDroppedDocuments());

        this.contentIndex.resetDroppedDocuments();
        Assert.assertEquals(0L, this.contentIndex.getDroppedDocuments());
    }

    // ---------------------------------------------------------------------
    // batchUpdate: the consumer sync must survive the cluster shedding a
    // write, and must never advance its offset past a document it dropped.
    // ---------------------------------------------------------------------

    private static CircuitBreakingException parentBreakerTrip() {
        return new CircuitBreakingException(
                "[parent] Data too large", 100, 50, CircuitBreaker.Durability.TRANSIENT);
    }

    /** Stubs the MultiGet that opens batchUpdate with one existing document per id. */
    private void stubMultiGet(String... ids) {
        PlainActionFuture<MultiGetResponse> future = PlainActionFuture.newFuture();
        future.onResponse(multiGetResponseFor(ids));
        when(this.client.multiGet(any(MultiGetRequest.class))).thenReturn(future);
    }

    private static MultiGetResponse multiGetResponseFor(String... ids) {
        MultiGetItemResponse[] items = new MultiGetItemResponse[ids.length];
        for (int i = 0; i < ids.length; i++) {
            GetResponse getResp = mock(GetResponse.class);
            when(getResp.isExists()).thenReturn(true);
            when(getResp.getSourceAsBytesRef())
                    .thenReturn(
                            new BytesArray(
                                    "{\"type\":\"rule\",\"document\":{\"id\":\""
                                            + ids[i]
                                            + "\",\"title\":\"Rule\"}}"));
            MultiGetItemResponse item = mock(MultiGetItemResponse.class);
            when(item.isFailed()).thenReturn(false);
            when(item.getResponse()).thenReturn(getResp);
            items[i] = item;
        }
        MultiGetResponse mgetResponse = mock(MultiGetResponse.class);
        when(mgetResponse.getResponses()).thenReturn(items);
        return mgetResponse;
    }

    /** Answers the synchronous {@code client.bulk(request)} with the given responses, in order. */
    private List<BulkRequest> stubSyncBulkResponses(BulkResponse... responses) {
        List<BulkRequest> captured = new ArrayList<>();
        AtomicInteger call = new AtomicInteger();
        doAnswer(
                        invocation -> {
                            captured.add(invocation.getArgument(0, BulkRequest.class));
                            int index = Math.min(call.getAndIncrement(), responses.length - 1);
                            PlainActionFuture<BulkResponse> future = PlainActionFuture.newFuture();
                            future.onResponse(responses[index]);
                            return future;
                        })
                .when(this.client)
                .bulk(any(BulkRequest.class));
        return captured;
    }

    private static List<ContentIndex.UpdateTask> updateTasks(String... ids) {
        List<ContentIndex.UpdateTask> tasks = new ArrayList<>();
        for (int i = 0; i < ids.length; i++) {
            tasks.add(
                    new ContentIndex.UpdateTask(
                            ids[i],
                            List.of(new Operation("replace", "/document/title", null, "Updated")),
                            100L + i));
        }
        return tasks;
    }

    /**
     * A parent circuit breaker trip on one bulk item is the cluster shedding load, exactly as on the
     * index path: only the shed document is re-submitted and the consumer reaches its offset.
     */
    public void testBatchUpdate_RetriesShedBulkItemsAndSucceeds() throws Exception {
        this.stubMultiGet("R1", "R2");
        List<BulkRequest> sent =
                this.stubSyncBulkResponses(
                        bulkResponseWith(successItem(0), shedItem(1, "R2")), bulkResponseWith(successItem(0)));

        long result;
        try (CapturingAppender logs = CapturingAppender.attach(ContentIndex.class)) {
            result = this.contentIndex.batchUpdate(updateTasks("R1", "R2"));

            // A shed write that the retry lands is a WARN, not the ERROR that aborted the sync.
            Assert.assertEquals(1L, logs.count(Level.WARN));
            Assert.assertEquals(0L, logs.count(Level.ERROR));
        }

        Assert.assertEquals(101L, result);
        Assert.assertEquals(2, sent.size());
        // Only the shed document is retried, not the whole batch.
        Assert.assertEquals(1, sent.get(1).numberOfActions());
        Assert.assertEquals("R2", sent.get(1).requests().get(0).id());
    }

    /**
     * A rejected document is not load shedding. Retrying cannot help, and the offset must not be
     * committed, so the batch aborts and the caller checkpoints at the last applied offset.
     */
    public void testBatchUpdate_AbortsOnPermanentBulkFailure() throws Exception {
        this.stubMultiGet("R1");
        List<BulkRequest> sent = this.stubSyncBulkResponses(bulkResponseWith(rejectedItem(0, "R1")));

        IOException thrown =
                expectThrows(IOException.class, () -> this.contentIndex.batchUpdate(updateTasks("R1")));

        Assert.assertTrue(thrown.getMessage().contains("R1"));
        Assert.assertEquals(1, sent.size());
    }

    /**
     * The retry budget is finite: if the cluster is still shedding once it is spent, the batch aborts
     * rather than dropping the documents, because batchUpdate's return value is committed.
     */
    public void testBatchUpdate_AbortsWhenClusterKeepsSheddingTheBulk() throws Exception {
        this.stubMultiGet("R1");
        List<BulkRequest> sent = this.stubSyncBulkResponses(bulkResponseWith(shedItem(0, "R1")));

        IOException thrown =
                expectThrows(IOException.class, () -> this.contentIndex.batchUpdate(updateTasks("R1")));

        Assert.assertTrue(thrown.getMessage().contains("still shedding"));
        // Initial attempt plus the three retries.
        Assert.assertEquals(4, sent.size());
    }

    /**
     * The read that opens batchUpdate is shed by the same breaker as the write, and aborts the sync
     * just as readily, so it is retried too.
     */
    public void testBatchUpdate_RetriesShedMultiGet() throws Exception {
        PlainActionFuture<MultiGetResponse> shed = PlainActionFuture.newFuture();
        shed.onFailure(parentBreakerTrip());
        PlainActionFuture<MultiGetResponse> ok = PlainActionFuture.newFuture();
        ok.onResponse(multiGetResponseFor("R1"));
        when(this.client.multiGet(any(MultiGetRequest.class))).thenReturn(shed).thenReturn(ok);

        this.stubSyncBulkResponses(bulkResponseWith(successItem(0)));

        long result = this.contentIndex.batchUpdate(updateTasks("R1"));

        Assert.assertEquals(100L, result);
        verify(this.client, times(2)).multiGet(any(MultiGetRequest.class));
    }

    /**
     * A whole bulk request rejected before any item is evaluated is the same condition as a shed
     * item, and is re-submitted rather than aborting the sync.
     */
    public void testBatchUpdate_RetriesWhenWholeBulkRequestIsRejected() throws Exception {
        this.stubMultiGet("R1");

        PlainActionFuture<BulkResponse> shed = PlainActionFuture.newFuture();
        shed.onFailure(parentBreakerTrip());
        PlainActionFuture<BulkResponse> ok = PlainActionFuture.newFuture();
        ok.onResponse(bulkResponseWith(successItem(0)));
        when(this.client.bulk(any(BulkRequest.class))).thenReturn(shed).thenReturn(ok);

        long result = this.contentIndex.batchUpdate(updateTasks("R1"));

        Assert.assertEquals(100L, result);
        verify(this.client, times(2)).bulk(any(BulkRequest.class));
    }

    // ---------------------------------------------------------------------
    // A transient cluster-topology change must be retried too, and for long
    // enough to outlast a rolling restart (wazuh/wazuh-indexer#1913).
    // ---------------------------------------------------------------------

    /** An index recreated mid-load: the write resolved against a generation that no longer exists. */
    private static BulkItemResponse topologyItem(int id, String docId) {
        return new BulkItemResponse(
                id,
                DocWriteRequest.OpType.INDEX,
                new BulkItemResponse.Failure(INDEX_NAME, docId, new IndexNotFoundException(INDEX_NAME)));
    }

    /** The node holding the shard left the cluster as part of a rolling restart. */
    private static BulkItemResponse unavailableShardItem(int id, String docId) {
        return new BulkItemResponse(
                id,
                DocWriteRequest.OpType.INDEX,
                new BulkItemResponse.Failure(
                        INDEX_NAME,
                        docId,
                        new UnavailableShardsException(null, "primary shard is not active")));
    }

    /** The local node is shutting down: expected restart noise, never worth retrying. */
    private static BulkItemResponse nodeClosedItem(int id, String docId) {
        return new BulkItemResponse(
                id,
                DocWriteRequest.OpType.INDEX,
                new BulkItemResponse.Failure(INDEX_NAME, docId, mock(NodeClosedException.class)));
    }

    /**
     * Documents a stopping node could not write are still counted, so the load is not committed, but
     * logged at debug: the stop cut the load, the documents were not bad (wazuh-indexer#2029).
     */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_NodeClosedDropIsNotLoggedAsError() throws Exception {
        this.runScheduledTasksInline();
        this.stubBulkResponses(bulkResponseWith(nodeClosedItem(0, "CVE-0000-0001")));

        try (CapturingAppender logs = CapturingAppender.attach(ContentIndex.class)) {
            this.contentIndex.executeBulk(bulkOf("CVE-0000-0001"));

            Assert.assertEquals(0, logs.count(Level.ERROR));
        }
        Assert.assertEquals(1L, this.contentIndex.getDroppedDocuments());
    }

    /** A document the cluster rejects on a running node is still an error. */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_RejectedDropIsLoggedAsError() throws Exception {
        this.runScheduledTasksInline();
        this.stubBulkResponses(bulkResponseWith(rejectedItem(0, "CVE-0000-0001")));

        try (CapturingAppender logs = CapturingAppender.attach(ContentIndex.class)) {
            this.contentIndex.executeBulk(bulkOf("CVE-0000-0001"));

            Assert.assertEquals(1, logs.count(Level.ERROR));
        }
    }

    /**
     * A real rejection in the same response as node-closed failures is still an error: only a drop
     * made entirely of shutdown failures is logged at debug.
     */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_RejectionAmongNodeClosedDropsIsLoggedAsError() throws Exception {
        this.runScheduledTasksInline();
        this.stubBulkResponses(
                bulkResponseWith(nodeClosedItem(0, "CVE-0000-0001"), rejectedItem(1, "CVE-0000-0002")));

        try (CapturingAppender logs = CapturingAppender.attach(ContentIndex.class)) {
            this.contentIndex.executeBulk(bulkOf("CVE-0000-0001", "CVE-0000-0002"));

            Assert.assertEquals(1, logs.count(Level.ERROR));
        }
        Assert.assertEquals(2L, this.contentIndex.getDroppedDocuments());
    }

    /**
     * Once the node is stopping, a retryable failure is not retried: the retry would run on the
     * closing node. The operations are counted as dropped, so the load is not committed.
     */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_NoRetryWhileTheNodeStops() throws Exception {
        AbstractLifecycleComponent clusterService = NodeShutdownTests.idleComponent();
        NodeShutdown.watch(clusterService);
        clusterService.start();
        clusterService.stop();
        this.runScheduledTasksInline();
        List<BulkRequest> sent = this.stubBulkResponses(bulkResponseWith(shedItem(0, "CVE-0000-0001")));

        try (CapturingAppender logs = CapturingAppender.attach(ContentIndex.class)) {
            this.contentIndex.executeBulk(bulkOf("CVE-0000-0001"));

            Assert.assertEquals(0, logs.count(Level.ERROR));
            Assert.assertEquals(0, logs.count(Level.WARN));
        }
        Assert.assertEquals(1, sent.size());
        Assert.assertTrue(this.scheduledDelaysMs.isEmpty());
        Assert.assertEquals(1L, this.contentIndex.getDroppedDocuments());
    }

    /** An administrative write block: a 403, which must stay permanent. */
    private static BulkItemResponse forbiddenItem(int id, String docId) {
        return new BulkItemResponse(
                id,
                DocWriteRequest.OpType.INDEX,
                new BulkItemResponse.Failure(
                        INDEX_NAME,
                        docId,
                        new IllegalStateException("index write (api)"),
                        RestStatus.FORBIDDEN));
    }

    /**
     * The #1913 case: an index recreated mid-load is transient, so the batch is re-submitted rather
     * than dropped, and the retry re-resolves the index name onto the current generation.
     */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_RetriesIndexNotFoundInsteadOfDroppingTheSnapshot() throws Exception {
        this.runScheduledTasksInline();
        List<BulkRequest> sent =
                this.stubBulkResponses(
                        bulkResponseWith(successItem(0), topologyItem(1, "IOC-2")),
                        bulkResponseWith(successItem(0)));

        this.contentIndex.executeBulk(bulkOf("IOC-1", "IOC-2"));

        Assert.assertEquals(2, sent.size());
        Assert.assertEquals(1, sent.get(1).numberOfActions());
        Assert.assertEquals("IOC-2", sent.get(1).requests().get(0).id());
        Assert.assertEquals(0L, this.contentIndex.getDroppedDocuments());
    }

    /**
     * A topology change takes as long as a node restart to settle, so its budget must outlast one.
     * The shed schedule (1 s + 2 s + 4 s) expires long before a restarted node is back.
     */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_TopologyBudgetOutlastsARollingRestart() throws Exception {
        this.runScheduledTasksInline();
        List<BulkRequest> sent =
                this.stubBulkResponses(bulkResponseWith(unavailableShardItem(0, "IOC-1")));

        this.contentIndex.executeBulk(bulkOf("IOC-1"));

        // Initial attempt plus five retries, versus four attempts for a shed write.
        Assert.assertEquals(6, sent.size());
        Assert.assertEquals(List.of(5000L, 10000L, 20000L, 30000L, 30000L), this.scheduledDelaysMs);
        Assert.assertEquals(1L, this.contentIndex.getDroppedDocuments());
    }

    /** A batch holding both kinds of failure is retried on the schedule that outlasts both. */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_MixedBatchUsesTheTopologySchedule() throws Exception {
        this.runScheduledTasksInline();
        this.stubBulkResponses(
                bulkResponseWith(shedItem(0, "IOC-1"), unavailableShardItem(1, "IOC-2")));

        this.contentIndex.executeBulk(bulkOf("IOC-1", "IOC-2"));

        Assert.assertEquals(5000L, (long) this.scheduledDelaysMs.get(0));
        Assert.assertEquals(5, this.scheduledDelaysMs.size());
    }

    /**
     * The local node shutting down is expected restart noise, not a transient topology change:
     * retrying would only burn the budget while the node goes away.
     */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_DoesNotRetryNodeClosed() throws Exception {
        this.runScheduledTasksInline();
        List<BulkRequest> sent = this.stubBulkResponses(bulkResponseWith(nodeClosedItem(0, "IOC-1")));

        this.contentIndex.executeBulk(bulkOf("IOC-1"));

        Assert.assertEquals(1, sent.size());
        Assert.assertTrue(this.scheduledDelaysMs.isEmpty());
        Assert.assertEquals(1L, this.contentIndex.getDroppedDocuments());
    }

    /**
     * A cluster block is not classified by its exception type but by its status: an administrative
     * write block reports 403 and must stay permanent, unlike the 429 a flood-stage block reports.
     */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_DoesNotRetryForbiddenClusterBlock() throws Exception {
        this.runScheduledTasksInline();
        List<BulkRequest> sent = this.stubBulkResponses(bulkResponseWith(forbiddenItem(0, "IOC-1")));

        this.contentIndex.executeBulk(bulkOf("IOC-1"));

        Assert.assertEquals(1, sent.size());
        Assert.assertEquals(1L, this.contentIndex.getDroppedDocuments());
    }

    /**
     * The transport layer clears the entries of a request it has taken over, so a retry must be
     * rebuilt from operations captured before submission. Rebuilding from the submitted instance
     * re-sends a list of nulls, which the cluster rejects with {@code No support for request [null]},
     * losing the very batch the retry exists to save.
     */
    @SuppressWarnings("unchecked")
    public void testExecuteBulk_RetrySurvivesTheTransportClearingTheRequest() throws Exception {
        this.runScheduledTasksInline();
        List<BulkRequest> sent = new ArrayList<>();
        AtomicInteger call = new AtomicInteger();
        doAnswer(
                        invocation -> {
                            BulkRequest request = invocation.getArgument(0, BulkRequest.class);
                            sent.add(request);
                            ActionListener<BulkResponse> listener =
                                    invocation.getArgument(1, ActionListener.class);
                            if (call.getAndIncrement() == 0) {
                                // What the transport does to a request it has taken over.
                                request.requests().replaceAll(operation -> null);
                                listener.onFailure(
                                        new UnavailableShardsException(null, "primary shard is not active"));
                            } else {
                                listener.onResponse(bulkResponseWith(successItem(0), successItem(1)));
                            }
                            return null;
                        })
                .when(this.client)
                .bulk(any(BulkRequest.class), any(ActionListener.class));

        this.contentIndex.executeBulk(bulkOf("IOC-1", "IOC-2"));

        Assert.assertEquals(2, sent.size());
        Assert.assertEquals(2, sent.get(1).numberOfActions());
        Assert.assertFalse(
                "the retry must not carry cleared entries", sent.get(1).requests().contains(null));
        Assert.assertEquals(0L, this.contentIndex.getDroppedDocuments());
    }

    /** The batched-update path routes a topology failure through the longer schedule as well. */
    public void testBatchUpdate_RetriesTopologyFailureOnTheLongerBudget() throws Exception {
        this.stubMultiGet("R1");
        List<BulkRequest> sent =
                this.stubSyncBulkResponses(
                        bulkResponseWith(topologyItem(0, "R1")), bulkResponseWith(successItem(0)));

        long startMs = System.currentTimeMillis();
        long result = this.contentIndex.batchUpdate(updateTasks("R1"));
        long elapsedMs = System.currentTimeMillis() - startMs;

        Assert.assertEquals(100L, result);
        Assert.assertEquals(2, sent.size());
        // The topology schedule opens at 5 s, not the shed schedule's 1 s.
        Assert.assertTrue("elapsed was " + elapsedMs + "ms", elapsedMs >= 5000);
    }

    // ---------------------------------------------------------------------
    // A request that has not answered within the client timeout is still in
    // flight: it is waited for again, never sent a second time.
    // ---------------------------------------------------------------------

    /**
     * Builds the future of a request that answers late: the first {@code timeouts} waits for it run
     * out, and the next one returns the response.
     */
    @SuppressWarnings("unchecked")
    private static <T> ActionFuture<T> lateFuture(int timeouts, T response) throws Exception {
        ActionFuture<T> future = mock(ActionFuture.class);
        OngoingStubbing<T> stubbing = when(future.get(anyLong(), any(TimeUnit.class)));
        for (int i = 0; i < timeouts; i++) {
            stubbing = stubbing.thenThrow(new TimeoutException("Timeout waiting for task."));
        }
        stubbing.thenReturn(response);
        return future;
    }

    /** Builds the future of a request that never answers: every wait for it runs out. */
    @SuppressWarnings("unchecked")
    private static <T> ActionFuture<T> unansweredFuture() throws Exception {
        ActionFuture<T> future = mock(ActionFuture.class);
        when(future.get(anyLong(), any(TimeUnit.class)))
                .thenThrow(new TimeoutException("Timeout waiting for task."));
        return future;
    }

    /** Stubs the stored rule R1 that a single update reads. */
    private void stubStoredRule() {
        when(this.getResponse.isExists()).thenReturn(true);
        when(this.getResponse.getSourceAsBytesRef())
                .thenReturn(
                        new BytesArray("{\"type\":\"rule\",\"document\":{\"id\":\"R1\",\"title\":\"Rule\"}}"));
    }

    /**
     * The read of a single update that has not answered in time is waited for again and the update
     * completes, with a WARN for the extra wait and no ERROR.
     */
    public void testUpdate_WaitsAgainForAReadThatHasNotAnswered() throws Exception {
        this.stubStoredRule();
        ActionFuture<GetResponse> getFuture = ContentIndexTests.lateFuture(1, this.getResponse);
        when(this.client.get(any(GetRequest.class))).thenReturn(getFuture);
        PlainActionFuture<IndexResponse> indexFuture = PlainActionFuture.newFuture();
        indexFuture.onResponse(this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(indexFuture);

        try (CapturingAppender logs = CapturingAppender.attach(ContentIndex.class)) {
            this.contentIndex.update(
                    "R1", List.of(new Operation("replace", "/document/title", null, "Updated")), 10L);

            Assert.assertEquals(
                    List.of("The read of document [R1] has not answered after 10s; waiting again (1/3)."),
                    logs.messages(Level.WARN));
            Assert.assertEquals(0L, logs.count(Level.ERROR));
        }
        verify(this.client).get(any(GetRequest.class));
        verify(getFuture, times(2)).get(anyLong(), any(TimeUnit.class));
        verify(this.client).index(any(IndexRequest.class));
    }

    /** The write of a single update that has not answered in time is waited for, not sent again. */
    public void testUpdate_WaitsAgainForAWriteWithoutSendingItTwice() throws Exception {
        this.stubStoredRule();
        PlainActionFuture<GetResponse> getFuture = PlainActionFuture.newFuture();
        getFuture.onResponse(this.getResponse);
        when(this.client.get(any(GetRequest.class))).thenReturn(getFuture);
        ActionFuture<IndexResponse> indexFuture = ContentIndexTests.lateFuture(1, this.indexResponse);
        when(this.client.index(any(IndexRequest.class))).thenReturn(indexFuture);

        this.contentIndex.update(
                "R1", List.of(new Operation("replace", "/document/title", null, "Updated")), 10L);

        verify(this.client).get(any(GetRequest.class));
        verify(this.client).index(any(IndexRequest.class));
        verify(indexFuture, times(2)).get(anyLong(), any(TimeUnit.class));
    }

    /** The MultiGet that opens a batch is waited for again when it has not answered in time. */
    public void testBatchUpdate_WaitsAgainForAMultiGetThatHasNotAnswered() throws Exception {
        ActionFuture<MultiGetResponse> mgetFuture =
                ContentIndexTests.lateFuture(1, ContentIndexTests.multiGetResponseFor("R1"));
        when(this.client.multiGet(any(MultiGetRequest.class))).thenReturn(mgetFuture);
        this.stubSyncBulkResponses(
                ContentIndexTests.bulkResponseWith(ContentIndexTests.successItem(0)));

        long result = this.contentIndex.batchUpdate(ContentIndexTests.updateTasks("R1"));

        Assert.assertEquals(100L, result);
        verify(this.client).multiGet(any(MultiGetRequest.class));
        verify(mgetFuture, times(2)).get(anyLong(), any(TimeUnit.class));
    }

    /** The bulk of a batch that has not answered in time is waited for, not sent again. */
    public void testBatchUpdate_WaitsAgainForABulkWithoutSendingItTwice() throws Exception {
        this.stubMultiGet("R1");
        ActionFuture<BulkResponse> bulkFuture =
                ContentIndexTests.lateFuture(
                        1, ContentIndexTests.bulkResponseWith(ContentIndexTests.successItem(0)));
        when(this.client.bulk(any(BulkRequest.class))).thenReturn(bulkFuture);

        long result = this.contentIndex.batchUpdate(ContentIndexTests.updateTasks("R1"));

        Assert.assertEquals(100L, result);
        verify(this.client).bulk(any(BulkRequest.class));
        verify(bulkFuture, times(2)).get(anyLong(), any(TimeUnit.class));
    }

    /**
     * A request that is still unanswered once the shed retry budget of waits is spent fails the batch
     * with the timeout, and it was sent only once.
     */
    public void testBatchUpdate_FailsOnceTheWaitBudgetIsSpent() throws Exception {
        this.stubMultiGet("R1");
        ActionFuture<BulkResponse> bulkFuture = ContentIndexTests.unansweredFuture();
        when(this.client.bulk(any(BulkRequest.class))).thenReturn(bulkFuture);

        try (CapturingAppender logs = CapturingAppender.attach(ContentIndex.class)) {
            TimeoutException e =
                    LuceneTestCase.expectThrows(
                            TimeoutException.class,
                            () -> this.contentIndex.batchUpdate(ContentIndexTests.updateTasks("R1")));

            Assert.assertEquals("Timeout waiting for task.", e.getMessage());
            verify(this.client).bulk(any(BulkRequest.class));
            // The first wait plus three more.
            verify(bulkFuture, times(4)).get(anyLong(), any(TimeUnit.class));
            Assert.assertEquals(3L, logs.count(Level.WARN));
        }
    }

    /** With a shed retry budget of zero a request is waited for once, as before. */
    public void testBatchUpdate_WaitsOnceWhenTheBudgetIsZero() throws Exception {
        PluginSettings.resetForTesting();
        PluginSettings.getInstance(
                Settings.builder().put("plugins.content_manager.bulk.retry.shed.max_retries", 0).build());
        try {
            ContentIndex index = new ContentIndex(this.client, INDEX_NAME, MAPPINGS_PATH);
            this.stubMultiGet("R1");
            ActionFuture<BulkResponse> bulkFuture = ContentIndexTests.unansweredFuture();
            when(this.client.bulk(any(BulkRequest.class))).thenReturn(bulkFuture);

            try (CapturingAppender logs = CapturingAppender.attach(ContentIndex.class)) {
                LuceneTestCase.expectThrows(
                        TimeoutException.class, () -> index.batchUpdate(ContentIndexTests.updateTasks("R1")));

                verify(bulkFuture).get(anyLong(), any(TimeUnit.class));
                Assert.assertEquals(0L, logs.count(Level.WARN));
            }
        } finally {
            PluginSettings.resetForTesting();
            PluginSettings.getInstance(Settings.EMPTY);
        }
    }
}
