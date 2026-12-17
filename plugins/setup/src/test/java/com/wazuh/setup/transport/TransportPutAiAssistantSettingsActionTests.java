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
package com.wazuh.setup.transport;

import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.PlainActionFuture;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.TransportService;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.util.List;
import java.util.Map;

import com.wazuh.setup.action.PutAiAssistantSettingsRequest;
import com.wazuh.setup.action.PutAiAssistantSettingsRequest.Operation;
import com.wazuh.setup.action.PutAiAssistantSettingsResponse;
import com.wazuh.setup.index.AiAssistantSettingsAdminIndex;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Unit tests for {@link TransportPutAiAssistantSettingsAction}, which parses the body of the AI
 * assistant settings and provider writes before handing it to {@link
 * AiAssistantSettingsAdminIndex}.
 *
 * <p>A body that is not a JSON object, the literal {@code null} included, is answered with {@code
 * 400 Invalid request body.} and never reaches the index. A JSON object, an empty one included,
 * still does.
 */
public class TransportPutAiAssistantSettingsActionTests extends OpenSearchTestCase {

    private static final String PROVIDER_ID = "0b6f3c1e-8a52-4d7e-9c0a-5f1e2d3c4b5a";
    private static final String INVALID_BODY = "Invalid request body.";

    private TransportPutAiAssistantSettingsAction action;
    private AutoCloseable mocks;

    @Mock private AiAssistantSettingsAdminIndex settingsAdminIndex;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.mocks = MockitoAnnotations.openMocks(this);
        this.action =
                new TransportPutAiAssistantSettingsAction(
                        mock(TransportService.class), mock(ActionFilters.class), this.settingsAdminIndex);
    }

    @After
    @Override
    public void tearDown() throws Exception {
        super.tearDown();
        if (this.mocks != null) {
            this.mocks.close();
        }
    }

    public void testPutSettingsRejectsJsonNull() {
        this.assertBadRequest(this.execute(Operation.SETTINGS, null, "null"));
        verifyNoInteractions(this.settingsAdminIndex);
    }

    public void testCreateProviderRejectsJsonNull() {
        this.assertBadRequest(this.execute(Operation.PUT_PROVIDER, null, "null"));
        verifyNoInteractions(this.settingsAdminIndex);
    }

    public void testUpdateProviderRejectsJsonNull() {
        this.assertBadRequest(this.execute(Operation.PUT_PROVIDER, PROVIDER_ID, "null"));
        verifyNoInteractions(this.settingsAdminIndex);
    }

    public void testBodiesThatAreNotAnObjectAreRejected() {
        for (String body : List.of(" null\n", "[]", "1", "\"text\"", "true", "not json")) {
            this.assertBadRequest(this.execute(Operation.SETTINGS, null, body));
            this.assertBadRequest(this.execute(Operation.PUT_PROVIDER, null, body));
            this.assertBadRequest(this.execute(Operation.PUT_PROVIDER, PROVIDER_ID, body));
        }
        verifyNoInteractions(this.settingsAdminIndex);
    }

    @SuppressWarnings("unchecked")
    public void testPutSettingsStillAcceptsObjects() {
        this.answerIndexWrites();
        PutAiAssistantSettingsResponse response =
                this.execute(Operation.SETTINGS, null, "{\"privacy_default_on\":true}");
        Assert.assertEquals(RestStatus.OK, response.getStatus());
        ArgumentCaptor<Map<String, Object>> captor = ArgumentCaptor.forClass(Map.class);
        verify(this.settingsAdminIndex).putSettings(captor.capture(), any());
        Assert.assertEquals(Map.of("privacy_default_on", true), captor.getValue());

        Assert.assertEquals(RestStatus.OK, this.execute(Operation.SETTINGS, null, "{}").getStatus());
    }

    @SuppressWarnings("unchecked")
    public void testCreateProviderStillAcceptsObjects() {
        this.answerIndexWrites();
        PutAiAssistantSettingsResponse response =
                this.execute(
                        Operation.PUT_PROVIDER,
                        null,
                        "{\"id\":\"" + PROVIDER_ID + "\",\"name\":\"example-provider\"}");
        Assert.assertEquals(RestStatus.OK, response.getStatus());
        ArgumentCaptor<Map<String, Object>> captor = ArgumentCaptor.forClass(Map.class);
        verify(this.settingsAdminIndex).putProvider(eq(PROVIDER_ID), captor.capture(), any());
        Assert.assertEquals(Map.of("name", "example-provider"), captor.getValue());
    }

    private PutAiAssistantSettingsResponse execute(
            Operation operation, String providerId, String payload) {
        PlainActionFuture<PutAiAssistantSettingsResponse> future = PlainActionFuture.newFuture();
        this.action.doExecute(
                null, new PutAiAssistantSettingsRequest(operation, providerId, payload), future);
        Assert.assertTrue("the action did not answer for body [" + payload + "]", future.isDone());
        return future.actionGet();
    }

    private void assertBadRequest(PutAiAssistantSettingsResponse response) {
        Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
        Assert.assertEquals(INVALID_BODY, response.getMessage());
    }

    @SuppressWarnings("unchecked")
    private void answerIndexWrites() {
        doAnswer(
                        invocation -> {
                            ((ActionListener<IndexResponse>) invocation.getArgument(1))
                                    .onResponse(
                                            new IndexResponse(
                                                    new ShardId(AiAssistantSettingsAdminIndex.INDEX_NAME, "uuid", 0),
                                                    AiAssistantSettingsAdminIndex.SETTINGS_DOCUMENT_ID,
                                                    1,
                                                    1,
                                                    1,
                                                    true));
                            return null;
                        })
                .when(this.settingsAdminIndex)
                .putSettings(any(), any());
        doAnswer(
                        invocation -> {
                            ((ActionListener<IndexResponse>) invocation.getArgument(2))
                                    .onResponse(
                                            new IndexResponse(
                                                    new ShardId(AiAssistantSettingsAdminIndex.INDEX_NAME, "uuid", 0),
                                                    invocation.getArgument(0),
                                                    1,
                                                    1,
                                                    1,
                                                    true));
                            return null;
                        })
                .when(this.settingsAdminIndex)
                .putProvider(any(), any(), any());
    }
}
