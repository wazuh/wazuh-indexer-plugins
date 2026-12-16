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
package com.wazuh.contentmanager.transport;

import com.fasterxml.jackson.databind.node.ObjectNode;

import org.opensearch.action.support.ActionFilters;
import org.opensearch.common.util.concurrent.OpenSearchExecutors;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.junit.Assert;
import org.junit.Before;

import com.wazuh.contentmanager.action.LogtestNormalizationRequest;
import com.wazuh.contentmanager.action.LogtestResponse;
import com.wazuh.contentmanager.cti.catalog.service.LogtestService;
import com.wazuh.contentmanager.rest.model.RestResponse;
import com.wazuh.contentmanager.utils.Constants;
import org.mockito.ArgumentCaptor;

import static org.mockito.Mockito.*;

public class TransportLogtestNormalizationActionTests extends OpenSearchTestCase {
    private LogtestService logtestService;
    private ThreadPool threadPool;
    private TransportLogtestNormalizationAction action;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.logtestService = mock(LogtestService.class);
        this.threadPool = mock(ThreadPool.class);
        // Execute submitted work synchronously so the existing assertions still observe the result.
        when(this.threadPool.executor(anyString()))
                .thenReturn(OpenSearchExecutors.newDirectExecutorService());
        this.action =
                new TransportLogtestNormalizationAction(
                        mock(TransportService.class),
                        mock(ActionFilters.class),
                        this.threadPool,
                        this.logtestService);
    }

    public void testDoExecute_Success() {
        when(this.logtestService.executeNormalization(any(ObjectNode.class)))
                .thenReturn(new RestResponse("OK", RestStatus.OK.getStatus()));

        LogtestNormalizationRequest request = new LogtestNormalizationRequest("{\"space\":\"test\"}");

        @SuppressWarnings("unchecked")
        ActionListener<LogtestResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.OK, response.getStatus());
                                    return true;
                                }));
    }

    public void testDoExecute_InvalidJson() {
        LogtestNormalizationRequest request = new LogtestNormalizationRequest("not json");

        @SuppressWarnings("unchecked")
        ActionListener<LogtestResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
                                    return true;
                                }));
    }

    public void testDoExecute_MissingSpace() {
        LogtestNormalizationRequest request = new LogtestNormalizationRequest("{\"other\":\"val\"}");

        @SuppressWarnings("unchecked")
        ActionListener<LogtestResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
                                    return true;
                                }));
    }

    public void testDoExecute_InvalidSpace() {
        LogtestNormalizationRequest request =
                new LogtestNormalizationRequest("{\"space\":\"invalid\"}");

        @SuppressWarnings("unchecked")
        ActionListener<LogtestResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
                                    return true;
                                }));
    }

    public void testDoExecute_DraftSpaceNotAllowed() {
        LogtestNormalizationRequest request = new LogtestNormalizationRequest("{\"space\":\"draft\"}");

        @SuppressWarnings("unchecked")
        ActionListener<LogtestResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.BAD_REQUEST, response.getStatus());
                                    return true;
                                }));
    }

    public void testDoExecute_Exception() {
        when(this.logtestService.executeNormalization(any()))
                .thenThrow(new RuntimeException("Unexpected"));

        LogtestNormalizationRequest request = new LogtestNormalizationRequest("{\"space\":\"test\"}");

        @SuppressWarnings("unchecked")
        ActionListener<LogtestResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, response.getStatus());
                                    return true;
                                }));
    }

    public void testDoExecute_MissingTraceLevelDefaultsToNone() {
        ObjectNode payload = this.executeAndCaptureEnginePayload("{\"space\":\"test\"}");
        Assert.assertEquals(
                Constants.TRACE_LEVEL_NONE, payload.get(Constants.KEY_TRACE_LEVEL).asText());
    }

    public void testDoExecute_NullTraceLevelDefaultsToNone() {
        ObjectNode payload =
                this.executeAndCaptureEnginePayload("{\"space\":\"test\",\"trace_level\":null}");
        Assert.assertEquals(
                Constants.TRACE_LEVEL_NONE, payload.get(Constants.KEY_TRACE_LEVEL).asText());
    }

    public void testDoExecute_GivenTraceLevelIsKept() {
        ObjectNode payload =
                this.executeAndCaptureEnginePayload("{\"space\":\"test\",\"trace_level\":\"ALL\"}");
        Assert.assertEquals("ALL", payload.get(Constants.KEY_TRACE_LEVEL).asText());
    }

    public void testDoExecute_upperCaseSpaceReachesTheEngineInLowercase() {
        ObjectNode payload = this.executeAndCaptureEnginePayload("{\"space\":\"TEST\"}");
        Assert.assertEquals("test", payload.get(Constants.KEY_SPACE).asText());
    }

    /** Runs a request and returns the payload the transport action handed to the Engine. */
    @SuppressWarnings("unchecked")
    private ObjectNode executeAndCaptureEnginePayload(String body) {
        when(this.logtestService.executeNormalization(any(ObjectNode.class)))
                .thenReturn(new RestResponse("OK", RestStatus.OK.getStatus()));

        this.action.doExecute(
                mock(Task.class), new LogtestNormalizationRequest(body), mock(ActionListener.class));

        ArgumentCaptor<ObjectNode> captor = ArgumentCaptor.forClass(ObjectNode.class);
        verify(this.logtestService).executeNormalization(captor.capture());
        return captor.getValue();
    }
}
