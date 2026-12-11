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

import org.opensearch.action.support.ActionFilters;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.TransportService;
import org.junit.Assert;
import org.junit.Before;

import com.wazuh.contentmanager.action.DeleteSubscriptionRequest;
import com.wazuh.contentmanager.action.MessageStatusResponse;
import com.wazuh.contentmanager.cti.catalog.service.SubscriptionServiceImpl;
import com.wazuh.contentmanager.utils.Constants;

import static org.mockito.Mockito.*;

public class TransportDeleteSubscriptionActionTests extends OpenSearchTestCase {
    private SubscriptionServiceImpl subscriptionService;
    private TransportDeleteSubscriptionAction action;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.subscriptionService = mock(SubscriptionServiceImpl.class);
        this.action =
                new TransportDeleteSubscriptionAction(
                        mock(TransportService.class), mock(ActionFilters.class), this.subscriptionService);
    }

    /**
     * With security enabled the security plugin answers a check before this action runs, so reaching
     * it means security is disabled and every caller may delete. Either way the stored credentials
     * must survive.
     */
    @SuppressWarnings("unchecked")
    public void testDoExecute_PermissionCheckOnly_shortCircuitsWithoutUnregistering() {
        DeleteSubscriptionRequest request = DeleteSubscriptionRequest.permissionCheck();
        ActionListener<MessageStatusResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(this.subscriptionService, never()).unregister(any(ActionListener.class));
        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.OK, response.getStatus());
                                    Assert.assertEquals(
                                            Constants.S_200_PERMISSION_CHECK_ALLOWED, response.getMessage());
                                    return true;
                                }));
        verify(listener, never()).onFailure(any());
    }

    /** Runs a deletion against a subscription service that reports {@code removed}. */
    @SuppressWarnings("unchecked")
    private ActionListener<MessageStatusResponse> deleteWith(boolean removed) {
        doAnswer(
                        invocation -> {
                            ActionListener<Boolean> asyncListener = invocation.getArgument(0);
                            asyncListener.onResponse(removed);
                            return null;
                        })
                .when(this.subscriptionService)
                .unregister(any(ActionListener.class));

        DeleteSubscriptionRequest request = new DeleteSubscriptionRequest();
        ActionListener<MessageStatusResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(this.subscriptionService, times(1)).unregister(any(ActionListener.class));
        return listener;
    }

    public void testDoExecute_OK() {
        ActionListener<MessageStatusResponse> listener = this.deleteWith(true);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.OK, response.getStatus());
                                    Assert.assertEquals(Constants.S_200_CREDENTIALS_REMOVED, response.getMessage());
                                    return true;
                                }));
    }

    /**
     * A deletion with no stored credentials still answers 200, so callers that unregister twice do
     * not fail, but says there was nothing to remove.
     */
    public void testDoExecute_NothingToRemove() {
        ActionListener<MessageStatusResponse> listener = this.deleteWith(false);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.OK, response.getStatus());
                                    Assert.assertEquals(
                                            Constants.S_200_NO_CREDENTIALS_TO_REMOVE, response.getMessage());
                                    return true;
                                }));
    }

    @SuppressWarnings("unchecked")
    public void testDoExecute_Exception() {
        doAnswer(
                        invocation -> {
                            ActionListener<Boolean> asyncListener = invocation.getArgument(0);
                            asyncListener.onFailure(new RuntimeException("Unexpected failure"));
                            return null;
                        })
                .when(this.subscriptionService)
                .unregister(any(ActionListener.class));

        DeleteSubscriptionRequest request = new DeleteSubscriptionRequest();
        ActionListener<MessageStatusResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, response.getStatus());
                                    Assert.assertEquals("Unexpected failure", response.getMessage());
                                    return true;
                                }));
    }

    @SuppressWarnings("unchecked")
    public void testDoExecute_ExceptionNullMessage() {
        doAnswer(
                        invocation -> {
                            ActionListener<Void> asyncListener = invocation.getArgument(0);
                            asyncListener.onFailure(new RuntimeException((String) null));
                            return null;
                        })
                .when(this.subscriptionService)
                .unregister(any(ActionListener.class));

        DeleteSubscriptionRequest request = new DeleteSubscriptionRequest();
        ActionListener<MessageStatusResponse> listener = mock(ActionListener.class);
        this.action.doExecute(mock(Task.class), request, listener);

        verify(listener)
                .onResponse(
                        argThat(
                                response -> {
                                    Assert.assertEquals(RestStatus.INTERNAL_SERVER_ERROR, response.getStatus());
                                    Assert.assertEquals(
                                            "An unexpected error occurred while processing your request.",
                                            response.getMessage());
                                    return true;
                                }));
    }
}
