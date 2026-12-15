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
package com.wazuh.contentmanager.cti.catalog.service;

import org.opensearch.action.DocWriteResponse;
import org.opensearch.action.delete.DeleteResponse;
import org.opensearch.common.SuppressForbidden;
import org.opensearch.core.action.ActionListener;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.lang.reflect.Field;

import com.wazuh.contentmanager.cti.catalog.index.CredentialsIndex;
import com.wazuh.contentmanager.cti.console.model.Plan;
import com.wazuh.contentmanager.cti.console.model.Token;
import com.wazuh.contentmanager.cti.console.service.CtiConsoleUnavailableException;
import com.wazuh.contentmanager.cti.console.service.PlansService;
import com.wazuh.contentmanager.cti.console.service.TokenRejectedException;
import com.wazuh.contentmanager.settings.PluginSettings;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

public class SubscriptionServiceImplTests extends OpenSearchTestCase {

    private PlansService plansService;
    private CredentialsIndex credentialsIndex;
    private SubscriptionServiceImpl service;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        clearPluginSettingsInstance();
        PluginSettings.getInstance(org.opensearch.common.settings.Settings.EMPTY);
        this.plansService = mock(PlansService.class);
        this.credentialsIndex = mock(CredentialsIndex.class);
        this.service = new SubscriptionServiceImpl(this.plansService, this.credentialsIndex, true);
    }

    @After
    public void tearDown() throws Exception {
        clearPluginSettingsInstance();
        super.tearDown();
    }

    @SuppressForbidden(reason = "Unit test reset")
    private static void clearPluginSettingsInstance() throws Exception {
        Field f = PluginSettings.class.getDeclaredField("INSTANCE");
        f.setAccessible(true);
        f.set(null, null);
    }

    /** register() persists credentials and updates the in-memory token. */
    @SuppressWarnings("unchecked")
    public void testRegister() throws Exception {
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Void>>getArgument(1).onResponse(null);
                            return null;
                        })
                .when(this.credentialsIndex)
                .storeCredentials(eq("new-token"), any(ActionListener.class));

        ActionListener<Void> listener = mock(ActionListener.class);
        this.service.register("new-token", listener);

        verify(this.credentialsIndex).storeCredentials(eq("new-token"), any(ActionListener.class));
        verify(listener).onResponse(null);
        Assert.assertEquals("new-token", PluginSettings.getInstance().getAccessToken());
    }

    /** Async getPlan: token in memory and valid → returns plan from getMyPlan(). */
    @SuppressWarnings("unchecked")
    public void testGetPlanAsync_ValidToken() {
        PluginSettings.getInstance().setAccessToken("valid-token");
        Plan plan = mock(Plan.class);
        doAnswer(
                        invocation -> {
                            ActionListener<Plan> asyncListener = invocation.getArgument(1);
                            asyncListener.onResponse(plan);
                            return null;
                        })
                .when(this.plansService)
                .getMyPlan(any(Token.class), any(ActionListener.class));

        ActionListener<Plan> listener = mock(ActionListener.class);
        this.service.getPlan(listener);

        verify(listener).onResponse(plan);
    }

    /** Async getPlan: the CTI Console rejects the token (401) → deletes and falls back. */
    @SuppressWarnings("unchecked")
    public void testGetPlanAsync_InvalidToken_FallsBackToPublicPlan() {
        PluginSettings.getInstance().setAccessToken("bad-token");
        Plan publicPlan = mock(Plan.class);
        doAnswer(
                        invocation -> {
                            ActionListener<Plan> asyncListener = invocation.getArgument(1);
                            asyncListener.onFailure(new TokenRejectedException("401"));
                            return null;
                        })
                .when(this.plansService)
                .getMyPlan(any(Token.class), any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            ActionListener<DeleteResponse> asyncListener = invocation.getArgument(0);
                            asyncListener.onResponse(null);
                            return null;
                        })
                .when(this.credentialsIndex)
                .deleteDocument(any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            ActionListener<Plan> asyncListener = invocation.getArgument(0);
                            asyncListener.onResponse(publicPlan);
                            return null;
                        })
                .when(this.plansService)
                .getPlan(any(ActionListener.class));

        ActionListener<Plan> listener = mock(ActionListener.class);
        this.service.getPlan(listener);

        verify(listener).onResponse(publicPlan);
        Assert.assertNull(PluginSettings.getInstance().getAccessToken());
    }

    /**
     * Async getPlan: the plan lookup fails for a reason other than a rejection (network error,
     * timeout, 429, 5xx) → the token is kept, nothing is deleted, and the failure is propagated
     * instead of reporting the public plan.
     */
    @SuppressWarnings("unchecked")
    public void testGetPlanAsync_TransientFailure_KeepsToken() {
        for (Exception failure :
                new Exception[] {
                    new CtiConsoleUnavailableException(
                            "The CTI Console answered status 503 to the plan lookup."),
                    new CtiConsoleUnavailableException(
                            "The plan lookup request to the CTI Console failed.",
                            new java.util.concurrent.TimeoutException("5 SECONDS")),
                    new RuntimeException("unexpected")
                }) {
            reset(this.plansService, this.credentialsIndex);
            PluginSettings.getInstance().setAccessToken("good-token");
            doAnswer(
                            invocation -> {
                                ActionListener<Plan> asyncListener = invocation.getArgument(1);
                                asyncListener.onFailure(failure);
                                return null;
                            })
                    .when(this.plansService)
                    .getMyPlan(any(Token.class), any(ActionListener.class));

            ActionListener<Plan> listener = mock(ActionListener.class);
            this.service.getPlan(listener);

            verify(listener).onFailure(failure);
            verify(listener, never()).onResponse(any());
            verify(this.credentialsIndex, never()).deleteDocument(any(ActionListener.class));
            verify(this.plansService, never()).getPlan(any(ActionListener.class));
            Assert.assertEquals("good-token", PluginSettings.getInstance().getAccessToken());
        }
    }

    /** Async getPlan: no token in memory or index → returns public plan. */
    @SuppressWarnings("unchecked")
    public void testGetPlanAsync_NoToken() {
        Plan publicPlan = mock(Plan.class);
        doAnswer(
                        invocation -> {
                            ActionListener<Boolean> asyncListener = invocation.getArgument(0);
                            asyncListener.onResponse(false);
                            return null;
                        })
                .when(this.credentialsIndex)
                .exists(any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            ActionListener<Plan> asyncListener = invocation.getArgument(0);
                            asyncListener.onResponse(publicPlan);
                            return null;
                        })
                .when(this.plansService)
                .getPlan(any(ActionListener.class));

        ActionListener<Plan> listener = mock(ActionListener.class);
        this.service.getPlan(listener);

        verify(listener).onResponse(publicPlan);
        verify(this.plansService, never()).getMyPlan(any(Token.class), any(ActionListener.class));
    }

    /**
     * Async getPlan: no token, and the public plan lookup fails → the failure is propagated, so the
     * caller reports that the CTI Console can't be reached instead of an empty plan.
     */
    @SuppressWarnings("unchecked")
    public void testGetPlanAsync_NoToken_PublicPlanUnavailable() {
        CtiConsoleUnavailableException failure =
                new CtiConsoleUnavailableException(
                        "The public plan lookup request to the CTI Console failed.",
                        new java.net.SocketTimeoutException("Connect timed out"));
        doAnswer(
                        invocation -> {
                            ActionListener<Boolean> asyncListener = invocation.getArgument(0);
                            asyncListener.onResponse(false);
                            return null;
                        })
                .when(this.credentialsIndex)
                .exists(any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            ActionListener<Plan> asyncListener = invocation.getArgument(0);
                            asyncListener.onFailure(failure);
                            return null;
                        })
                .when(this.plansService)
                .getPlan(any(ActionListener.class));

        ActionListener<Plan> listener = mock(ActionListener.class);
        this.service.getPlan(listener);

        verify(listener).onFailure(failure);
        verify(listener, never()).onResponse(any());
    }

    /**
     * Async getPlan: the token is rejected and the public plan lookup that follows fails → the answer
     * has no plan but still reports the instance as unregistered, not as an outage with the
     * registration unchanged.
     */
    @SuppressWarnings("unchecked")
    public void testGetPlanAsync_InvalidToken_PublicPlanUnavailable_AnswersWithoutPlan() {
        PluginSettings.getInstance().setAccessToken("bad-token");
        doAnswer(
                        invocation -> {
                            ActionListener<Plan> asyncListener = invocation.getArgument(1);
                            asyncListener.onFailure(new TokenRejectedException("401"));
                            return null;
                        })
                .when(this.plansService)
                .getMyPlan(any(Token.class), any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            ActionListener<DeleteResponse> asyncListener = invocation.getArgument(0);
                            asyncListener.onResponse(null);
                            return null;
                        })
                .when(this.credentialsIndex)
                .deleteDocument(any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            ActionListener<Plan> asyncListener = invocation.getArgument(0);
                            asyncListener.onFailure(
                                    new CtiConsoleUnavailableException(
                                            "The CTI Console answered status 503 to the public plan lookup."));
                            return null;
                        })
                .when(this.plansService)
                .getPlan(any(ActionListener.class));

        ActionListener<Plan> listener = mock(ActionListener.class);
        this.service.getPlan(listener);

        verify(listener).onResponse(null);
        verify(listener, never()).onFailure(any());
        Assert.assertNull(PluginSettings.getInstance().getAccessToken());
    }

    /** Async getPlan: rejected token and deleteDocument fails → still falls back to public plan. */
    @SuppressWarnings("unchecked")
    public void testGetPlanAsync_InvalidToken_DeleteFails_StillFallsBack() {
        PluginSettings.getInstance().setAccessToken("bad-token");
        Plan publicPlan = mock(Plan.class);
        doAnswer(
                        invocation -> {
                            ActionListener<Plan> asyncListener = invocation.getArgument(1);
                            asyncListener.onFailure(new TokenRejectedException("401"));
                            return null;
                        })
                .when(this.plansService)
                .getMyPlan(any(Token.class), any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            ActionListener<DeleteResponse> asyncListener = invocation.getArgument(0);
                            asyncListener.onFailure(new RuntimeException("index gone"));
                            return null;
                        })
                .when(this.credentialsIndex)
                .deleteDocument(any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            ActionListener<Plan> asyncListener = invocation.getArgument(0);
                            asyncListener.onResponse(publicPlan);
                            return null;
                        })
                .when(this.plansService)
                .getPlan(any(ActionListener.class));

        ActionListener<Plan> listener = mock(ActionListener.class);
        this.service.getPlan(listener);

        verify(listener).onResponse(publicPlan);
        Assert.assertNull(PluginSettings.getInstance().getAccessToken());
    }

    /**
     * Runs unregister() against a credentials index whose delete answers {@code deleteResponse}, and
     * returns what it reported.
     */
    @SuppressWarnings("unchecked")
    private ActionListener<Boolean> unregisterWith(DeleteResponse deleteResponse) {
        PluginSettings.getInstance().setAccessToken("existing-token");
        doAnswer(
                        invocation -> {
                            ActionListener<DeleteResponse> asyncListener = invocation.getArgument(0);
                            asyncListener.onResponse(deleteResponse);
                            return null;
                        })
                .when(this.credentialsIndex)
                .deleteDocument(any(ActionListener.class));

        ActionListener<Boolean> listener = mock(ActionListener.class);
        this.service.unregister(listener);

        verify(this.credentialsIndex).deleteDocument(any(ActionListener.class));
        Assert.assertNull(PluginSettings.getInstance().getAccessToken());
        return listener;
    }

    private static DeleteResponse deleteResult(DocWriteResponse.Result result) {
        DeleteResponse response = mock(DeleteResponse.class);
        when(response.getResult()).thenReturn(result);
        return response;
    }

    /**
     * Async unregister() deletes the credentials document, clears the in-memory token and reports
     * that credentials were removed.
     */
    public void testUnregisterAsync() {
        ActionListener<Boolean> listener =
                this.unregisterWith(
                        SubscriptionServiceImplTests.deleteResult(DocWriteResponse.Result.DELETED));

        verify(listener).onResponse(true);
    }

    /** With no credentials document there is nothing to remove, and unregister() says so. */
    public void testUnregisterAsync_NoStoredCredentials() {
        ActionListener<Boolean> listener =
                this.unregisterWith(
                        SubscriptionServiceImplTests.deleteResult(DocWriteResponse.Result.NOT_FOUND));

        verify(listener).onResponse(false);
    }

    /**
     * Without a credentials index, which the index answers with no delete response, there is nothing
     * to remove either.
     */
    public void testUnregisterAsync_NoCredentialsIndex() {
        ActionListener<Boolean> listener = this.unregisterWith(null);

        verify(listener).onResponse(false);
    }

    /** Async unregister() propagates failure from the credentials index. */
    @SuppressWarnings("unchecked")
    public void testUnregisterAsync_Failure() {
        PluginSettings.getInstance().setAccessToken("existing-token");
        RuntimeException cause = new RuntimeException("delete failed");

        doAnswer(
                        invocation -> {
                            ActionListener<DeleteResponse> asyncListener = invocation.getArgument(0);
                            asyncListener.onFailure(cause);
                            return null;
                        })
                .when(this.credentialsIndex)
                .deleteDocument(any(ActionListener.class));

        ActionListener<Boolean> listener = mock(ActionListener.class);
        this.service.unregister(listener);

        verify(listener).onFailure(cause);
        Assert.assertEquals("existing-token", PluginSettings.getInstance().getAccessToken());
    }
}
