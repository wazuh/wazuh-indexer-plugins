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

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.opensearch.action.ActionType;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.common.SuppressForbidden;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.rest.RestRequest;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;

import com.wazuh.contentmanager.cti.catalog.index.ContentIndex;
import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.model.UserOverrides;
import com.wazuh.contentmanager.cti.catalog.service.UserOverridesService;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.securityanalytics.action.WIndexIntegrationRequest;
import com.wazuh.securityanalytics.action.WSetDetectorEnabledRequest;
import org.mockito.ArgumentCaptor;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link TransportUpdateIntegrationAction}'s registry bookkeeping.
 *
 * <p>The hook is exercised directly. Everything upstream of it -- validation, the standard-space
 * field restore, the detector sync -- is the action's pre-existing behaviour and unaffected here.
 */
public class TransportUpdateIntegrationActionTests extends OpenSearchTestCase {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private UserOverridesService overridesService;
    private TransportUpdateIntegrationAction action;
    private AtomicInteger onDoneCalls;

    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();
        clearPluginSettingsInstance();
        PluginSettings.getInstance(
                Settings.builder().put("plugins.content_manager.engine.mock", true).build());

        this.overridesService = mock(UserOverridesService.class);
        this.onDoneCalls = new AtomicInteger();
        this.action =
                new TransportUpdateIntegrationAction(
                        mock(TransportService.class),
                        mock(ActionFilters.class),
                        mock(Client.class),
                        mock(EngineService.class),
                        this.overridesService);

        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Void>>getArgument(2).onResponse(null);
                            return null;
                        })
                .when(this.overridesService)
                .update(any(), any(), any());
    }

    @After
    public void tearDown() throws Exception {
        clearPluginSettingsInstance();
        super.tearDown();
    }

    @SuppressForbidden(reason = "Unit test reset")
    private static void clearPluginSettingsInstance() throws Exception {
        Field instance = PluginSettings.class.getDeclaredField("INSTANCE");
        instance.setAccessible(true);
        instance.set(null, null);
    }

    /** The document as it was indexed: the integration under a {@code document} key. */
    private static ObjectNode indexedWrapper(String id, boolean enabled) {
        ObjectNode document = MAPPER.createObjectNode();
        document.put("id", id);
        document.put("enabled", enabled);
        ObjectNode wrapper = MAPPER.createObjectNode();
        wrapper.set("document", document);
        return wrapper;
    }

    /** Runs the hook and returns the mutator handed to the registry. */
    private UserOverrides recordAndApply(String spaceName, String id, boolean enabled) {
        this.action.afterResourceCommitted(
                id, spaceName, indexedWrapper(id, enabled), this.onDoneCalls::incrementAndGet);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<UnaryOperator<UserOverrides>> captor =
                ArgumentCaptor.forClass(UnaryOperator.class);
        verify(this.overridesService).update(any(), captor.capture(), any());

        return captor
                .getValue()
                .apply(new UserOverrides(null, new ArrayList<>(), new ArrayList<>(), new ArrayList<>()));
    }

    /** Disabling an integration in the standard space records the choice under its id. */
    public void testDisablingAStandardIntegrationIsRecorded() {
        UserOverrides recorded = recordAndApply(Space.STANDARD.toString(), "i1", false);

        assertEquals(1, recorded.getIntegrations().size());
        assertEquals("i1", recorded.getIntegrations().get(0).getId());
        assertEquals(Boolean.FALSE, recorded.getIntegrations().get(0).getEnabled());
        assertEquals("the request must be answered", 1, this.onDoneCalls.get());
    }

    /**
     * Re-enabling is recorded too. The registry holds the decision, not just the deviation, so a user
     * who turns an integration back on is not left at CTI's mercy for it.
     */
    public void testEnablingAStandardIntegrationIsRecorded() {
        UserOverrides recorded = recordAndApply(Space.STANDARD.toString(), "i1", true);

        assertEquals(Boolean.TRUE, recorded.getIntegrations().get(0).getEnabled());
    }

    /** Draft is never rebuilt from CTI, so nothing there belongs in the registry. */
    public void testADraftIntegrationIsNotRecorded() {
        this.action.afterResourceCommitted(
                "i1",
                Space.DRAFT.toString(),
                indexedWrapper("i1", false),
                this.onDoneCalls::incrementAndGet);

        verifyNoInteractions(this.overridesService);
        assertEquals("the request must still be answered", 1, this.onDoneCalls.get());
    }

    /** A registry failure must not fail an update that already landed. */
    public void testTheRequestIsAnsweredWhenTheRegistryFails() {
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<Void>>getArgument(2)
                                    .onFailure(new java.io.IOException("registry unavailable"));
                            return null;
                        })
                .when(this.overridesService)
                .update(any(), any(), any());

        this.action.afterResourceCommitted(
                "i1",
                Space.STANDARD.toString(),
                indexedWrapper("i1", false),
                this.onDoneCalls::incrementAndGet);

        assertEquals(1, this.onDoneCalls.get());
    }

    /** A stored integration, with the ordered lists an update has to repeat back unchanged. */
    private static ObjectNode storedIntegration(String id) {
        ObjectNode document = MAPPER.createObjectNode();
        document.put("id", id);
        document.put("enabled", true);
        document.set("rules", MAPPER.createArrayNode());
        document.set("decoders", MAPPER.createArrayNode());
        document.set("kvdbs", MAPPER.createArrayNode());
        ObjectNode wrapper = MAPPER.createObjectNode();
        wrapper.set("document", document);
        return wrapper;
    }

    /**
     * The detector block belongs to the stored document, not to the request: an update of a
     * user-managed integration cannot introduce one.
     */
    public void testAnUpdateCannotIntroduceADetectorBlock() {
        ContentIndex index = mock(ContentIndex.class);
        when(index.getDocument("i1")).thenReturn(storedIntegration("i1"));

        ObjectNode resource = MAPPER.createObjectNode();
        resource.set("rules", MAPPER.createArrayNode());
        resource.set("decoders", MAPPER.createArrayNode());
        resource.set("kvdbs", MAPPER.createArrayNode());
        ObjectNode detector = MAPPER.createObjectNode();
        detector.set("source", MAPPER.createArrayNode().add(".opendistro_security"));
        resource.set("detector", detector);

        assertNull(this.action.preserveMetadata(index, "i1", resource, Space.DRAFT));

        assertFalse("the request must not be able to add a detector block", resource.has("detector"));
    }

    /** Nor can it change the one the stored document already has. */
    public void testAnUpdateCannotChangeTheStoredDetectorBlock() {
        ObjectNode stored = storedIntegration("i1");
        ObjectNode storedDetector = MAPPER.createObjectNode();
        storedDetector.set("source", MAPPER.createArrayNode().add("wazuh-events-v5-security"));
        ((ObjectNode) stored.get("document")).set("detector", storedDetector);

        ContentIndex index = mock(ContentIndex.class);
        when(index.getDocument("i1")).thenReturn(stored);

        ObjectNode resource = MAPPER.createObjectNode();
        resource.set("rules", MAPPER.createArrayNode());
        resource.set("decoders", MAPPER.createArrayNode());
        resource.set("kvdbs", MAPPER.createArrayNode());
        ObjectNode sent = MAPPER.createObjectNode();
        sent.set("source", MAPPER.createArrayNode().add(".opendistro_security"));
        resource.set("detector", sent);

        assertNull(this.action.preserveMetadata(index, "i1", resource, Space.DRAFT));

        assertEquals(
                "the stored detector block must survive the request",
                storedDetector,
                resource.get("detector"));
    }

    // --- Restoring Security Analytics after a failed content write ----------------------------

    /**
     * Builds an action whose Security Analytics calls go to a client that records each request, and
     * answers them.
     */
    @SuppressWarnings("unchecked")
    private TransportUpdateIntegrationAction actionRecording(List<Object> sent) throws Exception {
        TransportUpdateIntegrationActionTests.clearPluginSettingsInstance();
        PluginSettings.getInstance(
                Settings.builder().put("plugins.content_manager.engine.mock", false).build());
        Client client = mock(Client.class);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        when(client.threadPool()).thenReturn(threadPool);
        doAnswer(
                        invocation -> {
                            sent.add(invocation.getArgument(1));
                            invocation.<ActionListener<Object>>getArgument(2).onResponse(null);
                            return null;
                        })
                .when(client)
                .execute(any(ActionType.class), any(), any(ActionListener.class));
        return new TransportUpdateIntegrationAction(
                mock(TransportService.class),
                mock(ActionFilters.class),
                client,
                mock(EngineService.class),
                this.overridesService);
    }

    /**
     * A Standard integration whose content write failed gets its detector back to the stored {@code
     * enabled}, the same mapping the toggle applies.
     */
    public void testAStandardIntegrationGetsItsDetectorStateBack() throws Exception {
        List<Object> sent = new ArrayList<>();
        TransportUpdateIntegrationAction recording = this.actionRecording(sent);
        ObjectNode stored = MAPPER.createObjectNode().put("id", "int-1").put("enabled", true);

        recording.restoreExternalServices("int-1", stored, Space.STANDARD);

        Assert.assertEquals(1, sent.size());
        WSetDetectorEnabledRequest request = (WSetDetectorEnabledRequest) sent.get(0);
        Assert.assertEquals("int-1", request.getDetectorId());
        Assert.assertTrue(request.isEnabled());
    }

    /** A draft integration whose content write failed gets its stored log type back. */
    public void testADraftIntegrationGetsItsStoredLogTypeBack() throws Exception {
        List<Object> sent = new ArrayList<>();
        TransportUpdateIntegrationAction recording = this.actionRecording(sent);
        ObjectNode stored =
                MAPPER.createObjectNode().put("id", "int-1").put("category", "cloud-services");
        stored.putObject("metadata").put("title", "stored-integration");

        recording.restoreExternalServices("int-1", stored, Space.DRAFT);

        Assert.assertEquals(1, sent.size());
        WIndexIntegrationRequest request = (WIndexIntegrationRequest) sent.get(0);
        Assert.assertEquals(RestRequest.Method.PUT, request.getMethod());
        Assert.assertEquals("int-1", request.getId());
        Assert.assertEquals("stored-integration", request.getIntegration().getName());
    }
}
