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
package com.wazuh.contentmanager.utils;

import com.fasterxml.jackson.databind.JsonNode;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.rest.RestRequest.Method;

import java.util.List;

import com.wazuh.contentmanager.cti.catalog.model.Space;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsService;

/**
 * Mock implementation of {@link SecurityAnalyticsService} that performs no-op for all operations.
 *
 * <p>Activated via the {@code plugins.content_manager.engine.mock_enabled} setting. Intended for
 * integration testing environments where the Security Analytics Plugin transport actions may not
 * behave as expected.
 */
public class MockSecurityAnalyticsService implements SecurityAnalyticsService {
    private static final Logger log = LogManager.getLogger(MockSecurityAnalyticsService.class);

    /** Default constructor. */
    public MockSecurityAnalyticsService() {
        log.warn("MockSecurityAnalyticsService is active. All SAP operations will be no-ops.");
    }

    @Override
    public void upsertIntegration(
            JsonNode doc, Space space, Method method, ActionListener<? extends ActionResponse> listener) {
        log.debug("MockSecurityAnalyticsService.upsertIntegration called");
        listener.onResponse(null);
    }

    @Override
    public void deleteIntegration(
            String id, Space space, ActionListener<? extends ActionResponse> listener) {
        log.debug("MockSecurityAnalyticsService.deleteIntegration called for id: {}", id);
        listener.onResponse(null);
    }

    @Override
    public void upsertRule(
            JsonNode doc, Space space, Method method, ActionListener<? extends ActionResponse> listener) {
        log.debug("MockSecurityAnalyticsService.upsertRule called");
        listener.onResponse(null);
    }

    @Override
    public void upsertRule(
            JsonNode doc,
            Space space,
            Method method,
            boolean skipDetectorRebuild,
            ActionListener<? extends ActionResponse> listener) {
        log.debug("MockSecurityAnalyticsService.upsertRule called");
        listener.onResponse(null);
    }

    @Override
    public void validateRule(
            JsonNode doc, Space space, ActionListener<? extends ActionResponse> listener) {
        log.debug("MockSecurityAnalyticsService.validateRule called");
        listener.onResponse(null);
    }

    @Override
    public void getRule(
            String documentId, Space space, ActionListener<? extends ActionResponse> listener) {
        log.debug("MockSecurityAnalyticsService.getRule called");
        listener.onResponse(null);
    }

    @Override
    public void refreshDetectors(
            List<String> ruleIds, ActionListener<? extends ActionResponse> listener) {
        log.debug("MockSecurityAnalyticsService.refreshDetectors called");
        listener.onResponse(null);
    }

    @Override
    public void deleteRule(
            String id, Space space, ActionListener<? extends ActionResponse> listener) {
        log.debug("MockSecurityAnalyticsService.deleteRule called for id: {}", id);
        listener.onResponse(null);
    }

    @Override
    public void setDetectorEnabled(
            String id, boolean enabled, ActionListener<? extends ActionResponse> listener) {
        log.debug(
                "MockSecurityAnalyticsService.setDetectorEnabled called for id: {}, enabled: {}",
                id,
                enabled);
        listener.onResponse(null);
    }

    @Override
    public void addRuleToDetectors(
            String ruleId, List<String> detectorIds, ActionListener<? extends ActionResponse> listener) {
        log.debug(
                "MockSecurityAnalyticsService.addRuleToDetectors called for rule: {}, detectors: {}",
                ruleId,
                detectorIds);
        listener.onResponse(null);
    }

    @Override
    public void upsertDetectorAsync(
            JsonNode doc,
            boolean rawCategory,
            Method method,
            Boolean detectorOverride,
            ActionListener<? extends ActionResponse> listener) {
        log.debug("MockSecurityAnalyticsService.upsertDetectorAsync called");
        listener.onResponse(null);
    }

    @Override
    public void deleteDetector(String id, ActionListener<? extends ActionResponse> listener) {
        log.debug("MockSecurityAnalyticsService.deleteDetector called for id: {}", id);
        listener.onResponse(null);
    }

    @Override
    public void evaluateRulesAsync(
            String eventJson,
            java.util.List<String> ruleBodies,
            String integrationId,
            String logType,
            java.util.List<String> sourceIndices,
            ActionListener<String> listener) {
        log.debug("MockSecurityAnalyticsService.evaluateRulesAsync called");
        listener.onResponse(
                "{\"status\":\"success\",\"rules_evaluated\":0,\"rules_matched\":0,\"matches\":[],"
                        + "\"rules_skipped\":0,\"skipped\":[]}");
    }

    @Override
    public void deleteSpaceResources(Space space, ActionListener<? extends ActionResponse> listener) {
        log.debug("MockSecurityAnalyticsService.deleteSpaceResources called for space: {}", space);
        listener.onResponse(null);
    }
}
