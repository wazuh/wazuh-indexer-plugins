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
package com.wazuh.setup.settings;

import org.opensearch.common.settings.Setting;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;

import java.util.concurrent.TimeUnit;

/** Settings class for this plugin. */
public class PluginSettings {

    /** Default constructor. */
    public PluginSettings() {}

    /** Default timeout in seconds for operations involving the OpenSearch client. */
    public static final int DEFAULT_TIMEOUT = 30;

    /**
     * Default backoff (delay) time in seconds for the retry mechanism involving initialization tasks.
     */
    public static final int DEFAULT_BACKOFF = 15;

    /**
     * Default number of re-attempts for an initialization task (index or index-template creation)
     * that timed out. One re-attempt is what the plugin did before the count became configurable.
     */
    public static final int DEFAULT_MAX_RETRIES = 1;

    /** Timeout setting definition. */
    public static final Setting<Integer> TIMEOUT =
            Setting.intSetting(
                    "plugins.setup.timeout", DEFAULT_TIMEOUT, 5, 120, Setting.Property.NodeScope);

    /** Backoff setting definition. */
    public static final Setting<Integer> BACKOFF =
            Setting.intSetting(
                    "plugins.setup.backoff", DEFAULT_BACKOFF, 5, 60, Setting.Property.NodeScope);

    /**
     * Controls whether Setup settings can be modified through the API ({@code PUT
     * /_plugins/_setup/settings}, e.g. {@code engine.index_raw_events}). When set to {@code false},
     * the endpoint returns {@code 403 FORBIDDEN} for every caller, regardless of role. Intended for
     * externally managed (e.g. Wazuh Cloud) deployments. Defaults to true.
     */
    public static final Setting<Boolean> SETTINGS_UPDATE_ENABLED =
            Setting.boolSetting(
                    "plugins.setup.settings_update.enabled", true, Setting.Property.NodeScope);

    /**
     * Number of times an initialization task that timed out is re-attempted, each attempt separated
     * by {@link PluginSettings#BACKOFF}, before the failure is rethrown and the initialization stops.
     * Zero disables these re-attempts. A failure that is a temporary condition of the cluster then
     * makes the whole initialization run again after {@link PluginSettings#BACKOFF}, with no limit;
     * any other sets the setup status to failed.
     */
    public static final Setting<Integer> MAX_RETRIES =
            Setting.intSetting(
                    "plugins.setup.max_retries", DEFAULT_MAX_RETRIES, 0, 10, Setting.Property.NodeScope);

    /**
     * {@link PluginSettings#SETTINGS_UPDATE_ENABLED} getter.
     *
     * @param settings settings of this node.
     * @return whether modification of Setup settings is enabled.
     */
    public static boolean isSettingsUpdateEnabled(Settings settings) {
        return SETTINGS_UPDATE_ENABLED.get(settings);
    }

    /**
     * {@link PluginSettings#TIMEOUT} getter.
     *
     * @param settings settings of this node.
     * @return returns the value for the {@link PluginSettings#TIMEOUT} in millis.
     */
    public static long getTimeout(Settings settings) {
        return new TimeValue(TIMEOUT.get(settings), TimeUnit.SECONDS).millis();
    }

    /**
     * {@link PluginSettings#BACKOFF} getter.
     *
     * @param settings settings of this node.
     * @return returns the value for the {@link PluginSettings#BACKOFF} in millis.
     */
    public static long getBackoff(Settings settings) {
        return new TimeValue(BACKOFF.get(settings), TimeUnit.SECONDS).millis();
    }

    /**
     * {@link PluginSettings#MAX_RETRIES} getter.
     *
     * @param settings settings of this node.
     * @return the number of re-attempts allowed for an initialization task.
     */
    public static int getMaxRetries(Settings settings) {
        return MAX_RETRIES.get(settings);
    }
}
