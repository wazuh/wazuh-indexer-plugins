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
package com.wazuh.setup;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.action.ActionRequest;
import org.opensearch.action.admin.cluster.settings.ClusterUpdateSettingsRequest;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.*;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.common.io.stream.NamedWriteableRegistry;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.env.Environment;
import org.opensearch.env.NodeEnvironment;
import org.opensearch.index.shard.IndexSettingProvider;
import org.opensearch.plugins.ActionPlugin;
import org.opensearch.plugins.ClusterPlugin;
import org.opensearch.plugins.Plugin;
import org.opensearch.repositories.RepositoriesService;
import org.opensearch.rest.RestController;
import org.opensearch.rest.RestHandler;
import org.opensearch.script.ScriptService;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;
import org.opensearch.watcher.ResourceWatcherService;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

import com.wazuh.setup.action.GetAiAssistantSettingsAction;
import com.wazuh.setup.action.PutAiAssistantSessionAction;
import com.wazuh.setup.action.PutAiAssistantSettingsAction;
import com.wazuh.setup.action.PutSettingsAction;
import com.wazuh.setup.config.SetupConfig;
import com.wazuh.setup.index.AiAssistantSessionsIndex;
import com.wazuh.setup.index.AiAssistantSettingsAdminIndex;
import com.wazuh.setup.index.ClusterManagerChangedException;
import com.wazuh.setup.index.ContentIndex;
import com.wazuh.setup.index.Index;
import com.wazuh.setup.index.IndexStateManagement;
import com.wazuh.setup.index.InternalIndexReplicas;
import com.wazuh.setup.index.SchemaDriftDetector;
import com.wazuh.setup.index.SchemaUpgrader;
import com.wazuh.setup.index.SettingsIndex;
import com.wazuh.setup.index.SetupStatusIndex;
import com.wazuh.setup.index.StateIndex;
import com.wazuh.setup.index.StreamIndex;
import com.wazuh.setup.model.IndexRecord;
import com.wazuh.setup.rest.RestDeleteAiAssistantProviderAction;
import com.wazuh.setup.rest.RestDeleteAiAssistantSessionAction;
import com.wazuh.setup.rest.RestGetAiAssistantSettingsAction;
import com.wazuh.setup.rest.RestListAiAssistantProvidersAction;
import com.wazuh.setup.rest.RestPatchAiAssistantSessionAction;
import com.wazuh.setup.rest.RestPostAiAssistantProviderAction;
import com.wazuh.setup.rest.RestPostAiAssistantSessionAction;
import com.wazuh.setup.rest.RestPutAiAssistantProviderAction;
import com.wazuh.setup.rest.RestPutAiAssistantSessionAction;
import com.wazuh.setup.rest.RestPutAiAssistantSettingsAction;
import com.wazuh.setup.rest.RestPutSettingsAction;
import com.wazuh.setup.settings.PluginSettings;
import com.wazuh.setup.transport.TransportGetAiAssistantSettingsAction;
import com.wazuh.setup.transport.TransportPutAiAssistantSessionAction;
import com.wazuh.setup.transport.TransportPutAiAssistantSettingsAction;
import com.wazuh.setup.transport.TransportPutSettingsAction;
import com.wazuh.setup.utils.JsonUtils;
import com.wazuh.setup.utils.TransientFailures;

/**
 * Main class of the Indexer Setup plugin. This plugin is responsible for the creation of the index
 * templates and indices required by Wazuh to work properly.
 */
public class SetupPlugin extends Plugin implements ClusterPlugin, ActionPlugin {

    private static final Logger log = LogManager.getLogger(SetupPlugin.class);
    public static final String CLUSTER_DEFAULT_NUMBER_OF_REPLICAS =
            "cluster.default_number_of_replicas";
    // Not private: the tests check the generated configuration files against the registered indices.
    final List<Index> indices = new ArrayList<>();
    private Client client;
    private ClusterService clusterService;
    private ThreadPool threadPool;
    private SettingsIndex settingsIndex;
    private SetupStatusIndex setupStatusIndex;
    private AiAssistantSettingsAdminIndex settingsAdminIndex;
    private AiAssistantSessionsIndex sessionsIndex;
    private Path configDirectory;
    private NamedXContentRegistry xContentRegistry;
    // spotless:off
    private final String[] categories = {
        "access-management",
        "applications",
        "cloud-services",
        "network-activity",
        "security",
        "system-activity",
        "other",
        "unclassified"
    };
    // spotless:on

    /** Default constructor */
    public SetupPlugin() {}

    /**
     * Returns whether a pending upgrade of the named index holds the readiness marker.
     *
     * @param name the index name.
     * @return what the index says ({@link Index#gatesReadiness()}); true for a name not managed.
     */
    boolean gatesReadiness(String name) {
        return this.indices.stream()
                .filter(index -> name.equals(index.getIndexName()))
                .findFirst()
                .map(Index::gatesReadiness)
                .orElse(true);
    }

    @Override
    public Collection<Object> createComponents(
            Client client,
            ClusterService clusterService,
            ThreadPool threadPool,
            ResourceWatcherService resourceWatcherService,
            ScriptService scriptService,
            NamedXContentRegistry xContentRegistry,
            Environment environment,
            NodeEnvironment nodeEnvironment,
            NamedWriteableRegistry namedWriteableRegistry,
            IndexNameExpressionResolver indexNameExpressionResolver,
            Supplier<RepositoriesService> repositoriesServiceSupplier) {
        this.client = client;
        this.clusterService = clusterService;
        this.threadPool = threadPool;
        this.configDirectory = environment.configDir().resolve(SetupConfig.DIRECTORY);
        this.xContentRegistry = xContentRegistry;
        // spotless:off
        // Setup status index - Holds the initialization marker read by other plugins (e.g.
        // Content Manager) to defer their startup work until setup completes. Added first so its
        // own initialize() (which writes the "running" marker) runs before any other index,
        // invalidating a stale marker from a previous boot as early as possible.
        this.setupStatusIndex = new SetupStatusIndex(SetupStatusIndex.INDEX_NAME, "templates/setup-status");
        this.indices.add(this.setupStatusIndex);

        // ISM index
        this.indices.add(new IndexStateManagement(IndexStateManagement.ISM_INDEX_NAME, "templates/ism-config"));
        // Decoder indices
        for (String category : this.categories) {
            this.indices.add(new StreamIndex(
                "wazuh-events-v5-" + category
            ));
        }
        // Findings data streams (stores detection findings per category)
        for (String category : this.categories) {
            this.indices.add(new StreamIndex(
                "wazuh-findings-v5-" + category,
                "templates/streams/findings"
            ));
        }
        // Raw events data stream (stores original unprocessed events)
        this.indices.add(new StreamIndex("wazuh-events-raw-v5", "templates/streams/raw"));

        // Active responses data stream (stores active response execution requests from monitor triggers)
        this.indices.add(new StreamIndex("wazuh-active-responses", "templates/streams/active-responses"));

        // Metrics data streams
        this.indices.add(new StreamIndex("wazuh-metrics-agents", "templates/streams/metrics-agents"));
        this.indices.add(new StreamIndex("wazuh-metrics-comms-v4", "templates/streams/metrics-comms"));
        this.indices.add(new StreamIndex("wazuh-metrics-normalization", "templates/streams/metrics-normalization"));

        // AI assistant sessions data stream (stores the users' conversations with the AI assistant)
        this.indices.add(new StreamIndex("wazuh-ai-assistant-sessions", "templates/streams/ai-assistant-sessions"));

        // State indices
        this.indices.add(new StateIndex("wazuh-agent-config", "templates/states/agent-config"));
        this.indices.add(new StateIndex("wazuh-agent-stats", "templates/states/agent-stats"));
        this.indices.add(new StateIndex("wazuh-states-sca", "templates/states/sca"));
        this.indices.add(new StateIndex("wazuh-states-fim-files", "templates/states/fim-files"));
        this.indices.add(new StateIndex("wazuh-states-fim-registry-keys", "templates/states/fim-registry-keys"));
        this.indices.add(new StateIndex("wazuh-states-fim-registry-values", "templates/states/fim-registry-values"));
        this.indices.add(new StateIndex("wazuh-states-inventory-browser-extensions", "templates/states/inventory-browser-extensions"));
        this.indices.add(new StateIndex("wazuh-states-inventory-groups", "templates/states/inventory-groups"));
        this.indices.add(new StateIndex("wazuh-states-inventory-hardware", "templates/states/inventory-hardware"));
        this.indices.add(new StateIndex("wazuh-states-inventory-hotfixes", "templates/states/inventory-hotfixes"));
        this.indices.add(new StateIndex("wazuh-states-inventory-interfaces", "templates/states/inventory-interfaces"));
        this.indices.add(new StateIndex("wazuh-states-inventory-networks", "templates/states/inventory-networks"));
        this.indices.add(new StateIndex("wazuh-states-inventory-packages", "templates/states/inventory-packages"));
        this.indices.add(new StateIndex("wazuh-states-inventory-ports", "templates/states/inventory-ports"));
        this.indices.add(new StateIndex("wazuh-states-inventory-processes", "templates/states/inventory-processes"));
        this.indices.add(new StateIndex("wazuh-states-inventory-protocols", "templates/states/inventory-protocols"));
        this.indices.add(new StateIndex("wazuh-states-inventory-services", "templates/states/inventory-services"));
        this.indices.add(new StateIndex("wazuh-states-inventory-system", "templates/states/inventory-system"));
        this.indices.add(new StateIndex("wazuh-states-inventory-users", "templates/states/inventory-users"));
        this.indices.add(new StateIndex("wazuh-states-vulnerabilities", "templates/states/vulnerabilities"));

        // Threat intel content indices - Hold the catalog content the Content Manager downloads
        // from CTI. Created as <name>-a with the public alias <name> pointing at it, so the Content
        // Manager can rebuild content into the <name>-b slot and swap the alias atomically. The
        // Content Manager defers all its work until the setup status index is marked ready, so these
        // are always in place before the first write reaches them.
        this.indices.add(new ContentIndex("wazuh-threatintel-enrichments", "templates/content/ioc"));
        this.indices.add(new ContentIndex("wazuh-threatintel-filters", "templates/content/filters"));
        this.indices.add(new ContentIndex("wazuh-threatintel-decoders", "templates/content/decoders"));
        this.indices.add(new ContentIndex("wazuh-threatintel-rules", "templates/content/rules"));
        this.indices.add(new ContentIndex("wazuh-threatintel-kvdbs", "templates/content/kvdbs"));
        this.indices.add(new ContentIndex("wazuh-threatintel-integrations", "templates/content/integrations"));
        this.indices.add(new ContentIndex("wazuh-threatintel-policies", "templates/content/policies"));
        this.indices.add(new ContentIndex(".wazuh-threatintel-vulnerabilities", "templates/content/vulnerabilities"));

        // Wazuh settings index - Instantiated as it is required by the RestPutSettingsAction.
        this.settingsIndex = new SettingsIndex(".wazuh-settings", "templates/settings");
        this.indices.add(this.settingsIndex);

        // spotless:on

        // Inject dependencies
        JsonUtils utils = new JsonUtils();
        this.indices.forEach(
                index -> {
                    index.setClient(client);
                    index.setClusterService(clusterService);
                    index.setUtils(utils);
                });

        // Privileged access to the AI assistant's providers
        this.settingsAdminIndex = new AiAssistantSettingsAdminIndex(client, threadPool);

        // Privileged access to the AI assistant's chat sessions. Mediates every write to the
        // wazuh-ai-assistant-sessions data stream so that the document's `user` field is stamped
        // from the authenticated caller instead of being taken from the request body.
        this.sessionsIndex = new AiAssistantSessionsIndex(client, threadPool);

        // Expose the settings index and the two privileged accessors so they can be injected into
        // their respective transport actions.
        return List.of(this.settingsIndex, this.settingsAdminIndex, this.sessionsIndex);
    }

    @Override
    public void onNodeStarted(DiscoveryNode localNode) {
        InitializationTrigger trigger =
                new InitializationTrigger(
                        this.threadPool.generic(),
                        this::isElectedClusterManager,
                        this.setupStatusIndex::getSetupStatus,
                        this::runInitialization,
                        this::scheduleRetry);
        this.clusterService.addLocalNodeClusterManagerListener(trigger);

        // The listener only fires on transitions. If the node is already the
        // elected cluster manager (the election happened before this method
        // runs), trigger the callback explicitly.
        if (this.isElectedClusterManager()) {
            trigger.onClusterManager();
        }
    }

    private boolean isElectedClusterManager() {
        return this.clusterService.state().nodes().isLocalNodeElectedClusterManager();
    }

    /**
     * Schedules an initialization that a temporary condition interrupted to run again after {@link
     * PluginSettings#BACKOFF}.
     *
     * @param retry runs the initialization again.
     */
    private void scheduleRetry(Runnable retry) {
        TimeValue delay =
                TimeValue.timeValueMillis(PluginSettings.getBackoff(this.clusterService.getSettings()));
        log.info("The setup initialization will run again in {}.", delay);
        this.threadPool.scheduleUnlessShuttingDown(delay, ThreadPool.Names.GENERIC, retry);
    }

    /**
     * Runs the setup initialization on this node, the elected cluster manager: the indices, templates
     * and policies, then the schema detection and upgrades, then the readiness marker. When it runs
     * is decided by {@link InitializationTrigger}.
     *
     * @return false if a temporary condition of the cluster or the loss of the election interrupted
     *     it, so it has to run again; true otherwise.
     */
    private boolean runInitialization() {
        // Apply cluster.default_number_of_replicas from opensearch.yml settings if present
        try {
            String defaultNumberOfReplicas =
                    this.clusterService.getSettings().get(CLUSTER_DEFAULT_NUMBER_OF_REPLICAS);
            if (defaultNumberOfReplicas != null) {
                ClusterUpdateSettingsRequest request = new ClusterUpdateSettingsRequest();
                request.persistentSettings(
                        Settings.builder()
                                .put(CLUSTER_DEFAULT_NUMBER_OF_REPLICAS, defaultNumberOfReplicas)
                                .build());
                this.client
                        .admin()
                        .cluster()
                        .updateSettings(request)
                        .actionGet(PluginSettings.getTimeout(this.clusterService.getSettings()));
                log.info(
                        "Successfully updated cluster.default_number_of_replicas to {}",
                        defaultNumberOfReplicas);
            }
        } catch (Exception e) {
            log.error("Failed to update cluster.default_number_of_replicas", e);
        }

        try {
            SetupPlugin.initialize(
                    this.indices, this.setupStatusIndex, this.configDirectory, this.xContentRegistry);
            // The marker says ready only when every index is at the shipped schema version. While
            // one still needs an upgrade it stays running, so the plugins that wait for it keep
            // waiting.
            List<IndexRecord> records =
                    new SchemaDriftDetector(
                                    this.indices, this.setupStatusIndex, this::isElectedClusterManager)
                            .detect();
            records =
                    new SchemaUpgrader(this.indices, this.setupStatusIndex, this::isElectedClusterManager)
                            .upgrade(records);
            // Only the indices the plugins waiting for the marker use hold it; the others are
            // reported and retried next boot.
            List<String> pending =
                    records.stream()
                            .filter(IndexRecord::isPending)
                            .map(IndexRecord::index)
                            .filter(this::gatesReadiness)
                            .toList();
            List<String> deferred =
                    records.stream()
                            .filter(IndexRecord::isPending)
                            .map(IndexRecord::index)
                            .filter(name -> !this.gatesReadiness(name))
                            .toList();
            if (!deferred.isEmpty()) {
                log.warn(
                        "{} indices still need a schema upgrade, retried on the next boot; the readiness marker does not wait for them: {}",
                        deferred.size(),
                        deferred);
            }
            if (pending.isEmpty()) {
                SetupPlugin.writeMarker(
                        this::isElectedClusterManager,
                        this.setupStatusIndex::markReady,
                        SetupStatusIndex.SETUP_STATUS_READY);
            } else {
                log.warn(
                        "Setup stays [{}]: {} indices need a schema upgrade: {}",
                        SetupStatusIndex.SETUP_STATUS_RUNNING,
                        pending.size(),
                        pending);
            }
            return true;
        } catch (ClusterManagerChangedException e) {
            // The node elected next runs the initialization again from the records, even one that
            // already ran its own (InitializationTrigger), and owns the marker from then on. This node
            // did not complete its own, so its next election runs it whatever the marker says.
            log.warn("Setup initialization stopped: {}", e.getMessage());
            return false;
        } catch (Exception e) {
            return SetupPlugin.concludeFailure(
                    e, this::isElectedClusterManager, this.setupStatusIndex::markFailed);
        }
    }

    /**
     * Ends an initialization that threw. The marker is set to {@value
     * SetupStatusIndex#SETUP_STATUS_FAILED} only for an error that needs a person. After a temporary
     * condition of the cluster the marker is left as it is, and the initialization has to run again:
     * nothing would take it out of {@code failed} once the condition clears.
     *
     * @param failure what the initialization threw.
     * @param clusterManager answers whether this node is the elected cluster manager right now.
     * @param markFailed writes the {@code failed} marker.
     * @return true if the initialization is over; false if it has to run again, because of the
     *     failure or because the marker could not be written for a temporary reason either.
     */
    static boolean concludeFailure(
            Exception failure, BooleanSupplier clusterManager, Runnable markFailed) {
        if (TransientFailures.isTransient(failure)) {
            log.warn(
                    "Setup initialization interrupted by a temporary condition of the cluster: {}",
                    failure.getMessage());
            log.debug("Failure that interrupted the setup initialization", failure);
            return false;
        }
        log.error("Setup initialization failed: {}", failure.getMessage(), failure);
        try {
            SetupPlugin.writeMarker(clusterManager, markFailed, SetupStatusIndex.SETUP_STATUS_FAILED);
            return true;
        } catch (Exception e) {
            log.error(
                    "Could not write setup status marker [{}]: {}",
                    SetupStatusIndex.SETUP_STATUS_FAILED,
                    e.getMessage());
            return !TransientFailures.isTransient(e);
        }
    }

    /**
     * Writes the readiness marker at the end of an initialization, but only while this node is the
     * elected cluster manager. A node that lost the election after its last guarded step leaves the
     * marker to the node elected next, which runs the initialization again from the records when the
     * marker says it is unfinished: a late {@code ready} or {@code failed} from the demoted node
     * would stop it from doing so.
     *
     * @param clusterManager answers whether this node is the elected cluster manager right now.
     * @param write writes the marker.
     * @param status the status the marker would get, for the log.
     */
    static void writeMarker(BooleanSupplier clusterManager, Runnable write, String status) {
        if (clusterManager.getAsBoolean()) {
            write.run();
        } else {
            log.warn(
                    "Setup initialization stopped before setting the marker to [{}]: this node is no longer the elected cluster manager.",
                    status);
        }
    }

    /**
     * Creates the index templates, indices and ISM policies of the plugin.
     *
     * <p>The setup status index goes first, so its marker says {@code running} before anything else
     * exists. The configuration file is read next, and an invalid one stops the initialization there:
     * no other index is created, and the caller marks the status as failed.
     *
     * <p>If an index cannot be initialized while the file overrides settings of its template, the
     * error also lists those overrides.
     *
     * @param indices every index of the plugin, the setup status index included.
     * @param setupStatusIndex the setup status index.
     * @param configDirectory directory of the configuration file and the policy files.
     * @param xContentRegistry registry of the node, to parse the policy files.
     * @throws com.wazuh.setup.config.SetupConfigException if the configuration is invalid.
     */
    static void initialize(
            List<Index> indices,
            SetupStatusIndex setupStatusIndex,
            Path configDirectory,
            NamedXContentRegistry xContentRegistry) {
        // The initialization can run more than once on a node (InitializationTrigger): each run
        // starts with the whole retry budget of every index.
        setupStatusIndex.resetCreationAttempts();
        setupStatusIndex.initialize();

        List<String> templates = indices.stream().map(Index::getTemplate).toList();
        SetupConfig config =
                SetupConfig.load(
                        configDirectory, templates, IndexStateManagement.POLICIES, xContentRegistry);
        config.log(log);

        for (Index index : indices) {
            if (index != setupStatusIndex) {
                index.resetCreationAttempts();
                index.setConfig(config);
                try {
                    index.initialize();
                } catch (RuntimeException e) {
                    // The cluster can refuse a value the file accepts, and its error names no key.
                    String overrides = config.describeOverrides(index.getTemplate());
                    if (overrides.isEmpty()) {
                        throw e;
                    }
                    throw new IllegalStateException(e.getMessage() + " " + overrides, e);
                }
            }
        }
    }

    @Override
    public List<RestHandler> getRestHandlers(
            Settings settings,
            RestController restController,
            ClusterSettings clusterSettings,
            IndexScopedSettings indexScopedSettings,
            SettingsFilter settingsFilter,
            IndexNameExpressionResolver indexNameExpressionResolver,
            Supplier<DiscoveryNodes> nodesInCluster) {
        return List.of(
                new RestPutSettingsAction(),
                new RestGetAiAssistantSettingsAction(),
                new RestListAiAssistantProvidersAction(),
                new RestPutAiAssistantSettingsAction(),
                new RestPostAiAssistantProviderAction(),
                new RestPutAiAssistantProviderAction(),
                new RestDeleteAiAssistantProviderAction(),
                new RestPostAiAssistantSessionAction(),
                new RestPutAiAssistantSessionAction(),
                new RestPatchAiAssistantSessionAction(),
                new RestDeleteAiAssistantSessionAction());
    }

    @Override
    public List<ActionHandler<? extends ActionRequest, ? extends ActionResponse>> getActions() {
        return List.of(
                new ActionPlugin.ActionHandler<>(
                        PutSettingsAction.INSTANCE, TransportPutSettingsAction.class),
                new ActionPlugin.ActionHandler<>(
                        GetAiAssistantSettingsAction.INSTANCE, TransportGetAiAssistantSettingsAction.class),
                new ActionPlugin.ActionHandler<>(
                        PutAiAssistantSettingsAction.INSTANCE, TransportPutAiAssistantSettingsAction.class),
                new ActionPlugin.ActionHandler<>(
                        PutAiAssistantSessionAction.INSTANCE, TransportPutAiAssistantSessionAction.class));
    }

    @Override
    public List<Setting<?>> getSettings() {
        return List.of(
                PluginSettings.TIMEOUT,
                PluginSettings.BACKOFF,
                PluginSettings.MAX_RETRIES,
                PluginSettings.SETTINGS_UPDATE_ENABLED);
    }

    /**
     * Gives a replica to the internal indices that other plugins create with a fixed replica count.
     */
    @Override
    public Collection<IndexSettingProvider> getAdditionalIndexSettingProviders() {
        return List.of(new InternalIndexReplicas());
    }
}
