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
package com.wazuh.contentmanager.jobscheduler.jobs;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.env.Environment;
import org.opensearch.jobscheduler.spi.JobExecutionContext;
import org.opensearch.threadpool.Scheduler;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import com.wazuh.contentmanager.cti.catalog.index.ConsumersIndex;
import com.wazuh.contentmanager.cti.catalog.service.AbstractConsumerService;
import com.wazuh.contentmanager.cti.catalog.service.ConsumerCveService;
import com.wazuh.contentmanager.cti.catalog.service.ConsumerIocService;
import com.wazuh.contentmanager.cti.catalog.service.ConsumerRulesetService;
import com.wazuh.contentmanager.cti.catalog.service.ResourceLockService;
import com.wazuh.contentmanager.cti.catalog.service.SecurityAnalyticsService;
import com.wazuh.contentmanager.cti.catalog.service.ShadowSwapService;
import com.wazuh.contentmanager.cti.catalog.service.SpaceService;
import com.wazuh.contentmanager.cti.catalog.service.SyncPass;
import com.wazuh.contentmanager.cti.catalog.service.UserOverridesService;
import com.wazuh.contentmanager.engine.service.EngineService;
import com.wazuh.contentmanager.jobscheduler.JobExecutor;
import com.wazuh.contentmanager.settings.PluginSettings;
import com.wazuh.contentmanager.utils.Constants;
import com.wazuh.contentmanager.utils.NodeShutdown;
import com.wazuh.contentmanager.utils.SetupReadiness;
import com.wazuh.contentmanager.utils.TransientFailures;

/**
 * Job responsible for executing the synchronization logic for Rules and Decoders consumers. This
 * class handles only scheduling concerns and delegates synchronization to specialized classes.
 */
public class CatalogSyncJob implements JobExecutor {

    private static final Logger log = LogManager.getLogger(CatalogSyncJob.class);

    /** Identifier used to route this specific job type. */
    public static final String JOB_TYPE = "consumer-sync-task";

    /**
     * ID of the lock document, in {@link Constants#INDEX_RESOURCE_LOCKS}, that serializes the sync
     * across the cluster. The {@link #semaphore} only covers this node, and every node has its own:
     * without this lock the startup {@link #trigger()} on the cluster manager and the scheduled run
     * on another node can overlap, and both push the same detectors to Security Analytics.
     */
    static final String CLUSTER_LOCK_ID = "catalog-sync";

    /**
     * Time added to the stale threshold before the one startup retry, so a lock left behind by this
     * node is already stale when the retry asks for it.
     */
    static final long STARTUP_RETRY_MARGIN_MILLIS = 5_000L;

    /**
     * Delay between attempts to start the pass requested by a registration while another pass is
     * running.
     */
    static final long REGISTRATION_RETRY_DELAY_MILLIS = 30_000L;

    /**
     * Delay before retrying a pass that a node or shard that is not available cut. A restarting node
     * needs some seconds to come back, so an immediate retry would fail the same way.
     */
    static final long DEFERRED_RETRY_DELAY_MILLIS = 60_000L;

    /**
     * Deferred retries before giving up until the next scheduled run. Enough to outlast a rolling
     * restart, and bounded so a shard that never comes back ends up in the log.
     */
    static final int MAX_DEFERRED_RETRIES = 5;

    /**
     * Semaphore to control concurrency on this node - only one pass can run at a time. Held from
     * before the cluster lock is requested until after it is released.
     */
    private final Semaphore semaphore = new Semaphore(1);

    /**
     * Tracks whether an immediate retry has already been fired for the current failure episode. Set
     * by {@link #handleOutcome(SyncOutcome, boolean)} on a fresh {@link SyncOutcome#FAILURE}; cleared
     * on {@link SyncOutcome#SUCCESS} or once the retry's own outcome has been evaluated. Guarantees
     * at most one immediate retry per failure episode.
     */
    private final AtomicBoolean retryPending = new AtomicBoolean(false);

    /** Deferred retries already spent on the current failure episode. */
    private final AtomicInteger deferredRetries = new AtomicInteger();

    /** Whether a deferred retry is waiting for its delay, so that only one is scheduled at a time. */
    private final AtomicBoolean deferredRetryScheduled = new AtomicBoolean(false);

    /** What cut each consumer in the last pass that was cut, for the warnings about it. */
    private volatile String lastCut;

    /** Why the last deferred retry could not start, or {@code null} if a pass has started since. */
    private volatile String retryStartFailure;

    /**
     * Set by {@link #triggerOnRegistration()} until a pass starts on this node; every pass clears it
     * as it starts. A pass that starts after the registration looks the plan up with the new token,
     * while one that was already running may have looked it up before.
     */
    private final AtomicBoolean registrationPassPending = new AtomicBoolean(false);

    private final Client client;
    private final ThreadPool threadPool;
    private final List<AbstractConsumerService> synchronizers;
    private final ShadowSwapService shadowSwapService;
    private final SetupReadiness setupReadiness;
    private final ResourceLockService resourceLockService;

    /**
     * Constructs a new CatalogSyncJob.
     *
     * @param client The OpenSearch client used for administrative index operations.
     * @param consumersIndex The wrapper for accessing and managing the internal Consumers index.
     * @param environment The OpenSearch environment settings, used for path resolution.
     * @param threadPool The thread pool manager, used to offload blocking tasks to the generic
     *     executor.
     * @param engineService The engine service for notifying the Engine about IOC updates.
     * @param spaceService The shared space service.
     * @param securityAnalyticsService The shared SAP service.
     * @param userOverridesService The shared user overrides registry, re-applied after every sync.
     * @param resourceLockService The lock service holding the cluster-wide sync lock.
     */
    public CatalogSyncJob(
            Client client,
            ConsumersIndex consumersIndex,
            Environment environment,
            ThreadPool threadPool,
            EngineService engineService,
            SpaceService spaceService,
            SecurityAnalyticsService securityAnalyticsService,
            UserOverridesService userOverridesService,
            ResourceLockService resourceLockService) {
        this(
                client,
                threadPool,
                resourceLockService,
                List.of(
                        new ConsumerRulesetService(
                                client,
                                consumersIndex,
                                environment,
                                spaceService,
                                securityAnalyticsService,
                                userOverridesService),
                        new ConsumerIocService(client, consumersIndex, environment, engineService),
                        new ConsumerCveService(client, consumersIndex, environment)),
                new ShadowSwapService(client, consumersIndex));
    }

    /**
     * Constructs a CatalogSyncJob over the given synchronizers. Package-private so tests can provide
     * their own.
     *
     * @param client The OpenSearch client used for administrative index operations.
     * @param threadPool The thread pool manager.
     * @param resourceLockService The lock service holding the cluster-wide sync lock.
     * @param synchronizers The consumers to synchronize, in order.
     * @param shadowSwapService The service that moves consumers to a new data source.
     */
    CatalogSyncJob(
            Client client,
            ThreadPool threadPool,
            ResourceLockService resourceLockService,
            List<AbstractConsumerService> synchronizers,
            ShadowSwapService shadowSwapService) {
        this.client = client;
        this.setupReadiness = new SetupReadiness(client);
        this.threadPool = threadPool;
        this.resourceLockService = resourceLockService;
        this.synchronizers = synchronizers;
        this.shadowSwapService = shadowSwapService;
    }

    /**
     * Triggers the execution of the synchronization job via the Job Scheduler.
     *
     * @param context The execution context provided by the Job Scheduler, containing metadata like
     *     the Job ID.
     */
    @Override
    public void execute(JobExecutionContext context) {
        // The job document is reconciled with the settings on start and on every dynamic change,
        // but a stale `enabled: true` document (written by an older version, restored from a
        // snapshot, or edited by hand) must never reach CTI while the setting says otherwise.
        if (!PluginSettings.getInstance().isUpdateOnSchedule()) {
            log.info(Constants.I_LOG_CATALOG_SYNC_SKIPPED_DISABLED, context.getJobId());
            return;
        }
        String jobId = context.getJobId();
        this.start(
                ActionListener.wrap(
                        started -> {
                            if (started) {
                                log.debug("Executing Consumer Sync Job (ID: {})", jobId);
                            } else {
                                log.warn(
                                        "CatalogSyncJob (ID: {}) skipped because synchronization is already"
                                                + " running.",
                                        jobId);
                            }
                        },
                        e ->
                                log.error("CatalogSyncJob (ID: {}) could not start: {}", jobId, e.getMessage(), e)),
                false);
    }

    /**
     * Checks if a synchronization pass is currently running on this node. Passes running on other
     * nodes are not visible here; {@link #trigger(ActionListener)} reports those.
     *
     * @return true if running, false otherwise.
     */
    public boolean isRunning() {
        return this.semaphore.availablePermits() == 0;
    }

    /** Attempts to trigger the synchronization process manually. */
    public void trigger() {
        this.trigger(
                ActionListener.wrap(
                        started -> {
                            if (!started) {
                                log.warn(
                                        "Attempted to trigger CatalogSyncJob manually while it is already running.");
                            }
                        },
                        e -> log.error("CatalogSyncJob could not start: {}", e.getMessage(), e)));
    }

    /**
     * Triggers the startup sync. A held cluster lock at startup may be one this node left behind: a
     * crash or a restart in the middle of a pass skips the release, and the lock only goes stale once
     * {@link PluginSettings#RESOURCE_LOCK_STALE_THRESHOLD_MILLIS} has passed since its last renewal.
     * Instead of leaving the content to the next scheduled run, one interval away, the startup sync
     * is retried once, when such a lock would have gone stale. The retry takes the lock like any
     * other pass, so it never runs alongside another one; if the lock is still held, because another
     * node really is syncing, it is skipped and no further retry is scheduled.
     *
     * <p>The same single retry covers a lock that could not be requested at all, for instance because
     * the primary of the lock index is not assigned yet after a restart. Before the cluster lock, the
     * startup sync did not depend on that index.
     */
    public void triggerOnStartup() {
        this.trigger(
                ActionListener.wrap(
                        started -> {
                            if (!started) {
                                this.scheduleStartupRetry("Catalog sync lock is held at startup");
                            }
                        },
                        e -> {
                            log.error("CatalogSyncJob could not start: {}", e.getMessage(), e);
                            this.scheduleStartupRetry("Catalog sync lock could not be requested at startup");
                        }));
    }

    /**
     * Schedules the one startup retry for when a lock this node left behind would have gone stale.
     *
     * @param reason Why the startup sync did not start, for the log.
     */
    private void scheduleStartupRetry(String reason) {
        long delay =
                PluginSettings.getInstance().getResourceLockStaleThresholdMillis()
                        + STARTUP_RETRY_MARGIN_MILLIS;
        log.info("{}; retrying the startup sync once in {} ms.", reason, delay);
        this.threadPool.schedule(
                () -> this.trigger(), TimeValue.timeValueMillis(delay), ThreadPool.Names.GENERIC);
    }

    /**
     * Starts a pass after an access token was registered, so the content of the environment's plan is
     * downloaded, or swapped in, without waiting for the next scheduled run. The pass looks the plan
     * up with the new token and moves each consumer to the data source the plan provides, like any
     * other pass.
     *
     * <p>Must be called on the node that stored the token: the token only reaches the memory of that
     * node, and the pass runs on the node that starts it.
     *
     * <p>A pass that is already running, on this node or on another one, may have looked the plan up
     * before the token was stored. The request then waits, and is retried every {@value
     * #REGISTRATION_RETRY_DELAY_MILLIS} ms until a pass starts on this node. A pass started meanwhile
     * by anything else on this node covers it as well.
     *
     * <p>Skipped when {@link PluginSettings#UPDATE_ON_SCHEDULE} is false: with automatic updates off,
     * the plan's content is applied by the next on-demand update.
     */
    public void triggerOnRegistration() {
        if (!PluginSettings.getInstance().isUpdateOnSchedule()) {
            log.info(Constants.I_LOG_REGISTRATION_UPDATE_SKIPPED_DISABLED);
            return;
        }
        // A request that is already waiting starts a pass that reads the latest token, so it covers
        // this registration too.
        if (this.registrationPassPending.getAndSet(true)) {
            return;
        }
        this.startRegistrationPass(true);
    }

    /**
     * Starts the pass requested by {@link #triggerOnRegistration()}, or schedules another attempt if
     * a pass is running.
     *
     * @param firstAttempt whether this is the first attempt, to log the wait only once.
     */
    private void startRegistrationPass(boolean firstAttempt) {
        if (!this.registrationPassPending.get()) {
            // A pass started since the registration, so it applied the plan.
            return;
        }
        this.trigger(
                ActionListener.wrap(
                        started -> {
                            if (started) {
                                log.info(Constants.I_LOG_REGISTRATION_UPDATE_STARTED);
                                return;
                            }
                            if (firstAttempt) {
                                log.info(Constants.I_LOG_REGISTRATION_UPDATE_WAITING);
                            }
                            try {
                                this.threadPool.schedule(
                                        () -> this.startRegistrationPass(false),
                                        TimeValue.timeValueMillis(REGISTRATION_RETRY_DELAY_MILLIS),
                                        ThreadPool.Names.GENERIC);
                            } catch (Exception e) {
                                // Left set, the flag would turn every later registration into a no-op.
                                this.registrationPassPending.set(false);
                                log.error(Constants.E_LOG_REGISTRATION_UPDATE_FAILED, e.getMessage(), e);
                            }
                        },
                        e -> {
                            this.registrationPassPending.set(false);
                            log.error(Constants.E_LOG_REGISTRATION_UPDATE_FAILED, e.getMessage(), e);
                        }));
    }

    /**
     * Reports whether a registration is still waiting for its pass to start. Exposed for tests.
     *
     * @return true if a registration is waiting for its pass.
     */
    boolean isRegistrationPassPending() {
        return this.registrationPassPending.get();
    }

    /**
     * Attempts to trigger the synchronization process manually, reporting whether a pass started.
     *
     * @param listener Notified with {@code true} if a pass started, {@code false} if one is already
     *     running on this or any other node, or a failure if the cluster lock could not be requested.
     */
    public void trigger(ActionListener<Boolean> listener) {
        this.start(listener, false);
    }

    /**
     * Attempts to trigger a synchronization pass manually, optionally offline. An offline pass
     * reloads every consumer that has a snapshot file in the snapshots directory of this node from
     * that file, whatever its current offset, and does not contact Wazuh CTI. Consumers without one
     * are left as they are. It is how an air-gapped deployment is updated with newer snapshots.
     *
     * @param listener Notified with {@code true} if a pass started, {@code false} if one is already
     *     running on this or any other node, or a failure if the cluster lock could not be requested.
     * @param offline Whether to run an offline pass.
     */
    public void trigger(ActionListener<Boolean> listener, boolean offline) {
        this.start(listener, offline);
    }

    /**
     * Reports whether any consumer has a snapshot file waiting to be loaded in the snapshots
     * directory of this node, which an offline pass needs. See {@link
     * AbstractConsumerService#hasLocalSnapshot()}.
     *
     * @return {@code true} if at least one consumer has one.
     */
    public boolean hasLocalSnapshots() {
        return this.synchronizers.stream().anyMatch(AbstractConsumerService::hasLocalSnapshot);
    }

    /**
     * Starts a pass if none is running anywhere in the cluster: first this node's {@link #semaphore},
     * then the cluster-wide {@link #CLUSTER_LOCK_ID} lock. Shared by {@link
     * #execute(JobExecutionContext)} and {@link #trigger(ActionListener)}.
     *
     * @param listener Notified with whether a pass started.
     * @param offline Whether the pass is an offline one.
     */
    private void start(ActionListener<Boolean> listener, boolean offline) {
        if (!this.semaphore.tryAcquire()) {
            CatalogSyncJob.notifyCaller(listener, false);
            return;
        }
        // notifyOnce: the lock service answers through ActionListener.wrap, which turns an exception
        // thrown while handling a response into a call to onFailure. Without the guard, that second
        // call would release the semaphore again and leave it with two permits.
        ActionListener<Boolean> onLock =
                ActionListener.notifyOnce(
                        new ActionListener<>() {
                            @Override
                            public void onResponse(Boolean acquired) {
                                if (!acquired) {
                                    CatalogSyncJob.this.semaphore.release();
                                    CatalogSyncJob.notifyCaller(listener, false);
                                    return;
                                }
                                try {
                                    CatalogSyncJob.this
                                            .threadPool
                                            .generic()
                                            .execute(() -> CatalogSyncJob.this.runSynchronizationPass(offline));
                                } catch (Exception e) {
                                    CatalogSyncJob.this.releaseClusterLock(CatalogSyncJob.this.semaphore::release);
                                    CatalogSyncJob.notifyCallerOfFailure(listener, e);
                                    return;
                                }
                                CatalogSyncJob.notifyCaller(listener, true);
                            }

                            @Override
                            public void onFailure(Exception e) {
                                CatalogSyncJob.this.semaphore.release();
                                CatalogSyncJob.notifyCallerOfFailure(listener, e);
                            }
                        });
        try {
            this.resourceLockService.tryAcquireOnce(CLUSTER_LOCK_ID, onLock);
        } catch (Exception e) {
            onLock.onFailure(e);
        }
    }

    /**
     * Tells the caller whether a pass started. An exception from the caller's listener must not reach
     * the lock callbacks, whose failure path releases the semaphore.
     */
    private static void notifyCaller(ActionListener<Boolean> listener, boolean started) {
        try {
            listener.onResponse(started);
        } catch (Exception e) {
            log.warn("CatalogSyncJob start listener failed: {}", e.getMessage(), e);
        }
    }

    /** Tells the caller that a pass could not start, with the same guard as {@link #notifyCaller}. */
    private static void notifyCallerOfFailure(ActionListener<Boolean> listener, Exception failure) {
        try {
            listener.onFailure(failure);
        } catch (Exception e) {
            log.warn("CatalogSyncJob start listener failed: {}", e.getMessage(), e);
        }
    }

    /**
     * Runs one synchronization pass, renewing the cluster lock while it runs, and, once the lock and
     * then the semaphore have been released, hands the outcome to {@link #handleOutcome(SyncOutcome,
     * boolean)} so a failed pass can immediately trigger a single retry.
     *
     * @param offline Whether the pass is an offline one.
     */
    private void runSynchronizationPass(boolean offline) {
        // This pass looks the plan up after it starts, so it applies any registration made before.
        this.registrationPassPending.set(false);
        Scheduler.Cancellable renewal = null;
        SyncOutcome outcome = SyncOutcome.SETUP_NOT_READY;
        try {
            renewal = this.scheduleLockRenewal();
            outcome = offline ? this.performOfflineSynchronization() : this.performSynchronization();
        } catch (Exception e) {
            log.log(
                    NodeShutdown.levelFor(e, Level.ERROR),
                    "Error running CatalogSyncJob: {}",
                    e.getMessage(),
                    e);
        } finally {
            if (renewal != null) {
                renewal.cancel();
            }
        }
        SyncOutcome finalOutcome = outcome;
        // The retry must wait for both releases: a retry that raced the lock delete would find the
        // lock document still there, and one that ran before the semaphore release would find the
        // permit unavailable. Either way it would silently no-op.
        this.releaseClusterLock(
                () -> {
                    this.semaphore.release();
                    try {
                        this.handleOutcome(finalOutcome, offline);
                    } catch (Exception e) {
                        log.error("Error handling CatalogSyncJob outcome: {}", e.getMessage(), e);
                    }
                });
    }

    /**
     * Releases the cluster lock and then runs {@code then} exactly once: when the delete completes,
     * or straight away if the release cannot even be sent, so the semaphore is never left held.
     *
     * @param then Run once the lock is released.
     */
    private void releaseClusterLock(Runnable then) {
        AtomicBoolean ran = new AtomicBoolean(false);
        Runnable once =
                () -> {
                    if (ran.compareAndSet(false, true)) {
                        then.run();
                    }
                };
        try {
            this.resourceLockService.release(CLUSTER_LOCK_ID, once);
        } catch (Exception e) {
            log.error("Failed to release the catalog sync lock: {}", e.getMessage(), e);
            once.run();
        }
    }

    /**
     * Keeps the cluster lock from going stale while a pass runs, renewing it three times per stale
     * threshold. If this node dies, the renewals stop and another node can take the lock over.
     *
     * <p>They also stop as soon as one finds the lock is no longer this node's, taken over or
     * deleted, since no later renewal can succeed. The pass still runs to its end.
     *
     * @return the renewal task, to cancel when the pass ends.
     */
    private Scheduler.Cancellable scheduleLockRenewal() {
        long interval =
                Math.max(1000L, PluginSettings.getInstance().getResourceLockStaleThresholdMillis() / 3);
        AtomicReference<Scheduler.Cancellable> renewal = new AtomicReference<>();
        renewal.set(
                this.threadPool.scheduleWithFixedDelay(
                        () ->
                                this.resourceLockService.renew(
                                        CLUSTER_LOCK_ID,
                                        () -> {
                                            Scheduler.Cancellable task = renewal.get();
                                            if (task != null) {
                                                task.cancel();
                                            }
                                        }),
                        TimeValue.timeValueMillis(interval),
                        ThreadPool.Names.GENERIC));
        return renewal.get();
    }

    /**
     * Reacts to the outcome of a synchronization pass. A fresh failure triggers exactly one immediate
     * retry via {@link #trigger(ActionListener)}; the retry's own outcome is evaluated the same way
     * but the {@link #retryPending} flag prevents it from triggering a second retry, so a
     * persistently failing sync falls back to waiting for the next scheduled run. A retry that does
     * not start clears the flag itself, since no outcome will come back to clear it.
     *
     * <p>A pass cut only by a node or shard that is not available is retried after a delay instead,
     * see {@link #scheduleDeferredRetry()}. When the same pass also has a failure of the other kind,
     * it gets both retries, and the deferred one does nothing if the immediate one is enough.
     *
     * <p>Every retry is an online pass, so an offline one that was cut gets none: a retry would not
     * load its snapshot files, and could download content that nobody asked for. The user is told to
     * request it again instead.
     *
     * @param outcome The result of the synchronization pass that just completed.
     * @param offline Whether it was an offline pass.
     */
    void handleOutcome(SyncOutcome outcome, boolean offline) {
        boolean deferred =
                outcome == SyncOutcome.DEFERRED || outcome == SyncOutcome.FAILURE_AND_DEFERRED;
        if (deferred && offline) {
            log.warn(
                    "The offline update was cut by a node or shard that is not available. Request it again"
                            + " once the cluster is healthy, so that every snapshot file is loaded. Failures: {}",
                    this.lastCut);
            this.retryPending.set(false);
            return;
        }
        switch (outcome) {
            case SUCCESS -> {
                if (offline) {
                    // It only reloaded the consumers with a snapshot file, so a retry that an online pass
                    // is waiting for is still owed.
                    this.clearRetriesUnlessWaiting();
                } else {
                    this.clearRetries();
                }
            }
            case DEFERRED -> {
                this.retryPending.set(false);
                this.scheduleDeferredRetry();
            }
            case FAILURE, FAILURE_AND_DEFERRED -> {
                // Scheduled first, so it is owed whatever happens to the immediate retry. Once they are
                // spent there is no immediate one either: it would start the count again.
                if (deferred && !this.scheduleDeferredRetry()) {
                    return;
                }
                if (this.retryPending.compareAndSet(false, true)) {
                    log.warn("Synchronization failed; triggering one immediate retry.");
                    // Left set, the flag would make the next unrelated failure of this node, maybe hours
                    // later, look like this retry's own outcome, and it would get no retry.
                    this.trigger(
                            ActionListener.wrap(
                                    started -> {
                                        if (!started) {
                                            log.warn(
                                                    "Immediate retry not started: a synchronization is already"
                                                            + " running.");
                                            this.retryPending.set(false);
                                        }
                                    },
                                    e -> {
                                        log.error("Immediate retry could not start: {}", e.getMessage(), e);
                                        this.retryPending.set(false);
                                    }));
                } else if (deferred) {
                    log.error("Immediate retry also failed.");
                    this.retryPending.set(false);
                } else {
                    log.error("Immediate retry also failed; waiting for the next scheduled run.");
                    this.clearRetriesUnlessWaiting();
                }
            }
            // waitForSetup() already retried internally; not a synchronization failure. Still clears
            // retryPending: if this was the immediate retry's own outcome, leaving the flag set would
            // cause the next unrelated FAILURE to be misread as that retry's outcome and skip its own
            // immediate retry. A deferred retry that ends here did not reach the consumer that was cut,
            // most likely because the same missing node holds the marker, so it is still owed.
            case SETUP_NOT_READY -> {
                this.retryPending.set(false);
                if (this.deferredRetries.get() > 0) {
                    this.scheduleDeferredRetry();
                }
            }
            // The pass was cut by the node stopping: a retry would run on the closing node.
            case NODE_STOPPING -> this.clearRetries();
        }
    }

    /**
     * Ends the current failure episode after a pass that says nothing about the consumer a deferred
     * retry is owed to: an immediate retry that failed, or an offline pass. If that retry is still
     * waiting, it is kept.
     */
    private synchronized void clearRetriesUnlessWaiting() {
        if (this.deferredRetryScheduled.get()) {
            this.retryPending.set(false);
        } else {
            this.clearRetries();
        }
    }

    /** Ends the current failure episode: the next failure gets all its retries again. */
    private synchronized void clearRetries() {
        this.retryPending.set(false);
        this.deferredRetries.set(0);
    }

    /**
     * Schedules another pass in {@value #DEFERRED_RETRY_DELAY_MILLIS} ms, up to {@value
     * #MAX_DEFERRED_RETRIES} times per failure episode. Once they are spent, the failure is no longer
     * a node restarting, so it is logged as a warning, with what failed, and left to the next
     * scheduled run. A retry that is already waiting covers this failure as well.
     *
     * @return {@code false} if the retries are spent.
     */
    private synchronized boolean scheduleDeferredRetry() {
        if (this.deferredRetryScheduled.get()) {
            // The episode it was scheduled for may have ended, which leaves the count at zero and
            // makes the retry do nothing. This failure still needs it.
            this.deferredRetries.compareAndSet(0, 1);
            return true;
        }
        int attempt = this.deferredRetries.incrementAndGet();
        if (attempt > MAX_DEFERRED_RETRIES) {
            log.warn(
                    "A node or shard is still not available after {} retries; waiting for the next"
                            + " scheduled run. Last failures: {}",
                    MAX_DEFERRED_RETRIES,
                    this.retryStartFailure == null
                            ? this.lastCut
                            : this.lastCut + "; the last retry could not start: " + this.retryStartFailure);
            this.clearRetries();
            return false;
        }
        log.info(
                "Synchronization cut by a node or shard that is not available; retrying in {} s"
                        + " (attempt {}/{}).",
                DEFERRED_RETRY_DELAY_MILLIS / 1000,
                attempt,
                MAX_DEFERRED_RETRIES);
        this.scheduleDeferredPass();
        return true;
    }

    /** Schedules the pass of a deferred retry, unless one is already waiting. */
    private void scheduleDeferredPass() {
        if (!this.deferredRetryScheduled.compareAndSet(false, true)) {
            return;
        }
        try {
            this.threadPool.schedule(
                    this::startDeferredPass,
                    TimeValue.timeValueMillis(DEFERRED_RETRY_DELAY_MILLIS),
                    ThreadPool.Names.GENERIC);
        } catch (Exception e) {
            this.deferredRetryScheduled.set(false);
            this.clearRetries();
            log.log(
                    NodeShutdown.levelFor(e, Level.ERROR),
                    "Deferred retry could not be scheduled: {}",
                    e.getMessage(),
                    e);
        }
    }

    /**
     * Starts the pass of a deferred retry. If another pass is running, it may already be past the
     * consumer that was cut, so the retry waits for it without spending an attempt. If the cluster
     * lock cannot be requested, most likely because of the same missing node, it does spend one.
     */
    private void startDeferredPass() {
        synchronized (this) {
            this.deferredRetryScheduled.set(false);
            if (this.deferredRetries.get() == 0) {
                // Another pass ended the episode meanwhile.
                return;
            }
        }
        this.trigger(
                ActionListener.wrap(
                        started -> {
                            if (!started) {
                                this.scheduleDeferredPass();
                            }
                        },
                        e -> {
                            this.retryStartFailure = e.toString();
                            log.log(
                                    TransientFailures.levelFor(e, Level.ERROR),
                                    "Deferred retry could not start: {}",
                                    e.getMessage(),
                                    e);
                            if (!NodeShutdown.isStopping()) {
                                this.scheduleDeferredRetry();
                            }
                        }));
    }

    /**
     * Reports whether an immediate retry is currently pending (i.e., the next {@link
     * SyncOutcome#FAILURE} evaluated will be treated as that retry's own outcome rather than a fresh
     * failure). Exposed for tests.
     *
     * @return true if a retry is pending, false otherwise.
     */
    boolean isRetryPending() {
        return this.retryPending.get();
    }

    /** The result of a single synchronization pass, used to decide whether to retry immediately. */
    enum SyncOutcome {
        SUCCESS,
        FAILURE,
        /** Cut only by a node or shard that is not available for now. */
        DEFERRED,
        /** Both: a consumer failed and another one was cut by a node that is not available. */
        FAILURE_AND_DEFERRED,
        SETUP_NOT_READY,
        NODE_STOPPING
    }

    /**
     * Centralized synchronization logic used by both execute() and trigger(). Waits for the Setup
     * plugin to finish creating its indices before iterating through all registered synchronizers and
     * executing them. If the Setup plugin does not complete in time, the pass is skipped; the
     * periodic job will retry on its next scheduled run.
     *
     * @return {@link SyncOutcome#SETUP_NOT_READY} if the Setup plugin did not become ready in time,
     *     {@link SyncOutcome#FAILURE} if any synchronizer threw or needs an immediate retry, {@link
     *     SyncOutcome#DEFERRED} if the only retries needed can wait, {@link
     *     SyncOutcome#FAILURE_AND_DEFERRED} if there are retries of both kinds, {@link
     *     SyncOutcome#SUCCESS} otherwise.
     */
    private ThreadContext.StoredContext stashContext() {
        return this.threadPool.getThreadContext().stashContext();
    }

    SyncOutcome performSynchronization() {
        return this.runPass(this::resolveSyncPass);
    }

    /**
     * Runs an offline pass: like {@link #performSynchronization()}, but every consumer with a
     * snapshot file in the snapshots directory of this node is reloaded from it, and Wazuh CTI is not
     * contacted. See {@link SyncPass#offline()}.
     *
     * @return the outcome of the pass, as for {@link #performSynchronization()}.
     */
    SyncOutcome performOfflineSynchronization() {
        return this.runPass(SyncPass::offline);
    }

    /**
     * Waits for the Setup plugin and runs every synchronizer in one pass.
     *
     * @param passFactory Starts the pass, once the Setup plugin is ready.
     * @return the outcome of the pass.
     */
    private SyncOutcome runPass(Supplier<SyncPass> passFactory) {
        this.retryStartFailure = null;
        try (ThreadContext.StoredContext ignored = this.stashContext()) {
            // Content download requires two things to be true: the Setup plugin reported ready, and
            // the target indices it provisions exist. This is the first; the second is checked per
            // consumer by AbstractConsumerService, which skips its own pass when any of its indices
            // is absent, so one mis-provisioned index cannot silently become a squatted one.
            if (!this.waitForSetup()) {
                log.error(
                        "Setup plugin initialization did not complete in time. Skipping catalog"
                                + " synchronization; it will be retried on the next scheduled run.");
                return SyncOutcome.SETUP_NOT_READY;
            }
            // One plan lookup for the whole pass, so all consumers follow the same plan.
            SyncPass pass = passFactory.get();
            // Consumers whose data source changes move together, in one swap, before any of them
            // synchronizes, so readers never see the content of two plans at once.
            try {
                this.shadowSwapService.swapChangedSources(this.synchronizers, pass);
            } catch (Exception e) {
                // Without the swap's outcome, a consumer's document may not describe its content:
                // leave every consumer untouched in this pass.
                log.log(
                        NodeShutdown.levelFor(e, Level.ERROR),
                        "Error while moving consumers to their data sources: {}",
                        e.getMessage(),
                        e);
                return NodeShutdown.isStopping() ? SyncOutcome.NODE_STOPPING : SyncOutcome.FAILURE;
            }
            boolean anyFailure = false;
            boolean anyDeferred = false;
            List<String> cuts = new ArrayList<>();
            for (AbstractConsumerService synchronizer : this.synchronizers) {
                if (NodeShutdown.isStopping()) {
                    log.debug(
                            "The node is stopping; ending the synchronization pass before {}.",
                            synchronizer.getClass().getSimpleName());
                    return SyncOutcome.NODE_STOPPING;
                }
                try {
                    // true means the pass did not fully complete for a transient reason — the
                    // configured CTI feed was unreachable (fell back to the local snapshot), the Setup
                    // plugin had not yet provisioned this consumer's target indices, a change of data
                    // source could not be applied yet, or the consumer finished with a phase still
                    // pending and asked for a retry itself — and should be retried immediately rather
                    // than waiting for the next scheduled run.
                    boolean needsRetry = synchronizer.synchronize(pass);
                    String cut = synchronizer.deferredRetryCause();
                    if (needsRetry && cut != null) {
                        anyDeferred = true;
                        cuts.add(synchronizer.getClass().getSimpleName() + ": " + cut);
                        this.lastCut = String.join(" | ", cuts);
                    }
                    if (needsRetry && synchronizer.isRetryDeferred()) {
                        anyDeferred = true;
                        log.debug(
                                "{} was cut by a node or shard that is not available.",
                                synchronizer.getClass().getSimpleName());
                    } else if (needsRetry) {
                        anyFailure = true;
                        log.log(
                                NodeShutdown.levelFor(Level.WARN),
                                "{} did not fully synchronize this pass (unreachable feed, indices not yet"
                                        + " provisioned, or a phase left pending); retrying.",
                                synchronizer.getClass().getSimpleName());
                    } else {
                        log.debug("{} synchronized.", synchronizer.getClass().getSimpleName());
                    }
                } catch (Exception e) {
                    anyFailure = true;
                    log.log(
                            NodeShutdown.levelFor(e, Level.ERROR),
                            "Error during synchronization of {}: {}",
                            synchronizer.getClass().getSimpleName(),
                            e.getMessage(),
                            e);
                }
            }
            if (NodeShutdown.isStopping()) {
                // A consumer that failed here was most likely cut by the stop.
                return SyncOutcome.NODE_STOPPING;
            }
            if (anyFailure) {
                return anyDeferred ? SyncOutcome.FAILURE_AND_DEFERRED : SyncOutcome.FAILURE;
            }
            return anyDeferred ? SyncOutcome.DEFERRED : SyncOutcome.SUCCESS;
        }
    }

    /**
     * Starts a pass by looking the subscription plan up. Package-private so tests can replace the CTI
     * Console lookup.
     *
     * @return the pass.
     */
    SyncPass resolveSyncPass() {
        return SyncPass.resolve();
    }

    /**
     * Waits for the Setup plugin to finish initializing, so no catalog content is downloaded before
     * the indices it owns exist. Delegates to {@link SetupReadiness#awaitReady()}.
     *
     * @return true if the Setup plugin reported readiness, false otherwise.
     */
    boolean waitForSetup() {
        return this.setupReadiness.awaitReady();
    }
}
