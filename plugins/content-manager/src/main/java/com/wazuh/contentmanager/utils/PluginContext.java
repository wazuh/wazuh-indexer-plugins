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

import org.opensearch.action.support.ContextPreservingActionListener;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.transport.client.Client;

import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Sends a single request with the plugin's own permissions instead of the caller's.
 *
 * <p>A Content Manager transport action runs with the context of the user who sent it, so every
 * request it sends is authorized as that user again. The writes to the content indices ({@code
 * wazuh-threatintel-*}) are the plugin's to make once the user is authorized for the Content
 * Manager action, so they go through this class: the caller's context is stashed for the request
 * only. It is back on the calling thread when the method returns or throws, and around the listener
 * on whichever thread answers, so the reads and calls that follow are still authorized as the user.
 */
public final class PluginContext {

    private PluginContext() {}

    /**
     * Sends an asynchronous request as the plugin and notifies the listener with the caller's
     * context.
     *
     * @param client the client whose thread pool holds the caller's context.
     * @param request sends the request, answering the listener it is given.
     * @param listener notified with the response or the failure, in the caller's context.
     * @param <T> the response type.
     */
    public static <T> void run(
            Client client, Consumer<ActionListener<T>> request, ActionListener<T> listener) {
        ThreadContext threadContext = client.threadPool().getThreadContext();
        ActionListener<T> callerListener =
                ContextPreservingActionListener.wrapPreservingContext(listener, threadContext);
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            request.accept(callerListener);
        }
    }

    /**
     * Sends a blocking request as the plugin and returns its result.
     *
     * @param client the client whose thread pool holds the caller's context.
     * @param request sends the request and returns its result.
     * @param <T> the result type.
     * @return the result of the request.
     */
    public static <T> T call(Client client, Supplier<T> request) {
        try (ThreadContext.StoredContext ignored =
                client.threadPool().getThreadContext().stashContext()) {
            return request.get();
        }
    }
}
