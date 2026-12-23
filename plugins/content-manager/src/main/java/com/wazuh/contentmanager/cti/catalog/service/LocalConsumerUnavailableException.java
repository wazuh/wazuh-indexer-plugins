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

/**
 * Thrown when the local consumer document could not be read because a node or shard is away. The
 * document is most likely intact, so the pass must end instead of treating the consumer as new and
 * loading its whole snapshot again.
 */
public class LocalConsumerUnavailableException extends RuntimeException {

    /**
     * Constructs the exception.
     *
     * @param consumerType the consumer whose document could not be read.
     * @param cause the read failure.
     */
    public LocalConsumerUnavailableException(String consumerType, Throwable cause) {
        super("Could not read the local consumer [" + consumerType + "]: " + cause.getMessage(), cause);
    }
}
