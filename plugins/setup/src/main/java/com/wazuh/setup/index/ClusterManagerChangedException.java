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
package com.wazuh.setup.index;

/**
 * Thrown when the node running the initialization is no longer the elected cluster manager. The
 * node elected next runs the initialization again from the records when it finds it unfinished (the
 * readiness marker still says {@code running}), even if it already ran its own, so the one still
 * running here must stop before it changes anything else. In particular it must not delete, block
 * or flip an index the new cluster manager is rebuilding, nor overwrite its records or the
 * readiness marker.
 */
public class ClusterManagerChangedException extends IllegalStateException {

    /**
     * Constructor.
     *
     * @param operation what was about to be done, named in the message.
     */
    public ClusterManagerChangedException(String operation) {
        super(
                "this node is no longer the elected cluster manager; "
                        + operation
                        + " is left to the node that is");
    }
}
