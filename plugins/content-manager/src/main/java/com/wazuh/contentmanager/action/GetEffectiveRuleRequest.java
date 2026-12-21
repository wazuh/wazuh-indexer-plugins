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
package com.wazuh.contentmanager.action;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionRequestValidationException;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;

import java.io.IOException;

/** Request carrying the rule id and the space whose effective rule is read. */
public class GetEffectiveRuleRequest extends ActionRequest {
    private final String id;
    private final String space;
    private final boolean includeQuery;

    /**
     * Constructor, without the compiled query.
     *
     * @param id The Content Manager id of the rule.
     * @param space The space, as received from the query parameter.
     */
    public GetEffectiveRuleRequest(String id, String space) {
        this(id, space, false);
    }

    /**
     * Constructor.
     *
     * @param id The Content Manager id of the rule.
     * @param space The space, as received from the query parameter.
     * @param includeQuery Whether to add the compiled query and, for the standard and custom spaces,
     *     the one Security Analytics stores.
     */
    public GetEffectiveRuleRequest(String id, String space, boolean includeQuery) {
        super();
        this.id = id;
        this.space = space;
        this.includeQuery = includeQuery;
    }

    /**
     * Stream constructor.
     *
     * @param sin The stream input.
     * @throws IOException If reading fails.
     */
    public GetEffectiveRuleRequest(StreamInput sin) throws IOException {
        super(sin);
        this.id = sin.readString();
        this.space = sin.readOptionalString();
        this.includeQuery = sin.readBoolean();
    }

    @Override
    public ActionRequestValidationException validate() {
        return null;
    }

    @Override
    public void writeTo(StreamOutput out) throws IOException {
        super.writeTo(out);
        out.writeString(id);
        out.writeOptionalString(space);
        out.writeBoolean(includeQuery);
    }

    /**
     * Returns the rule id.
     *
     * @return The Content Manager id of the rule.
     */
    public String getId() {
        return id;
    }

    /**
     * Returns the requested space.
     *
     * @return The space, or {@code null} when absent.
     */
    public String getSpace() {
        return space;
    }

    /**
     * Returns whether the compiled query is asked for.
     *
     * @return {@code true} to add the query.
     */
    public boolean isIncludeQuery() {
        return includeQuery;
    }
}
