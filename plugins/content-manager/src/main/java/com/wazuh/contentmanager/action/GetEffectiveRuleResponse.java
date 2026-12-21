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

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.core.xcontent.XContentBuilder;

import java.io.IOException;
import java.util.Map;

import com.wazuh.contentmanager.utils.Constants;

/**
 * Response for {@link GetEffectiveRuleAction}.
 *
 * <p>On success it carries the effective rule (its id, the space, its {@code enabled} state, the
 * rule with its Sigma filters applied as JSON and as YAML, and the Sigma filters that target it).
 * On a failure it carries a message and the status, like the other Content Manager endpoints.
 */
public class GetEffectiveRuleResponse extends ActionResponse implements ToXContent {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final String message;
    private final RestStatus status;
    private final String body;

    /**
     * Error constructor.
     *
     * @param message The error message.
     * @param status The HTTP status.
     */
    public GetEffectiveRuleResponse(String message, RestStatus status) {
        super();
        this.message = message;
        this.status = status;
        this.body = null;
    }

    /**
     * Success constructor.
     *
     * @param body The effective rule view, a JSON object.
     */
    public GetEffectiveRuleResponse(JsonNode body) {
        super();
        this.message = null;
        this.status = RestStatus.OK;
        this.body = body.toString();
    }

    /**
     * Stream constructor.
     *
     * @param sin The stream input.
     * @throws IOException If reading fails.
     */
    public GetEffectiveRuleResponse(StreamInput sin) throws IOException {
        super(sin);
        this.status = sin.readEnum(RestStatus.class);
        this.message = sin.readOptionalString();
        this.body = sin.readOptionalString();
    }

    @Override
    public void writeTo(StreamOutput out) throws IOException {
        out.writeEnum(status);
        out.writeOptionalString(message);
        out.writeOptionalString(body);
    }

    @Override
    public XContentBuilder toXContent(XContentBuilder builder, Params params) throws IOException {
        builder.startObject();
        if (body != null) {
            Map<String, Object> fields = MAPPER.readValue(body, new TypeReference<>() {});
            for (Map.Entry<String, Object> field : fields.entrySet()) {
                builder.field(field.getKey(), field.getValue());
            }
        } else {
            builder.field(Constants.KEY_MESSAGE, message);
        }
        builder.field(Constants.KEY_STATUS, status.getStatus());
        return builder.endObject();
    }

    /**
     * Returns the effective rule view.
     *
     * @return The view as a JSON object, or {@code null} on a failure.
     * @throws IOException If the view cannot be parsed.
     */
    public JsonNode getBody() throws IOException {
        return body == null ? null : MAPPER.readTree(body);
    }

    /**
     * Returns the response message, or {@code null} on success.
     *
     * @return The message.
     */
    public String getMessage() {
        return message;
    }

    /**
     * Returns the response status.
     *
     * @return The status.
     */
    public RestStatus getStatus() {
        return status;
    }
}
