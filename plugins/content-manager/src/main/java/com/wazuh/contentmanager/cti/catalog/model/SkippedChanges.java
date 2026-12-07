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
package com.wazuh.contentmanager.cti.catalog.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import org.opensearch.core.xcontent.XContentBuilder;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

import com.wazuh.contentmanager.utils.Constants;

/**
 * The CTI changes a consumer skipped because the document they update does not exist in its
 * content, as recorded in the {@code skipped_changes} field of its {@code .wazuh-cti-consumers}
 * document.
 *
 * <p>It holds how many changes were skipped since the content was last loaded from a snapshot, and
 * the offsets of the newest {@link #MAX_OFFSETS} of them, in ascending order, so the document stays
 * small however many are skipped. Changes are applied in offset order, so a change at or below the
 * newest recorded offset was already counted: a pass that resumes from a checkpoint taken before a
 * skipped change does not count it twice.
 *
 * <p>Instances are immutable.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public final class SkippedChanges {

    /** How many offsets are kept: the newest ones. */
    public static final int MAX_OFFSETS = 100;

    /** No change skipped. */
    public static final SkippedChanges NONE = new SkippedChanges(0, Collections.emptyList());

    private final long count;
    private final List<Long> offsets;

    /**
     * Constructs the record of skipped changes.
     *
     * @param count How many changes were skipped.
     * @param offsets The offsets of the newest skipped changes, or {@code null} for none. Sorted and
     *     trimmed to the newest {@link #MAX_OFFSETS}.
     */
    @JsonCreator
    public SkippedChanges(
            @JsonProperty(Constants.KEY_COUNT) long count,
            @JsonProperty(Constants.KEY_OFFSETS) List<Long> offsets) {
        List<Long> sorted = new ArrayList<>();
        if (offsets != null) {
            offsets.stream().filter(Objects::nonNull).distinct().sorted().forEach(sorted::add);
        }
        if (sorted.size() > MAX_OFFSETS) {
            sorted = new ArrayList<>(sorted.subList(sorted.size() - MAX_OFFSETS, sorted.size()));
        }
        this.count = Math.max(count, sorted.size());
        this.offsets = Collections.unmodifiableList(sorted);
    }

    /**
     * Returns this record with the given skipped changes added. Offsets at or below the newest one
     * already recorded were counted before and are left out.
     *
     * @param skipped The offsets of the changes skipped, in any order.
     * @return The updated record, or this one when nothing new was added.
     */
    public SkippedChanges add(List<Long> skipped) {
        long newest =
                this.offsets.isEmpty() ? Long.MIN_VALUE : this.offsets.get(this.offsets.size() - 1);
        List<Long> added =
                skipped.stream().filter(Objects::nonNull).filter(o -> o > newest).distinct().toList();
        if (added.isEmpty()) {
            return this;
        }
        List<Long> merged = new ArrayList<>(this.offsets);
        merged.addAll(added);
        return new SkippedChanges(this.count + added.size(), merged);
    }

    /**
     * Gets how many changes were skipped since the content was last loaded from a snapshot.
     *
     * @return The count.
     */
    public long getCount() {
        return this.count;
    }

    /**
     * Gets the offsets of the newest skipped changes, at most {@link #MAX_OFFSETS}.
     *
     * @return The offsets, in ascending order.
     */
    public List<Long> getOffsets() {
        return this.offsets;
    }

    /**
     * Returns whether no change was skipped.
     *
     * @return {@code true} when the count is zero.
     */
    public boolean isEmpty() {
        return this.count == 0;
    }

    /**
     * Writes the fields of this record into an object already started.
     *
     * @param builder The builder to write to.
     * @throws IOException If an I/O error occurs during building.
     */
    public void writeFields(XContentBuilder builder) throws IOException {
        builder.field(Constants.KEY_COUNT, this.count).field(Constants.KEY_OFFSETS, this.offsets);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof SkippedChanges that)) {
            return false;
        }
        return this.count == that.count && this.offsets.equals(that.offsets);
    }

    @Override
    public int hashCode() {
        return Objects.hash(this.count, this.offsets);
    }

    @Override
    public String toString() {
        return "SkippedChanges{count=" + this.count + ", offsets=" + this.offsets + '}';
    }
}
