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

import org.opensearch.test.OpenSearchTestCase;
import org.junit.Assert;

import java.util.List;
import java.util.stream.LongStream;

/** Unit tests for the {@link SkippedChanges} class. */
public class SkippedChangesTests extends OpenSearchTestCase {

    /** Added offsets are counted and kept in ascending order. */
    public void testAddCountsAndSortsTheOffsets() {
        SkippedChanges skipped = SkippedChanges.NONE.add(List.of(12L, 10L)).add(List.of(15L));

        Assert.assertEquals(3, skipped.getCount());
        Assert.assertEquals(List.of(10L, 12L, 15L), skipped.getOffsets());
        Assert.assertFalse(skipped.isEmpty());
        Assert.assertTrue(SkippedChanges.NONE.isEmpty());
    }

    /**
     * A pass that resumes from a checkpoint taken before a skipped change meets it again: offsets at
     * or below the newest recorded one were already counted.
     */
    public void testAddIgnoresOffsetsAlreadyCounted() {
        SkippedChanges skipped = SkippedChanges.NONE.add(List.of(10L, 12L));

        Assert.assertSame(skipped, skipped.add(List.of(10L, 12L, 11L)));
        Assert.assertEquals(
                new SkippedChanges(3, List.of(10L, 12L, 13L)), skipped.add(List.of(12L, 13L)));
    }

    /** Only the newest offsets are kept, while the count keeps every skipped change. */
    public void testKeepsTheNewestOffsets() {
        List<Long> offsets = LongStream.rangeClosed(1, 250).boxed().toList();

        SkippedChanges skipped =
                SkippedChanges.NONE.add(offsets.subList(0, 120)).add(offsets.subList(120, 250));

        Assert.assertEquals(250, skipped.getCount());
        Assert.assertEquals(SkippedChanges.MAX_OFFSETS, skipped.getOffsets().size());
        Assert.assertEquals(Long.valueOf(151), skipped.getOffsets().get(0));
        Assert.assertEquals(
                Long.valueOf(250), skipped.getOffsets().get(SkippedChanges.MAX_OFFSETS - 1));
    }

    /**
     * A stored record is normalized: no nulls or duplicates, and a count no lower than its offsets.
     */
    public void testStoredRecordIsNormalized() {
        SkippedChanges skipped = new SkippedChanges(0, java.util.Arrays.asList(5L, null, 3L, 5L));

        Assert.assertEquals(List.of(3L, 5L), skipped.getOffsets());
        Assert.assertEquals(2, skipped.getCount());
        Assert.assertTrue(new SkippedChanges(0, null).isEmpty());
    }
}
