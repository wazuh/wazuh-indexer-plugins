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
package com.wazuh.setup;

import com.carrotsearch.randomizedtesting.annotations.ThreadLeakScope;

import org.opensearch.client.Request;
import org.opensearch.client.Response;
import org.opensearch.client.ResponseException;
import org.opensearch.test.rest.OpenSearchRestTestCase;
import org.junit.After;
import org.junit.Before;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import com.wazuh.setup.index.AliasedIndex;
import com.wazuh.setup.index.SetupStatusIndex;

import static org.hamcrest.Matchers.containsString;

/**
 * Integration tests for the OpenSearch operations the blue/green rebuild of a state index relies
 * on, run on fixture indices shaped like the state slots: an incremental reindex by external
 * version that copies only what changed, a reindex whose destination rejects a document naming it
 * without poisoning the next pass, a write block that stops writes through the alias until the
 * atomic flip moves them to the new index, and a hidden spare that wildcard searches do not see.
 *
 * <p>The rebuild itself runs at boot when an index is below the shipped {@code compat_version}, so
 * a cluster that starts at the shipped version never runs it; {@code SchemaRebuildTests} covers its
 * sequence.
 */
@ThreadLeakScope(ThreadLeakScope.Scope.SUITE)
public class SchemaRebuildIT extends OpenSearchRestTestCase {

    private static final int MAX_WAIT_SECONDS = 120;
    private static final int POLL_INTERVAL_MS = 500;

    /** Prefix of every fixture this class creates, deleted after each test. */
    private static final String PREFIX = "rebuild-it";

    @Override
    protected boolean preserveIndicesUponCompletion() {
        return true;
    }

    @Override
    protected boolean preserveDataStreamsUponCompletion() {
        return true;
    }

    @Override
    protected boolean preserveTemplatesUponCompletion() {
        return true;
    }

    @Before
    public void waitForReadyMarker() throws Exception {
        long deadline = System.currentTimeMillis() + TimeUnit.SECONDS.toMillis(MAX_WAIT_SECONDS);
        while (System.currentTimeMillis() < deadline) {
            try {
                Response response =
                        client()
                                .performRequest(
                                        new Request(
                                                "GET",
                                                "/"
                                                        + SetupStatusIndex.INDEX_NAME
                                                        + "/_doc/"
                                                        + SetupStatusIndex.SETUP_STATUS_ID));
                @SuppressWarnings("unchecked")
                Map<String, Object> source = (Map<String, Object>) entityAsMap(response).get("_source");
                if (source != null
                        && SetupStatusIndex.SETUP_STATUS_READY.equals(
                                source.get(SetupStatusIndex.KEY_STATUS))) {
                    return;
                }
            } catch (ResponseException e) {
                if (e.getResponse().getStatusLine().getStatusCode() != 404) {
                    throw e;
                }
            }
            Thread.sleep(POLL_INTERVAL_MS);
        }
        fail("The setup status marker did not reach [ready] in " + MAX_WAIT_SECONDS + " seconds");
    }

    /** The plugin indices are preserved, so only the fixtures of this class are deleted. */
    @After
    public void deleteFixtures() throws IOException {
        try {
            client().performRequest(new Request("DELETE", "/" + PREFIX + "*?expand_wildcards=all"));
        } catch (ResponseException e) {
            if (e.getResponse().getStatusLine().getStatusCode() != 404) {
                throw e;
            }
        }
    }

    /**
     * A second reindex by external version is the catch-up copy: it copies the documents written or
     * changed since the first one and skips the unchanged ones as version conflicts, which {@code
     * conflicts: proceed} turns into counters.
     */
    public void testCatchUpCopyPicksUpOnlyTheChanges() throws IOException {
        String alias = PREFIX + "-catchup";
        this.createSlots(alias, "keyword", "keyword");

        this.write(alias, "1", "{\"name\": \"one\"}");
        this.write(alias, "2", "{\"name\": \"two\"}");
        this.write(alias, "3", "{\"name\": \"three\"}");
        Map<String, Object> first = this.reindex(alias + "-a", alias + "-b", null);
        assertEquals(3, number(first, "created"));
        assertEquals(List.of(), first.get("failures"));

        // One update, one new document, two untouched.
        this.write(alias, "2", "{\"name\": \"two again\"}");
        this.write(alias, "4", "{\"name\": \"four\"}");
        Map<String, Object> catchUp = this.reindex(alias + "-a", alias + "-b", null);

        assertEquals(1, number(catchUp, "created"));
        assertEquals(1, number(catchUp, "updated"));
        assertEquals(2, number(catchUp, "version_conflicts"));
        assertEquals(List.of(), catchUp.get("failures"));
        assertEquals(this.count(alias + "-a"), this.count(alias + "-b"));
    }

    /**
     * A value the new type of a field does not fit is rejected, copied once the field is lenient on
     * the spare, kept in the source of the document, and the strict mapping goes back afterwards with
     * the document still there.
     */
    public void testAValueTheNewTypeDoesNotFitIsKeptWhenTheFieldIsLenient() throws IOException {
        String alias = PREFIX + "-lenient";
        // The breaking change under test: name turns from keyword into long.
        this.createSlots(alias, "keyword", "long");

        this.write(alias, "good1", "{\"name\": \"1\"}");
        this.write(alias, "good2", "{\"name\": \"2\"}");
        this.write(alias, "bad", "{\"name\": \"not a number\"}");

        Map<String, Object> first = this.reindex(alias + "-a", alias + "-b", null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failures = (List<Map<String, Object>>) first.get("failures");
        assertEquals(first.toString(), 1, failures.size());
        assertEquals("bad", failures.get(0).get("id"));
        assertThat(
                failures.get(0).toString(), containsString("failed to parse field [name] of type [long]"));

        this.putMapping(
                alias + "-b",
                "{\"properties\": {\"name\": {\"type\": \"long\", \"ignore_malformed\": true}}}");
        Map<String, Object> second = this.reindex(alias + "-a", alias + "-b", null);
        assertEquals(List.of(), second.get("failures"));
        assertEquals(1, number(second, "created"));
        assertEquals(2, number(second, "version_conflicts"));

        this.putMapping(alias + "-b", "{\"properties\": {\"name\": {\"type\": \"long\"}}}");
        assertEquals(3, this.count(alias + "-b"));
        Map<String, Object> kept =
                entityAsMap(client().performRequest(new Request("GET", "/" + alias + "-b/_doc/bad")));
        @SuppressWarnings("unchecked")
        Map<String, Object> source = (Map<String, Object>) kept.get("_source");
        assertEquals("not a number", source.get("name"));
    }

    /**
     * A field the strict mappings of the spare do not declare is rejected by name, and the strip
     * script removes it, at the top level and inside nested objects and arrays of objects, so the
     * documents are copied without it.
     */
    public void testAFieldTheStrictMappingsDoNotDeclareIsStrippedByTheScript() throws IOException {
        String alias = PREFIX + "-strip";
        Request live = new Request("PUT", "/" + alias + "-a");
        live.setJsonEntity("{\"aliases\": {\"" + alias + "\": {\"is_write_index\": true}}}");
        client().performRequest(live);
        Request spare = new Request("PUT", "/" + alias + "-b");
        spare.setJsonEntity(
                "{\"mappings\": {\"dynamic\": \"strict\", \"properties\": {"
                        + "\"name\": {\"type\": \"keyword\"},"
                        + " \"a\": {\"properties\": {\"b\": {\"properties\": {\"kept\": {\"type\": \"keyword\"}}}}}}}}");
        client().performRequest(spare);
        this.write(alias, "flat", "{\"name\": \"one\", \"legacy\": \"gone\"}");
        this.write(
                alias,
                "nested",
                "{\"name\": \"two\", \"a\": {\"b\": [{\"kept\": \"k1\", \"x\": 1}, {\"kept\": \"k2\", \"x\": 2}]}}");

        Map<String, Object> first = this.reindex(alias + "-a", alias + "-b", null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failures = (List<Map<String, Object>>) first.get("failures");
        assertFalse(first.toString(), failures.isEmpty());
        assertThat(failures.toString(), containsString("dynamic introduction of ["));

        Map<String, Object> second =
                this.reindexStripping(alias + "-a", alias + "-b", List.of("legacy", "a.b.x"));
        assertEquals(second.toString(), List.of(), second.get("failures"));
        assertEquals(2, this.count(alias + "-b"));
        Map<String, Object> nested =
                entityAsMap(client().performRequest(new Request("GET", "/" + alias + "-b/_doc/nested")));
        String nestedSource = String.valueOf(nested.get("_source"));
        assertThat(nestedSource, containsString("k1"));
        assertFalse(nestedSource, nestedSource.contains("x="));
        Map<String, Object> flat =
                entityAsMap(client().performRequest(new Request("GET", "/" + alias + "-b/_doc/flat")));
        assertFalse(flat.toString(), String.valueOf(flat.get("_source")).contains("legacy"));
    }

    /**
     * The write block stops writes through the alias while reads go on, and one aliases request moves
     * the write index atomically: the next write through the alias lands in the new index, with the
     * old one still blocked.
     */
    public void testWriteBlockAndAtomicAliasFlip() throws IOException {
        String alias = PREFIX + "-flip";
        this.createSlots(alias, "keyword", "keyword");
        this.write(alias, "before", "{\"name\": \"before\"}");

        Request block = new Request("PUT", "/" + alias + "-a/_settings");
        block.setJsonEntity("{\"index.blocks.write\": true}");
        client().performRequest(block);

        Request rejected = new Request("PUT", "/" + alias + "/_doc/during?refresh=true");
        rejected.setJsonEntity("{\"name\": \"during\"}");
        ResponseException blocked =
                expectThrows(ResponseException.class, () -> client().performRequest(rejected));
        assertEquals(403, blocked.getResponse().getStatusLine().getStatusCode());
        // Reads are unaffected by the block.
        assertEquals(1, this.count(alias));

        Request flip = new Request("POST", "/_aliases");
        flip.setJsonEntity(
                "{\"actions\": ["
                        + "{\"remove\": {\"index\": \""
                        + alias
                        + "-a\", \"alias\": \""
                        + alias
                        + "\"}},"
                        + "{\"add\": {\"index\": \""
                        + alias
                        + "-b\", \"alias\": \""
                        + alias
                        + "\", \"is_write_index\": true}}"
                        + "]}");
        client().performRequest(flip);

        this.write(alias, "after", "{\"name\": \"after\"}");
        Response landed = client().performRequest(new Request("GET", "/" + alias + "-b/_doc/after"));
        assertEquals(200, landed.getStatusLine().getStatusCode());
        ResponseException notInOld =
                expectThrows(
                        ResponseException.class,
                        () -> client().performRequest(new Request("GET", "/" + alias + "-a/_doc/after")));
        assertEquals(404, notInOld.getResponse().getStatusLine().getStatusCode());
    }

    /**
     * A hidden spare does not show up in wildcard searches next to the live index while it is copied
     * into, and joins them once its visibility is restored before the flip.
     */
    public void testHiddenSpareStaysOutOfWildcardSearches() throws IOException {
        String alias = PREFIX + "-hidden";
        Request live = new Request("PUT", "/" + alias + "-a");
        live.setJsonEntity(
                "{\"aliases\": {\""
                        + alias
                        + "\": {\"is_write_index\": true}}, "
                        + "\"mappings\": {\"properties\": {\"name\": {\"type\": \"keyword\"}}}}");
        client().performRequest(live);
        Request spare = new Request("PUT", "/" + alias + "-b");
        spare.setJsonEntity(
                "{\"settings\": {\"index.hidden\": true}, "
                        + "\"mappings\": {\"properties\": {\"name\": {\"type\": \"keyword\"}}}}");
        client().performRequest(spare);

        this.write(alias, "live", "{\"name\": \"live\"}");
        Request copied = new Request("PUT", "/" + alias + "-b/_doc/copied?refresh=true");
        copied.setJsonEntity("{\"name\": \"copied\"}");
        client().performRequest(copied);

        assertEquals(1, this.count(alias + "*"));

        Request unhide = new Request("PUT", "/" + alias + "-b/_settings");
        unhide.setJsonEntity("{\"index.hidden\": null}");
        client().performRequest(unhide);

        assertEquals(2, this.count(alias + "*"));
    }

    /**
     * Creates the two physical slots with one keyword field each, the alias on the {@code -a} one.
     */
    private void createSlots(String alias, String liveType, String spareType) throws IOException {
        Request live = new Request("PUT", "/" + alias + "-a");
        live.setJsonEntity(
                "{\"aliases\": {\""
                        + alias
                        + "\": {\"is_write_index\": true}}, "
                        + "\"mappings\": {\"properties\": {\"name\": {\"type\": \""
                        + liveType
                        + "\"}}}}");
        client().performRequest(live);
        Request spare = new Request("PUT", "/" + alias + "-b");
        spare.setJsonEntity(
                "{\"mappings\": {\"properties\": {\"name\": {\"type\": \"" + spareType + "\"}}}}");
        client().performRequest(spare);
    }

    /**
     * A reindex copies only the documents a search can see: a write acknowledged but not refreshed
     * yet is missed, and copied once the source is refreshed. The rebuild refreshes the live index
     * right after blocking writes, before the catch-up copy, for that reason.
     */
    public void testUnrefreshedWritesAreCopiedOnlyAfterARefresh() throws IOException {
        String source = PREFIX + "-unrefreshed-source";
        String target = PREFIX + "-unrefreshed-target";
        Request create = new Request("PUT", "/" + source);
        create.setJsonEntity("{\"settings\": {\"index\": {\"refresh_interval\": \"-1\"}}}");
        client().performRequest(create);
        client().performRequest(new Request("PUT", "/" + target));
        Request write = new Request("PUT", "/" + source + "/_doc/1");
        write.setJsonEntity("{\"name\": \"acknowledged, not refreshed\"}");
        client().performRequest(write);

        Map<String, Object> missed = this.reindex(source, target, null);
        assertEquals(missed.toString(), 0, number(missed, "created"));

        client().performRequest(new Request("POST", "/" + source + "/_refresh"));
        Map<String, Object> copied = this.reindex(source, target, null);
        assertEquals(copied.toString(), 1, number(copied, "created"));
        assertEquals(1, this.count(target));
    }

    /** Writes a document through the write alias. */
    private void write(String alias, String id, String body) throws IOException {
        Request request = new Request("PUT", "/" + alias + "/_doc/" + id + "?refresh=true");
        request.setJsonEntity(body);
        client().performRequest(request);
    }

    /**
     * Runs the reindex the rebuild's copy runs: by external version, proceeding on conflicts. A
     * rejected document makes the response carry failures and an error status, which is part of what
     * the tests assert, so the body is returned either way.
     */
    private Map<String, Object> reindex(String source, String destination, String query)
            throws IOException {
        Request request = new Request("POST", "/_reindex?refresh=true");
        request.setJsonEntity(
                "{\"conflicts\": \"proceed\", "
                        + "\"source\": {\"index\": \""
                        + source
                        + "\""
                        + (query == null ? "" : ", \"query\": " + query)
                        + "}, "
                        + "\"dest\": {\"index\": \""
                        + destination
                        + "\", \"version_type\": \"external\"}}");
        try {
            return entityAsMap(client().performRequest(request));
        } catch (ResponseException e) {
            assertThat(e.getMessage(), containsString("failures"));
            return entityAsMap(e.getResponse());
        }
    }

    private void putMapping(String index, String body) throws IOException {
        Request request = new Request("PUT", "/" + index + "/_mapping");
        request.setJsonEntity(body);
        client().performRequest(request);
    }

    /** Runs the copy with the strip script of the rebuild, removing the given paths. */
    private Map<String, Object> reindexStripping(
            String source, String destination, List<String> paths) throws IOException {
        Request request = new Request("POST", "/_reindex?refresh=true");
        StringBuilder quoted = new StringBuilder();
        for (String path : paths) {
            quoted.append(quoted.length() == 0 ? "" : ", ").append('"').append(path).append('"');
        }
        request.setJsonEntity(
                "{\"conflicts\": \"proceed\", \"source\": {\"index\": \""
                        + source
                        + "\"}, \"dest\": {\"index\": \""
                        + destination
                        + "\", \"version_type\": \"external\"}, \"script\": {\"lang\": \"painless\", \"source\": "
                        + "\""
                        + AliasedIndex.STRIP_SCRIPT.replace("\\", "\\\\").replace("\"", "\\\"")
                        + "\""
                        + ", \"params\": {\"paths\": ["
                        + quoted
                        + "]}}}");
        try {
            return entityAsMap(client().performRequest(request));
        } catch (ResponseException e) {
            assertThat(e.getMessage(), containsString("failures"));
            return entityAsMap(e.getResponse());
        }
    }

    /** Counts the documents an index name or pattern resolves to. */
    private int count(String index) throws IOException {
        Map<String, Object> body =
                entityAsMap(client().performRequest(new Request("GET", "/" + index + "/_count")));
        return number(body, "count");
    }

    private static int number(Map<String, Object> body, String key) {
        Object value = body.get(key);
        assertTrue(body.toString(), value instanceof Number);
        return ((Number) value).intValue();
    }
}
