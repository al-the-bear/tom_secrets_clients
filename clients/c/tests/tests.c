/*
 * Copyright (c) 2026 Peter Nicolai Alexis Kyaw
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * The library's tests (ctest; run from the module's folder): every vector
 * of protocol/vectors/ that a client computes (references, discovery, port
 * files, frames), JSON, values, SHA-256, times, who answers (3.3) on
 * recorded facts, and the client against a small service on a Unix socket
 * (not on Windows), its runtime directory and socket checked as they are.
 * The full behaviour is the conformance suite's. Exits 1 when a check
 * fails.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "internal.h"
#include "tsm/tsm.h"

#ifndef _WIN32
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

static int failures;
static int checks;
/* Guards the counts: the test services check from their own threads. */
static tsm_mutex check_mu;

/* Counts a check; 1 when it failed. */
static int counted(int ok) {
    tsm_mutex_lock(&check_mu);
    checks++;
    if (!ok) {
        failures++;
    }
    tsm_mutex_unlock(&check_mu);
    return !ok;
}

#define CHECK(cond, ...)                                                                                     \
    do {                                                                                                     \
        if (counted((cond) ? 1 : 0)) {                                                                       \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                                                      \
            printf(__VA_ARGS__);                                                                             \
            printf("\n");                                                                                    \
        }                                                                                                    \
    } while (0)

static tsm_json *vectors(const char *name) {
    char path[256], why[128];
    size_t len;
    char *text;
    tsm_json *j;
    snprintf(path, sizeof path, "../../protocol/vectors/%s", name);
    text = tsm_read_file(path, &len);
    if (!text) {
        printf("FAIL cannot read %s (run from clients/c)\n", path);
        exit(1);
    }
    j = tsm_json_parse(text, len, why, sizeof why);
    free(text);
    if (!j) {
        printf("FAIL %s: %s\n", name, why);
        exit(1);
    }
    return j;
}

static int json_equal(const tsm_json *a, const tsm_json *b) {
    size_t i;
    if (!a || !b) {
        return a == b;
    }
    if (a->type != b->type) {
        return 0;
    }
    switch (a->type) {
    case TSM_J_NULL:
        return 1;
    case TSM_J_BOOL:
        return a->boolean == b->boolean;
    case TSM_J_NUMBER:
        return a->number == b->number;
    case TSM_J_STRING:
        return a->string_len == b->string_len && memcmp(a->string, b->string, a->string_len) == 0;
    case TSM_J_ARRAY:
        if (a->count != b->count) {
            return 0;
        }
        for (i = 0; i < a->count; i++) {
            if (!json_equal(a->items[i], b->items[i])) {
                return 0;
            }
        }
        return 1;
    case TSM_J_OBJECT:
        if (a->count != b->count) {
            return 0;
        }
        for (i = 0; i < a->count; i++) {
            if (!json_equal(a->items[i], tsm_json_get(b, a->keys[i]))) {
                return 0;
            }
        }
        return 1;
    }
    return 0;
}

static tsm_json *shape(const tsm_reference *r, int realms) {
    tsm_json *out = tsm_json_object(), *target = tsm_json_object(), *q = tsm_json_array();
    size_t i;
    if (r->kind == TSM_TARGET_KEY) {
        tsm_json_set(target, "kind", tsm_json_str("key"));
        tsm_json_set(target, "key", tsm_json_str(r->key));
    } else if (r->kind == TSM_TARGET_UUID) {
        tsm_json_set(target, "kind", tsm_json_str("uuid"));
        tsm_json_set(target, "store", tsm_json_str(r->store));
        tsm_json_set(target, "uuid", tsm_json_str(r->uuid));
    } else {
        tsm_json *segments = tsm_json_array();
        tsm_json_set(target, "kind", tsm_json_str("path"));
        tsm_json_set(target, "store", tsm_json_str(r->store));
        for (i = 0; i < r->segment_count; i++) {
            tsm_json_push(segments, tsm_json_str(r->segments[i]));
        }
        tsm_json_set(target, "segments", segments);
    }
    for (i = 0; i < r->qualifier_count; i++) {
        tsm_json *b = tsm_json_object();
        tsm_json_set(b, "dimension", tsm_json_str(r->dimensions[i]));
        tsm_json_set(b, "value", tsm_json_str(r->values[i]));
        tsm_json_push(q, b);
    }
    tsm_json_set(out, "qualifiers", q);
    tsm_json_set(out, "target", target);
    tsm_json_set(out, "field", tsm_json_str(r->field));
    tsm_json_set(out, "fieldGiven", tsm_json_bool(r->field_given));
    if (realms) {
        tsm_json_set(out, "realm", r->realm ? tsm_json_str(r->realm) : tsm_json_null());
        tsm_json_set(out, "realmGiven", tsm_json_bool(r->realm != NULL));
    }
    return out;
}

/* references.json with the feature realms off (realms 0), and
 * references_realms.json with it on, its changed cases both ways (protocol.md
 * 4.8). */
static void test_reference_file(const char *file, int realms) {
    tsm_json *v = vectors(file);
    const tsm_json *list;
    long long max;
    size_t i;
    CHECK(tsm_json_get_int(v, "maxReferenceBytes", &max) && max == TSM_MAX_REFERENCE_BYTES, "maxReferenceBytes");
    if (realms) {
        CHECK(tsm_json_get_int(v, "maxRealmBytes", &max) && max == TSM_MAX_REALM_BYTES, "maxRealmBytes");
        list = tsm_json_get(v, "changed");
        for (i = 0; i < list->count; i++) {
            const char *input = tsm_json_get_str(list->items[i], "input");
            int on;
            for (on = 0; on <= 1; on++) {
                const tsm_json *want = tsm_json_get(list->items[i], on ? "withRealms" : "withoutRealms");
                tsm_reference *r = NULL;
                char *canonical = NULL;
                if (tsm_reference_parse_ex(input, on, &r) == TSM_OK) {
                    CHECK(tsm_reference_format(r, &canonical) == TSM_OK && tsm_json_get_str(want, "canonical") &&
                              strcmp(canonical, tsm_json_get_str(want, "canonical")) == 0,
                          "changed %s realms %d: %s", input, on, canonical ? canonical : "(none)");
                } else {
                    const char *reason = tsm_last_error(NULL)->reason;
                    CHECK(reason && tsm_json_get_str(want, "reason") &&
                              strcmp(reason, tsm_json_get_str(want, "reason")) == 0,
                          "changed %s realms %d: %s", input, on, reason ? reason : "(none)");
                }
                tsm_free(canonical);
                tsm_reference_free(r);
            }
        }
    }
    list = tsm_json_get(v, "valid");
    for (i = 0; i < list->count; i++) {
        const char *input = tsm_json_get_str(list->items[i], "input");
        tsm_reference *r, *again;
        char *canonical = NULL, *twice = NULL;
        tsm_json *s;
        if (tsm_reference_parse_ex(input, realms, &r) != TSM_OK) {
            CHECK(0, "valid %s: %s", input, tsm_last_error(NULL)->message);
            continue;
        }
        s = shape(r, realms);
        CHECK(json_equal(s, tsm_json_get(list->items[i], "parsed")), "parsed %s", input);
        tsm_json_free(s);
        CHECK(tsm_reference_format(r, &canonical) == TSM_OK &&
                  strcmp(canonical, tsm_json_get_str(list->items[i], "canonical")) == 0,
              "canonical %s: %s", input, canonical ? canonical : "(none)");
        CHECK(tsm_reference_parse_ex(canonical, realms, &again) == TSM_OK &&
                  tsm_reference_format(again, &twice) == TSM_OK &&
                  strcmp(twice, canonical) == 0,
              "reparse %s", input);
        tsm_reference_free(again);
        tsm_free(twice);
        tsm_free(canonical);
        tsm_reference_free(r);
    }
    list = tsm_json_get(v, "invalid");
    for (i = 0; i < list->count; i++) {
        const char *input = tsm_json_get_str(list->items[i], "input");
        const char *reason = tsm_json_get_str(list->items[i], "reason");
        tsm_reference *r = NULL;
        tsm_error_kind rc = tsm_reference_parse_ex(input, realms, &r);
        const tsm_error *e = tsm_last_error(NULL);
        CHECK(rc == TSM_ERR_MALFORMED && e->reason && strcmp(e->reason, reason) == 0, "invalid %s: %s, want %s",
              input, e->reason ? e->reason : "(none)", reason);
        tsm_reference_free(r);
    }
    list = tsm_json_get(v, "format");
    for (i = 0; i < list->count; i++) {
        const tsm_json *parsed = tsm_json_get(list->items[i], "parsed");
        const tsm_json *t = tsm_json_get(parsed, "target"), *q = tsm_json_get(parsed, "qualifiers");
        const char *kind = tsm_json_get_str(t, "kind");
        tsm_reference r;
        char *formatted = NULL;
        size_t k;
        memset(&r, 0, sizeof r);
        if (!strcmp(kind, "key")) {
            r.kind = TSM_TARGET_KEY;
            r.key = (char *)tsm_json_get_str(t, "key");
        } else if (!strcmp(kind, "uuid")) {
            r.kind = TSM_TARGET_UUID;
            r.store = (char *)tsm_json_get_str(t, "store");
            r.uuid = (char *)tsm_json_get_str(t, "uuid");
        } else {
            const tsm_json *segments = tsm_json_get(t, "segments");
            r.kind = TSM_TARGET_PATH;
            r.store = (char *)tsm_json_get_str(t, "store");
            r.segment_count = segments->count;
            r.segments = (char **)calloc(segments->count + 1, sizeof(char *));
            for (k = 0; k < segments->count; k++) {
                r.segments[k] = segments->items[k]->string;
            }
        }
        r.qualifier_count = q->count;
        r.dimensions = (char **)calloc(q->count + 1, sizeof(char *));
        r.values = (char **)calloc(q->count + 1, sizeof(char *));
        for (k = 0; k < q->count; k++) {
            r.dimensions[k] = (char *)tsm_json_get_str(q->items[k], "dimension");
            r.values[k] = (char *)tsm_json_get_str(q->items[k], "value");
        }
        r.field = (char *)tsm_json_get_str(parsed, "field");
        r.realm = (char *)tsm_json_get_str(parsed, "realm");
        CHECK(tsm_reference_format(&r, &formatted) == TSM_OK &&
                  strcmp(formatted, tsm_json_get_str(list->items[i], "formatted")) == 0,
              "format %s", formatted ? formatted : "(none)");
        if (formatted) {
            tsm_reference *back;
            if (tsm_reference_parse_ex(formatted, realms, &back) == TSM_OK) {
                tsm_json *s = shape(back, realms);
                CHECK(json_equal(s, tsm_json_get(list->items[i], "reparsed")), "reparsed %s", formatted);
                tsm_json_free(s);
                tsm_reference_free(back);
            } else {
                CHECK(0, "reparse %s", formatted);
            }
        }
        tsm_free(formatted);
        free(r.segments);
        free(r.dimensions);
        free(r.values);
    }
    tsm_json_free(v);
}

static void test_references(void) {
    test_reference_file("references.json", 0);
    test_reference_file("references_realms.json", 1);
}

static const char *json_env(const char *name, void *context) {
    return tsm_json_get_str((const tsm_json *)context, name);
}

/* The facts of /run/user/<uid> a discovery case gives (context: the case). */
static int case_lstat(const char *path, long long *owner, unsigned *mode, int *type, void *context) {
    const tsm_json *c = (const tsm_json *)context, *run_user = tsm_json_get(c, "runUser");
    long long uid = 0, o = 0;
    char want[64];
    const char *t;
    if (!run_user) {
        return -1;
    }
    tsm_json_get_int(c, "uid", &uid);
    snprintf(want, sizeof want, "/run/user/%lld", uid);
    if (strcmp(path, want) != 0) {
        return -1;
    }
    tsm_json_get_int(run_user, "owner", &o);
    *owner = o;
    *mode = (unsigned)strtoul(tsm_json_get_str(run_user, "mode"), NULL, 8);
    t = tsm_json_get_str(run_user, "type");
    *type = strcmp(t, "directory") == 0 ? TSM_PATH_DIRECTORY : strcmp(t, "link") == 0 ? TSM_PATH_LINK : TSM_PATH_OTHER;
    return 0;
}

static void test_discovery(void) {
    tsm_json *v = vectors("discovery.json");
    const tsm_json *cases = tsm_json_get(v, "cases"), *ports = tsm_json_get(v, "portFiles");
    size_t i;
    for (i = 0; i < cases->count; i++) {
        const tsm_json *c = cases->items[i], *expect = tsm_json_get(c, "expect");
        long long uid = 0;
        tsm_endpoints e;
        tsm_json_get_int(c, "uid", &uid);
        if (tsm_discover_with(tsm_json_get_str(c, "os"), json_env, (void *)tsm_json_get(c, "env"), uid, case_lstat,
                              (void *)c, NULL, &e) != TSM_OK) {
            CHECK(tsm_json_get_str(expect, "notRunning") &&
                      strcmp(tsm_json_get_str(expect, "notRunning"), "no_runtime_directory") == 0,
                  "discovery case %lu: not running", (unsigned long)i);
            continue;
        }
        {
            const tsm_json *client = tsm_json_get(expect, "client"), *admin = tsm_json_get(expect, "admin");
            const char *s;
#define SAME(field, m, key) (s = tsm_json_get_str(m, key), strcmp(e.field, s ? s : "") == 0)
            CHECK(strcmp(e.directory, tsm_json_get_str(expect, "directory")) == 0, "directory %s", e.directory);
            {
                char found[TSM_MAX_RUNTIME_CANDIDATES][1024];
                const tsm_json *want = tsm_json_get(expect, "candidates");
                size_t n = tsm_runtime_candidates(tsm_json_get_str(c, "os"), json_env, (void *)tsm_json_get(c, "env"),
                                                  uid, case_lstat, (void *)c, found, TSM_MAX_RUNTIME_CANDIDATES),
                       k;
                int same = want && n == want->count;
                for (k = 0; same && k < n; k++) {
                    same = strcmp(found[k], want->items[k]->string) == 0;
                }
                CHECK(same, "discovery case %lu candidates", (unsigned long)i);
            }
            CHECK(SAME(client_socket, client, "socket") && SAME(client_port_file, client, "portFile") &&
                      SAME(client_token_file, client, "tokenFile") && SAME(admin_socket, admin, "socket") &&
                      SAME(admin_port_file, admin, "portFile"),
                  "discovery case %lu endpoints", (unsigned long)i);
#undef SAME
        }
    }
    for (i = 0; i < ports->count; i++) {
        long long port = 0;
        int want = tsm_json_get_int(ports->items[i], "port", &port) ? (int)port : 0;
        CHECK(tsm_read_port_file(tsm_json_get_str(ports->items[i], "text")) == want, "port file %lu",
              (unsigned long)i);
    }
    tsm_json_free(v);
}

static unsigned char *hex(const char *text, size_t *len) {
    size_t n = strlen(text) / 2, i;
    unsigned char *out = (unsigned char *)malloc(n + 1);
    for (i = 0; i < n; i++) {
        unsigned b;
        sscanf(text + 2 * i, "%2x", &b);
        out[i] = (unsigned char)b;
    }
    *len = n;
    return out;
}

static void test_frames(void) {
    tsm_json *v = vectors("frames.json");
    const tsm_json *frames = tsm_json_get(v, "frames"), *invalid = tsm_json_get(v, "invalid");
    long long protocol;
    size_t i;
    char why[256];
    CHECK(tsm_json_get_int(v, "protocol", &protocol) && protocol == TSM_PROTOCOL_VERSION, "protocol");
    for (i = 0; i < frames->count; i++) {
        const tsm_json *c = frames->items[i];
        const char *name = tsm_json_get_str(c, "name");
        long long type;
        size_t len, count;
        unsigned char *data = hex(tsm_json_get_str(c, "hex"), &len);
        tsm_frame *read;
        tsm_frame_reader r;
        memset(&r, 0, sizeof r);
        r.max_payload = TSM_MAX_ANSWER_PAYLOAD;
        tsm_json_get_int(c, "type", &type);
        if (type == TSM_FRAME_JSON) {
            tsm_json *m, *back;
            char *written;
            size_t wlen;
            CHECK(tsm_frames_add(&r, data, len, &read, &count, why, sizeof why) == 0 && count == 1, "%s", name);
            m = tsm_payload_decode(read[0].payload, read[0].len, why, sizeof why);
            CHECK(m && json_equal(m, tsm_json_get(c, "json")), "%s decodes", name);
            written = tsm_json_write(m, &wlen);
            back = tsm_json_parse(written, wlen, why, sizeof why);
            CHECK(back && json_equal(back, tsm_json_get(c, "json")), "%s written again", name);
            tsm_json_free(back);
            free(written);
            tsm_json_free(m);
            tsm_frames_free(read, count);
        } else {
            long long id;
            unsigned long long got = 0;
            size_t chunk_len, k;
            unsigned char *chunk = hex(tsm_json_get_str(c, "chunkHex"), &chunk_len);
            CHECK(tsm_frames_add(&r, data, len, &read, &count, why, sizeof why) == -1, "%s before binary", name);
            tsm_frame_reader_free(&r);
            memset(&r, 0, sizeof r);
            r.max_payload = TSM_MAX_ANSWER_PAYLOAD;
            r.binary_allowed = 1;
            CHECK(tsm_frames_add(&r, data, len, &read, &count, why, sizeof why) == 0 && count == 1, "%s", name);
            for (k = 0; k < 8; k++) {
                got = got << 8 | read[0].payload[k];
            }
            tsm_json_get_int(c, "requestId", &id);
            CHECK(got == (unsigned long long)id && read[0].len - 8 == chunk_len &&
                      memcmp(read[0].payload + 8, chunk, chunk_len) == 0,
                  "%s chunk", name);
            tsm_frames_free(read, count);
            free(chunk);
        }
        tsm_frame_reader_free(&r);
        free(data);
    }
    for (i = 0; i < invalid->count; i++) {
        const tsm_json *c = invalid->items[i];
        const char *name = tsm_json_get_str(c, "name"), *outcome = tsm_json_get_str(c, "outcome");
        size_t len, count = 0;
        unsigned char *data = hex(tsm_json_get_str(c, "hex"), &len);
        tsm_frame *read = NULL;
        tsm_frame_reader r;
        int rc;
        memset(&r, 0, sizeof r);
        r.max_payload = strcmp(tsm_json_get_str(c, "direction"), "to service") == 0 ? TSM_MAX_REQUEST_PAYLOAD
                                                                                    : TSM_MAX_ANSWER_PAYLOAD;
        rc = tsm_frames_add(&r, data, len, &read, &count, why, sizeof why);
        if (!strcmp(outcome, "close")) {
            CHECK(rc == -1, "%s closes", name);
        } else if (!strcmp(outcome, "read")) {
            CHECK(rc == 0 && count == 0, "%s reads on", name);
        } else {
            tsm_json *m;
            CHECK(rc == 0 && count == 1, "%s one frame", name);
            m = count ? tsm_payload_decode(read[0].payload, read[0].len, why, sizeof why) : NULL;
            if (!strcmp(name, "a first frame that is not hello")) {
                /* Well-formed JSON: the order of frames is wrong, which the
                 * service checks. */
                CHECK(m != NULL, "%s decodes", name);
            } else {
                CHECK(m == NULL, "%s malformed", name);
            }
            tsm_json_free(m);
        }
        tsm_frames_free(read, count);
        tsm_frame_reader_free(&r);
        free(data);
    }
    tsm_json_free(v);
}

static void test_json(void) {
    static const char *const bad[] = {
        "\xEF\xBB\xBF{\"op\":\"x\"}", "{\"op\":\"x\",\"op\":\"y\"}", "{\"op\":\"x\"} {}", "{\"op\":\"x\",\"n\":1e999}",
        "{\"op\":1}", "[]", "{\"op\":\"x\",\"n\":01}", "{\"op\":\"a\x01\"}", "{\"op\":\"\xff\"}"};
    size_t i;
    char why[128];
    tsm_json *j;
    char *out;
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        tsm_json *m = tsm_payload_decode((const unsigned char *)bad[i], strlen(bad[i]), why, sizeof why);
        CHECK(m == NULL, "bad payload %lu decoded", (unsigned long)i);
        tsm_json_free(m);
    }
    {
        static const char text[] = "{\"b\":[1,2.5,-3e2,true,null],\"a\":\"\\u00e9\\ud83d\\ude00\\ud800\\n\"}";
        j = tsm_json_parse(text, sizeof text - 1, why, sizeof why);
    }
    out = j ? tsm_json_write(j, NULL) : NULL;
    CHECK(out && strcmp(out, "{\"a\":\"\xc3\xa9\xf0\x9f\x98\x80\xef\xbf\xbd\\n\",\"b\":[1,2.5,-300,true,null]}") == 0,
          "round trip: %s", out ? out : why);
    free(out);
    tsm_json_free(j);
}

static void test_algorithms(void) {
    unsigned char d[32], *million, *data;
    char h[65];
    size_t i, n;
    long long ms;
    static const struct {
        const char *text;
        const char *sum;
    } v[] = {{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
             {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
             {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"}};
    for (i = 0; i < 3; i++) {
        tsm_sha256((const unsigned char *)v[i].text, strlen(v[i].text), d);
        for (n = 0; n < 32; n++) {
            snprintf(h + 2 * n, 3, "%02x", d[n]);
        }
        CHECK(strcmp(h, v[i].sum) == 0, "sha256 %lu", (unsigned long)i);
    }
    million = (unsigned char *)malloc(1000000);
    memset(million, 'a', 1000000);
    tsm_sha256(million, 1000000, d);
    free(million);
    for (n = 0; n < 32; n++) {
        snprintf(h + 2 * n, 3, "%02x", d[n]);
    }
    CHECK(strcmp(h, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0, "sha256 million");
    for (i = 0; i < 3; i++) {
        static const char *const sha1_sums[3] = {"da39a3ee5e6b4b0d3255bfef95601890afd80709",
                                                 "a9993e364706816aba3e25717850c26c9cd0d89d",
                                                 "84983e441c3bd26ebaae4aa1f95129e5e54670f1"};
        tsm_sha1((const unsigned char *)v[i].text, strlen(v[i].text), d);
        for (n = 0; n < 20; n++) {
            snprintf(h + 2 * n, 3, "%02x", d[n]);
        }
        CHECK(strcmp(h, sha1_sums[i]) == 0, "sha1 %lu", (unsigned long)i);
    }
    CHECK(tsm_base64_decode("AAEC/w==", &data, &n) && n == 4 && data[3] == 0xff, "base64");
    free(data);
    CHECK(!tsm_base64_decode("A", &data, &n) && !tsm_base64_decode("AA===", &data, &n), "base64 refused");
    CHECK(tsm_parse_time("2026-11-19T11:00:00.250+01:00", &ms) && ms == 1795082400250LL, "time");
    CHECK(tsm_parse_time("2024-02-29t23:59:59.999999999-00:30", &ms) && ms == 1709252999999LL, "time 2");
    CHECK(!tsm_parse_time("2026-02-29T00:00:00Z", &ms) && !tsm_parse_time("2026-11-19T24:00:00Z", &ms) &&
              !tsm_parse_time("2026-11-19T10:00:00", &ms),
          "times refused");
    CHECK(tsm_error_kind_from_wire("brand_new") == TSM_ERR_INTERNAL &&
              tsm_error_kind_from_wire("not_running") == TSM_ERR_INTERNAL &&
              tsm_error_kind_from_wire("service_untrusted") == TSM_ERR_INTERNAL &&
              tsm_error_kind_from_wire("denied") == TSM_ERR_DENIED,
          "kinds from the wire");
}

/* A recorded environment for tsm_node_service: context is the value of
 * TSM_NODE_SERVICE (NULL: not set). */
static const char *recorded_getenv(const char *name, void *context) {
    return strcmp(name, "TSM_NODE_SERVICE") == 0 ? (const char *)context : NULL;
}

/* A node service (protocol.md 3.3, "A node service"), on recorded facts:
 * root's directory that only root writes, root's socket of any mode, root
 * answering; and the variable that names one. */
static void test_node_service_facts(void) {
    static const tsm_file_facts root_dir = {0, 0755, TSM_FILE_DIRECTORY};
    static const tsm_file_facts root_sock = {0, 0666, TSM_FILE_SOCKET};
    tsm_file_facts f;
    char why[200];
    const char *reason;

    CHECK(tsm_judge_node_file("runtime directory", &root_dir, TSM_FILE_DIRECTORY, why, sizeof why) == NULL,
          "node: root's directory 0755");
    CHECK(tsm_judge_node_file("client socket", &root_sock, TSM_FILE_SOCKET, why, sizeof why) == NULL,
          "node: root's socket 0666");
    f = root_dir;
    f.owner = 1000;
    f.mode = 0700;
    reason = tsm_judge_node_file("runtime directory", &f, TSM_FILE_DIRECTORY, why, sizeof why);
    CHECK(reason && !strcmp(reason, "owner") && strstr(why, "user 1000, not to root"), "node: directory of 1000: %s",
          why);
    f = root_dir;
    f.mode = 0775;
    reason = tsm_judge_node_file("runtime directory", &f, TSM_FILE_DIRECTORY, why, sizeof why);
    CHECK(reason && !strcmp(reason, "mode") && strstr(why, "mode 775"), "node: directory 0775: %s", why);
    f.mode = 0757;
    reason = tsm_judge_node_file("runtime directory", &f, TSM_FILE_DIRECTORY, why, sizeof why);
    CHECK(reason && !strcmp(reason, "mode"), "node: directory 0757");
    f = root_dir;
    f.type = TSM_FILE_LINK;
    f.mode = 0777;
    reason = tsm_judge_node_file("runtime directory", &f, TSM_FILE_DIRECTORY, why, sizeof why);
    CHECK(reason && !strcmp(reason, "owner") && strstr(why, "link"), "node: a link: %s", why);
    reason = tsm_judge_node_file("runtime directory", NULL, TSM_FILE_DIRECTORY, why, sizeof why);
    CHECK(reason && !strcmp(reason, "owner") && strstr(why, "cannot be read"), "node: unreadable");
    f = root_sock;
    f.owner = 1000;
    reason = tsm_judge_node_file("client socket", &f, TSM_FILE_SOCKET, why, sizeof why);
    CHECK(reason && !strcmp(reason, "owner"), "node: socket of 1000");
    f = root_sock;
    f.type = TSM_FILE_REGULAR;
    reason = tsm_judge_node_file("client socket", &f, TSM_FILE_SOCKET, why, sizeof why);
    CHECK(reason && !strcmp(reason, "owner") && strstr(why, "no socket"), "node: a file for the socket: %s", why);

    CHECK(tsm_judge_node_peer(0, why, sizeof why) == NULL, "node: root answers");
    reason = tsm_judge_node_peer(1000, why, sizeof why);
    CHECK(reason && !strcmp(reason, "peer_user") && strstr(why, "user 1000, not as root"), "node: 1000 answers: %s",
          why);
    reason = tsm_judge_node_peer(-1, why, sizeof why);
    CHECK(reason && !strcmp(reason, "peer_user") && strstr(why, "cannot be read"), "node: unreadable peer");

    CHECK(tsm_node_service(recorded_getenv, (void *)"1"), "TSM_NODE_SERVICE=1");
    CHECK(!tsm_node_service(recorded_getenv, (void *)"yes") && !tsm_node_service(recorded_getenv, (void *)"") &&
              !tsm_node_service(recorded_getenv, (void *)"1 ") && !tsm_node_service(recorded_getenv, NULL),
          "TSM_NODE_SERVICE other than 1, or not set");
}

/* Who answers (protocol.md 3.3), on recorded facts: the judgement of the
 * runtime directory and client.sock, the Windows TCP row of the service's
 * end of a connection, and the error. */
static void test_trust_facts(void) {
    tsm_file_facts dir = {501, 0700, TSM_FILE_DIRECTORY};
    tsm_file_facts f;
    char why[200], sid[96], name[96];
    const char *reason;
    static const tsm_tcp_row rows[] = {
        /* the client's own end: local is the client's port */
        {50123, 49000, 1, 1, 400},
        /* the service's end of another client's connection */
        {49000, 50999, 1, 1, 300},
        /* the service's end of this connection */
        {49000, 50123, 1, 1, 200},
    };
    static const tsm_tcp_row not_loopback[] = {{49000, 50123, 0, 1, 200}};
    static const tsm_tcp_row twice[] = {{49000, 50123, 1, 1, 200}, {49000, 50123, 1, 1, 201}};

    CHECK(tsm_judge_file("runtime directory", &dir, TSM_FILE_DIRECTORY, 501, why, sizeof why) == NULL,
          "own directory 0700");
    f = dir;
    f.mode = 0755;
    reason = tsm_judge_file("runtime directory", &f, TSM_FILE_DIRECTORY, 501, why, sizeof why);
    CHECK(reason && !strcmp(reason, "mode") && strstr(why, "mode 755"), "directory 0755: %s", why);
    f.mode = 0750;
    reason = tsm_judge_file("runtime directory", &f, TSM_FILE_DIRECTORY, 501, why, sizeof why);
    CHECK(reason && !strcmp(reason, "mode"), "directory 0750");
    f.mode = 0701;
    reason = tsm_judge_file("runtime directory", &f, TSM_FILE_DIRECTORY, 501, why, sizeof why);
    CHECK(reason && !strcmp(reason, "mode"), "directory 0701");
    f = dir;
    f.owner = 0;
    reason = tsm_judge_file("runtime directory", &f, TSM_FILE_DIRECTORY, 501, why, sizeof why);
    CHECK(reason && !strcmp(reason, "owner") && strstr(why, "user 0"), "another owner: %s", why);
    f = dir;
    f.type = TSM_FILE_LINK;
    f.mode = 0777;
    reason = tsm_judge_file("runtime directory", &f, TSM_FILE_DIRECTORY, 501, why, sizeof why);
    CHECK(reason && !strcmp(reason, "owner") && strstr(why, "link"), "a link: %s", why);
    reason = tsm_judge_file("runtime directory", &dir, TSM_FILE_DIRECTORY, -1, why, sizeof why);
    CHECK(reason && !strcmp(reason, "owner"), "own user unknown");
    reason = tsm_judge_file("client socket", NULL, TSM_FILE_SOCKET, 501, why, sizeof why);
    CHECK(reason && !strcmp(reason, "owner") && strstr(why, "cannot be read"), "unreadable");
    f.owner = 501;
    f.mode = 0600;
    f.type = TSM_FILE_REGULAR;
    reason = tsm_judge_file("client socket", &f, TSM_FILE_SOCKET, 501, why, sizeof why);
    CHECK(reason && !strcmp(reason, "owner") && strstr(why, "no socket"), "a file for the socket: %s", why);
    f.type = TSM_FILE_SOCKET;
    CHECK(tsm_judge_file("client socket", &f, TSM_FILE_SOCKET, 501, why, sizeof why) == NULL, "own socket 0600");

    test_node_service_facts();

    CHECK(tsm_tcp_owner(rows, 3, 49000, 50123) == 200, "the service's row");
    CHECK(tsm_tcp_owner(rows, 3, 49000, 50124) == -1, "no row");
    CHECK(tsm_tcp_owner(rows, 0, 49000, 50123) == -1, "no table");
    CHECK(tsm_tcp_owner(not_loopback, 1, 49000, 50123) == -1, "not loopback");
    CHECK(tsm_tcp_owner(twice, 2, 49000, 50123) == -1, "two rows");

    /* The account of the user's own system service (Windows): recorded on a
     * Windows 11 host with `sc.exe showsid <name>`. */
    CHECK(tsm_windows_service_sid("TomSecrets-S-1-5-21-1-2-3-1001", sid, sizeof sid) &&
              !strcmp(sid, "S-1-5-80-1989296341-3306808546-3483565353-2078259209-1693255722"),
          "service SID: %s", sid);
    CHECK(tsm_windows_service_sid("TomSecrets-Test", sid, sizeof sid) &&
              !strcmp(sid, "S-1-5-80-4026132741-3332152011-3658474992-3533662938-1448646264"),
          "test SID: %s", sid);
    CHECK(tsm_windows_service_sid("tomsecrets-test", sid, sizeof sid) &&
              !strcmp(sid, "S-1-5-80-4026132741-3332152011-3658474992-3533662938-1448646264"),
          "upper-cased first: %s", sid);
    CHECK(!tsm_windows_service_sid("TomSecrets-Test", sid, 20), "too small");
    CHECK(tsm_windows_service_name("S-1-5-21-1-2-3-1001", name, sizeof name) &&
              !strcmp(name, "TomSecrets-S-1-5-21-1-2-3-1001"),
          "service name");
    CHECK(tsm_peer_sid_is_own("S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001"), "the own SID");
    CHECK(tsm_peer_sid_is_own("S-1-5-80-1989296341-3306808546-3483565353-2078259209-1693255722",
                              "S-1-5-21-1-2-3-1001"),
          "the own service");
    CHECK(!tsm_peer_sid_is_own("S-1-5-80-1989296341-3306808546-3483565353-2078259209-1693255722",
                               "S-1-5-21-1-2-3-1002"),
          "another user's service");
    CHECK(!tsm_peer_sid_is_own("S-1-5-18", "S-1-5-21-1-2-3-1001"), "SYSTEM");
    CHECK(!tsm_peer_sid_is_own(NULL, "S-1-5-21-1-2-3-1001") && !tsm_peer_sid_is_own("S-1-5-21-1-2-3-1001", NULL) &&
              !tsm_peer_sid_is_own("", ""),
          "no SID");

    CHECK(tsm_untrusted("peer_user", "the process answering runs as user 0", NULL) == TSM_ERR_SERVICE_UNTRUSTED &&
              tsm_last_error(NULL)->kind == TSM_ERR_SERVICE_UNTRUSTED &&
              !strcmp(tsm_last_error(NULL)->reason, "peer_user") &&
              strstr(tsm_last_error(NULL)->message, "nothing was sent"),
          "the error: %s", tsm_last_error(NULL)->message);
    CHECK(!strcmp(tsm_error_kind_name(TSM_ERR_SERVICE_UNTRUSTED), "service_untrusted") &&
              !strcmp(tsm_error_kind_name(TSM_ERR_NO_MEMORY), "no_memory") && TSM_ERR_NO_MEMORY == 16 &&
              TSM_ERR_SERVICE_UNTRUSTED == 17,
          "kind name, codes unchanged");
}

static tsm_json *value_message(long long id, const char *value) {
    char text[512], why[64];
    snprintf(text, sizeof text,
             "{\"op\":\"value\",\"id\":%lld,\"value\":\"%s\",\"entry\":{\"store\":\"demo\",\"uuid\":"
             "\"8f1c0f0e000040008000000000000002\",\"source\":\"file\",\"fetchedAt\":\"2026-11-19T10:00:00Z\"},"
             "\"bound\":{\"env\":\"prod\"},\"version\":{\"modified\":\"2026-11-19T09:00:00.250+01:00\","
             "\"revision\":\"r1\"}}",
             id, value);
    return tsm_json_parse(text, strlen(text), why, sizeof why);
}

static void test_values(void) {
    tsm_json *m = value_message(1, "demo-password");
    tsm_value *v;
    size_t size;
    long long expires;
    CHECK(tsm_value_from_message("db.main", m, &v) == TSM_OK, "value");
    CHECK(strcmp(tsm_value_text(v), "demo-password") == 0, "text");
    CHECK(strcmp(tsm_value_entry_source(v), "file") == 0, "source");
    CHECK(tsm_value_version_modified_ms(v) == 1795075200250LL, "modified");
    CHECK(tsm_value_bound_count(v) == 1 && strcmp(tsm_value_bound_value(v, 0), "prod") == 0, "bound");
    CHECK(!tsm_value_expires_ms(v, &expires) && !tsm_value_client_token(v), "no expiry, no token");
    tsm_value_bytes(v, &size);
    CHECK(size == 13, "size");
    tsm_value_free(v);
    tsm_json_set(m, "encoding", tsm_json_str("base64"));
    tsm_json_set(m, "value", tsm_json_str("AAEC/w=="));
    CHECK(tsm_value_from_message("x", m, &v) == TSM_OK && tsm_value_text(v) == NULL, "binary refuses text");
    tsm_value_free(v);
    tsm_json_set(m, "version", tsm_json_null());
    CHECK(tsm_value_from_message("x", m, &v) == TSM_ERR_INTERNAL, "a bad value message is internal");
    tsm_json_free(m);
}

/* ---- a service in the test ------------------------------------------- */
#ifndef _WIN32

typedef struct service {
    char dir[256];
    char path[300];
    int listener;
    const char *features;
    tsm_mutex mu;
    int hellos;
    int limited;
    int dropped_once;
    int pair_waiting;
    int peers[64];
    int peer_count;
} service;

static void send_text(int fd, tsm_mutex *write_mu, int type, const unsigned char *payload, size_t len) {
    size_t frame_len;
    unsigned char *frame = tsm_frame_encode(type, payload, len, &frame_len);
    tsm_mutex_lock(write_mu);
    tsm_socket_send_all(fd, frame, frame_len);
    tsm_mutex_unlock(write_mu);
    free(frame);
}

static void send_json(int fd, tsm_mutex *write_mu, const tsm_json *m) {
    size_t len;
    char *text = tsm_json_write(m, &len);
    send_text(fd, write_mu, TSM_FRAME_JSON, (const unsigned char *)text, len);
    free(text);
}

static void send_raw(int fd, tsm_mutex *write_mu, const char *json) {
    send_text(fd, write_mu, TSM_FRAME_JSON, (const unsigned char *)json, strlen(json));
}

typedef struct peer {
    service *s;
    int fd;
} peer;

static void drop_all(service *s) {
    int i;
    tsm_mutex_lock(&s->mu);
    for (i = 0; i < s->peer_count; i++) {
        shutdown(s->peers[i], SHUT_RDWR);
    }
    tsm_mutex_unlock(&s->mu);
}

static void serve(void *arg) {
    peer p = *(peer *)arg;
    tsm_mutex write_mu;
    tsm_frame_reader r;
    unsigned char buffer[65536];
    char why[256], text[512];
    free(arg);
    tsm_mutex_init(&write_mu);
    memset(&r, 0, sizeof r);
    r.max_payload = TSM_MAX_REQUEST_PAYLOAD;
    for (;;) {
        long n = tsm_socket_recv(p.fd, buffer, sizeof buffer);
        tsm_frame *frames;
        size_t count, i;
        if (n <= 0 || tsm_frames_add(&r, buffer, (size_t)n, &frames, &count, why, sizeof why) != 0) {
            break;
        }
        for (i = 0; i < count; i++) {
            tsm_json *m = tsm_payload_decode(frames[i].payload, frames[i].len, why, sizeof why);
            const char *op = m ? tsm_json_get_str(m, "op") : "";
            long long id = 0;
            tsm_json_get_int(m, "id", &id);
            if (!strcmp(op, "hello")) {
                tsm_mutex_lock(&p.s->mu);
                p.s->hellos++;
                tsm_mutex_unlock(&p.s->mu);
                CHECK(!strcmp(tsm_json_get_str(tsm_json_get(m, "client"), "language"), "c") &&
                          !strcmp(tsm_json_get_str(tsm_json_get(m, "client"), "version"), TSM_CLIENT_VERSION) &&
                          !strcmp(tsm_json_get_str(tsm_json_get(m, "client"), "name"), "unit-test"),
                      "hello");
                snprintf(text, sizeof text,
                         "{\"op\":\"welcome\",\"protocol\":1,\"service\":{\"version\":\"0.0.0-test\"},\"features\":%s,"
                         "\"host\":\"testhost\",\"platform\":\"macos\"}",
                         p.s->features);
                send_raw(p.fd, &write_mu, text);
            } else if (!strcmp(op, "get")) {
                const char *ref = tsm_json_get_str(m, "ref");
                if (!strcmp(ref, "missing.entry")) {
                    snprintf(text, sizeof text,
                             "{\"op\":\"error\",\"id\":%lld,\"kind\":\"not_found\",\"message\":\"no entry\","
                             "\"details\":{\"reason\":\"no_entry\"}}",
                             id);
                    send_raw(p.fd, &write_mu, text);
                } else if (!strcmp(ref, "slow.entry")) {
                    tsm_json *v = value_message(id, "slow-secret");
                    snprintf(text, sizeof text,
                             "{\"op\":\"progress\",\"id\":%lld,\"pending\":\"approval\",\"approvalCode\":\"123-456\"}", id);
                    send_raw(p.fd, &write_mu, text);
                    tsm_sleep_ms(20);
                    send_json(p.fd, &write_mu, v);
                    tsm_json_free(v);
                } else if (!strcmp(ref, "limited.entry")) {
                    int first;
                    tsm_mutex_lock(&p.s->mu);
                    first = ++p.s->limited == 1;
                    tsm_mutex_unlock(&p.s->mu);
                    if (first) {
                        snprintf(text, sizeof text,
                                 "{\"op\":\"error\",\"id\":%lld,\"kind\":\"rate_limited\",\"message\":\"slow down\","
                                 "\"details\":{\"retryAfterMs\":10}}",
                                 id);
                        send_raw(p.fd, &write_mu, text);
                    } else {
                        tsm_json *v = value_message(id, "limited-secret");
                        send_json(p.fd, &write_mu, v);
                        tsm_json_free(v);
                    }
                } else if (!strcmp(ref, "drop.entry")) {
                    drop_all(p.s);
                } else if (!strcmp(ref, "drop-once.entry") || !strcmp(ref, "pair.entry")) {
                    /* drop-once: the first request's connection drops; pair:
                     * the connection drops once two requests wait on it. */
                    int drop, wait_more;
                    tsm_mutex_lock(&p.s->mu);
                    if (!strcmp(ref, "drop-once.entry")) {
                        drop = ++p.s->dropped_once == 1;
                        wait_more = 0;
                    } else {
                        p.s->pair_waiting++;
                        drop = p.s->pair_waiting == 2;
                        wait_more = p.s->pair_waiting < 2;
                    }
                    tsm_mutex_unlock(&p.s->mu);
                    if (drop) {
                        drop_all(p.s);
                    } else if (!wait_more) {
                        tsm_json *v = value_message(id, "after-the-restart");
                        send_json(p.fd, &write_mu, v);
                        tsm_json_free(v);
                    }
                } else {
                    char value[300];
                    tsm_json *v;
                    const char *field = tsm_json_get_str(m, "field");
                    snprintf(value, sizeof value, "secret-of-%s%s%s", ref, field ? "#" : "", field ? field : "");
                    v = value_message(id, value);
                    send_json(p.fd, &write_mu, v);
                    tsm_json_free(v);
                }
            } else if (!strcmp(op, "passkeys")) {
                const tsm_json *allow = tsm_json_get(m, "allowCredentials");
                const char *rp = tsm_json_get_str(m, "rpId");
                int wait_false = tsm_json_get(m, "wait") != NULL;
                CHECK(!strcmp(tsm_json_get_str(m, "url"), "https://mail.example.com/"), "passkeys url");
                if (!strcmp(rp, "locked.example")) {
                    CHECK(wait_false, "passkeys no_wait");
                    snprintf(text, sizeof text,
                             "{\"op\":\"error\",\"id\":%lld,\"kind\":\"locked\",\"message\":\"locked\"}", id);
                } else {
                    CHECK(allow && allow->count == 1 && !strcmp(allow->items[0]->string, "Y3JlZA"), "allow list");
                    snprintf(text, sizeof text,
                             "{\"op\":\"passkeyCandidates\",\"id\":%lld,\"candidates\":[{\"entryId\":\"team/~01\","
                             "\"title\":\"Mail\",\"userName\":\"demo-user\",\"credentialId\":\"Y3JlZA\"}]}",
                             id);
                }
                send_raw(p.fd, &write_mu, text);
            } else if (!strcmp(op, "passkeyGet")) {
                /* 32 bytes of 0xff: "_" * 42 + "8" */
                CHECK(!strcmp(tsm_json_get_str(m, "clientDataHash"),
                              "__________________________________________8"),
                      "passkeyGet hash");
                snprintf(text, sizeof text,
                         "{\"op\":\"passkeyAssertion\",\"id\":%lld,\"credentialId\":\"Y3JlZA\","
                         "\"authenticatorData\":\"ZGF0YQ\",\"signature\":\"c2ln\",\"userHandle\":\"dXNlcg\"}",
                         id);
                send_raw(p.fd, &write_mu, text);
            } else if (!strcmp(op, "passkeyCreate")) {
                const tsm_json *algs = tsm_json_get(m, "algorithms");
                CHECK(!strcmp(tsm_json_get_str(m, "userId"), "AQID") && algs && algs->count == 2 &&
                          algs->items[0]->integer == -8,
                      "passkeyCreate request");
                snprintf(text, sizeof text,
                         "{\"op\":\"passkeyCreated\",\"id\":%lld,\"credentialId\":\"bmV3\","
                         "\"authenticatorData\":\"ZGF0YQ\",\"attestationObject\":\"YXR0\",\"publicKey\":\"cGs\","
                         "\"publicKeyAlgorithm\":-8}",
                         id);
                send_raw(p.fd, &write_mu, text);
            } else if (!strcmp(op, "getMany")) {
                const tsm_json *refs = tsm_json_get(m, "refs");
                tsm_json *answer = tsm_json_object(), *results = tsm_json_array();
                size_t k;
                for (k = 0; k < refs->count; k++) {
                    const char *ref = tsm_json_get_str(refs->items[k], "ref");
                    if (!strcmp(ref, "missing.entry")) {
                        tsm_json *e = tsm_json_object();
                        tsm_json_set(e, "op", tsm_json_str("error"));
                        tsm_json_set(e, "kind", tsm_json_str("not_found"));
                        tsm_json_set(e, "message", tsm_json_str("no entry"));
                        tsm_json_push(results, e);
                    } else {
                        char value[300];
                        snprintf(value, sizeof value, "secret-of-%s", ref);
                        tsm_json_push(results, value_message(0, value));
                    }
                }
                tsm_json_set(answer, "op", tsm_json_str("values"));
                tsm_json_set(answer, "id", tsm_json_int(id));
                tsm_json_set(answer, "results", results);
                send_json(p.fd, &write_mu, answer);
                tsm_json_free(answer);
            } else if (!strcmp(op, "getFile")) {
                static const char content[] = "-----BEGIN DEMO KEY-----\nnot a real key\n-----END DEMO KEY-----\n";
                size_t len = sizeof content - 1, start, k;
                unsigned char digest[32], chunk[24];
                char sum[65];
                snprintf(text, sizeof text, "{\"op\":\"file\",\"id\":%lld,\"name\":\"demo.pem\",\"size\":%lu}", id,
                         (unsigned long)len);
                send_raw(p.fd, &write_mu, text);
                for (start = 0; start < len; start += 16) {
                    size_t n2 = len - start < 16 ? len - start : 16;
                    for (k = 0; k < 8; k++) {
                        chunk[k] = (unsigned char)(id >> (56 - 8 * k));
                    }
                    memcpy(chunk + 8, content + start, n2);
                    send_text(p.fd, &write_mu, TSM_FRAME_BINARY, chunk, 8 + n2);
                }
                tsm_sha256((const unsigned char *)content, len, digest);
                for (k = 0; k < 32; k++) {
                    snprintf(sum + 2 * k, 3, "%02x", digest[k]);
                }
                snprintf(text, sizeof text, "{\"op\":\"end\",\"id\":%lld,\"sha256\":\"%s\"}", id, sum);
                send_raw(p.fd, &write_mu, text);
            }
            tsm_json_free(m);
        }
        tsm_frames_free(frames, count);
    }
    tsm_frame_reader_free(&r);
    close(p.fd);
    tsm_mutex_destroy(&write_mu);
}

static void accept_loop(void *arg) {
    service *s = (service *)arg;
    for (;;) {
        int fd = accept(s->listener, NULL, NULL);
        peer *p;
        if (fd < 0) {
            return;
        }
        tsm_mutex_lock(&s->mu);
        if (s->peer_count < 64) {
            s->peers[s->peer_count++] = fd;
        }
        tsm_mutex_unlock(&s->mu);
        p = (peer *)malloc(sizeof *p);
        p->s = s;
        p->fd = fd;
        tsm_thread_start(serve, p);
    }
}

/* The services of the run: static, as their detached threads may still be
 * ending when a test moves on. */
static service services[8];

/* A service in the runtime directory dir, or (NULL) a new one. */
static service *service_start_in(const char *features, const char *in) {
    static int counter;
    service *s;
    struct sockaddr_un a;
    const char *tmp = getenv("TMPDIR");
    if (counter >= (int)(sizeof services / sizeof services[0])) {
        printf("FAIL too many services\n");
        exit(1);
    }
    s = &services[counter];
    /* The system's temporary folder: a Unix socket's path is short. */
    {
        /* Both names from a local buffer: s->dir and s->path are parts of
         * one static object. */
        char dir[200];
        if (in) {
            snprintf(dir, sizeof dir, "%s", in);
            ++counter;
        } else {
            snprintf(dir, sizeof dir, "%.150s/tsm-c-test-%d-%d", tmp && *tmp ? tmp : "/tmp", (int)getpid(),
                     ++counter);
        }
        snprintf(s->dir, sizeof s->dir, "%s", dir);
        snprintf(s->path, sizeof s->path, "%s/client.sock", dir);
    }
    if (mkdir(s->dir, 0700) != 0) {
        printf("FAIL mkdir %s\n", s->dir);
        exit(1);
    }
    s->features = features;
    tsm_mutex_init(&s->mu);
    s->listener = socket(AF_UNIX, SOCK_STREAM, 0);
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    if (strlen(s->path) >= sizeof a.sun_path) {
        printf("FAIL socket path too long: %s\n", s->path);
        exit(1);
    }
    memcpy(a.sun_path, s->path, strlen(s->path) + 1);
    /* The socket is the user's alone, as the service makes it (3.2). */
    if (bind(s->listener, (struct sockaddr *)&a, sizeof a) != 0 || chmod(s->path, 0600) != 0 ||
        listen(s->listener, 16) != 0) {
        printf("FAIL bind %s\n", s->path);
        exit(1);
    }
    tsm_thread_start(accept_loop, s);
    return s;
}

static service *service_start(const char *features) { return service_start_in(features, NULL); }

static void service_stop(service *s) {
    shutdown(s->listener, SHUT_RDWR);
    close(s->listener);
    drop_all(s);
    unlink(s->path);
    rmdir(s->dir);
}

/* A client of the service in dir, trying again for retry_window_ms. */
static tsm_client *client_in(const char *dir, long long retry_window_ms) {
    tsm_client_options o = TSM_CLIENT_OPTIONS_INIT;
    tsm_client *c;
    o.client_name = "unit-test";
    o.runtime_dir = dir;
    o.operating_system = "linux";
    o.retry_window_ms = retry_window_ms;
    tsm_client_new(&c, &o);
    return c;
}

/* A client of s that never tries again. */
static tsm_client *client_of(service *s) { return client_in(s->dir, 0); }

typedef struct seen {
    int count;
    char code[32];
} seen;

static void record(const tsm_progress *p, void *context) {
    seen *s = (seen *)context;
    s->count++;
    snprintf(s->code, sizeof s->code, "%s", p->approval_code ? p->approval_code : "");
}

typedef struct job {
    tsm_client *c;
    int i;
    int ok;
} job;

static void get_job(void *arg) {
    job *j = (job *)arg;
    char ref[32], want[64];
    tsm_value *v;
    snprintf(ref, sizeof ref, "k%d.entry", j->i);
    snprintf(want, sizeof want, "secret-of-%s", ref);
    j->ok = tsm_get(j->c, ref, NULL, &v) == TSM_OK && strcmp(tsm_value_text(v), want) == 0 ? 1 : -1;
    tsm_value_free(v);
}

static int service_count(service *s, int *connections);

typedef struct named_job {
    tsm_client *c;
    const char *ref;
    tsm_error_kind rc;
    char text[64];
    int done;
    tsm_mutex mu;
} named_job;

static void named_get_job(void *arg) {
    named_job *j = (named_job *)arg;
    tsm_value *v = NULL;
    tsm_error_kind rc = tsm_get(j->c, j->ref, NULL, &v);
    tsm_mutex_lock(&j->mu);
    j->rc = rc;
    snprintf(j->text, sizeof j->text, "%s", v && tsm_value_text(v) ? tsm_value_text(v) : "");
    j->done = 1;
    tsm_mutex_unlock(&j->mu);
    tsm_value_free(v);
}

static void named_job_start(named_job *j, tsm_client *c, const char *ref) {
    j->c = c;
    j->ref = ref;
    j->rc = TSM_OK;
    j->text[0] = 0;
    j->done = 0;
    tsm_mutex_init(&j->mu);
    tsm_thread_start(named_get_job, j);
}

/* Waits for the job (at most 20 s); 0 when it did not end. */
static int named_job_wait(named_job *j) {
    long long until = tsm_monotonic_ms() + 20000;
    for (;;) {
        int done;
        tsm_mutex_lock(&j->mu);
        done = j->done;
        tsm_mutex_unlock(&j->mu);
        if (done) {
            tsm_mutex_destroy(&j->mu);
            return 1;
        }
        if (tsm_monotonic_ms() > until) {
            return 0;
        }
        tsm_sleep_ms(5);
    }
}

typedef struct later_start {
    char dir[256];
    long long after_ms;
    service *s;
    int done;
    tsm_mutex mu;
} later_start;

static void start_later(void *arg) {
    later_start *l = (later_start *)arg;
    service *s;
    tsm_sleep_ms(l->after_ms);
    s = service_start_in("[]", l->dir);
    tsm_mutex_lock(&l->mu);
    l->s = s;
    l->done = 1;
    tsm_mutex_unlock(&l->mu);
}

/* Trying again across a service restart (protocol.md 6.31). */
static void test_retry(void) {
    service *s = service_start("[]");
    tsm_client *c = client_in(s->dir, 5000);
    tsm_value *v = NULL;
    named_job a, b;
    later_start later;
    long long started, took;
    int hellos, connections, done;
    char dir[256];

    /* The connection drops while the request waits: sent again on a new
     * connection and answered. */
    CHECK(tsm_get(c, "drop-once.entry", NULL, &v) == TSM_OK && !strcmp(tsm_value_text(v), "after-the-restart"),
          "a dropped request is sent again: %s", tsm_last_error(NULL)->message);
    tsm_value_free(v);
    v = NULL;
    hellos = service_count(s, &connections);
    CHECK(hellos == 2, "the retry connected again: %d hellos", hellos);

    /* Two requests waiting when the connection drops: each is sent again,
     * on one new connection. */
    named_job_start(&a, c, "pair.entry");
    named_job_start(&b, c, "pair.entry");
    CHECK(named_job_wait(&a) && named_job_wait(&b), "the pair ended");
    CHECK(a.rc == TSM_OK && b.rc == TSM_OK && !strcmp(a.text, "after-the-restart") &&
              !strcmp(b.text, "after-the-restart"),
          "both requests answered: %s, %s", tsm_error_kind_name(a.rc), tsm_error_kind_name(b.rc));
    hellos = service_count(s, &connections);
    CHECK(hellos == 3, "one shared reconnect: %d hellos", hellos);

    /* An error the service sends is not tried again. */
    started = tsm_monotonic_ms();
    CHECK(tsm_get(c, "missing.entry", NULL, &v) == TSM_ERR_NOT_FOUND && tsm_monotonic_ms() - started < 1000,
          "a service error is answered at once");

    /* The service down for a while: the request waits it out. */
    snprintf(dir, sizeof dir, "%s", s->dir);
    service_stop(s);
    memset(&later, 0, sizeof later);
    snprintf(later.dir, sizeof later.dir, "%s", dir);
    later.after_ms = 400;
    tsm_mutex_init(&later.mu);
    tsm_thread_start(start_later, &later);
    started = tsm_monotonic_ms();
    CHECK(tsm_get(c, "back.entry", NULL, &v) == TSM_OK && !strcmp(tsm_value_text(v), "secret-of-back.entry"),
          "waited out a restart: %s", tsm_last_error(NULL)->message);
    took = tsm_monotonic_ms() - started;
    CHECK(took >= 300, "it waited: %lld ms", took);
    tsm_value_free(v);
    v = NULL;
    do {
        tsm_sleep_ms(5);
        tsm_mutex_lock(&later.mu);
        done = later.done;
        tsm_mutex_unlock(&later.mu);
    } while (!done);
    tsm_mutex_destroy(&later.mu);
    tsm_client_free(c);
    service_stop(later.s);

    /* Down longer than the window: not_running once it has passed. */
    c = client_in(dir, 300);
    started = tsm_monotonic_ms();
    CHECK(tsm_get(c, "db.main", NULL, &v) == TSM_ERR_NOT_RUNNING, "not running after the window");
    took = tsm_monotonic_ms() - started;
    CHECK(took >= 300 && took < 3000, "the window was kept: %lld ms", took);
    tsm_client_free(c);

    /* A window of 0: not_running at once. */
    c = client_in(dir, 0);
    started = tsm_monotonic_ms();
    CHECK(tsm_get(c, "db.main", NULL, &v) == TSM_ERR_NOT_RUNNING && tsm_monotonic_ms() - started < 300,
          "a window of 0 never tries again");
    tsm_client_free(c);

    /* tsm_close ends a call that is trying again. */
    c = client_in(dir, 10000);
    named_job_start(&a, c, "db.main");
    tsm_sleep_ms(250);
    started = tsm_monotonic_ms();
    tsm_close(c);
    CHECK(named_job_wait(&a) && a.rc == TSM_ERR_NOT_RUNNING, "the closed call failed");
    took = tsm_monotonic_ms() - started;
    CHECK(took < 2500, "tsm_close ended the retry: %lld ms", took);
    tsm_client_free(c);
}

static void test_client(void) {
    service *s = service_start("[]");
    tsm_client *c = client_of(s);
    tsm_get_options o = TSM_GET_OPTIONS_INIT;
    tsm_value *v = NULL;
    tsm_welcome w;
    seen progress;
    tsm_result *results;
    tsm_request requests[2];
    tsm_file *f;
    job jobs[20];
    int i, done;
    static const char *const big_dimensions[] = {"env", NULL, NULL};
    char *big;

    o.field = "UserName";
    CHECK(tsm_get(c, "db.main", &o, &v) == TSM_OK && strcmp(tsm_value_text(v), "secret-of-db.main#UserName") == 0,
          "get: %s", tsm_last_error(NULL)->message);
    tsm_value_free(v);
    CHECK(tsm_welcome_get(c, &w) && !strcmp(w.host, "testhost") && !strcmp(w.service_version, "0.0.0-test"),
          "welcome");

    for (i = 0; i < 20; i++) {
        jobs[i].c = c;
        jobs[i].i = i;
        jobs[i].ok = 0;
        tsm_thread_start(get_job, &jobs[i]);
    }
    do {
        tsm_sleep_ms(5);
        for (done = 1, i = 0; i < 20; i++) {
            done = done && jobs[i].ok != 0;
        }
    } while (!done);
    for (i = 0; i < 20; i++) {
        CHECK(jobs[i].ok == 1, "concurrent get %d", i);
    }
    CHECK(s->hellos == 1, "one connection: %d", s->hellos);

    memset(&progress, 0, sizeof progress);
    o = (tsm_get_options)TSM_GET_OPTIONS_INIT;
    o.on_progress = record;
    o.progress_context = &progress;
    CHECK(tsm_get(c, "slow.entry", &o, &v) == TSM_OK && progress.count == 1 && !strcmp(progress.code, "123-456"),
          "progress");
    tsm_value_free(v);
    CHECK(tsm_get(c, "limited.entry", NULL, &v) == TSM_ERR_RATE_LIMITED &&
              tsm_last_error(c)->retry_after_ms == 10,
          "rate limited");
    o = (tsm_get_options)TSM_GET_OPTIONS_INIT;
    o.wait_on_rate_limit = 1;
    CHECK(tsm_get(c, "limited.entry", &o, &v) == TSM_OK && !strcmp(tsm_value_text(v), "limited-secret"),
          "rate limit waited out");
    tsm_value_free(v);

    CHECK(tsm_get(c, "missing.entry", NULL, &v) == TSM_ERR_NOT_FOUND &&
              !strcmp(tsm_last_error(c)->reason, "no_entry") && !strcmp(tsm_last_error(c)->message, "no entry"),
          "not found");
    CHECK(tsm_get(c, "Bad Key", NULL, &v) == TSM_ERR_MALFORMED, "malformed locally");
    o = (tsm_get_options)TSM_GET_OPTIONS_INIT;
    o.field = "Password";
    CHECK(tsm_get(c, "fleet/Db/Main#UserName", &o, &v) == TSM_ERR_MALFORMED &&
              !strcmp(tsm_last_error(c)->reason, "field_twice"),
          "field twice");
    big = (char *)malloc(TSM_MAX_REQUEST_PAYLOAD + 1);
    memset(big, 'x', TSM_MAX_REQUEST_PAYLOAD);
    big[TSM_MAX_REQUEST_PAYLOAD] = 0;
    {
        const char *dims[3];
        dims[0] = big_dimensions[0];
        dims[1] = big;
        dims[2] = NULL;
        o = (tsm_get_options)TSM_GET_OPTIONS_INIT;
        o.dimensions = dims;
        CHECK(tsm_get(c, "db.main", &o, &v) == TSM_ERR_MALFORMED && !strcmp(tsm_last_error(c)->reason, "frame"),
              "frame too big");
    }
    free(big);

    requests[0].ref = "a.entry";
    requests[0].field = NULL;
    requests[0].dimensions = NULL;
    requests[1].ref = "missing.entry";
    requests[1].field = NULL;
    requests[1].dimensions = NULL;
    CHECK(tsm_get_many(c, requests, 2, NULL, &results) == TSM_OK &&
              !strcmp(tsm_value_text(results[0].value), "secret-of-a.entry") && results[1].kind == TSM_ERR_NOT_FOUND,
          "get many");
    tsm_results_free(results, 2);
    CHECK(tsm_get_many(c, requests, 0, NULL, &results) == TSM_ERR_INVALID_ARGUMENT, "get many of none");
    CHECK(tsm_get_file(c, "fleet/Ssh/Deploy#demo.pem", NULL, &f) == TSM_ERR_UNSUPPORTED, "no getFile");

    CHECK(tsm_get(c, "drop.entry", NULL, &v) == TSM_ERR_NOT_RUNNING, "dropped");
    CHECK(tsm_get(c, "again.entry", NULL, &v) == TSM_OK, "connects again");
    tsm_value_free(v);
    CHECK(s->hellos == 2, "two connections: %d", s->hellos);
    tsm_client_free(c);
    service_stop(s);

    s = service_start("[\"binary\",\"getFile\"]");
    c = client_of(s);
    CHECK(tsm_get_file(c, "fleet/Ssh/Deploy#demo.pem", NULL, &f) == TSM_OK, "get file: %s",
          tsm_last_error(NULL)->message);
    if (f) {
        size_t size;
        const unsigned char *bytes = tsm_file_bytes(f, &size);
        CHECK(!strcmp(tsm_file_name(f), "demo.pem") &&
                  size == strlen("-----BEGIN DEMO KEY-----\nnot a real key\n-----END DEMO KEY-----\n") &&
                  memcmp(bytes, "-----BEGIN", 10) == 0,
              "file: %lu bytes", (unsigned long)size);
        tsm_file_free(f);
    }
    tsm_client_free(c);
    service_stop(s);

    {
        tsm_client_options o2 = TSM_CLIENT_OPTIONS_INIT;
        o2.runtime_dir = "/nonexistent/tsm-c-test";
        o2.operating_system = "linux";
        o2.retry_window_ms = 0;
        CHECK(tsm_connect(&c, &o2) == TSM_ERR_NOT_RUNNING && c == NULL, "not running");
    }
}

/* Against the same Unix-socket fake service as test_client: not on Windows,
 * where main does not run it either. */
static void test_passkeys(void) {
    service *s = service_start("[\"passkey\"]");
    tsm_client *c = client_of(s);
    static const char *const allow[] = {"Y3JlZA"};
    static const int algorithms[] = {-8, -7};
    static const unsigned char user_id[] = {1, 2, 3};
    unsigned char hash[32];
    tsm_passkey *list = NULL;
    size_t count = 0;
    tsm_passkey_signature *signed_in = NULL;
    tsm_passkey_create_request r = {0};
    tsm_passkey_created *made = NULL;
    unsigned char *bytes = NULL;
    size_t len = 0;
    char *text;

    CHECK(tsm_passkeys(c, "https://mail.example.com/", "mail.example.com", allow, 1, 0, &list, &count) == TSM_OK &&
              count == 1 && !strcmp(list[0].entry_id, "team/~01") && !strcmp(list[0].user_name, "demo-user") &&
              !strcmp(list[0].credential_id, "Y3JlZA"),
          "passkeys: %s", tsm_last_error(NULL)->message);
    tsm_passkeys_free(list, count);
    CHECK(tsm_passkeys(c, "https://mail.example.com/", "locked.example", NULL, 0, 1, &list, &count) ==
              TSM_ERR_LOCKED,
          "passkeys locked");

    memset(hash, 0xff, sizeof hash);
    CHECK(tsm_passkey_get(c, "https://mail.example.com/", "mail.example.com", "team/~01", hash, &signed_in) ==
                  TSM_OK &&
              !strcmp(signed_in->signature, "c2ln") && !strcmp(signed_in->user_handle, "dXNlcg"),
          "passkey_get");
    tsm_passkey_signature_free(signed_in);

    r.url = "https://mail.example.com/";
    r.rp_id = "mail.example.com";
    r.user_id = user_id;
    r.user_id_len = sizeof user_id;
    r.user_name = "demo-user";
    r.algorithms = algorithms;
    r.algorithm_count = 2;
    CHECK(tsm_passkey_create(c, &r, &made) == TSM_OK && made->public_key_algorithm == -8 &&
              !strcmp(made->attestation_object, "YXR0"),
          "passkey_create");
    tsm_passkey_created_free(made);
    r.algorithm_count = 0;
    CHECK(tsm_passkey_create(c, &r, &made) == TSM_ERR_INVALID_ARGUMENT, "passkey_create needs algorithms");

    text = tsm_base64url_encode((const unsigned char *)"\xfb\xff\x01", 3);
    CHECK(text && !strcmp(text, "-_8B"), "base64url encode");
    CHECK(tsm_base64url_decode("-_8B", &bytes, &len) && len == 3 && bytes[0] == 0xfb && bytes[2] == 1,
          "base64url decode");
    tsm_free(text);
    tsm_free(bytes);
    tsm_client_free(c);
    service_stop(s);

    s = service_start("[]");
    c = client_of(s);
    CHECK(tsm_passkeys(c, "https://mail.example.com/", "mail.example.com", NULL, 0, 0, &list, &count) ==
              TSM_ERR_UNSUPPORTED,
          "passkeys unsupported");
    tsm_client_free(c);
    service_stop(s);
}

static int service_count(service *s, int *connections) {
    int hellos;
    tsm_mutex_lock(&s->mu);
    hellos = s->hellos;
    *connections = s->peer_count;
    tsm_mutex_unlock(&s->mu);
    return hellos;
}

/* Who answers (protocol.md 3.3) against a real endpoint of this OS: the
 * runtime directory and client.sock as lstat sees them, and the user of the
 * process answering. */
static void test_trust(void) {
    service *s = service_start("[]");
    tsm_client_options o = TSM_CLIENT_OPTIONS_INIT;
    tsm_client *c = NULL;
    tsm_file_facts f;
    tsm_socket sock;
    int connections, hellos;
    char link[300], missing[300], file_dir[300], file_sock[320];
    const tsm_error *e;

    CHECK(tsm_lstat(s->dir, &f) == 0 && f.type == TSM_FILE_DIRECTORY && f.owner == (long long)getuid() &&
              (f.mode & 077) == 0,
          "lstat the directory");
    CHECK(tsm_lstat(s->path, &f) == 0 && f.type == TSM_FILE_SOCKET && f.mode == 0600, "lstat the socket");
    CHECK(tsm_check_client_files(s->dir, s->path) == TSM_OK, "own files: %s", tsm_last_error(NULL)->message);

    /* The runtime directory open to others: refused, nothing sent. */
    o.client_name = "unit-test";
    chmod(s->dir, 0755);
    o.runtime_dir = s->dir;
    o.operating_system = "linux";
    e = tsm_last_error(NULL);
    CHECK(tsm_connect(&c, &o) == TSM_ERR_SERVICE_UNTRUSTED && c == NULL && e->reason &&
              !strcmp(e->reason, "mode") && strstr(e->message, "nothing was sent"),
          "directory 0755: %s", e->message);
    hellos = service_count(s, &connections);
    CHECK(hellos == 0 && connections == 0, "nothing sent: %d hellos, %d connections", hellos, connections);

    /* 0700 again: it is used. */
    chmod(s->dir, 0700);
    CHECK(tsm_connect(&c, &o) == TSM_OK, "directory 0700: %s", tsm_last_error(NULL)->message);
    tsm_client_free(c);
    c = NULL;
    hellos = service_count(s, &connections);
    CHECK(hellos == 1, "one hello: %d", hellos);

    /* client.sock open to others. */
    chmod(s->path, 0666);
    CHECK(tsm_connect(&c, &o) == TSM_ERR_SERVICE_UNTRUSTED && !strcmp(e->reason, "mode"), "socket 0666: %s",
          e->message);
    chmod(s->path, 0600);

    /* The runtime directory reached through a link. */
    snprintf(link, sizeof link, "%.250s-link", s->dir);
    unlink(link);
    CHECK(symlink(s->dir, link) == 0, "symlink");
    o.runtime_dir = link;
    CHECK(tsm_connect(&c, &o) == TSM_ERR_SERVICE_UNTRUSTED && !strcmp(e->reason, "owner") &&
              strstr(e->message, "link"),
          "a link: %s", e->message);
    unlink(link);
    hellos = service_count(s, &connections);
    CHECK(hellos == 1 && connections == 1, "nothing more sent: %d hellos, %d connections", hellos, connections);

    /* A node service: this user's own endpoint is no root's (when the test
     * does not run as root), refused before connecting. */
    if (getuid() != 0) {
        o.runtime_dir = s->dir;
        setenv("TSM_NODE_SERVICE", "1", 1);
        CHECK(tsm_connect(&c, &o) == TSM_ERR_SERVICE_UNTRUSTED && c == NULL && !strcmp(e->reason, "owner") &&
                  strstr(e->message, "not to root"),
              "node service, own endpoint: %s", e->message);
        unsetenv("TSM_NODE_SERVICE");
        hellos = service_count(s, &connections);
        CHECK(hellos == 1 && connections == 1, "node: nothing sent: %d hellos, %d connections", hellos, connections);
    }

    /* The peer of a connection to the socket this test serves is this
     * user. */
    CHECK(tsm_socket_connect_unix(s->path, &sock) == 0, "connect");
    /* Closed on exec: a program this one execs does not get it. */
    CHECK(tsm_socket_is_private(sock), "the connection is closed on exec");
    CHECK(tsm_socket_peer_uid(sock) == (long long)getuid(), "peer uid %lld", tsm_socket_peer_uid(sock));
    CHECK(tsm_check_client_peer(sock, 0) == TSM_OK, "peer check: %s", tsm_last_error(NULL)->message);
    tsm_socket_close(sock);

    /* A missing directory or socket is not_running; a file for the socket
     * is no socket. */
    snprintf(missing, sizeof missing, "%.250s-none", s->dir);
    o.runtime_dir = missing;
    o.retry_window_ms = 0;
    CHECK(tsm_connect(&c, &o) == TSM_ERR_NOT_RUNNING, "no directory");
    snprintf(file_dir, sizeof file_dir, "%.250s-file", s->dir);
    snprintf(file_sock, sizeof file_sock, "%s/client.sock", file_dir);
    CHECK(mkdir(file_dir, 0700) == 0, "mkdir");
    o.runtime_dir = file_dir;
    CHECK(tsm_connect(&c, &o) == TSM_ERR_NOT_RUNNING, "no socket");
    {
        FILE *w = fopen(file_sock, "w");
        if (w) {
            fclose(w);
        }
        chmod(file_sock, 0600);
    }
    CHECK(tsm_connect(&c, &o) == TSM_ERR_SERVICE_UNTRUSTED && !strcmp(e->reason, "owner") &&
              strstr(e->message, "no socket"),
          "a file: %s", e->message);
    unlink(file_sock);
    rmdir(file_dir);
    service_stop(s);
}
#endif

#ifdef _WIN32
/* Windows: a connection to the service is not inherited by a child. */
static void test_private_socket(void) {
    SOCKET listener;
    struct sockaddr_in a;
    int len = sizeof a;
    tsm_socket sock;
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(listener, (struct sockaddr *)&a, sizeof a) == 0 && listen(listener, 1) == 0, "listen");
    getsockname(listener, (struct sockaddr *)&a, &len);
    CHECK(tsm_socket_connect_localhost(ntohs(a.sin_port), 2000, &sock) == 0, "connect");
    CHECK(tsm_socket_is_private(sock), "the connection is not inherited");
    tsm_socket_close(sock);
    closesocket(listener);
}
#endif

#ifndef _WIN32
static const char *list_env(const char *name, void *context) {
    return strcmp(name, "TSM_RUNTIME_DIR") == 0 ? (const char *)context : NULL;
}

/* A client takes the first candidate holding its endpoint, else the first;
 * a service binds in the first (protocol.md 3.1). */
static void test_look_for(void) {
    char base[] = "/tmp/tsm_find_XXXXXX", a[64], b[64], list[160], sock[96];
    tsm_endpoints e;
    FILE *f;
    if (!mkdtemp(base)) {
        CHECK(0, "mkdtemp");
        return;
    }
    snprintf(a, sizeof a, "%s/a", base);
    snprintf(b, sizeof b, "%s/b", base);
    mkdir(a, 0700);
    mkdir(b, 0700);
    snprintf(list, sizeof list, "%s:%s", a, b);
    CHECK(tsm_discover_with("linux", list_env, list, 1000, NULL, NULL, "client", &e) == TSM_OK &&
              strcmp(e.directory, a) == 0,
          "no endpoint anywhere: the first");
    snprintf(sock, sizeof sock, "%s/client.sock", b);
    f = fopen(sock, "w");
    if (f) {
        fclose(f);
    }
    CHECK(tsm_discover_with("linux", list_env, list, 1000, NULL, NULL, "client", &e) == TSM_OK &&
              strcmp(e.directory, b) == 0,
          "the client endpoint in the second");
    CHECK(tsm_discover_with("linux", list_env, list, 1000, NULL, NULL, "admin", &e) == TSM_OK &&
              strcmp(e.directory, a) == 0,
          "no admin endpoint: the first");
    CHECK(tsm_discover("linux", list_env, list, 1000, &e) == TSM_OK && strcmp(e.directory, a) == 0,
          "a service binds in the first");
    remove(sock);
    rmdir(a);
    rmdir(b);
    rmdir(base);
}
#endif

/* A value message of text, read as a value. */
static tsm_value *profile_value(const char *text) {
    char json[512];
    tsm_json *m;
    tsm_value *v = NULL;
    snprintf(json, sizeof json,
             "{\"op\":\"value\",\"value\":\"%s\",\"encoding\":\"utf8\",\"entry\":{\"store\":\"fleet\","
             "\"uuid\":\"0123456789abcdef0123456789abcdef\",\"source\":\"github\",\"fetchedAt\":"
             "\"2026-11-10T12:00:00Z\"},\"bound\":{},\"version\":{\"modified\":\"2026-11-01T08:30:00Z\","
             "\"revision\":\"r1\"}}",
             text);
    m = tsm_json_parse(json, strlen(json), NULL, 0);
    CHECK(m && tsm_value_from_message("fleet/Db", m, &v) == TSM_OK, "a value message");
    tsm_json_free(m);
    return v;
}

/* [D] A loaded profile's environment (protocol.md 5.9): its env variables
 * as NAME=value, the first variable's error when one failed. */
static void test_profile_environment(void) {
    char *no_pairs[] = {NULL};
    tsm_env_variable variables[2] = {{"A", "a", "env", "p", no_pairs}, {"B", "b", "file", "p", no_pairs}};
    tsm_env_plan plan = {"p", no_pairs, "", variables, 2, "d"};
    tsm_result results[2];
    tsm_loaded_profile loaded = {&plan, results, 2};
    char **env = NULL;
    memset(results, 0, sizeof results);
    results[0].value = profile_value("one");
    results[1].value = profile_value("two");
    CHECK(tsm_loaded_profile_environment(&loaded, &env) == TSM_OK && env && env[0] &&
              strcmp(env[0], "A=one") == 0 && !env[1],
          "the environment holds A=one alone");
    tsm_environment_free(env);
    tsm_value_free(results[0].value);
    results[0].value = NULL;
    results[0].kind = TSM_ERR_DENIED;
    results[0].message = "no";
    CHECK(tsm_loaded_profile_environment(&loaded, &env) == TSM_ERR_DENIED && !env,
          "a variable without its value refuses the environment");
    tsm_value_free(results[1].value);
}

int main(void) {
    int failed;
    tsm_mutex_init(&check_mu);
    test_references();
    test_discovery();
#ifndef _WIN32
    test_look_for();
#endif
    test_frames();
    test_json();
    test_algorithms();
    test_values();
    test_profile_environment();
    test_trust_facts();
#ifdef _WIN32
    test_private_socket();
#endif
#ifndef _WIN32
    test_client();
    test_retry();
    test_passkeys();
    test_trust();
#endif
    tsm_mutex_lock(&check_mu);
    printf("%d checks, %d failed\n", checks, failures);
    failed = failures != 0;
    tsm_mutex_unlock(&check_mu);
    return failed;
}
