/*
 * Copyright (c) 2026 Peter Nicolai Alexis Kyaw
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Finding the service (protocol.md section 3).
 */
#include <stdio.h>
#include <string.h>

#include "internal.h"

static const char *var(tsm_getenv_fn getenv_fn, void *context, const char *name) {
    const char *v = getenv_fn(name, context);
    return v ? v : "";
}

/* Copies path without trailing separators (all of them when nothing else is
 * left, as the rule keeps the path then). */
static void strip(char *out, size_t size, const char *path, int windows) {
    size_t end = strlen(path);
    while (end > 0 && (path[end - 1] == '/' || (windows && path[end - 1] == '\\'))) {
        end--;
    }
    if (end == 0) {
        end = strlen(path);
    }
    snprintf(out, size, "%.*s", (int)end, path);
}

/* The facts of path itself through tsm_lstat (Linux, macOS). */
static int system_lstat(const char *path, long long *owner, unsigned *mode, int *type, void *context) {
    tsm_file_facts f;
    (void)context;
    if (tsm_lstat(path, &f) != 0) {
        return -1;
    }
    *owner = f.owner;
    *mode = f.mode;
    *type = f.type == TSM_FILE_DIRECTORY ? TSM_PATH_DIRECTORY : f.type == TSM_FILE_LINK ? TSM_PATH_LINK : TSM_PATH_OTHER;
    return 0;
}

static size_t add_unique(char out[][1024], size_t count, size_t max, const char *dir) {
    size_t i;
    for (i = 0; i < count; i++) {
        if (strcmp(out[i], dir) == 0) {
            return count;
        }
    }
    if (count < max) {
        snprintf(out[count], 1024, "%s", dir);
        count++;
    }
    return count;
}

size_t tsm_runtime_candidates(const char *os, tsm_getenv_fn getenv_fn, void *context, long long uid,
                              tsm_lstat_fn lstat_fn, void *lstat_context, char out[][1024], size_t max) {
    int windows = strcmp(os, "windows") == 0;
    const char *override = var(getenv_fn, context, "TSM_RUNTIME_DIR");
    char dir[1024];
    size_t count = 0;
    if (*override) {
        const char *p = override;
        char sep = windows ? ';' : ':';
        while (*p) {
            const char *end = strchr(p, sep);
            size_t n = end ? (size_t)(end - p) : strlen(p);
            if (n > 0 && n < sizeof dir) {
                char entry[1024];
                snprintf(entry, sizeof entry, "%.*s", (int)n, p);
                strip(dir, sizeof dir, entry, windows);
                count = add_unique(out, count, max, dir);
            }
            if (!end) {
                break;
            }
            p = end + 1;
        }
        return count;
    }
    if (windows) {
        char base[1024];
        const char *local = var(getenv_fn, context, "LOCALAPPDATA");
        const char *profile = var(getenv_fn, context, "USERPROFILE");
        if (*local) {
            strip(base, sizeof base, local, 1);
        } else if (*profile) {
            char stripped[900];
            strip(stripped, sizeof stripped, profile, 1);
            snprintf(base, sizeof base, "%s\\AppData\\Local", stripped);
        } else {
            return 0;
        }
        snprintf(dir, sizeof dir, "%.990s\\TomSecretsManager\\run", base);
        return add_unique(out, count, max, dir);
    }
    {
        int macos = strcmp(os, "macos") == 0;
        const char *value = var(getenv_fn, context, macos ? "TMPDIR" : "XDG_RUNTIME_DIR");
        if (value[0] == '/') {
            char base[1024];
            strip(base, sizeof base, value, 0);
            snprintf(dir, sizeof dir, "%.1000s/tsm", base);
            count = add_unique(out, count, max, dir);
        }
        if (!macos) {
            char run[64];
            long long owner = -1;
            unsigned mode = 0;
            int type = TSM_PATH_OTHER;
            snprintf(run, sizeof run, "/run/user/%lld", uid);
            if ((lstat_fn ? lstat_fn : system_lstat)(run, &owner, &mode, &type, lstat_context) == 0 &&
                type == TSM_PATH_DIRECTORY && owner == uid && (mode & 077) == 0) {
                snprintf(dir, sizeof dir, "%s/tsm", run);
                count = add_unique(out, count, max, dir);
            }
        }
        snprintf(dir, sizeof dir, "/tmp/tsm-%lld", uid);
        return add_unique(out, count, max, dir);
    }
}

tsm_error_kind tsm_discover_with(const char *os, tsm_getenv_fn getenv_fn, void *context, long long uid,
                                 tsm_lstat_fn lstat_fn, void *lstat_context, const char *look_for,
                                 tsm_endpoints *out) {
    int windows = strcmp(os, "windows") == 0;
    char found[TSM_MAX_RUNTIME_CANDIDATES][1024];
    size_t count = tsm_runtime_candidates(os, getenv_fn, context, uid, lstat_fn, lstat_context, found,
                                          TSM_MAX_RUNTIME_CANDIDATES);
    size_t chosen = 0, i;
    memset(out, 0, sizeof *out);
    if (count == 0) {
        return tsm_set_error(TSM_ERR_NOT_RUNNING, "no_runtime_directory", -1,
                             "the secrets service is not running: no runtime directory can be named");
    }
    if (look_for) {
        for (i = 0; i < count; i++) {
            char path[1100];
            tsm_file_facts f;
            snprintf(path, sizeof path, "%s%s%s.%s", found[i], windows ? "\\" : "/", look_for,
                     windows ? "port" : "sock");
            if (windows ? tsm_file_exists(path) : tsm_lstat(path, &f) == 0) {
                chosen = i;
                break;
            }
        }
    }
    snprintf(out->directory, sizeof out->directory, "%s", found[chosen]);
    if (windows) {
        snprintf(out->client_port_file, sizeof out->client_port_file, "%s\\client.port", out->directory);
        snprintf(out->client_token_file, sizeof out->client_token_file, "%s\\client.token", out->directory);
        snprintf(out->admin_port_file, sizeof out->admin_port_file, "%s\\admin.port", out->directory);
    } else {
        snprintf(out->client_socket, sizeof out->client_socket, "%s/client.sock", out->directory);
        snprintf(out->admin_socket, sizeof out->admin_socket, "%s/admin.sock", out->directory);
    }
    return TSM_OK;
}

tsm_error_kind tsm_discover(const char *os, tsm_getenv_fn getenv_fn, void *context, long long uid,
                            tsm_endpoints *out) {
    return tsm_discover_with(os, getenv_fn, context, uid, NULL, NULL, NULL, out);
}

int tsm_read_port_file(const char *text) {
    size_t n = strlen(text), i;
    long port = 0;
    if (n >= 2 && text[n - 2] == '\r' && text[n - 1] == '\n') {
        n -= 2;
    } else if (n >= 1 && text[n - 1] == '\n') {
        n -= 1;
    }
    if (n == 0 || n > 5 || text[0] == '0') {
        return 0;
    }
    for (i = 0; i < n; i++) {
        if (text[i] < '0' || text[i] > '9') {
            return 0;
        }
        port = port * 10 + (text[i] - '0');
    }
    return port <= 65535 ? (int)port : 0;
}
