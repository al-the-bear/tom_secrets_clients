/*
 * Copyright (c) 2026 Peter Nicolai Alexis Kyaw
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Who answers a client (protocol.md 3.3), checked before anything is sent:
 * on Linux and macOS the runtime directory and client.sock are the user's
 * own (lstat, a link not followed); once connected, the process answering
 * runs as the user (SO_PEERCRED on Linux, getpeereid on macOS; on Windows
 * the owner of the other end of the TCP connection, GetExtendedTcpTable,
 * and its token's user SID). A node service (TSM_NODE_SERVICE=1, Linux and
 * macOS) is root's instead: its runtime directory and client.sock belong to
 * root, and it runs as root.
 */
#ifdef __linux__
/* struct ucred and SO_PEERCRED. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "internal.h"

#ifdef _WIN32
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <sddl.h>
#else
#include <errno.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

/* ---- the judgement (every platform, for the tests) -------------------- */

static const char *type_name(int type) {
    switch (type) {
    case TSM_FILE_DIRECTORY:
        return "directory";
    case TSM_FILE_SOCKET:
        return "socket";
    case TSM_FILE_LINK:
        return "link";
    case TSM_FILE_REGULAR:
        return "file";
    default:
        return "special file";
    }
}

const char *tsm_judge_file(const char *what, const tsm_file_facts *facts, int type, long long own_uid, char *why,
                           size_t why_size) {
    if (!facts) {
        snprintf(why, why_size, "the %s cannot be read", what);
        return "owner";
    }
    if (facts->type != type) {
        snprintf(why, why_size, "the %s is no %s (a %s)", what, type_name(type), type_name(facts->type));
        return "owner";
    }
    if (own_uid < 0 || facts->owner != own_uid) {
        snprintf(why, why_size, "the %s belongs to user %lld, not to this user (%lld)", what, facts->owner, own_uid);
        return "owner";
    }
    if (facts->mode & 077u) {
        snprintf(why, why_size, "the %s is open to others (mode %o)", what, facts->mode & 0777u);
        return "mode";
    }
    return NULL;
}

int tsm_node_service(tsm_getenv_fn getenv_fn, void *context) {
    const char *v = getenv_fn ? getenv_fn("TSM_NODE_SERVICE", context) : NULL;
    return v && strcmp(v, "1") == 0;
}

const char *tsm_judge_node_file(const char *what, const tsm_file_facts *facts, int type, char *why, size_t why_size) {
    if (!facts) {
        snprintf(why, why_size, "the %s cannot be read", what);
        return "owner";
    }
    if (facts->type != type) {
        snprintf(why, why_size, "the %s is no %s (a %s)", what, type_name(type), type_name(facts->type));
        return "owner";
    }
    if (facts->owner != 0) {
        snprintf(why, why_size, "the %s belongs to user %lld, not to root", what, facts->owner);
        return "owner";
    }
    if (type == TSM_FILE_DIRECTORY && (facts->mode & 022u)) {
        snprintf(why, why_size, "the %s is writable by others (mode %o)", what, facts->mode & 0777u);
        return "mode";
    }
    return NULL;
}

const char *tsm_judge_node_peer(long long peer, char *why, size_t why_size) {
    if (peer == 0) {
        return NULL;
    }
    if (peer < 0) {
        snprintf(why, why_size, "the user of the process answering cannot be read");
    } else {
        snprintf(why, why_size, "the process answering runs as user %lld, not as root", peer);
    }
    return "peer_user";
}

tsm_error_kind tsm_untrusted(const char *reason, const char *why, const char *path) {
    if (path) {
        return tsm_set_error(TSM_ERR_SERVICE_UNTRUSTED, reason, -1,
                             "not this user's secrets service: %s (%s); nothing was sent", why, path);
    }
    return tsm_set_error(TSM_ERR_SERVICE_UNTRUSTED, reason, -1, "not this user's secrets service: %s; nothing was sent",
                         why);
}

long long tsm_tcp_owner(const tsm_tcp_row *rows, size_t count, int service_port, int client_port) {
    size_t i;
    long long owner = -1;
    for (i = 0; i < count; i++) {
        const tsm_tcp_row *r = &rows[i];
        if (r->local_port != service_port || r->remote_port != client_port || !r->local_loopback ||
            !r->remote_loopback) {
            continue;
        }
        if (owner >= 0) {
            return -1; /* two rows: no one owner */
        }
        owner = r->pid;
    }
    return owner > 0 ? owner : -1;
}

int tsm_windows_service_name(const char *user_sid, char *out, size_t out_size) {
    int n = snprintf(out, out_size, "TomSecrets-%s", user_sid);
    return n > 0 && (size_t)n < out_size;
}

int tsm_windows_service_sid(const char *service_name, char *out, size_t out_size) {
    size_t i, len = strlen(service_name), at;
    unsigned char *units, digest[20];
    int n;
    if (len > 256 || out_size == 0) {
        return 0;
    }
    units = (unsigned char *)malloc(2 * len + 1);
    if (!units) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)service_name[i];
        if (c >= 0x80) {
            free(units);
            return 0;
        }
        units[2 * i] = (unsigned char)(c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c);
        units[2 * i + 1] = 0;
    }
    tsm_sha1(units, 2 * len, digest);
    free(units);
    n = snprintf(out, out_size, "S-1-5-80");
    if (n < 0 || (size_t)n >= out_size) {
        return 0;
    }
    at = (size_t)n;
    for (i = 0; i < 5; i++) {
        unsigned long word = (unsigned long)digest[4 * i] | (unsigned long)digest[4 * i + 1] << 8 |
                             (unsigned long)digest[4 * i + 2] << 16 | (unsigned long)digest[4 * i + 3] << 24;
        n = snprintf(out + at, out_size - at, "-%lu", word);
        if (n < 0 || (size_t)n >= out_size - at) {
            return 0;
        }
        at += (size_t)n;
    }
    return 1;
}

int tsm_peer_sid_is_own(const char *peer_sid, const char *own_sid) {
    char name[256], service[96];
    if (!peer_sid || !own_sid || !*peer_sid || !*own_sid) {
        return 0;
    }
    if (strcmp(peer_sid, own_sid) == 0) {
        return 1;
    }
    return strncmp(own_sid, "S-1-5-", 6) == 0 && tsm_windows_service_name(own_sid, name, sizeof name) &&
           tsm_windows_service_sid(name, service, sizeof service) && strcmp(peer_sid, service) == 0;
}

/* ---- Windows --------------------------------------------------------- */
#ifdef _WIN32

int tsm_lstat(const char *path, tsm_file_facts *out) {
    (void)path;
    (void)out;
    return -1;
}

tsm_error_kind tsm_check_client_files(const char *directory, const char *socket_path) {
    /* Windows has no file checks (protocol.md 3.3): the ACL of the runtime
     * directory is the service's, and the port is checked by its owner. */
    (void)directory;
    (void)socket_path;
    return TSM_OK;
}

tsm_error_kind tsm_check_node_files(const char *directory, const char *socket_path) {
    /* TSM_NODE_SERVICE is ignored on Windows. */
    (void)directory;
    (void)socket_path;
    return TSM_OK;
}

tsm_error_kind tsm_check_node_peer(tsm_socket s) {
    (void)s;
    return tsm_untrusted("peer_user", "a node service is no Windows service", NULL);
}

/* The user SID of process's token (malloc'd), or NULL. */
static PSID token_user(HANDLE process) {
    HANDLE token = NULL;
    DWORD size = 0;
    TOKEN_USER *user;
    PSID sid = NULL;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) {
        return NULL;
    }
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    user = size ? (TOKEN_USER *)malloc(size) : NULL;
    if (user && GetTokenInformation(token, TokenUser, user, size, &size) && IsValidSid(user->User.Sid)) {
        DWORD length = GetLengthSid(user->User.Sid);
        sid = (PSID)malloc(length);
        if (sid && !CopySid(length, sid, user->User.Sid)) {
            free(sid);
            sid = NULL;
        }
    }
    free(user);
    CloseHandle(token);
    return sid;
}

/* The process owning the service's end of the connection (local port
 * service_port, remote port client_port), or -1. */
static long long peer_pid(int service_port, int client_port) {
    ULONG size = 0;
    MIB_TCPTABLE_OWNER_PID *table = NULL;
    tsm_tcp_row *rows;
    long long owner = -1;
    DWORD i, rc = ERROR_INSUFFICIENT_BUFFER;
    int tries;
    for (tries = 0; tries < 4 && rc == ERROR_INSUFFICIENT_BUFFER; tries++) {
        free(table);
        table = size ? (MIB_TCPTABLE_OWNER_PID *)malloc(size) : NULL;
        if (size && !table) {
            return -1;
        }
        rc = GetExtendedTcpTable(table, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    }
    if (rc != NO_ERROR || !table) {
        free(table);
        return -1;
    }
    rows = (tsm_tcp_row *)calloc(table->dwNumEntries ? table->dwNumEntries : 1, sizeof *rows);
    if (!rows) {
        free(table);
        return -1;
    }
    for (i = 0; i < table->dwNumEntries; i++) {
        const MIB_TCPROW_OWNER_PID *r = &table->table[i];
        /* Ports are in network byte order in the low 16 bits. */
        rows[i].local_port = (int)ntohs((u_short)(r->dwLocalPort & 0xFFFFu));
        rows[i].remote_port = (int)ntohs((u_short)(r->dwRemotePort & 0xFFFFu));
        rows[i].local_loopback = r->dwLocalAddr == htonl(INADDR_LOOPBACK);
        rows[i].remote_loopback = r->dwRemoteAddr == htonl(INADDR_LOOPBACK);
        rows[i].pid = (long long)r->dwOwningPid;
    }
    owner = tsm_tcp_owner(rows, table->dwNumEntries, service_port, client_port);
    free(rows);
    free(table);
    return owner;
}

tsm_error_kind tsm_check_client_peer(tsm_socket s, int service_port) {
    struct sockaddr_in local;
    int local_size = (int)sizeof local;
    long long pid;
    HANDLE process;
    PSID own, peer = NULL;
    int same = 0;
    char why[160];
    if (getsockname(s, (struct sockaddr *)&local, &local_size) != 0 || local.sin_family != AF_INET) {
        return tsm_untrusted("peer_user", "the user of the process answering cannot be read", NULL);
    }
    pid = peer_pid(service_port, (int)ntohs(local.sin_port));
    if (pid <= 0) {
        return tsm_untrusted("peer_user", "the process answering cannot be found", NULL);
    }
    own = token_user(GetCurrentProcess());
    process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    if (process) {
        peer = token_user(process);
        CloseHandle(process);
    }
    same = own && peer && EqualSid(own, peer);
    if (own && peer && !same) {
        /* The account of the user's own system service (protocol.md 3.3). */
        LPSTR own_text = NULL, peer_text = NULL;
        if (ConvertSidToStringSidA(own, &own_text) && ConvertSidToStringSidA(peer, &peer_text)) {
            same = tsm_peer_sid_is_own(peer_text, own_text);
        }
        if (own_text) {
            LocalFree(own_text);
        }
        if (peer_text) {
            LocalFree(peer_text);
        }
    }
    free(own);
    if (same) {
        free(peer);
        return TSM_OK;
    }
    if (!peer) {
        snprintf(why, sizeof why, "the user of the process answering (PID %lld) cannot be read", pid);
    } else {
        snprintf(why, sizeof why, "the process answering (PID %lld) runs as another user", pid);
    }
    free(peer);
    return tsm_untrusted("peer_user", why, NULL);
}

/* ---- POSIX ----------------------------------------------------------- */
#else

int tsm_lstat(const char *path, tsm_file_facts *out) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return errno == ENOENT || errno == ENOTDIR ? 1 : -1;
    }
    out->owner = (long long)st.st_uid;
    out->mode = (unsigned)(st.st_mode & 07777);
    if (S_ISLNK(st.st_mode)) {
        out->type = TSM_FILE_LINK;
    } else if (S_ISDIR(st.st_mode)) {
        out->type = TSM_FILE_DIRECTORY;
    } else if (S_ISSOCK(st.st_mode)) {
        out->type = TSM_FILE_SOCKET;
    } else if (S_ISREG(st.st_mode)) {
        out->type = TSM_FILE_REGULAR;
    } else {
        out->type = TSM_FILE_OTHER;
    }
    return 0;
}

/* Check 1 of 3.3 over the runtime directory and client.sock: this user's
 * (node 0) or root's (node 1). */
static tsm_error_kind check_files(const char *directory, const char *socket_path, int node) {
    static const char *const what[2] = {"runtime directory", "client socket"};
    static const int types[2] = {TSM_FILE_DIRECTORY, TSM_FILE_SOCKET};
    const char *paths[2];
    long long own = node ? 0 : tsm_process_uid();
    int i;
    paths[0] = directory;
    paths[1] = socket_path;
    for (i = 0; i < 2; i++) {
        tsm_file_facts facts;
        char why[200];
        const char *reason;
        int found = tsm_lstat(paths[i], &facts);
        if (found == 1) {
            if (i == 0) {
                snprintf(why, sizeof why, "no runtime directory %.150s", directory);
            } else {
                snprintf(why, sizeof why, "no client.sock in %.150s", directory);
            }
            return tsm_not_running(why);
        }
        reason = node ? tsm_judge_node_file(what[i], found == 0 ? &facts : NULL, types[i], why, sizeof why)
                      : tsm_judge_file(what[i], found == 0 ? &facts : NULL, types[i], own, why, sizeof why);
        if (reason) {
            return tsm_untrusted(reason, why, paths[i]);
        }
    }
    return TSM_OK;
}

tsm_error_kind tsm_check_client_files(const char *directory, const char *socket_path) {
    return check_files(directory, socket_path, 0);
}

tsm_error_kind tsm_check_node_files(const char *directory, const char *socket_path) {
    return check_files(directory, socket_path, 1);
}

/* The uid of the process at the other end of s, or -1. On Linux the uid of
 * SO_PEERCRED is taken whatever its pid: a node service runs in the node's
 * PID namespace, where a pod's client sees pid 0 but a valid uid. */
static long long peer_uid(tsm_socket s) {
#if defined(__linux__)
    struct ucred cred;
    socklen_t size = (socklen_t)sizeof cred;
    if (getsockopt(s, SOL_SOCKET, SO_PEERCRED, &cred, &size) != 0 || size != (socklen_t)sizeof cred) {
        return -1;
    }
    return (long long)cred.uid;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    uid_t uid;
    gid_t gid;
    if (getpeereid(s, &uid, &gid) != 0) {
        return -1;
    }
    return (long long)uid;
#else
    (void)s;
    return -1;
#endif
}

tsm_error_kind tsm_check_client_peer(tsm_socket s, int service_port) {
    long long own = tsm_process_uid();
    long long peer = peer_uid(s);
    char why[160];
    (void)service_port;
    if (peer >= 0 && peer == own) {
        return TSM_OK;
    }
    if (peer < 0) {
        snprintf(why, sizeof why, "the user of the process answering cannot be read");
    } else {
        snprintf(why, sizeof why, "the process answering runs as user %lld, not as this user (%lld)", peer, own);
    }
    return tsm_untrusted("peer_user", why, NULL);
}

tsm_error_kind tsm_check_node_peer(tsm_socket s) {
    char why[160];
    const char *reason = tsm_judge_node_peer(peer_uid(s), why, sizeof why);
    return reason ? tsm_untrusted(reason, why, NULL) : TSM_OK;
}

long long tsm_socket_peer_uid(tsm_socket s) { return peer_uid(s); }

#endif
