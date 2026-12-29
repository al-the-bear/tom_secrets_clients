/*
 * Copyright (c) 2026 Peter Nicolai Alexis Kyaw
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * The C client of the Tom Secrets Manager's secrets service (C99; Winsock
 * on Windows). A program reads its secrets from the secrets service that
 * runs for its user on the same machine:
 *
 *     tsm_client *c;
 *     if (tsm_connect(&c, NULL) != TSM_OK) { ... tsm_last_error(NULL) ... }
 *     tsm_get_options opts = TSM_GET_OPTIONS_INIT;
 *     opts.field = "UserName";
 *     tsm_value *v;
 *     int rc = tsm_get(c, "[env:prod]db.main", &opts, &v);
 *     if (rc == TSM_OK) { use(tsm_value_text(v)); tsm_value_free(v); }
 *     tsm_client_free(c);
 *
 * Every call that can fail returns a tsm_error_kind (TSM_OK on success);
 * tsm_last_error gives the calling thread's last error with its message and
 * reason. A value never prints its secret (there is no printing function
 * that shows it), and tsm_value_free overwrites its buffer. The library is
 * written from the protocol document (protocol.md), links nothing but the C
 * library, threads and sockets (on Windows also iphlpapi and advapi32), and
 * logs nothing. Before it sends anything it checks that what answers is its
 * user's own service (protocol.md 3.3); else TSM_ERR_SERVICE_UNTRUSTED.
 */
#ifndef TSM_TSM_H
#define TSM_TSM_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A client of the secrets service. */
typedef struct tsm_client tsm_client;

/* The protocol version this library speaks. */
#define TSM_PROTOCOL_VERSION 1
/* This library's version, sent in hello. */
#define TSM_CLIENT_VERSION "0.7.0"
/* The most references one tsm_get_many carries. */
#define TSM_MAX_GET_MANY 256
/* How long a call is tried again after TSM_ERR_NOT_RUNNING by default, in
 * ms (protocol.md 6.31 retryWindowMs). */
#define TSM_DEFAULT_RETRY_WINDOW_MS 10000
/* The field a reference without #field names. */
#define TSM_DEFAULT_FIELD "Password"
/* The longest reference, in bytes of UTF-8. */
#define TSM_MAX_REFERENCE_BYTES 1024
/* The longest realm name, in bytes (protocol.md 4.8). */
#define TSM_MAX_REALM_BYTES 64

/*
 * What went wrong: TSM_OK, the protocol's kinds (protocol.md section 10),
 * TSM_ERR_NOT_RUNNING (no service found, or the connection lost),
 * TSM_ERR_SERVICE_UNTRUSTED (what answers is not this user's service:
 * reason "owner", "mode" or "peer_user", protocol.md 3.3; nothing was
 * sent), and two of the library's own: TSM_ERR_INVALID_ARGUMENT (the
 * program called it wrongly) and TSM_ERR_NO_MEMORY. The values are ABI:
 * new kinds are appended.
 */
typedef enum tsm_error_kind {
    TSM_OK = 0,
    TSM_ERR_LOCKED,
    TSM_ERR_DENIED,
    TSM_ERR_NOT_FOUND,
    TSM_ERR_AMBIGUOUS,
    TSM_ERR_NEEDS_UNLOCK,
    TSM_ERR_UNAVAILABLE,
    TSM_ERR_OFFLINE,
    TSM_ERR_TOKEN_EXPIRED,
    TSM_ERR_MALFORMED,
    TSM_ERR_TIMEOUT,
    TSM_ERR_RATE_LIMITED,
    TSM_ERR_UNSUPPORTED,
    TSM_ERR_INTERNAL,
    TSM_ERR_NOT_RUNNING,
    TSM_ERR_INVALID_ARGUMENT,
    TSM_ERR_NO_MEMORY,
    TSM_ERR_SERVICE_UNTRUSTED
} tsm_error_kind;

/* The protocol's name of a kind ("not_found"); "ok", "invalid_argument",
 * "no_memory" for the library's own. */
const char *tsm_error_kind_name(tsm_error_kind kind);

/* The kind an error message names: an unknown kind is TSM_ERR_INTERNAL, and
 * so are "not_running" and "service_untrusted" (never the service's to
 * send). */
tsm_error_kind tsm_error_kind_from_wire(const char *name);

/* An error: its kind, a message for people (never a value, token or key),
 * details.reason (or NULL) and details.retryAfterMs (or -1). */
typedef struct tsm_error {
    tsm_error_kind kind;
    const char *message;
    const char *reason;
    long long retry_after_ms;
} tsm_error;

/*
 * The calling thread's last error: of its last failed call of this library
 * (any client; c may be NULL). Valid until the thread's next call that
 * fails. Kind TSM_OK and an empty message before any failure.
 */
const tsm_error *tsm_last_error(const tsm_client *c);

/* --------------------------------------------------------------------- */
/* Values                                                                 */
/* --------------------------------------------------------------------- */

/* A secret. tsm_value_free overwrites its buffer. */
typedef struct tsm_value tsm_value;

/* The value as a NUL-terminated string; NULL for a binary value (encoding
 * "base64"), which is read with tsm_value_bytes rather than as a corrupt
 * string. A value holding a NUL byte reads up to it here. */
const char *tsm_value_text(const tsm_value *v);
/* The value's bytes (text as UTF-8) and their count. */
const unsigned char *tsm_value_bytes(const tsm_value *v, size_t *size);
/* "utf8" or "base64". */
const char *tsm_value_encoding(const tsm_value *v);
/* The reference the value was asked for, as given. */
const char *tsm_value_reference(const tsm_value *v);
/* The entry it was read from: store, KDBX UUID, source ("github", "file" or
 * "cache"), and the last successful fetch of the store (ms since the
 * epoch). */
const char *tsm_value_entry_store(const tsm_value *v);
const char *tsm_value_entry_uuid(const tsm_value *v);
const char *tsm_value_entry_source(const tsm_value *v);
long long tsm_value_entry_fetched_at_ms(const tsm_value *v);
/* The realm the value was read in (protocol.md 4.8), or NULL when the
 * service named none. */
const char *tsm_value_entry_realm(const tsm_value *v);
/* The entry's version: its last modification (ms since the epoch) and the
 * store file revision; compare them to see a change. */
long long tsm_value_version_modified_ms(const tsm_value *v);
const char *tsm_value_version_revision(const tsm_value *v);
/* The entry's expiry (ms since the epoch); 0 when it has none. */
int tsm_value_expires_ms(const tsm_value *v, long long *expires_ms);
/* The client token the service granted, or NULL: the caller's to keep
 * (7.4); the library never stores it. */
const char *tsm_value_client_token(const tsm_value *v);
/* The bindings the winning entry carries: their count, and the i-th
 * dimension and value (sorted by dimension). */
size_t tsm_value_bound_count(const tsm_value *v);
const char *tsm_value_bound_dimension(const tsm_value *v, size_t i);
const char *tsm_value_bound_value(const tsm_value *v, size_t i);
/* Overwrites the buffer with zeros and frees the value. NULL is allowed. */
void tsm_value_free(tsm_value *v);

/* An attachment or a typed key read with tsm_get_file: its name and bytes.
 * tsm_file_free overwrites them. */
typedef struct tsm_file tsm_file;
const char *tsm_file_reference(const tsm_file *f);
const char *tsm_file_name(const tsm_file *f);
const unsigned char *tsm_file_bytes(const tsm_file *f, size_t *size);
void tsm_file_free(tsm_file *f);

/* A progress notice (5.4): pending is "unlock" or "approval"; approval_code
 * is the one-time approval code (7.5), or NULL. Valid during the callback
 * only. */
typedef struct tsm_progress {
    const char *pending;
    const char *approval_code;
} tsm_progress;

/* Receives the progress notices of a waiting request, on the connection's
 * reader thread: it must return quickly. */
typedef void (*tsm_progress_fn)(const tsm_progress *progress, void *context);

/* --------------------------------------------------------------------- */
/* The client                                                             */
/* --------------------------------------------------------------------- */

/* How a client finds and greets the service. Initialise with
 * TSM_CLIENT_OPTIONS_INIT, then set what differs; every field but
 * retry_window_ms may be 0/NULL for its default. */
typedef struct tsm_client_options {
    /* Shown in approval prompts, never trusted. Default "c". */
    const char *client_name;
    /* A client token the program was granted before, sent in hello. */
    const char *client_token;
    /* The runtime directory instead of the environment's (as
     * TSM_RUNTIME_DIR names one). */
    const char *runtime_dir;
    /* "linux", "macos" or "windows". Default: this platform's. */
    const char *operating_system;
    /* How long connecting and the welcome may take, in ms. Default 10000. */
    int connect_timeout_ms;
    /* The language hello names for the library. Default "c"; a binding
     * over this library names its own ("cpp"). */
    const char *client_language;
    /* How long a call that fails as TSM_ERR_NOT_RUNNING (no service, a
     * refused connection, no welcome, a connection dropped while the
     * request waits) is tried again, in ms from its first failure
     * (protocol.md 6.31 retryWindowMs): waits of 100 ms, doubled up to
     * 1 s, then one last attempt. An error the service sent,
     * TSM_ERR_SERVICE_UNTRUSTED, a protocol violation, TSM_ERR_MALFORMED
     * and a call ended by tsm_close are never tried again. Calls running
     * at the same time each try again on their own and share the one new
     * connection. 0: never.
     * Negative, and in TSM_CLIENT_OPTIONS_INIT: TSM_DEFAULT_RETRY_WINDOW_MS
     * (10000). */
    long long retry_window_ms;
} tsm_client_options;

#define TSM_CLIENT_OPTIONS_INIT {NULL, NULL, NULL, NULL, 0, NULL, TSM_DEFAULT_RETRY_WINDOW_MS}

/*
 * The options of one tsm_get or tsm_get_file. Initialise with
 * TSM_GET_OPTIONS_INIT, then set what differs.
 */
typedef struct tsm_get_options {
    /* The field, when the reference names none. The same field in both is
     * sent once; two different ones are TSM_ERR_MALFORMED, reason
     * field_twice. */
    const char *field;
    /* Values for dimensions beside the reference: dimension, value,
     * dimension, value, ..., NULL. */
    const char *const *dimensions;
    /* Answer at once instead of waiting for an unlock or an approval. */
    int no_wait;
    /* How long the service may wait, in ms (capped by the service); -1:
     * not sent. */
    long long timeout_ms;
    tsm_progress_fn on_progress;
    void *progress_context;
    /* Ask for a client token with an "always" approval (tsm_get only). */
    int want_client_token;
    /* Wait out a rate_limited answer (its retryAfterMs, else 1 s) and send
     * the request again. */
    int wait_on_rate_limit;
} tsm_get_options;

#define TSM_GET_OPTIONS_INIT {NULL, NULL, 0, -1, NULL, NULL, 0, 0}

/* The options of one tsm_get_many (each tsm_request carries its field and
 * dimensions). */
typedef struct tsm_request_options {
    int no_wait;
    long long timeout_ms;
    tsm_progress_fn on_progress;
    void *progress_context;
    int wait_on_rate_limit;
} tsm_request_options;

#define TSM_REQUEST_OPTIONS_INIT {0, -1, NULL, NULL, 0}

/* One reference of a tsm_get_many. */
typedef struct tsm_request {
    const char *ref;
    const char *field;
    const char *const *dimensions;
} tsm_request;

/* One result of a tsm_get_many, in request order: a value (kind TSM_OK) or
 * an error. */
typedef struct tsm_result {
    tsm_value *value;
    tsm_error_kind kind;
    char *message;
    char *reason;
} tsm_result;

/* What the service said in welcome. */
typedef struct tsm_welcome {
    int protocol;
    const char *service_version;
    const char *host;
    const char *platform;
    /* The optional features it offers, sorted. */
    const char *const *features;
    size_t feature_count;
} tsm_welcome;

/* A client that connects on its first call. options may be NULL (the
 * defaults of TSM_CLIENT_OPTIONS_INIT). */
tsm_error_kind tsm_client_new(tsm_client **out, const tsm_client_options *options);
/* A client connected at once, so a missing service shows right away. */
tsm_error_kind tsm_connect(tsm_client **out, const tsm_client_options *options);
/* Connects, unless a connection is open (tried again within the retry
 * window). */
tsm_error_kind tsm_open(tsm_client *c);
/* Closes the connection; a later call connects again. A call it ends fails
 * as TSM_ERR_NOT_RUNNING and is not tried again. */
void tsm_close(tsm_client *c);
/* Closes and frees the client. No call may run on it then. NULL allowed. */
void tsm_client_free(tsm_client *c);
/* The welcome of the current connection; 0 when there is none. The strings
 * stay valid until the connection closes. */
int tsm_welcome_get(tsm_client *c, tsm_welcome *out);

/*
 * Reads one secret. The reference is parsed locally first: a malformed one
 * fails as TSM_ERR_MALFORMED without a round trip, and so does a request
 * over 64 KiB (reason frame). options may be NULL.
 */
tsm_error_kind tsm_get(tsm_client *c, const char *ref, const tsm_get_options *options, tsm_value **out);

/*
 * Reads 1 to TSM_MAX_GET_MANY secrets under one approval prompt; *out gets
 * an array of count results in request order (free with tsm_results_free).
 */
tsm_error_kind tsm_get_many(tsm_client *c, const tsm_request *requests, size_t count,
                            const tsm_request_options *options, tsm_result **out);
void tsm_results_free(tsm_result *results, size_t count);

/* --------------------------------------------------------------------- */
/* [D] Environment profiles (protocol.md 5.9)                             */
/* --------------------------------------------------------------------- */

/* One variable of a profile's plan: never a value. */
typedef struct tsm_env_variable {
    char *name;      /* the environment variable */
    char *reference; /* the reference its value is read from */
    char *delivery;  /* "env", "file" or "pipe" */
    char *profile;   /* the profile that names it (the profile or an include) */
    char **bound;    /* the overlay's dimension values: dimension, value, ..., NULL */
} tsm_env_variable;

/* The plan of a profile under its dimensions (profile.plan). */
typedef struct tsm_env_plan {
    char *profile;     /* the profile's reference as resolved */
    char **dimensions; /* dimension, value, ..., NULL: what every variable is read under */
    char *description;
    tsm_env_variable *variables; /* the includes' first */
    size_t variable_count;
    char *digest; /* SHA-256 of the plan: what a tsm-env grant names */
} tsm_env_plan;

/* The plan of profile under dims (dimension, value, ..., NULL; may be NULL):
 * its variables with their references, deliveries and the overlays that
 * won, never a value. TSM_ERR_UNSUPPORTED without sending anything when the
 * service does not offer the feature profiles. Free with tsm_env_plan_free. */
tsm_error_kind tsm_resolve_profile(tsm_client *c, const char *profile, const char *const *dims, tsm_env_plan **out);
void tsm_env_plan_free(tsm_env_plan *plan);

/* A profile loaded with its values: one result per variable of plan, in its
 * order. */
typedef struct tsm_loaded_profile {
    tsm_env_plan *plan;
    tsm_result *results;
    size_t count;
} tsm_loaded_profile;

/* Loads profile under dims: its plan, then every variable's value in one
 * getMany naming the plan, so one approval covers them all. A profile
 * changed between the two (TSM_ERR_MALFORMED, reason profile_changed) is
 * resolved once more. options (may be NULL) apply to the getMany. Free with
 * tsm_loaded_profile_free, which overwrites the values. */
tsm_error_kind tsm_load_profile(tsm_client *c, const char *profile, const char *const *dims,
                                const tsm_request_options *options, tsm_loaded_profile **out);
void tsm_loaded_profile_free(tsm_loaded_profile *loaded);

/* The variables delivered by "env" as "NAME=value" strings, NULL-terminated:
 * what to add to a child process's environment. The first variable's error
 * when one failed, TSM_ERR_MALFORMED for a binary value. Free with
 * tsm_environment_free, which overwrites the strings. */
tsm_error_kind tsm_loaded_profile_environment(const tsm_loaded_profile *loaded, char ***out);
void tsm_environment_free(char **environment);

/*
 * Reads an attachment or a typed key as bytes (5.5), checked against its
 * size and SHA-256. TSM_ERR_UNSUPPORTED when the service does not offer the
 * features binary and getFile.
 */
tsm_error_kind tsm_get_file(tsm_client *c, const char *ref, const tsm_get_options *options, tsm_file **out);

/* --------------------------------------------------------------------- */
/* Passkeys [C] (protocol.md 5.8)                                         */
/* --------------------------------------------------------------------- */

/*
 * For the service's passkey clients (the browser host, the Windows passkey
 * plugin); any other client is answered TSM_ERR_DENIED (reason
 * not_allowed_op). The service never answers a passkey's key: it lists
 * passkeys by name and signs. Byte values are base64url without padding.
 * Each call fails as TSM_ERR_UNSUPPORTED when the service does not offer the
 * feature passkey.
 */

/* A passkey of a page (passkeyCandidates). */
typedef struct tsm_passkey {
    char *entry_id;      /* the entry as a uuid reference, what tsm_passkey_get names */
    char *title;
    char *user_name;
    char *credential_id; /* base64url */
} tsm_passkey;

/* The passkeys of rp_id for the page url (passkeys); with allow_count
 * credential ids (base64url) only those. no_wait: a locked service answers
 * TSM_ERR_LOCKED at once. *out gets *count passkeys (free with
 * tsm_passkeys_free). */
tsm_error_kind tsm_passkeys(tsm_client *c, const char *url, const char *rp_id, const char *const *allow_credentials,
                            size_t allow_count, int no_wait, tsm_passkey **out, size_t *count);
void tsm_passkeys_free(tsm_passkey *list, size_t count);

/* A sign-in signed by the service (passkeyAssertion); base64url values. */
typedef struct tsm_passkey_signature {
    char *credential_id;
    char *authenticator_data;
    char *signature;
    char *user_handle; /* NULL when the passkey has none */
} tsm_passkey_signature;

/* Signs a sign-in at rp_id for the page url with the passkey entry_id over
 * client_data_hash (32 bytes) (passkeyGet). */
tsm_error_kind tsm_passkey_get(tsm_client *c, const char *url, const char *rp_id, const char *entry_id,
                               const unsigned char client_data_hash[32], tsm_passkey_signature **out);
void tsm_passkey_signature_free(tsm_passkey_signature *s);

/* A new passkey's request (passkeyCreate). */
typedef struct tsm_passkey_create_request {
    const char *url;
    const char *rp_id;
    const unsigned char *user_id; /* the user handle, 1 to 64 bytes */
    size_t user_id_len;
    const char *user_name;
    const char *display_name; /* may be NULL */
    const int *algorithms;    /* COSE, the site's order */
    size_t algorithm_count;
    const char *const *exclude_credentials; /* base64url; may be NULL */
    size_t exclude_count;
    long long timeout_ms; /* 0: the service's approval timeout */
    tsm_progress_fn on_progress;
    void *progress_context;
} tsm_passkey_create_request;

/* A passkey just made and kept (passkeyCreated); base64url values. */
typedef struct tsm_passkey_created {
    char *credential_id;
    char *authenticator_data;
    char *attestation_object;
    char *public_key; /* DER SubjectPublicKeyInfo */
    int public_key_algorithm;
} tsm_passkey_created;

/* A new passkey once the user confirms it in the app, kept in a vault
 * before the answer (passkeyCreate). */
tsm_error_kind tsm_passkey_create(tsm_client *c, const tsm_passkey_create_request *request, tsm_passkey_created **out);
void tsm_passkey_created_free(tsm_passkey_created *p);

/* base64url without padding of len bytes, malloc'd (free with tsm_free). */
char *tsm_base64url_encode(const unsigned char *data, size_t len);
/* The bytes of base64url (or base64) text, padding optional, malloc'd
 * (free with tsm_free); 0 on bad input. */
int tsm_base64url_decode(const char *text, unsigned char **out, size_t *out_len);

/* --------------------------------------------------------------------- */
/* References                                                             */
/* --------------------------------------------------------------------- */

typedef enum tsm_target_kind { TSM_TARGET_KEY, TSM_TARGET_PATH, TSM_TARGET_UUID } tsm_target_kind;

/* A parsed reference: the target (key; store and segments; store and
 * uuid), the bindings in the order written, the effective field and whether
 * one was written, and the realm it names (protocol.md 4.8: a "<realm>:"
 * prefix or a "[realm:<name>]" binding), NULL for the device's default
 * realm. */
typedef struct tsm_reference {
    tsm_target_kind kind;
    char *key;
    char *store;
    char **segments;
    size_t segment_count;
    char *uuid;
    char **dimensions;
    char **values;
    size_t qualifier_count;
    char *field;
    int field_given;
    char *realm;
} tsm_reference;

/* Parses a reference (protocol.md 4) with the realm grammar of 4.8 (the
 * feature "realms", which this library takes); a malformed one is
 * TSM_ERR_MALFORMED whose reason names the rule it broke. */
tsm_error_kind tsm_reference_parse(const char *text, tsm_reference **out);
/* As tsm_reference_parse; realms 0 parses by 4.1 alone, without the realm
 * grammar, as a service without the feature does. */
tsm_error_kind tsm_reference_parse_ex(const char *text, int realms, tsm_reference **out);
/* The canonical form (4.5), malloc'd, a realm as its prefix (4.8);
 * TSM_ERR_INVALID_ARGUMENT for a reference that has none (a dimension bound
 * twice, an empty segment, a realm that is no realm name). field may be
 * NULL for the default. */
tsm_error_kind tsm_reference_format(const tsm_reference *ref, char **out);
void tsm_reference_free(tsm_reference *ref);

/* Frees what the library allocated for the caller (tsm_reference_format's
 * text). */
void tsm_free(void *p);

/* --------------------------------------------------------------------- */
/* Finding the service                                                    */
/* --------------------------------------------------------------------- */

/* The runtime directory and its endpoint files (3.1); "" for the names a
 * platform does not use. */
typedef struct tsm_endpoints {
    char directory[1024];
    char client_socket[1100];
    char admin_socket[1100];
    char client_port_file[1100];
    char client_token_file[1100];
    char admin_port_file[1100];
} tsm_endpoints;

/* Reads one environment variable; NULL when unset. */
typedef const char *(*tsm_getenv_fn)(const char *name, void *context);

/* What a path is, as discovery reads it. */
#define TSM_PATH_OTHER 0
#define TSM_PATH_DIRECTORY 1
#define TSM_PATH_LINK 2

/* Reads path itself (a link not followed): its owner's uid, its permission
 * bits and what it is (TSM_PATH_*); 0 when read, else nonzero. */
typedef int (*tsm_lstat_fn)(const char *path, long long *owner, unsigned *mode, int *type, void *context);

/* The most candidates tsm_runtime_candidates gives (TSM_RUNTIME_DIR may
 * list several). */
#define TSM_MAX_RUNTIME_CANDIDATES 8

/*
 * The candidate runtime directories in order (protocol.md 3.1), at most max
 * into out; answers how many: TSM_RUNTIME_DIR alone when set (it may list
 * several, separated by ':', ';' on Windows); on Linux $XDG_RUNTIME_DIR/tsm,
 * /run/user/<uid>/tsm when that folder is a directory of the user's own
 * closed to everyone else, /tmp/tsm-<uid>; on macOS $TMPDIR/tsm,
 * /tmp/tsm-<uid>; on Windows the LOCALAPPDATA folder (none without
 * LOCALAPPDATA and USERPROFILE). lstat_fn reads a path itself (NULL: this
 * OS). A service binds in the first; a client takes the first holding its
 * endpoint, else the first.
 */
size_t tsm_runtime_candidates(const char *operating_system, tsm_getenv_fn getenv_fn, void *context,
                              long long uid, tsm_lstat_fn lstat_fn, void *lstat_context, char out[][1024],
                              size_t max);

/*
 * Where a service of this user binds: the first candidate for
 * operating_system ("linux", "macos", "windows"), the environment and the
 * numeric user id. TSM_ERR_NOT_RUNNING when no runtime directory can be
 * named (Windows without LOCALAPPDATA and USERPROFILE).
 */
tsm_error_kind tsm_discover(const char *operating_system, tsm_getenv_fn getenv_fn, void *context,
                            long long uid, tsm_endpoints *out);

/* tsm_discover with lstat_fn reading a path itself (NULL: this OS) and
 * look_for ("client" or "admin"): the first candidate holding that endpoint,
 * else the first (NULL: the first, where a service binds). */
tsm_error_kind tsm_discover_with(const char *operating_system, tsm_getenv_fn getenv_fn, void *context,
                                 long long uid, tsm_lstat_fn lstat_fn, void *lstat_context,
                                 const char *look_for, tsm_endpoints *out);

/* The port of a port file's text (decimal 1-65535, no sign or leading zero,
 * at most one trailing LF or CR LF), or 0 when unreadable. */
int tsm_read_port_file(const char *text);

/* "linux", "macos" or "windows" for this platform. */
const char *tsm_current_operating_system(void);

#ifdef __cplusplus
}
#endif

#endif /* TSM_TSM_H */
