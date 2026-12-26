/* hiredis_ssl.h over TLS functions that the program gives at run time.
 *
 * redisInitOpenSSL and redisInitiateSSL are left out: both are about OpenSSL
 * objects. Two rules are stricter than the header's: verifying a certificate
 * always includes the server's name, and a client certificate is refused. */
#include "hiredis/fmacros.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "hiredis/hiredis.h"
#include "hiredis/async.h"
#include "hiredis/hiredis_ssl.h"
#include "hiredis/net.h"
#include "hiredis/sockcompat.h"

void __redisSetError(redisContext *c, int type, const char *str);

/* The layout of the package tls_ffi, module connection. */
struct redisTLSOptions {
    const char *host;
    const char *ca_file;
    const char *ca_directory;
    const char *protocol;
    int32_t timeout_ms;
    int32_t verify;
    int32_t nonblocking;
};

#define REDIS_TLS_WOULD_BLOCK (-11)

typedef uint64_t (*redisTLSOpen)(int64_t, const struct redisTLSOptions *, int32_t *);
typedef int64_t (*redisTLSRead)(uint64_t, void *, uint64_t);
typedef uint64_t (*redisTLSPending)(uint64_t);
typedef int64_t (*redisTLSWrite)(uint64_t, const void *, uint64_t);
typedef void (*redisTLSClose)(uint64_t, int32_t);
typedef void (*redisTLSErrorText)(int32_t, char *, uint64_t);

static redisTLSOpen tls_open;
static redisTLSRead tls_read;
static redisTLSPending tls_pending;
static redisTLSWrite tls_write;
static redisTLSClose tls_close;
static redisTLSErrorText tls_error_text;

void redisSetTLSFunctions(redisTLSOpen open, redisTLSRead read, redisTLSPending pending,
                          redisTLSWrite write, redisTLSClose close, redisTLSErrorText error_text) {
    tls_open = open;
    tls_read = read;
    tls_pending = pending;
    tls_write = write;
    tls_close = close;
    tls_error_text = error_text;
}

struct redisSSLContext {
    char *ca_file;
    char *ca_directory;
    char *host;
    int verify;
};

static uint64_t handle_of(const redisContext *c) {
    return (uint64_t)(uintptr_t)c->privctx;
}

static void set_tls_error(redisContext *c, const char *what, int32_t code) {
    char reason[96];
    char text[128];
    tls_error_text(code, reason, sizeof(reason));
    snprintf(text, sizeof(text), "%s: %s", what, reason);
    __redisSetError(c, REDIS_ERR_IO, text);
}

static void tls_net_close(redisContext *c) {
    if (c->privctx) {
        /* A socket handed back by redisFreeKeepFd is no longer ours to write to. */
        tls_close(handle_of(c), c->fd != REDIS_INVALID_FD);
        c->privctx = NULL;
    }
    redisNetClose(c);
}

static void tls_free(void *privctx) {
    if (privctx)
        tls_close((uint64_t)(uintptr_t)privctx, 0);
}

static ssize_t tls_net_read(redisContext *c, char *buf, size_t bufcap) {
    int64_t count;

    if (!c->privctx) {
        __redisSetError(c, REDIS_ERR_OTHER, "TLS was not started on this connection");
        return -1;
    }
    count = tls_read(handle_of(c), buf, bufcap);
    /* The socket does not become readable for bytes already received, so all
     * of them go to the reader now; the caller feeds it the last piece. */
    while (count > 0 && tls_pending(handle_of(c)) > 0) {
        if (redisReaderFeed(c->reader, buf, (size_t)count) != REDIS_OK) {
            __redisSetError(c, c->reader->err, c->reader->errstr);
            return -1;
        }
        count = tls_read(handle_of(c), buf, bufcap);
    }
    if (count > 0)
        return (ssize_t)count;
    if (count == 0) {
        __redisSetError(c, REDIS_ERR_EOF, "Server closed the connection");
        return -1;
    }
    if (count == REDIS_TLS_WOULD_BLOCK) {
        if (!(c->flags & REDIS_BLOCK))
            return 0;
        /* The receive timeout of a blocking socket ran out. */
        __redisSetError(c, REDIS_ERR_IO, "Resource temporarily unavailable");
        return -1;
    }
    set_tls_error(c, "TLS read failed", (int32_t)count);
    return -1;
}

/* 1 when the socket is writable within the time, 0 when not, or -1. */
static int wait_writable(redisContext *c, int timeout_ms) {
    struct pollfd entry;
    int ready;

    entry.fd = c->fd;
    entry.events = POLLOUT;
    entry.revents = 0;
    ready = poll(&entry, 1, timeout_ms);
    if (ready < 0 && errno == EINTR)
        return 0;
    if (ready < 0)
        __redisSetError(c, REDIS_ERR_IO, "poll failed");
    return ready;
}

static ssize_t tls_net_write(redisContext *c) {
    int64_t count;

    if (!c->privctx) {
        __redisSetError(c, REDIS_ERR_OTHER, "TLS was not started on this connection");
        return -1;
    }
    if (!(c->flags & REDIS_BLOCK)) {
        int ready = wait_writable(c, 0);
        if (ready <= 0)
            return ready;
    }
    count = tls_write(handle_of(c), c->obuf, sdslen(c->obuf));
    if (count >= 0)
        return (ssize_t)count;
    set_tls_error(c, "TLS write failed", (int32_t)count);
    return -1;
}

static const redisContextFuncs tls_functions = {
    .close = tls_net_close,
    .free_privctx = tls_free,
    .async_read = redisAsyncRead,
    .async_write = redisAsyncWrite,
    .read = tls_net_read,
    .write = tls_net_write
};

const char *redisSSLContextGetError(redisSSLContextError error) {
    switch (error) {
        case REDIS_SSL_CTX_NONE:
            return "No Error";
        case REDIS_SSL_CTX_CREATE_FAILED:
            return "Out of memory, or no TLS functions were given";
        case REDIS_SSL_CTX_CERT_KEY_REQUIRED:
            return "Client cert and key must both be specified or skipped";
        case REDIS_SSL_CTX_CLIENT_CERT_LOAD_FAILED:
            return "Client certificates are not supported";
        case REDIS_SSL_CTX_VERIFY_NAME_FAILED:
            return "Verifying the server needs its name, one name, and peer verification";
        case REDIS_SSL_CTX_CA_CERT_LOAD_FAILED:
        case REDIS_SSL_CTX_CLIENT_DEFAULT_CERT_FAILED:
        case REDIS_SSL_CTX_PRIVATE_KEY_LOAD_FAILED:
        case REDIS_SSL_CTX_OS_CERTSTORE_OPEN_FAILED:
        case REDIS_SSL_CTX_OS_CERT_ADD_FAILED:
            break;
    }
    return "Unknown error code";
}

/* Copies a setting that may be missing; 0 when out of memory. */
static int copy_setting(char **target, const char *value) {
    if (!value)
        return 1;
    *target = hi_strdup(value);
    return *target != NULL;
}

static redisSSLContextError check_options(const redisSSLOptions *options) {
    const char *expected = options->verify_name;
    int verify = (options->verify_mode & REDIS_SSL_VERIFY_PEER) != 0;

    if (!tls_open)
        return REDIS_SSL_CTX_CREATE_FAILED;
    if ((options->cert_filename == NULL) != (options->private_key_filename == NULL))
        return REDIS_SSL_CTX_CERT_KEY_REQUIRED;
    if (options->cert_filename)
        return REDIS_SSL_CTX_CLIENT_CERT_LOAD_FAILED;
    if (expected && (!verify || expected[0] == '\0'))
        return REDIS_SSL_CTX_VERIFY_NAME_FAILED;
    /* One name is both sent to the server and looked for in its certificate. */
    if (expected && options->server_name && strcmp(expected, options->server_name) != 0)
        return REDIS_SSL_CTX_VERIFY_NAME_FAILED;
    if (verify && !expected && (!options->server_name || options->server_name[0] == '\0'))
        return REDIS_SSL_CTX_VERIFY_NAME_FAILED;
    return REDIS_SSL_CTX_NONE;
}

redisSSLContext *redisCreateSSLContextWithOptions(redisSSLOptions *options, redisSSLContextError *error) {
    redisSSLContextError result = check_options(options);
    const char *ca_file = options->cacert_filename;
    redisSSLContext *ctx;

    if (result != REDIS_SSL_CTX_NONE) {
        if (error) *error = result;
        return NULL;
    }
#ifdef _WIN32
    /* The header's name for the roots of the system. */
    if (ca_file && strcmp(ca_file, "wincert") == 0)
        ca_file = NULL;
#endif
    ctx = hi_calloc(1, sizeof(*ctx));
    if (ctx) {
        ctx->verify = (options->verify_mode & REDIS_SSL_VERIFY_PEER) != 0;
        if (copy_setting(&ctx->ca_file, ca_file) &&
            copy_setting(&ctx->ca_directory, options->capath) &&
            copy_setting(&ctx->host, options->verify_name ? options->verify_name : options->server_name))
            return ctx;
        redisFreeSSLContext(ctx);
    }
    if (error) *error = REDIS_SSL_CTX_CREATE_FAILED;
    return NULL;
}

redisSSLContext *redisCreateSSLContext(const char *cacert_filename, const char *capath,
        const char *cert_filename, const char *private_key_filename,
        const char *server_name, redisSSLContextError *error) {
    redisSSLOptions options = {
        .cacert_filename = cacert_filename,
        .capath = capath,
        .cert_filename = cert_filename,
        .private_key_filename = private_key_filename,
        .server_name = server_name,
        .verify_mode = REDIS_SSL_VERIFY_PEER,
        .verify_name = NULL
    };
    return redisCreateSSLContextWithOptions(&options, error);
}

void redisFreeSSLContext(redisSSLContext *ctx) {
    if (!ctx)
        return;
    hi_free(ctx->ca_file);
    hi_free(ctx->ca_directory);
    hi_free(ctx->host);
    hi_free(ctx);
}

static int connect_timeout_ms(const redisContext *c) {
    int64_t total;
    if (!c->connect_timeout)
        return 0;
    total = (int64_t)c->connect_timeout->tv_sec * 1000 + (c->connect_timeout->tv_usec + 999) / 1000;
    return total > INT_MAX ? INT_MAX : (int)total;
}

/* The connection of a non-blocking context may still be in progress, and the
 * handshake needs it made. */
static int wait_connected(redisContext *c, int timeout_ms) {
    int ready = wait_writable(c, timeout_ms > 0 ? timeout_ms : -1);
    if (ready < 0)
        return REDIS_ERR;
    if (ready == 0) {
        __redisSetError(c, REDIS_ERR_IO, "Connection timed out");
        return REDIS_ERR;
    }
    return redisCheckSocketError(c);
}

/* The whole handshake happens here, on a non-blocking context too. A blocking
 * context waits as long as its socket's own timeouts say. */
int redisInitiateSSLWithContext(redisContext *c, redisSSLContext *ctx) {
    struct redisTLSOptions options;
    uint64_t handle;
    int32_t code = 0;

    if (!c || !ctx || c->privctx)
        return REDIS_ERR;
    options.host = ctx->host;
    options.ca_file = ctx->ca_file;
    options.ca_directory = ctx->ca_directory;
    options.protocol = NULL;
    options.timeout_ms = 0;
    options.verify = ctx->verify;
    options.nonblocking = !(c->flags & REDIS_BLOCK);
    if (options.nonblocking) {
        options.timeout_ms = connect_timeout_ms(c);
        if (wait_connected(c, options.timeout_ms) != REDIS_OK)
            return REDIS_ERR;
    }
#ifdef SO_NOSIGPIPE
    {
        int on = 1;
        if (setsockopt(c->fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)) != 0) {
            __redisSetError(c, REDIS_ERR_IO, "setsockopt(SO_NOSIGPIPE) failed");
            return REDIS_ERR;
        }
    }
#endif
    handle = tls_open((int64_t)c->fd, &options, &code);
    if (handle == 0) {
        set_tls_error(c, "TLS handshake failed", code);
        return REDIS_ERR;
    }
    c->privctx = (void *)(uintptr_t)handle;
    c->funcs = &tls_functions;
    return REDIS_OK;
}
