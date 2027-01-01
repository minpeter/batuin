#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <errno.h>
#include <arpa/inet.h>

#define MAX_TLS_SLOTS 64

typedef struct {
    int in_use;
    int closing;
    int active_ops;
    uint32_t gen;
    int fd;
    int established;
    int alpn; // 0 = None, 1 = Http11, 2 = H2
    SSL_CTX *ctx;
    SSL *ssl;
    char last_err[256];
} TlsSlot;

static TlsSlot g_slots[MAX_TLS_SLOTS];
static uint32_t g_next_gen = 1;
static char g_last_init_err[256];
static pthread_mutex_t g_slots_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_slots_cv = PTHREAD_COND_INITIALIZER;

static void format_openssl_err(char *dst, size_t dst_cap, const char *prefix) {
    unsigned long e = ERR_get_error();
    if (e != 0) {
        char ebuf[192];
        ERR_error_string_n(e, ebuf, sizeof(ebuf));
        snprintf(dst, dst_cap, "%s: %s", prefix, ebuf);
    } else {
        snprintf(dst, dst_cap, "%s", prefix);
    }
}

static void set_init_err(const char *prefix) {
    char tmp[256];
    format_openssl_err(tmp, sizeof(tmp), prefix);
    pthread_mutex_lock(&g_slots_mu);
    memcpy(g_last_init_err, tmp, sizeof(g_last_init_err));
    pthread_mutex_unlock(&g_slots_mu);
}

static void set_slot_err(TlsSlot *s, const char *prefix) {
    char tmp[256];
    format_openssl_err(tmp, sizeof(tmp), prefix);
    pthread_mutex_lock(&g_slots_mu);
    memcpy(s->last_err, tmp, sizeof(s->last_err));
    pthread_mutex_unlock(&g_slots_mu);
}

static int64_t now_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int wait_fd(int fd, int want_write, int64_t timeout_ns) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = want_write ? POLLOUT : POLLIN;
    pfd.revents = 0;
    int ms = -1;
    if (timeout_ns >= 0) {
        int64_t m = (timeout_ns + 999999LL) / 1000000LL;
        if (m < 0) m = 0;
        if (m > 600000) m = 600000;
        ms = (int)m;
    }
    int rc;
    do {
        rc = poll(&pfd, 1, ms);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

static TlsSlot *lookup_slot_locked(uint32_t slot, uint32_t gen) {
    if (slot >= MAX_TLS_SLOTS) return NULL;
    TlsSlot *s = &g_slots[slot];
    if (!s->in_use || s->gen != gen) return NULL;
    return s;
}

static TlsSlot *acquire_slot(
    uint32_t slot,
    uint32_t gen,
    int require_established,
    SSL **out_ssl,
    int *out_fd,
    int *out_established,
    int *out_alpn
) {
    pthread_mutex_lock(&g_slots_mu);
    TlsSlot *s = lookup_slot_locked(slot, gen);
    if (!s || s->closing || !s->ssl || (require_established && !s->established)) {
        pthread_mutex_unlock(&g_slots_mu);
        return NULL;
    }
    s->active_ops++;
    if (out_ssl) *out_ssl = s->ssl;
    if (out_fd) *out_fd = s->fd;
    if (out_established) *out_established = s->established;
    if (out_alpn) *out_alpn = s->alpn;
    pthread_mutex_unlock(&g_slots_mu);
    return s;
}

static void release_slot(TlsSlot *s) {
    pthread_mutex_lock(&g_slots_mu);
    if (s->active_ops > 0) {
        s->active_ops--;
    }
    if (s->closing && s->active_ops == 0) {
        pthread_cond_broadcast(&g_slots_cv);
    }
    pthread_mutex_unlock(&g_slots_mu);
}

static int is_ip_literal(const char *host) {
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) return 4;
    if (inet_pton(AF_INET6, host, &a6) == 1) return 6;
    return 0;
}

int32_t batuin_tls_connect_start(
    int32_t fd,
    const uint8_t *host,
    size_t host_len,
    int32_t alpn_h2,
    uint64_t timeout_ms,
    uint32_t *out_slot,
    uint32_t *out_gen
) {
    (void)alpn_h2;
    (void)timeout_ms;
    if (!out_slot || !out_gen) {
        set_init_err("TLS connect rejected: null output parameters");
        return -1;
    }
    *out_slot = MAX_TLS_SLOTS;
    *out_gen = 0;

    // Fail-closed immediately: never skip hostname verification for missing/empty host
    if (!host || host_len == 0) {
        set_init_err("TLS connect rejected: empty host (hostname verification required)");
        return -8;
    }
    if (memchr(host, '\0', host_len) != NULL) {
        set_init_err("TLS connect rejected: host contains embedded NUL byte");
        return -9;
    }
    if (fd < 0) {
        set_init_err("TLS connect rejected: invalid socket fd");
        return -1;
    }

    ERR_clear_error();
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        set_init_err("SSL_CTX_new failed");
        return -3;
    }

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    const char *custom_ca = getenv("BATUIN_CA_CERT");
    if (custom_ca && custom_ca[0] != '\0') {
        if (SSL_CTX_load_verify_locations(ctx, custom_ca, NULL) != 1) {
            set_init_err("SSL_CTX_load_verify_locations failed");
            SSL_CTX_free(ctx);
            return -4;
        }
    } else {
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            set_init_err("SSL_CTX_set_default_verify_paths failed");
            SSL_CTX_free(ctx);
            return -4;
        }
    }

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        set_init_err("SSL_new failed");
        SSL_CTX_free(ctx);
        return -5;
    }

    char *chost = (char *)malloc(host_len + 1);
    if (!chost) {
        set_init_err("malloc failed for TLS host");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -6;
    }
    memcpy(chost, host, host_len);
    chost[host_len] = '\0';

    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    int ip_kind = is_ip_literal(chost);
    int host_ok = 0;
    if (ip_kind == 0) {
        int sni_ok = SSL_set_tlsext_host_name(ssl, chost);
        int verify_ok = SSL_set1_host(ssl, chost);
        host_ok = (sni_ok == 1 && verify_ok == 1);
    } else {
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        host_ok = (param != NULL && X509_VERIFY_PARAM_set1_ip_asc(param, chost) == 1);
    }
    free(chost);
    if (!host_ok) {
        set_init_err("TLS hostname verification setup failed");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -10;
    }

    static const unsigned char protos[] = { 8, 'h','t','t','p','/','1','.','1' };
    SSL_set_alpn_protos(ssl, protos, sizeof(protos));

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    if (SSL_set_fd(ssl, fd) != 1) {
        set_init_err("SSL_set_fd failed");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -7;
    }

    pthread_mutex_lock(&g_slots_mu);
    uint32_t idx = MAX_TLS_SLOTS;
    for (uint32_t i = 0; i < MAX_TLS_SLOTS; i++) {
        if (!g_slots[i].in_use && g_slots[i].active_ops == 0) {
            idx = i;
            break;
        }
    }
    if (idx == MAX_TLS_SLOTS) {
        snprintf(g_last_init_err, sizeof(g_last_init_err), "TLS slot table exhausted");
        pthread_mutex_unlock(&g_slots_mu);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -2;
    }

    TlsSlot *s = &g_slots[idx];
    memset(s, 0, sizeof(*s));
    s->in_use = 1;
    s->closing = 0;
    s->active_ops = 0;
    s->gen = g_next_gen++;
    if (g_next_gen == 0) g_next_gen = 1;
    s->fd = fd;
    s->established = 0;
    s->alpn = 1;
    s->ctx = ctx;
    s->ssl = ssl;
    uint32_t gen = s->gen;
    pthread_mutex_unlock(&g_slots_mu);

    *out_slot = idx;
    *out_gen = gen;
    return 0;
}

// Returns: 1 = established, 0 = timed out (still handshaking), <0 = error
int32_t batuin_tls_handshake_within(
    uint32_t slot,
    uint32_t gen,
    int64_t timeout_ns,
    int32_t *out_alpn
) {
    SSL *ssl = NULL;
    int fd = -1;
    int established = 0;
    int alpn = 0;
    TlsSlot *s = acquire_slot(slot, gen, 0, &ssl, &fd, &established, &alpn);
    if (!s) return -1;
    if (established) {
        if (out_alpn) *out_alpn = alpn;
        release_slot(s);
        return 1;
    }

    int64_t deadline = timeout_ns >= 0 ? (now_mono_ns() + timeout_ns) : -1;
    for (;;) {
        ERR_clear_error();
        int rc = SSL_connect(ssl);
        if (rc == 1) {
            const unsigned char *alpn_data = NULL;
            unsigned int alpn_len = 0;
            SSL_get0_alpn_selected(ssl, &alpn_data, &alpn_len);
            int sel_alpn = 0;
            if (alpn_data && alpn_len == 2 && memcmp(alpn_data, "h2", 2) == 0) {
                sel_alpn = 2;
            } else if (alpn_data && alpn_len == 8 && memcmp(alpn_data, "http/1.1", 8) == 0) {
                sel_alpn = 1;
            }
            pthread_mutex_lock(&g_slots_mu);
            s->established = 1;
            s->alpn = sel_alpn;
            if (s->active_ops > 0) s->active_ops--;
            if (s->closing && s->active_ops == 0) {
                pthread_cond_broadcast(&g_slots_cv);
            }
            pthread_mutex_unlock(&g_slots_mu);
            if (out_alpn) *out_alpn = sel_alpn;
            return 1;
        }
        int err = SSL_get_error(ssl, rc);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            int64_t rem = -1;
            if (deadline >= 0) {
                rem = deadline - now_mono_ns();
                if (rem <= 0) {
                    release_slot(s);
                    return 0;
                }
            }
            int prc = wait_fd(fd, err == SSL_ERROR_WANT_WRITE, rem);
            if (prc == 0) {
                release_slot(s);
                return 0;
            }
            if (prc < 0) {
                set_slot_err(s, "poll failed during handshake");
                release_slot(s);
                return -2;
            }
            continue;
        }
        set_slot_err(s, "SSL_connect failed");
        release_slot(s);
        return -3;
    }
}

// Returns: 1 = read ok (0 bytes means clean EOF), 0 = timed out, <0 = error
int32_t batuin_tls_read_within(
    uint32_t slot,
    uint32_t gen,
    uint8_t *buf,
    size_t cap,
    int64_t timeout_ns,
    uint64_t *out_n
) {
    if (!out_n) return -1;
    *out_n = 0;
    SSL *ssl = NULL;
    int fd = -1;
    TlsSlot *s = acquire_slot(slot, gen, 1, &ssl, &fd, NULL, NULL);
    if (!s) return -2;
    if (cap == 0) {
        release_slot(s);
        return 1;
    }
    if (!buf) {
        release_slot(s);
        return -1;
    }

    int64_t deadline = timeout_ns >= 0 ? (now_mono_ns() + timeout_ns) : -1;
    for (;;) {
        ERR_clear_error();
        int n = SSL_read(ssl, buf, (int)(cap > 0x7fffffffU ? 0x7fffffffU : cap));
        if (n > 0) {
            *out_n = (uint64_t)n;
            release_slot(s);
            return 1;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_ZERO_RETURN) {
            *out_n = 0;
            release_slot(s);
            return 1;
        }
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            int64_t rem = -1;
            if (deadline >= 0) {
                rem = deadline - now_mono_ns();
                if (rem <= 0) {
                    release_slot(s);
                    return 0;
                }
            }
            int prc = wait_fd(fd, err == SSL_ERROR_WANT_WRITE, rem);
            if (prc == 0) {
                release_slot(s);
                return 0;
            }
            if (prc < 0) {
                set_slot_err(s, "poll failed during read");
                release_slot(s);
                return -3;
            }
            continue;
        }
        // Handle peer EOF without close_notify gracefully when no error queued
        if (err == SSL_ERROR_SYSCALL && errno == 0) {
            *out_n = 0;
            release_slot(s);
            return 1;
        }
        set_slot_err(s, "SSL_read failed");
        release_slot(s);
        return -4;
    }
}

// Returns: 1 = wrote ok, 0 = timed out, <0 = error
int32_t batuin_tls_write_within(
    uint32_t slot,
    uint32_t gen,
    const uint8_t *buf,
    size_t len,
    int64_t timeout_ns,
    uint64_t *out_n
) {
    if (!out_n) return -1;
    *out_n = 0;
    SSL *ssl = NULL;
    int fd = -1;
    TlsSlot *s = acquire_slot(slot, gen, 1, &ssl, &fd, NULL, NULL);
    if (!s) return -2;
    if (len == 0) {
        release_slot(s);
        return 1;
    }
    if (!buf) {
        release_slot(s);
        return -1;
    }

    int64_t deadline = timeout_ns >= 0 ? (now_mono_ns() + timeout_ns) : -1;
    for (;;) {
        ERR_clear_error();
        int n = SSL_write(ssl, buf, (int)(len > 0x7fffffffU ? 0x7fffffffU : len));
        if (n > 0) {
            *out_n = (uint64_t)n;
            release_slot(s);
            return 1;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            int64_t rem = -1;
            if (deadline >= 0) {
                rem = deadline - now_mono_ns();
                if (rem <= 0) {
                    release_slot(s);
                    return 0;
                }
            }
            int prc = wait_fd(fd, err == SSL_ERROR_WANT_WRITE, rem);
            if (prc == 0) {
                release_slot(s);
                return 0;
            }
            if (prc < 0) {
                set_slot_err(s, "poll failed during write");
                release_slot(s);
                return -3;
            }
            continue;
        }
        set_slot_err(s, "SSL_write failed");
        release_slot(s);
        return -4;
    }
}

// Frees the slot and returns its socket, still open, or -1.
static int free_slot(uint32_t slot, uint32_t gen) {
    pthread_mutex_lock(&g_slots_mu);
    TlsSlot *s = lookup_slot_locked(slot, gen);
    if (!s || s->closing) {
        pthread_mutex_unlock(&g_slots_mu);
        return -1;
    }
    s->closing = 1;
    while (s->active_ops > 0) {
        pthread_cond_wait(&g_slots_cv, &g_slots_mu);
    }
    SSL *ssl = s->ssl;
    SSL_CTX *ctx = s->ctx;
    int fd = s->fd;
    s->ssl = NULL;
    s->ctx = NULL;
    s->fd = -1;
    s->established = 0;
    s->in_use = 0;
    s->closing = 0;
    s->gen = 0;
    pthread_mutex_unlock(&g_slots_mu);

    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    if (ctx) {
        SSL_CTX_free(ctx);
    }
    return fd;
}

void batuin_tls_close(uint32_t slot, uint32_t gen) {
    int fd = free_slot(slot, gen);
    if (fd >= 0) {
        close(fd);
    }
}

// For a failed connect: the caller still owns the socket.
void batuin_tls_release(uint32_t slot, uint32_t gen) {
    (void)free_slot(slot, gen);
}

void batuin_tls_last_error(
    uint32_t slot,
    uint32_t gen,
    uint8_t *dst,
    size_t cap,
    uint64_t *out_len
) {
    if (!out_len) return;
    char tmp[256];
    pthread_mutex_lock(&g_slots_mu);
    TlsSlot *s = lookup_slot_locked(slot, gen);
    const char *msg = NULL;
    if (s && s->last_err[0]) {
        msg = s->last_err;
    } else if (g_last_init_err[0]) {
        msg = g_last_init_err;
    } else {
        msg = "openssl tls error";
    }
    size_t n = strlen(msg);
    if (n >= sizeof(tmp)) n = sizeof(tmp) - 1;
    memcpy(tmp, msg, n);
    tmp[n] = '\0';
    pthread_mutex_unlock(&g_slots_mu);

    if (n > cap) n = cap;
    if (n > 0 && dst) memcpy(dst, tmp, n);
    *out_len = (uint64_t)n;
}
