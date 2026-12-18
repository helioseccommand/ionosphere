#define _POSIX_C_SOURCE 200809L

#include "ionosphere/redis.h"
#include "ionosphere/config.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define REDIS_IO_TIMEOUT_MS 2000

struct ionosphere_redis {
    pthread_mutex_t mu;
    ionosphere_redis_url_t cfg;
    bool valid_cfg;
    int fd;
};

static int hex_digit(uint8_t c) {
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') return (int)(c - (uint8_t)'0');
    if (c >= (uint8_t)'a' && c <= (uint8_t)'f') return 10 + (int)(c - (uint8_t)'a');
    if (c >= (uint8_t)'A' && c <= (uint8_t)'F') return 10 + (int)(c - (uint8_t)'A');
    return -1;
}

static void url_decode(const char *src, size_t len, char *dst, size_t cap) {
    if (cap == 0) return;
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 1U < cap; i++) {
        if (src[i] == '%' && i + 2U < len) {
            int hi = hex_digit((uint8_t)src[i + 1U]);
            int lo = hex_digit((uint8_t)src[i + 2U]);
            if (hi >= 0 && lo >= 0) {
                dst[pos++] = (char)((hi << 4) | lo);
                i += 2U;
                continue;
            }
        }
        dst[pos++] = src[i];
    }
    dst[pos] = '\0';
}

bool ionosphere_redis_parse_url(const char *url, ionosphere_redis_url_t *out) {
    if (url == NULL || out == NULL) return false;
    memset(out, 0, sizeof(*out));
    out->port = 6379U;
    out->db = 0;

    const char *p = url;
    if (strncmp(p, "redis://", 8U) == 0) {
        p += 8U;
    } else if (strncmp(p, "rediss://", 9U) == 0) {
        /* Plaintext TCP only (matches compose internal redis:// network) */
        ionosphere_log(IONOSPHERE_LOG_ERROR, "TLS rediss:// URLs are not supported");
        return false;
    } else {
        return false;
    }

    const char *slash = strchr(p, '/');
    const char *auth_end = (slash != NULL) ? slash : (p + strlen(p));

    /* Find last '@' before '/' to separate userinfo from host:port */
    const char *at = NULL;
    for (const char *q = p; q < auth_end; q++) {
        if (*q == '@') at = q;
    }

    const char *host_start = p;
    if (at != NULL) {
        const char *colon = NULL;
        for (const char *q = p; q < at; q++) {
            if (*q == ':') {
                colon = q;
                break;
            }
        }
        if (colon != NULL) {
            if (colon > p) {
                url_decode(p, (size_t)(colon - p), out->user, sizeof(out->user));
                out->has_user = (out->user[0] != '\0');
            }
            url_decode(colon + 1, (size_t)(at - (colon + 1)), out->password, sizeof(out->password));
            out->has_auth = (out->password[0] != '\0');
        } else if (at > p) {
            url_decode(p, (size_t)(at - p), out->password, sizeof(out->password));
            out->has_auth = (out->password[0] != '\0');
        }
        host_start = at + 1;
    }

    if (host_start >= auth_end) return false;

    const char *host_end = auth_end;
    if (*host_start == '[') {
        const char *rb = NULL;
        for (const char *q = host_start + 1; q < auth_end; q++) {
            if (*q == ']') {
                rb = q;
                break;
            }
        }
        if (rb == NULL) return false;
        host_start++;
        host_end = rb;
        if (rb + 1 < auth_end && rb[1] == ':') {
            const char *pstr = rb + 2;
            unsigned long pv = strtoul(pstr, NULL, 10);
            if (pv == 0 || pv > 65535U) return false;
            out->port = (uint16_t)pv;
        }
    } else {
        const char *colon = NULL;
        for (const char *q = host_start; q < auth_end; q++) {
            if (*q == ':') colon = q;
        }
        if (colon != NULL) {
            host_end = colon;
            if (colon + 1 < auth_end) {
                char pbuf[16];
                size_t plen = (size_t)(auth_end - (colon + 1));
                if (plen >= sizeof(pbuf)) return false;
                memcpy(pbuf, colon + 1, plen);
                pbuf[plen] = '\0';
                char *end = NULL;
                unsigned long pv = strtoul(pbuf, &end, 10);
                if (end == pbuf || *end != '\0' || pv == 0 || pv > 65535U) return false;
                out->port = (uint16_t)pv;
            }
        }
    }

    size_t hlen = (size_t)(host_end - host_start);
    if (hlen == 0 || hlen >= sizeof(out->host)) return false;
    memcpy(out->host, host_start, hlen);
    out->host[hlen] = '\0';

    if (slash != NULL && slash[1] != '\0') {
        const char *qmark = strchr(slash + 1, '?');
        size_t dlen = (qmark != NULL) ? (size_t)(qmark - (slash + 1)) : strlen(slash + 1);
        if (dlen > 0 && dlen < 16U) {
            char dbuf[16];
            memcpy(dbuf, slash + 1, dlen);
            dbuf[dlen] = '\0';
            char *end = NULL;
            long dv = strtol(dbuf, &end, 10);
            if (end != dbuf && *end == '\0' && dv >= 0 && dv <= 1024) {
                out->db = (int)dv;
            }
        }
    }
    return true;
}

static bool write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    uint64_t deadline = ionosphere_monotonic_ms() + (uint64_t)REDIS_IO_TIMEOUT_MS;
    while (off < len) {
        uint64_t now = ionosphere_monotonic_ms();
        if (now >= deadline) return false;
        int wait_ms = (int)(deadline - now);
        struct pollfd pfd = {fd, POLLOUT, 0};
        int pr = poll(&pfd, 1, wait_ms);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            return false;
        }
        ssize_t n = send(fd, buf + off, len - off, MSG_DONTWAIT);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

typedef struct {
    int fd;
    uint8_t buf[4096];
    size_t pos;
    size_t len;
} rbuf_t;

static bool rbuf_read_byte(rbuf_t *rb, uint8_t *out) {
    if (rb->pos >= rb->len) {
        uint64_t deadline = ionosphere_monotonic_ms() + (uint64_t)REDIS_IO_TIMEOUT_MS;
        for (;;) {
            uint64_t now = ionosphere_monotonic_ms();
            if (now >= deadline) return false;
            int wait_ms = (int)(deadline - now);
            struct pollfd pfd = {rb->fd, POLLIN, 0};
            int pr = poll(&pfd, 1, wait_ms);
            if (pr <= 0) {
                if (pr < 0 && errno == EINTR) continue;
                return false;
            }
            ssize_t n = recv(rb->fd, rb->buf, sizeof(rb->buf), MSG_DONTWAIT);
            if (n <= 0) {
                if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                return false;
            }
            rb->pos = 0;
            rb->len = (size_t)n;
            break;
        }
    }
    *out = rb->buf[rb->pos++];
    return true;
}

static bool rbuf_read_line(rbuf_t *rb, char *out, size_t cap) {
    size_t pos = 0;
    for (;;) {
        uint8_t c = 0;
        if (!rbuf_read_byte(rb, &c)) return false;
        if (c == '\r') {
            uint8_t lf = 0;
            if (!rbuf_read_byte(rb, &lf) || lf != '\n') return false;
            out[pos] = '\0';
            return true;
        }
        if (pos + 1U >= cap) return false;
        out[pos++] = (char)c;
    }
}

static bool rbuf_read_exact(rbuf_t *rb, uint8_t *dst, size_t n) {
    size_t got = 0;
    while (got < n) {
        if (rb->pos < rb->len) {
            size_t avail = rb->len - rb->pos;
            size_t take = (avail < (n - got)) ? avail : (n - got);
            if (dst != NULL) memcpy(dst + got, rb->buf + rb->pos, take);
            rb->pos += take;
            got += take;
        } else {
            uint8_t b = 0;
            if (!rbuf_read_byte(rb, &b)) return false;
            if (dst != NULL) dst[got] = b;
            got++;
        }
    }
    return true;
}

static bool read_reply_skip(rbuf_t *rb, int depth) {
    if (depth > 16) return false;
    uint8_t type = 0;
    if (!rbuf_read_byte(rb, &type)) return false;
    char line[512];
    if (!rbuf_read_line(rb, line, sizeof(line))) return false;
    if (type == '+' || type == '-' || type == ':') {
        return true;
    }
    if (type == '$') {
        long long n = strtoll(line, NULL, 10);
        if (n < 0) return true;
        if (n > 16LL * 1024LL * 1024LL) return false;
        if (!rbuf_read_exact(rb, NULL, (size_t)n)) return false;
        uint8_t crlf[2];
        return rbuf_read_exact(rb, crlf, 2U);
    }
    if (type == '*') {
        long long n = strtoll(line, NULL, 10);
        if (n < 0) return true;
        if (n > 10000LL) return false;
        for (long long i = 0; i < n; i++) {
            if (!read_reply_skip(rb, depth + 1)) return false;
        }
        return true;
    }
    return false;
}

static bool read_reply_ok(rbuf_t *rb) {
    uint8_t type = 0;
    if (!rbuf_read_byte(rb, &type)) return false;
    char line[512];
    if (!rbuf_read_line(rb, line, sizeof(line))) return false;
    return type == '+';
}

static bool read_reply_int(rbuf_t *rb, int64_t *out) {
    uint8_t type = 0;
    if (!rbuf_read_byte(rb, &type)) return false;
    char line[512];
    if (!rbuf_read_line(rb, line, sizeof(line))) return false;
    if (type != ':') return false;
    *out = (int64_t)strtoll(line, NULL, 10);
    return true;
}

/* Returns 1 if bulk string found, 0 if null bulk string, -1 on error. */
static int read_reply_bulk(rbuf_t *rb, char **out_val, size_t *out_len) {
    uint8_t type = 0;
    if (!rbuf_read_byte(rb, &type)) return -1;
    char line[512];
    if (!rbuf_read_line(rb, line, sizeof(line))) return -1;
    if (type != '$') return -1;
    long long n = strtoll(line, NULL, 10);
    if (n < 0) return 0;
    if (n > 4LL * 1024LL * 1024LL) return -1;
    char *buf = (char *)malloc((size_t)n + 1U);
    if (buf == NULL) return -1;
    if (!rbuf_read_exact(rb, (uint8_t *)buf, (size_t)n)) {
        free(buf);
        return -1;
    }
    uint8_t crlf[2];
    if (!rbuf_read_exact(rb, crlf, 2U)) {
        free(buf);
        return -1;
    }
    buf[n] = '\0';
    *out_val = buf;
    if (out_len != NULL) *out_len = (size_t)n;
    return 1;
}

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} wbuf_t;

static bool wbuf_append(wbuf_t *wb, const void *src, size_t n) {
    if (wb->len + n > wb->cap) {
        size_t ncap = (wb->cap == 0) ? 256U : wb->cap;
        while (ncap < wb->len + n) ncap *= 2U;
        uint8_t *nd = (uint8_t *)realloc(wb->data, ncap);
        if (nd == NULL) return false;
        wb->data = nd;
        wb->cap = ncap;
    }
    memcpy(wb->data + wb->len, src, n);
    wb->len += n;
    return true;
}

static bool resp_append_cmd(wbuf_t *wb, const char *const *argv, size_t argc) {
    char hdr[64];
    int n = snprintf(hdr, sizeof(hdr), "*%zu\r\n", argc);
    if (n <= 0 || !wbuf_append(wb, hdr, (size_t)n)) return false;
    for (size_t i = 0; i < argc; i++) {
        const char *arg = (argv[i] != NULL) ? argv[i] : "";
        size_t alen = strlen(arg);
        int an = snprintf(hdr, sizeof(hdr), "$%zu\r\n", alen);
        if (an <= 0 || !wbuf_append(wb, hdr, (size_t)an)) return false;
        if (alen > 0 && !wbuf_append(wb, arg, alen)) return false;
        if (!wbuf_append(wb, "\r\n", 2U)) return false;
    }
    return true;
}

static void redis_close_locked(ionosphere_redis_t *r) {
    if (r->fd >= 0) {
        close(r->fd);
        r->fd = -1;
    }
}

static bool connect_timeout(const char *host, uint16_t port, int *out_fd) {
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%u", (unsigned)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, pstr, &hints, &res) != 0) {
        return false;
    }
    int fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        ionosphere_set_cloexec(fd);
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno != EINPROGRESS) {
            close(fd);
            fd = -1;
            continue;
        }
        if (rc != 0) {
            struct pollfd pfd = {fd, POLLOUT, 0};
            int pr = poll(&pfd, 1, REDIS_IO_TIMEOUT_MS);
            if (pr <= 0) {
                close(fd);
                fd = -1;
                continue;
            }
            int err = 0;
            socklen_t elen = sizeof(err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
                close(fd);
                fd = -1;
                continue;
            }
        }
        if (flags >= 0) (void)fcntl(fd, F_SETFL, flags);
        break;
    }
    freeaddrinfo(res);
    if (fd < 0) return false;
    *out_fd = fd;
    return true;
}

static bool redis_ensure_connected_locked(ionosphere_redis_t *r) {
    if (!r->valid_cfg) return false;
    if (r->fd >= 0) return true;
    int fd = -1;
    if (!connect_timeout(r->cfg.host, r->cfg.port, &fd)) {
        return false;
    }
    rbuf_t rb;
    memset(&rb, 0, sizeof(rb));
    rb.fd = fd;

    if (r->cfg.has_auth) {
        wbuf_t wb = {NULL, 0, 0};
        const char *argv3[3] = {"AUTH", r->cfg.user, r->cfg.password};
        const char *argv2[2] = {"AUTH", r->cfg.password};
        bool enc = r->cfg.has_user ? resp_append_cmd(&wb, argv3, 3U) : resp_append_cmd(&wb, argv2, 2U);
        bool ok = enc && write_all(fd, wb.data, wb.len) && read_reply_ok(&rb);
        free(wb.data);
        if (!ok) {
            close(fd);
            return false;
        }
    }
    if (r->cfg.db != 0) {
        char dbbuf[16];
        snprintf(dbbuf, sizeof(dbbuf), "%d", r->cfg.db);
        wbuf_t wb = {NULL, 0, 0};
        const char *argv[2] = {"SELECT", dbbuf};
        bool ok = resp_append_cmd(&wb, argv, 2U) && write_all(fd, wb.data, wb.len) && read_reply_ok(&rb);
        free(wb.data);
        if (!ok) {
            close(fd);
            return false;
        }
    }
    r->fd = fd;
    return true;
}

static int store_get(void *ctx, const char *key, char **out_val, size_t *out_len) {
    ionosphere_redis_t *r = (ionosphere_redis_t *)ctx;
    *out_val = NULL;
    if (out_len != NULL) *out_len = 0;
    pthread_mutex_lock(&r->mu);
    for (int attempt = 0; attempt < 2; attempt++) {
        if (!redis_ensure_connected_locked(r)) break;
        wbuf_t wb = {NULL, 0, 0};
        const char *argv[2] = {"GET", key};
        bool sent = resp_append_cmd(&wb, argv, 2U) && write_all(r->fd, wb.data, wb.len);
        free(wb.data);
        if (!sent) {
            redis_close_locked(r);
            continue;
        }
        rbuf_t rb;
        memset(&rb, 0, sizeof(rb));
        rb.fd = r->fd;
        int rc = read_reply_bulk(&rb, out_val, out_len);
        if (rc == 1) {
            pthread_mutex_unlock(&r->mu);
            return 1;
        }
        if (rc == 0) {
            pthread_mutex_unlock(&r->mu);
            return 0;
        }
        redis_close_locked(r);
    }
    pthread_mutex_unlock(&r->mu);
    return -1;
}

static bool store_incrby(void *ctx, const char *key, uint64_t delta, uint64_t *out_val) {
    ionosphere_redis_t *r = (ionosphere_redis_t *)ctx;
    char dbuf[32];
    snprintf(dbuf, sizeof(dbuf), "%llu", (unsigned long long)delta);
    pthread_mutex_lock(&r->mu);
    for (int attempt = 0; attempt < 2; attempt++) {
        if (!redis_ensure_connected_locked(r)) break;
        wbuf_t wb = {NULL, 0, 0};
        const char *argv[3] = {"INCRBY", key, dbuf};
        bool sent = resp_append_cmd(&wb, argv, 3U) && write_all(r->fd, wb.data, wb.len);
        free(wb.data);
        if (!sent) {
            redis_close_locked(r);
            continue;
        }
        rbuf_t rb;
        memset(&rb, 0, sizeof(rb));
        rb.fd = r->fd;
        int64_t val = 0;
        if (read_reply_int(&rb, &val)) {
            if (out_val != NULL) *out_val = (val > 0) ? (uint64_t)val : 0U;
            pthread_mutex_unlock(&r->mu);
            return true;
        }
        redis_close_locked(r);
    }
    pthread_mutex_unlock(&r->mu);
    return false;
}

static bool store_setex(void *ctx, const char *key, uint32_t ttl_sec, const char *value) {
    ionosphere_redis_t *r = (ionosphere_redis_t *)ctx;
    char tbuf[16];
    snprintf(tbuf, sizeof(tbuf), "%u", (unsigned)ttl_sec);
    pthread_mutex_lock(&r->mu);
    for (int attempt = 0; attempt < 2; attempt++) {
        if (!redis_ensure_connected_locked(r)) break;
        wbuf_t wb = {NULL, 0, 0};
        const char *argv[4] = {"SETEX", key, tbuf, value};
        bool sent = resp_append_cmd(&wb, argv, 4U) && write_all(r->fd, wb.data, wb.len);
        free(wb.data);
        if (!sent) {
            redis_close_locked(r);
            continue;
        }
        rbuf_t rb;
        memset(&rb, 0, sizeof(rb));
        rb.fd = r->fd;
        if (read_reply_ok(&rb)) {
            pthread_mutex_unlock(&r->mu);
            return true;
        }
        redis_close_locked(r);
    }
    pthread_mutex_unlock(&r->mu);
    return false;
}

static void store_record_event(
    void *ctx,
    const char *run_id,
    const char *decision,
    const char *host,
    uint16_t port,
    const char *reason,
    const char *component,
    uint64_t sent,
    uint64_t received,
    uint64_t events_maxlen,
    uint64_t denials_maxlen
) {
    ionosphere_redis_t *r = (ionosphere_redis_t *)ctx;
    bool blocked = (strcmp(decision, "allowed") != 0);
    char stream[160];
    snprintf(stream, sizeof(stream), "%s%s",
             blocked ? IONOSPHERE_DENIALS_PREFIX : IONOSPHERE_EVENTS_PREFIX, run_id);
    char ctr_key[160];
    snprintf(ctr_key, sizeof(ctr_key), "%s%s:%s",
             IONOSPHERE_COUNTER_PREFIX, run_id, blocked ? "blocked" : "allowed");
    char bytes_key[160];
    snprintf(bytes_key, sizeof(bytes_key), "%s%s:bytes", IONOSPHERE_COUNTER_PREFIX, run_id);

    char maxlen_s[32], port_s[16], sent_s[32], recv_s[32], tot_s[32];
    snprintf(maxlen_s, sizeof(maxlen_s), "%llu",
             (unsigned long long)(blocked ? denials_maxlen : events_maxlen));
    snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);
    snprintf(sent_s, sizeof(sent_s), "%llu", (unsigned long long)sent);
    snprintf(recv_s, sizeof(recv_s), "%llu", (unsigned long long)received);
    snprintf(tot_s, sizeof(tot_s), "%llu", (unsigned long long)(sent + received));

    const char *xadd_argv[] = {
        "XADD", stream, "MAXLEN", "~", maxlen_s, "*",
        "decision", decision,
        "component", component,
        "host", host,
        "port", port_s,
        "reason", reason,
        "bytes_sent", sent_s,
        "bytes_received", recv_s,
        "internal", "0"
    };
    const char *exp_argv[] = {"EXPIRE", stream, "7200"};
    const char *incr_argv[] = {"INCR", ctr_key};
    const char *incrby_argv[] = {"INCRBY", bytes_key, tot_s};

    bool has_bytes = (sent > 0 || received > 0);
    size_t replies = has_bytes ? 4U : 3U;

    pthread_mutex_lock(&r->mu);
    for (int attempt = 0; attempt < 2; attempt++) {
        if (!redis_ensure_connected_locked(r)) break;
        wbuf_t wb = {NULL, 0, 0};
        bool ok = resp_append_cmd(&wb, xadd_argv, sizeof(xadd_argv) / sizeof(xadd_argv[0])) &&
                  resp_append_cmd(&wb, exp_argv, 3U) &&
                  resp_append_cmd(&wb, incr_argv, 2U);
        if (ok && has_bytes) {
            ok = resp_append_cmd(&wb, incrby_argv, 3U);
        }
        bool flushed = ok && write_all(r->fd, wb.data, wb.len);
        free(wb.data);
        if (!flushed) {
            redis_close_locked(r);
            continue;
        }
        rbuf_t rb;
        memset(&rb, 0, sizeof(rb));
        rb.fd = r->fd;
        bool all_ok = true;
        for (size_t i = 0; i < replies; i++) {
            if (!read_reply_skip(&rb, 0)) {
                all_ok = false;
                break;
            }
        }
        if (all_ok) {
            pthread_mutex_unlock(&r->mu);
            return;
        }
        redis_close_locked(r);
    }
    pthread_mutex_unlock(&r->mu);
}

ionosphere_redis_t *ionosphere_redis_create(const char *url) {
    ionosphere_redis_t *r = (ionosphere_redis_t *)calloc(1, sizeof(*r));
    if (r == NULL) return NULL;
    pthread_mutex_init(&r->mu, NULL);
    r->fd = -1;
    r->valid_cfg = ionosphere_redis_parse_url(url, &r->cfg);
    if (!r->valid_cfg) {
        ionosphere_log(IONOSPHERE_LOG_ERROR, "invalid REDIS_URL (failing closed on policy reads)");
    }
    return r;
}

void ionosphere_redis_destroy(ionosphere_redis_t *r) {
    if (r == NULL) return;
    pthread_mutex_lock(&r->mu);
    redis_close_locked(r);
    pthread_mutex_unlock(&r->mu);
    pthread_mutex_destroy(&r->mu);
    ionosphere_secure_zero(r->cfg.password, sizeof(r->cfg.password));
    free(r);
}

ionosphere_store_t ionosphere_redis_as_store(ionosphere_redis_t *r) {
    ionosphere_store_t s;
    memset(&s, 0, sizeof(s));
    s.ctx = r;
    s.get = store_get;
    s.incrby = store_incrby;
    s.setex = store_setex;
    s.record_event = store_record_event;
    return s;
}
