#define _POSIX_C_SOURCE 200809L

#include "ionosphere/config.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int g_log_level = IONOSPHERE_LOG_INFO;

void ionosphere_log_set_level(int level) {
    g_log_level = level;
}

void ionosphere_log(int level, const char *fmt, ...) {
    if (level < g_log_level) {
        return;
    }
    const char *tag = "INFO";
    switch (level) {
        case IONOSPHERE_LOG_DEBUG: tag = "DEBUG"; break;
        case IONOSPHERE_LOG_INFO:  tag = "INFO";  break;
        case IONOSPHERE_LOG_WARN:  tag = "WARN";  break;
        case IONOSPHERE_LOG_ERROR: tag = "ERROR"; break;
        default: break;
    }
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_buf;
    char tstr[32];
    if (gmtime_r(&ts.tv_sec, &tm_buf) != NULL) {
        (void)strftime(tstr, sizeof(tstr), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
    } else {
        snprintf(tstr, sizeof(tstr), "0");
    }
    char line[2048];
    int pfx = snprintf(line, sizeof(line), "%s %s ionosphere: ", tstr, tag);
    size_t pos = 0;
    if (pfx > 0) {
        pos = ((size_t)pfx < sizeof(line) - 1U) ? (size_t)pfx : (sizeof(line) - 2U);
    }
    va_list ap;
    va_start(ap, fmt);
    int body = vsnprintf(line + pos, sizeof(line) - pos - 1U, fmt, ap);
    va_end(ap);
    if (body > 0) {
        size_t avail = sizeof(line) - pos - 2U;
        pos += ((size_t)body < avail) ? (size_t)body : avail;
    }
    line[pos++] = '\n';
    (void)fwrite(line, 1U, pos, stderr);
    fflush(stderr);
}

uint64_t ionosphere_monotonic_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    if (ts.tv_sec < 0) {
        return 0U;
    }
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)(ts.tv_nsec / 1000000L);
}

bool ionosphere_consttime_eq(const char *a, size_t alen, const char *b, size_t blen) {
    if (a == NULL || b == NULL) {
        return false;
    }
    size_t max_len = alen > blen ? alen : blen;
    uint8_t diff = (uint8_t)((alen != blen) ? 1U : 0U);
    for (size_t i = 0; i < max_len; i++) {
        uint8_t ca = (i < alen) ? (uint8_t)a[i] : 0U;
        uint8_t cb = (i < blen) ? (uint8_t)b[i] : 0U;
        diff |= (uint8_t)(ca ^ cb);
    }
    return diff == 0U;
}

void ionosphere_secure_zero(void *p, size_t n) {
    if (p == NULL || n == 0) return;
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) {
        vp[i] = 0U;
    }
}

void ionosphere_set_cloexec(int fd) {
    if (fd < 0) return;
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

static void copy_str(char *dst, size_t cap, const char *src) {
    if (cap == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1U;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static uint64_t env_u64(const char *name, uint64_t def) {
    const char *v = getenv(name);
    if (v == NULL || v[0] == '\0') {
        return def;
    }
    if (v[0] == '-') {
        return def;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(v, &end, 10);
    if (errno != 0 || end == v || *end != '\0') {
        return def;
    }
    return (uint64_t)parsed;
}

static uint16_t env_port(const char *name, uint16_t def) {
    uint64_t v = env_u64(name, (uint64_t)def);
    if (v == 0 || v > 65535U) {
        return def;
    }
    return (uint16_t)v;
}

static double env_double(const char *name, double def) {
    const char *v = getenv(name);
    if (v == NULL || v[0] == '\0') {
        return def;
    }
    errno = 0;
    char *end = NULL;
    double parsed = strtod(v, &end);
    if (errno != 0 || end == v || *end != '\0' || parsed < 0.0) {
        return def;
    }
    return parsed;
}

static int parse_log_level(const char *v) {
    if (v == NULL || v[0] == '\0') {
        return IONOSPHERE_LOG_INFO;
    }
    char buf[16];
    size_t i = 0;
    for (; v[i] != '\0' && i + 1U < sizeof(buf); i++) {
        uint8_t c = (uint8_t)v[i];
        if (c >= (uint8_t)'a' && c <= (uint8_t)'z') {
            c = (uint8_t)(c - ((uint8_t)'a' - (uint8_t)'A'));
        }
        buf[i] = (char)c;
    }
    buf[i] = '\0';
    if (strcmp(buf, "DEBUG") == 0) return IONOSPHERE_LOG_DEBUG;
    if (strcmp(buf, "INFO") == 0) return IONOSPHERE_LOG_INFO;
    if (strcmp(buf, "WARNING") == 0 || strcmp(buf, "WARN") == 0) return IONOSPHERE_LOG_WARN;
    if (strcmp(buf, "ERROR") == 0 || strcmp(buf, "CRITICAL") == 0) return IONOSPHERE_LOG_ERROR;
    return IONOSPHERE_LOG_INFO;
}

void ionosphere_config_defaults(ionosphere_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    copy_str(cfg->redis_url, sizeof(cfg->redis_url), "redis://redis:6379/0");
    cfg->admin_token[0] = '\0';
    cfg->platform_cidrs[0] = '\0';
    cfg->admin_port = 8771U;
    cfg->dns_port = 53U;
    cfg->l4_port = 8472U;
    cfg->metrics_port = 9110U;
    cfg->synthetic_per_run = 16U;
    cfg->max_l4_connections = 200U;
    cfg->max_l4_per_run = 32U;
    cfg->l4_idle_timeout_sec = 300U;
    cfg->upstream_timeout_sec = 20U;
    cfg->policy_cache_sec = 5.0;
    cfg->dns_max_queries = 20000U;
    cfg->dns_max_distinct_names = 2000U;
    cfg->dns_max_names_per_parent = 500U;
    cfg->dns_bytes_flush_threshold = 4096U;
    cfg->events_maxlen = 2000U;
    cfg->denials_maxlen = 5000U;
    cfg->meter_flush_bytes = 1024U * 1024U;
    cfg->log_level = IONOSPHERE_LOG_INFO;
}

void ionosphere_config_load_env(ionosphere_config_t *cfg) {
    ionosphere_config_defaults(cfg);
    const char *v = getenv("REDIS_URL");
    if (v != NULL && v[0] != '\0') {
        copy_str(cfg->redis_url, sizeof(cfg->redis_url), v);
    }
    v = getenv("NET_GUARD_ADMIN_TOKEN");
    if (v != NULL) {
        copy_str(cfg->admin_token, sizeof(cfg->admin_token), v);
    }
    v = getenv(IONOSPHERE_PLATFORM_CIDRS);
    if (v != NULL) {
        copy_str(cfg->platform_cidrs, sizeof(cfg->platform_cidrs), v);
    }
    cfg->admin_port = env_port("NET_GUARD_ADMIN_PORT", cfg->admin_port);
    cfg->dns_port = env_port("NET_GUARD_DNS_PORT", cfg->dns_port);
    cfg->l4_port = env_port("NET_GUARD_L4_PORT", cfg->l4_port);
    cfg->metrics_port = env_port("NET_GUARD_METRICS_PORT", cfg->metrics_port);
    uint64_t syn = env_u64("NET_GUARD_SYNTHETIC_PER_RUN", cfg->synthetic_per_run);
    cfg->synthetic_per_run = (syn <= 65536U) ? (uint32_t)syn : 65536U;
    uint64_t maxc = env_u64("NET_GUARD_MAX_CONNECTIONS", cfg->max_l4_connections);
    cfg->max_l4_connections = (maxc >= 1U && maxc <= 65536U) ? (uint32_t)maxc : 200U;
    uint64_t maxp = env_u64("NET_GUARD_MAX_CONNECTIONS_PER_RUN", cfg->max_l4_per_run);
    if (maxp >= 1U && maxp <= cfg->max_l4_connections) {
        cfg->max_l4_per_run = (uint32_t)maxp;
    } else {
        cfg->max_l4_per_run = (cfg->max_l4_connections < 32U) ? cfg->max_l4_connections : 32U;
    }
    uint64_t idle = env_u64("NET_GUARD_IDLE_TIMEOUT", cfg->l4_idle_timeout_sec);
    cfg->l4_idle_timeout_sec = (idle >= 1U && idle <= 86400U) ? (uint32_t)idle : 300U;
    double up = env_double("NET_GUARD_UPSTREAM_TIMEOUT", (double)cfg->upstream_timeout_sec);
    cfg->upstream_timeout_sec = (up >= 1.0 && up <= 3600.0) ? (uint32_t)up : 20U;
    cfg->policy_cache_sec = env_double("NET_GUARD_POLICY_CACHE_SECONDS", cfg->policy_cache_sec);
    cfg->dns_max_queries = env_u64("NET_GUARD_DNS_MAX_QUERIES", cfg->dns_max_queries);
    cfg->dns_max_distinct_names = env_u64("NET_GUARD_DNS_MAX_DISTINCT_NAMES", cfg->dns_max_distinct_names);
    cfg->dns_max_names_per_parent = env_u64("NET_GUARD_DNS_MAX_NAMES_PER_PARENT", cfg->dns_max_names_per_parent);
    cfg->dns_bytes_flush_threshold = env_u64("NET_GUARD_DNS_BYTES_FLUSH", cfg->dns_bytes_flush_threshold);
    cfg->events_maxlen = env_u64("NET_GUARD_EVENTS_MAXLEN", cfg->events_maxlen);
    cfg->denials_maxlen = env_u64("NET_GUARD_DENIALS_MAXLEN", cfg->denials_maxlen);
    cfg->meter_flush_bytes = env_u64("NET_GUARD_METER_FLUSH_BYTES", cfg->meter_flush_bytes);
    cfg->log_level = parse_log_level(getenv("LOG_LEVEL"));
    ionosphere_log_set_level(cfg->log_level);
}
