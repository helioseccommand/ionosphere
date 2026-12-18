#ifndef IONOSPHERE_CONFIG_H
#define IONOSPHERE_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IONOSPHERE_POLICY_PREFIX    "agent:egress:policy:"
#define IONOSPHERE_EVENTS_PREFIX    "agent:egress:events:"
#define IONOSPHERE_DENIALS_PREFIX   "agent:egress:denied:"
#define IONOSPHERE_COUNTER_PREFIX   "agent:egress:"
#define IONOSPHERE_CANCEL_PREFIX    "agent:run:cancel:"
#define IONOSPHERE_EGRESS_CAP       "egress_cap"
#define IONOSPHERE_PLATFORM_CIDRS   "NET_GUARD_PLATFORM_CIDRS"
#define IONOSPHERE_PLATFORM_DENY    "AGENT_PLATFORM_DENY_CIDRS"

#define IONOSPHERE_LOG_DEBUG 0
#define IONOSPHERE_LOG_INFO  1
#define IONOSPHERE_LOG_WARN  2
#define IONOSPHERE_LOG_ERROR 3

typedef struct {
    char redis_url[1024];
    char admin_token[512];
    char platform_cidrs[2048];
    uint16_t admin_port;
    uint16_t dns_port;
    uint16_t l4_port;
    uint16_t metrics_port;
    uint32_t synthetic_per_run;
    uint32_t max_l4_connections;
    uint32_t max_l4_per_run;
    uint32_t l4_idle_timeout_sec;
    uint32_t upstream_timeout_sec;
    double policy_cache_sec;
    uint64_t dns_max_queries;
    uint64_t dns_max_distinct_names;
    uint64_t dns_max_names_per_parent;
    uint64_t dns_bytes_flush_threshold;
    uint64_t events_maxlen;
    uint64_t denials_maxlen;
    uint64_t meter_flush_bytes;
    int log_level;
} ionosphere_config_t;

void ionosphere_config_defaults(ionosphere_config_t *cfg);
void ionosphere_config_load_env(ionosphere_config_t *cfg);

void ionosphere_log_set_level(int level);
void ionosphere_log(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

uint64_t ionosphere_monotonic_ms(void);
bool ionosphere_consttime_eq(const char *a, size_t alen, const char *b, size_t blen);
void ionosphere_secure_zero(void *p, size_t n);
void ionosphere_set_cloexec(int fd);

#endif /* IONOSPHERE_CONFIG_H */
