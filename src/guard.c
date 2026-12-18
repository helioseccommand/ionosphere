#define _POSIX_C_SOURCE 200809L

#include "ionosphere/guard.h"
#include "ionosphere/json.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* ---- Simple chained string set ---- */
#define STRSET_BUCKETS           256U
#define MAX_LOGGED_NAMES_PER_RUN 2048U
#define MAX_ONION_LOGGED_PER_RUN 64U

typedef struct strnode {
    char *s;
    size_t len;
    struct strnode *next;
} strnode_t;

typedef struct {
    strnode_t *buckets[STRSET_BUCKETS];
    size_t count;
} strset_t;

static uint32_t fnv1a(const char *s, size_t len) {
    uint32_t h = 2166136261U;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619U;
    }
    return h;
}

static bool strset_contains(const strset_t *set, const char *s, size_t len) {
    uint32_t b = fnv1a(s, len) & (STRSET_BUCKETS - 1U);
    for (const strnode_t *n = set->buckets[b]; n != NULL; n = n->next) {
        if (n->len == len && memcmp(n->s, s, len) == 0) return true;
    }
    return false;
}

static bool strset_add(strset_t *set, const char *s, size_t len) {
    if (strset_contains(set, s, len)) return false;
    strnode_t *n = (strnode_t *)malloc(sizeof(*n));
    if (n == NULL) return false;
    n->s = (char *)malloc(len + 1U);
    if (n->s == NULL) {
        free(n);
        return false;
    }
    if (len > 0) memcpy(n->s, s, len);
    n->s[len] = '\0';
    n->len = len;
    uint32_t b = fnv1a(s, len) & (STRSET_BUCKETS - 1U);
    n->next = set->buckets[b];
    set->buckets[b] = n;
    set->count++;
    return true;
}

static bool strset_add_capped(strset_t *set, const char *s, size_t len,
                              size_t max_entries, bool *out_capped) {
    if (out_capped != NULL) *out_capped = false;
    if (max_entries > 0 && set->count >= max_entries) {
        if (out_capped != NULL) *out_capped = true;
        return false;
    }
    return strset_add(set, s, len);
}

static void strset_free(strset_t *set) {
    for (size_t i = 0; i < STRSET_BUCKETS; i++) {
        strnode_t *n = set->buckets[i];
        while (n != NULL) {
            strnode_t *next = n->next;
            free(n->s);
            free(n);
            n = next;
        }
        set->buckets[i] = NULL;
    }
    set->count = 0;
}

typedef struct {
    char *parent;
    size_t count;
} parent_count_t;

typedef struct {
    char *hostname;
    size_t hostname_len;
    char ip[INET_ADDRSTRLEN];
    char **ports;
    size_t port_count;
} host_binding_t;

typedef struct {
    char *host;
    char ip[INET_ADDRSTRLEN];
} static_host_t;

typedef struct {
    char run_id[80];
    ionosphere_cidr_t subnet;
    char iface[64];
    char own_address[INET_ADDRSTRLEN];
    char **pool;
    size_t pool_count;
    char **free_ips;
    size_t free_count;
    host_binding_t *bindings;
    size_t binding_count;
    size_t binding_cap;
    static_host_t *hosts;
    size_t host_count;
    strset_t logged;
    strset_t onion_logged;

    uint64_t queries;
    strset_t names;
    parent_count_t *parents;
    size_t parent_count;
    size_t parent_cap;
    bool budget_exhausted;
    uint64_t pending_bytes;
} run_binding_t;

typedef struct {
    char run_id[80];
    uint64_t fetched_ms;
    ionosphere_policy_t policy;
    bool has_max_bytes;
    uint64_t max_bytes;
} policy_entry_t;

typedef struct {
    uint64_t dns_allowed;
    uint64_t dns_blocked;
    uint64_t l4_allowed;
    uint64_t l4_blocked;
    uint64_t bytes_up;
    uint64_t bytes_down;
    uint64_t dns_bytes;
    uint64_t budget_exhausted;
    uint64_t runs_attached;
} metrics_t;

typedef struct {
    char run_id[80];
    uint32_t count;
} l4_run_count_t;

typedef struct {
    char run_id[80];
    uint64_t inflight;
    uint64_t redis_total;
} l4_bytes_t;

struct ionosphere_guard {
    ionosphere_config_t cfg;
    ionosphere_store_t store;
    ionosphere_netprog_t netprog;
    ionosphere_resolve_fn resolve_fn;
    void *resolve_ctx;

    pthread_mutex_t mu;
    ionosphere_cidr_t *platform_nets;
    size_t platform_net_count;

    run_binding_t **runs;
    size_t run_count;
    size_t run_cap;

    policy_entry_t *policies;
    size_t policy_count;
    size_t policy_cap;

    pthread_mutex_t l4_mu;
    pthread_cond_t l4_cv;
    uint32_t active_l4;
    l4_run_count_t *l4_by_run;
    size_t l4_by_run_count;
    size_t l4_by_run_cap;
    l4_bytes_t *l4_bytes;
    size_t l4_bytes_count;
    size_t l4_bytes_cap;
    volatile sig_atomic_t stopping;

    pthread_mutex_t metrics_mu;
    metrics_t metrics;
};

static char *dup_str(const char *s, size_t n) {
    char *out = (char *)malloc(n + 1U);
    if (out != NULL) {
        if (n > 0) memcpy(out, s, n);
        out[n] = '\0';
    }
    return out;
}

static size_t default_resolver(void *ctx, const char *host, int family, char ***out_ips) {
    (void)ctx;
    *out_ips = NULL;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, NULL, &hints, &res) != 0) {
        return 0;
    }
    size_t count = 0;
    size_t cap = 0;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        char buf[INET6_ADDRSTRLEN];
        const void *src = NULL;
        if (ai->ai_family == AF_INET) {
            src = &((const struct sockaddr_in *)ai->ai_addr)->sin_addr;
        } else if (ai->ai_family == AF_INET6) {
            src = &((const struct sockaddr_in6 *)ai->ai_addr)->sin6_addr;
        } else {
            continue;
        }
        if (inet_ntop(ai->ai_family, src, buf, sizeof(buf)) == NULL) continue;
        bool dup = false;
        for (size_t i = 0; i < count; i++) {
            if (strcmp((*out_ips)[i], buf) == 0) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        if (count == cap) {
            size_t ncap = (cap == 0) ? 8U : (cap * 2U);
            char **nl = (char **)realloc(*out_ips, ncap * sizeof(*nl));
            if (nl == NULL) break;
            *out_ips = nl;
            cap = ncap;
        }
        (*out_ips)[count] = dup_str(buf, strlen(buf));
        if ((*out_ips)[count] != NULL) count++;
    }
    freeaddrinfo(res);
    return count;
}

static void free_run_binding(run_binding_t *rb) {
    if (rb == NULL) return;
    ionosphere_free_str_list(rb->pool, rb->pool_count);
    ionosphere_free_str_list(rb->free_ips, rb->free_count);
    if (rb->bindings != NULL) {
        for (size_t i = 0; i < rb->binding_count; i++) {
            free(rb->bindings[i].hostname);
            ionosphere_free_str_list(rb->bindings[i].ports, rb->bindings[i].port_count);
        }
        free(rb->bindings);
    }
    if (rb->hosts != NULL) {
        for (size_t i = 0; i < rb->host_count; i++) {
            free(rb->hosts[i].host);
        }
        free(rb->hosts);
    }
    strset_free(&rb->logged);
    strset_free(&rb->onion_logged);
    strset_free(&rb->names);
    if (rb->parents != NULL) {
        for (size_t i = 0; i < rb->parent_count; i++) {
            free(rb->parents[i].parent);
        }
        free(rb->parents);
    }
    free(rb);
}

ionosphere_guard_t *ionosphere_guard_create(
    const ionosphere_config_t *cfg,
    ionosphere_store_t store,
    ionosphere_netprog_t netprog
) {
    ionosphere_guard_t *g = (ionosphere_guard_t *)calloc(1, sizeof(*g));
    if (g == NULL) return NULL;
    g->cfg = *cfg;
    g->store = store;
    g->netprog = netprog;
    g->resolve_fn = default_resolver;
    g->resolve_ctx = NULL;
    pthread_mutex_init(&g->mu, NULL);
    pthread_mutex_init(&g->l4_mu, NULL);
    pthread_cond_init(&g->l4_cv, NULL);
    pthread_mutex_init(&g->metrics_mu, NULL);
    return g;
}

void ionosphere_guard_request_stop(ionosphere_guard_t *g) {
    if (g == NULL) return;
    pthread_mutex_lock(&g->l4_mu);
    g->stopping = 1;
    pthread_cond_broadcast(&g->l4_cv);
    pthread_mutex_unlock(&g->l4_mu);
}

void ionosphere_guard_destroy(ionosphere_guard_t *g) {
    if (g == NULL) return;
    for (size_t i = 0; i < g->run_count; i++) {
        free_run_binding(g->runs[i]);
    }
    free(g->runs);
    for (size_t i = 0; i < g->policy_count; i++) {
        ionosphere_policy_free(&g->policies[i].policy);
    }
    free(g->policies);
    free(g->platform_nets);
    free(g->l4_by_run);
    free(g->l4_bytes);
    pthread_mutex_destroy(&g->mu);
    pthread_mutex_destroy(&g->l4_mu);
    pthread_cond_destroy(&g->l4_cv);
    pthread_mutex_destroy(&g->metrics_mu);
    ionosphere_secure_zero(g->cfg.admin_token, sizeof(g->cfg.admin_token));
    ionosphere_secure_zero(g->cfg.redis_url, sizeof(g->cfg.redis_url));
    free(g);
}

const ionosphere_config_t *ionosphere_guard_config(const ionosphere_guard_t *g) {
    return &g->cfg;
}

void ionosphere_guard_set_resolver(ionosphere_guard_t *g, ionosphere_resolve_fn fn, void *ctx) {
    pthread_mutex_lock(&g->mu);
    g->resolve_fn = (fn != NULL) ? fn : default_resolver;
    g->resolve_ctx = ctx;
    pthread_mutex_unlock(&g->mu);
}

/* ---- Lookup helpers (caller holds g->mu) ---- */

static run_binding_t *find_run_by_id_locked(ionosphere_guard_t *g, const char *run_id) {
    for (size_t i = 0; i < g->run_count; i++) {
        if (strcmp(g->runs[i]->run_id, run_id) == 0) return g->runs[i];
    }
    return NULL;
}

static run_binding_t *find_run_by_ip_locked(ionosphere_guard_t *g, const char *ip_str) {
    ionosphere_ip_t ip;
    if (!ionosphere_ip_parse(ip_str, &ip)) return NULL;
    for (size_t i = 0; i < g->run_count; i++) {
        if (ionosphere_cidr_contains(&g->runs[i]->subnet, &ip)) {
            return g->runs[i];
        }
    }
    return NULL;
}

static host_binding_t *find_binding_by_host(run_binding_t *rb, const char *host, size_t len) {
    for (size_t i = 0; i < rb->binding_count; i++) {
        if (rb->bindings[i].hostname_len == len &&
            memcmp(rb->bindings[i].hostname, host, len) == 0) {
            return &rb->bindings[i];
        }
    }
    return NULL;
}

static host_binding_t *find_binding_by_ip(run_binding_t *rb, const char *ip) {
    for (size_t i = 0; i < rb->binding_count; i++) {
        if (strcmp(rb->bindings[i].ip, ip) == 0) {
            return &rb->bindings[i];
        }
    }
    return NULL;
}

static bool add_binding_entry(run_binding_t *rb, const char *host, size_t host_len,
                              const char *ip, char *const *ports, size_t port_count) {
    if (rb->binding_count == rb->binding_cap) {
        size_t ncap = (rb->binding_cap == 0) ? 8U : (rb->binding_cap * 2U);
        host_binding_t *nb = (host_binding_t *)realloc(rb->bindings, ncap * sizeof(*nb));
        if (nb == NULL) return false;
        rb->bindings = nb;
        rb->binding_cap = ncap;
    }
    host_binding_t *e = &rb->bindings[rb->binding_count];
    memset(e, 0, sizeof(*e));
    e->hostname = dup_str(host, host_len);
    if (e->hostname == NULL) return false;
    e->hostname_len = host_len;
    snprintf(e->ip, sizeof(e->ip), "%s", ip);
    if (port_count > 0) {
        e->ports = (char **)calloc(port_count, sizeof(*e->ports));
        if (e->ports == NULL) {
            free(e->hostname);
            return false;
        }
        for (size_t i = 0; i < port_count; i++) {
            e->ports[i] = dup_str(ports[i], strlen(ports[i]));
            if (e->ports[i] == NULL) {
                ionosphere_free_str_list(e->ports, i);
                free(e->hostname);
                return false;
            }
        }
        e->port_count = port_count;
    }
    rb->binding_count++;
    return true;
}

/* ---- Platform networks ---- */

bool ionosphere_guard_snapshot_platform_networks(ionosphere_guard_t *g) {
    ionosphere_cidr_t *configured = NULL;
    size_t cfg_count = ionosphere_parse_cidr_list(g->cfg.platform_cidrs, &configured);

    ionosphere_ifaddr_t *ifaddrs = NULL;
    size_t if_count = 0;
    int rc = -1;
    if (g->netprog.list_ipv4_addrs != NULL) {
        rc = g->netprog.list_ipv4_addrs(g->netprog.ctx, &ifaddrs, &if_count);
    }

    bool scan_ok = (rc >= 0);
    size_t total = cfg_count;
    if (rc >= 0 && if_count > 0) {
        ionosphere_cidr_t *merged = (ionosphere_cidr_t *)realloc(
            configured, (cfg_count + if_count) * sizeof(*merged)
        );
        if (merged != NULL) {
            configured = merged;
            for (size_t i = 0; i < if_count; i++) {
                ionosphere_cidr_t c;
                if (ionosphere_cidr_parse(ifaddrs[i].cidr, &c)) {
                    configured[total++] = c;
                }
            }
        } else {
            scan_ok = false;
            ionosphere_log(IONOSPHERE_LOG_ERROR,
                           "out of memory merging platform networks; using configured CIDRs only");
        }
    } else if (rc < 0) {
        ionosphere_log(IONOSPHERE_LOG_ERROR,
                       "could not enumerate platform networks; using configured CIDRs only");
    }
    free(ifaddrs);

    pthread_mutex_lock(&g->mu);
    free(g->platform_nets);
    g->platform_nets = configured;
    g->platform_net_count = total;
    pthread_mutex_unlock(&g->mu);

    ionosphere_log(IONOSPHERE_LOG_INFO, "snapshotted %zu platform network(s)", total);
    return scan_ok;
}

static bool is_platform_address_internal(ionosphere_guard_t *g, const char *ip_str,
                                         bool scope_to_caller, const char *caller_run_id) {
    ionosphere_ip_t ip;
    if (!ionosphere_ip_parse(ip_str, &ip)) return true;
    pthread_mutex_lock(&g->mu);
    bool in_own = false;
    bool in_other = false;
    for (size_t i = 0; i < g->run_count; i++) {
        if (ionosphere_cidr_contains_canonical(&g->runs[i]->subnet, &ip)) {
            if (!scope_to_caller ||
                (caller_run_id != NULL && strcmp(g->runs[i]->run_id, caller_run_id) == 0)) {
                in_own = true;
            } else {
                in_other = true;
            }
        }
    }
    if (in_other) {
        pthread_mutex_unlock(&g->mu);
        return true;
    }
    if (in_own) {
        pthread_mutex_unlock(&g->mu);
        return false;
    }
    bool hit = false;
    for (size_t i = 0; i < g->platform_net_count; i++) {
        if (ionosphere_cidr_contains_canonical(&g->platform_nets[i], &ip)) {
            hit = true;
            break;
        }
    }
    pthread_mutex_unlock(&g->mu);
    return hit;
}

bool ionosphere_guard_is_platform_address(ionosphere_guard_t *g, const char *ip_str) {
    return is_platform_address_internal(g, ip_str, false, NULL);
}

bool ionosphere_guard_is_platform_address_for_run(ionosphere_guard_t *g, const char *ip_str,
                                                  const char *caller_run_id) {
    return is_platform_address_internal(g, ip_str, true, caller_run_id);
}

/* ---- Accounting / Redis helpers ---- */

static void record_event(
    ionosphere_guard_t *g,
    const char *run_id,
    const char *decision,
    const char *host,
    uint16_t port,
    const char *reason,
    const char *component,
    uint64_t sent,
    uint64_t received
) {
    if (g->store.record_event != NULL) {
        g->store.record_event(
            g->store.ctx, run_id, decision, host, port, reason, component,
            sent, received, g->cfg.events_maxlen, g->cfg.denials_maxlen
        );
    }
    bool blocked = (strcmp(decision, "allowed") != 0);
    bool is_dns = (strcmp(component, "dns") == 0);
    pthread_mutex_lock(&g->metrics_mu);
    if (is_dns) {
        if (blocked) g->metrics.dns_blocked++;
        else g->metrics.dns_allowed++;
    } else {
        if (blocked) g->metrics.l4_blocked++;
        else g->metrics.l4_allowed++;
    }
    pthread_mutex_unlock(&g->metrics_mu);
}

static l4_bytes_t *find_or_add_bytes_locked(ionosphere_guard_t *g, const char *run_id) {
    for (size_t i = 0; i < g->l4_bytes_count; i++) {
        if (strcmp(g->l4_bytes[i].run_id, run_id) == 0) {
            return &g->l4_bytes[i];
        }
    }
    if (g->l4_bytes_count == g->l4_bytes_cap) {
        size_t ncap = (g->l4_bytes_cap == 0) ? 16U : (g->l4_bytes_cap * 2U);
        l4_bytes_t *nl = (l4_bytes_t *)realloc(g->l4_bytes, ncap * sizeof(*nl));
        if (nl == NULL) return NULL;
        g->l4_bytes = nl;
        g->l4_bytes_cap = ncap;
    }
    l4_bytes_t *e = &g->l4_bytes[g->l4_bytes_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->run_id, sizeof(e->run_id), "%s", run_id);
    return e;
}

static void bytes_track_record_redis_total(ionosphere_guard_t *g, const char *run_id, uint64_t total) {
    if (run_id == NULL || run_id[0] == '\0') return;
    pthread_mutex_lock(&g->l4_mu);
    l4_bytes_t *e = find_or_add_bytes_locked(g, run_id);
    if (e != NULL && total > e->redis_total) {
        e->redis_total = total;
    }
    pthread_mutex_unlock(&g->l4_mu);
}

static uint64_t bytes_track_add_inflight(ionosphere_guard_t *g, const char *run_id, uint64_t delta) {
    if (run_id == NULL || run_id[0] == '\0') return delta;
    pthread_mutex_lock(&g->l4_mu);
    l4_bytes_t *e = find_or_add_bytes_locked(g, run_id);
    uint64_t est = delta;
    if (e != NULL) {
        e->inflight += delta;
        est = e->redis_total + e->inflight;
    }
    pthread_mutex_unlock(&g->l4_mu);
    return est;
}

static void bytes_track_commit_inflight(ionosphere_guard_t *g, const char *run_id,
                                        uint64_t delta, bool has_redis_total, uint64_t redis_total) {
    if (run_id == NULL || run_id[0] == '\0') return;
    pthread_mutex_lock(&g->l4_mu);
    for (size_t i = 0; i < g->l4_bytes_count; i++) {
        if (strcmp(g->l4_bytes[i].run_id, run_id) == 0) {
            l4_bytes_t *e = &g->l4_bytes[i];
            e->inflight = (e->inflight >= delta) ? (e->inflight - delta) : 0U;
            if (has_redis_total) {
                if (redis_total > e->redis_total) e->redis_total = redis_total;
            } else {
                e->redis_total += delta;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g->l4_mu);
}

static void bytes_track_remove(ionosphere_guard_t *g, const char *run_id) {
    if (run_id == NULL || run_id[0] == '\0') return;
    pthread_mutex_lock(&g->l4_mu);
    for (size_t i = 0; i < g->l4_bytes_count; i++) {
        if (strcmp(g->l4_bytes[i].run_id, run_id) == 0) {
            g->l4_bytes[i] = g->l4_bytes[g->l4_bytes_count - 1U];
            g->l4_bytes_count--;
            break;
        }
    }
    pthread_mutex_unlock(&g->l4_mu);
}

/* Returns true on hit/miss (setting *out_bytes), false on store error (fail-closed). */
static bool bytes_used(ionosphere_guard_t *g, const char *run_id, uint64_t *out_bytes) {
    *out_bytes = 0;
    if (g->store.get == NULL) return true;
    char key[160];
    snprintf(key, sizeof(key), "%s%s:bytes", IONOSPHERE_COUNTER_PREFIX, run_id);
    char *val = NULL;
    size_t vlen = 0;
    int rc = g->store.get(g->store.ctx, key, &val, &vlen);
    if (rc < 0) {
        return false;
    }
    if (rc == 0 || val == NULL) {
        free(val);
        return true;
    }
    unsigned long long n = strtoull(val, NULL, 10);
    free(val);
    *out_bytes = (uint64_t)n;
    bytes_track_record_redis_total(g, run_id, *out_bytes);
    return true;
}

static bool publish_bytes(ionosphere_guard_t *g, const char *run_id, uint64_t delta,
                          uint64_t *out_total) {
    if (out_total != NULL) *out_total = 0;
    if (g->store.incrby == NULL || delta == 0) return true;
    char key[160];
    snprintf(key, sizeof(key), "%s%s:bytes", IONOSPHERE_COUNTER_PREFIX, run_id);
    uint64_t total = 0;
    if (!g->store.incrby(g->store.ctx, key, delta, &total)) {
        return false;
    }
    if (out_total != NULL) *out_total = total;
    return true;
}

static void trip_byte_cap(ionosphere_guard_t *g, const char *run_id) {
    if (g->store.setex == NULL) return;
    char key[160];
    snprintf(key, sizeof(key), "%s%s", IONOSPHERE_CANCEL_PREFIX, run_id);
    (void)g->store.setex(g->store.ctx, key, 7200U, IONOSPHERE_EGRESS_CAP);
}

static void meter_dns(ionosphere_guard_t *g, const char *run_id, uint64_t size, bool force) {
    if (size > 0) {
        pthread_mutex_lock(&g->metrics_mu);
        g->metrics.dns_bytes += size;
        pthread_mutex_unlock(&g->metrics_mu);
    }
    uint64_t flush_amount = 0;
    pthread_mutex_lock(&g->mu);
    run_binding_t *rb = find_run_by_id_locked(g, run_id);
    if (rb != NULL) {
        rb->pending_bytes += size;
        if (rb->pending_bytes > 0 &&
            (force || rb->pending_bytes >= g->cfg.dns_bytes_flush_threshold)) {
            flush_amount = rb->pending_bytes;
            rb->pending_bytes = 0;
        }
    }
    pthread_mutex_unlock(&g->mu);

    if (flush_amount > 0) {
        (void)publish_bytes(g, run_id, flush_amount, NULL);
    }
}

/* ---- Policy cache ---- */

static void load_policy(ionosphere_guard_t *g, const char *run_id,
                        ionosphere_policy_t *out_pol, bool *out_has_max, uint64_t *out_max) {
    uint64_t now = ionosphere_monotonic_ms();
    uint64_t ttl_ms = (uint64_t)(g->cfg.policy_cache_sec * 1000.0);

    pthread_mutex_lock(&g->mu);
    for (size_t i = 0; i < g->policy_count; i++) {
        if (strcmp(g->policies[i].run_id, run_id) == 0) {
            if (now >= g->policies[i].fetched_ms && (now - g->policies[i].fetched_ms) < ttl_ms) {
                (void)ionosphere_policy_clone(&g->policies[i].policy, out_pol);
                *out_has_max = g->policies[i].has_max_bytes;
                *out_max = g->policies[i].max_bytes;
                pthread_mutex_unlock(&g->mu);
                return;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g->mu);

    ionosphere_policy_init_deny(out_pol);
    *out_has_max = false;
    *out_max = 0;

    if (g->store.get != NULL) {
        char key[160];
        snprintf(key, sizeof(key), "%s%s", IONOSPHERE_POLICY_PREFIX, run_id);
        char *blob = NULL;
        size_t blen = 0;
        if (g->store.get(g->store.ctx, key, &blob, &blen) == 1 && blob != NULL) {
            json_val_t *root = json_parse(blob, blen);
            if (root != NULL && root->type == JSON_OBJECT) {
                const json_val_t *pobj = json_obj_get(root, "policy");
                if (pobj != NULL && pobj->type == JSON_OBJECT) {
                    ionosphere_policy_free(out_pol);
                    ionosphere_policy_from_json(pobj, out_pol);
                }
                const json_val_t *mb = json_obj_get(root, "max_egress_bytes");
                if (mb != NULL && mb->type == JSON_INT && mb->u.i >= 0) {
                    *out_has_max = true;
                    *out_max = (uint64_t)mb->u.i;
                }
            }
            json_free(root);
            free(blob);
        }
    }

    pthread_mutex_lock(&g->mu);
    policy_entry_t *slot = NULL;
    for (size_t i = 0; i < g->policy_count; i++) {
        if (strcmp(g->policies[i].run_id, run_id) == 0) {
            slot = &g->policies[i];
            ionosphere_policy_free(&slot->policy);
            break;
        }
    }
    if (slot == NULL) {
        if (g->policy_count == g->policy_cap) {
            size_t ncap = (g->policy_cap == 0) ? 16U : (g->policy_cap * 2U);
            policy_entry_t *np = (policy_entry_t *)realloc(g->policies, ncap * sizeof(*np));
            if (np != NULL) {
                g->policies = np;
                g->policy_cap = ncap;
            }
        }
        if (g->policy_count < g->policy_cap) {
            slot = &g->policies[g->policy_count++];
            memset(slot, 0, sizeof(*slot));
            snprintf(slot->run_id, sizeof(slot->run_id), "%s", run_id);
        }
    }
    if (slot != NULL) {
        slot->fetched_ms = now;
        (void)ionosphere_policy_clone(out_pol, &slot->policy);
        slot->has_max_bytes = *out_has_max;
        slot->max_bytes = *out_max;
    }
    pthread_mutex_unlock(&g->mu);
}

/* ---- DNS budget ---- */

static size_t parent_zone(const char *name, size_t len, char *out, size_t cap) {
    size_t start = 0;
    size_t end = len;
    while (start < end && name[start] == '.') start++;
    while (end > start && name[end - 1U] == '.') end--;
    /* Find second-to-last dot */
    size_t dots = 0;
    size_t pstart = start;
    for (size_t i = end; i > start; i--) {
        if (name[i - 1U] == '.') {
            dots++;
            if (dots == 2U) {
                pstart = i;
                break;
            }
        }
    }
    size_t plen = (dots >= 1U) ? (end - pstart) : len;
    const char *src = (dots >= 1U) ? (name + pstart) : name;
    if (plen >= cap) plen = cap - 1U;
    if (plen > 0) memcpy(out, src, plen);
    out[plen] = '\0';
    return plen;
}

static bool charge_query_locked(ionosphere_guard_t *g, run_binding_t *rb,
                                const char *name, size_t name_len,
                                char *reason_buf, size_t reason_cap) {
    rb->queries++;
    if (rb->queries > g->cfg.dns_max_queries) {
        snprintf(reason_buf, reason_cap, "resolver budget exhausted (%llu queries)",
                 (unsigned long long)g->cfg.dns_max_queries);
        return false;
    }
    if (!strset_contains(&rb->names, name, name_len)) {
        if (rb->names.count >= g->cfg.dns_max_distinct_names) {
            snprintf(reason_buf, reason_cap, "resolver budget exhausted (%llu distinct names)",
                     (unsigned long long)g->cfg.dns_max_distinct_names);
            return false;
        }
        char pzone[DNS_MAX_NAME_LEN + 1U];
        size_t pzone_len = parent_zone(name, name_len, pzone, sizeof(pzone));
        parent_count_t *pc = NULL;
        for (size_t i = 0; i < rb->parent_count; i++) {
            if (strcmp(rb->parents[i].parent, pzone) == 0) {
                pc = &rb->parents[i];
                break;
            }
        }
        if (pc != NULL && pc->count >= g->cfg.dns_max_names_per_parent) {
            char shown_pzone[DNS_MAX_NAME_LEN * 4U + 1U];
            ionosphere_shown_name(pzone, pzone_len, shown_pzone, sizeof(shown_pzone));
            snprintf(reason_buf, reason_cap,
                     "resolver budget exhausted (%llu distinct names under '%s')",
                     (unsigned long long)g->cfg.dns_max_names_per_parent, shown_pzone);
            return false;
        }
        if (pc == NULL) {
            if (g->cfg.dns_max_names_per_parent == 0) {
                char shown_pzone[DNS_MAX_NAME_LEN * 4U + 1U];
                ionosphere_shown_name(pzone, pzone_len, shown_pzone, sizeof(shown_pzone));
                snprintf(reason_buf, reason_cap,
                         "resolver budget exhausted (0 distinct names under '%s')", shown_pzone);
                return false;
            }
            if (rb->parent_count == rb->parent_cap) {
                size_t ncap = (rb->parent_cap == 0) ? 16U : (rb->parent_cap * 2U);
                parent_count_t *np = (parent_count_t *)realloc(rb->parents, ncap * sizeof(*np));
                if (np != NULL) {
                    rb->parents = np;
                    rb->parent_cap = ncap;
                }
            }
            if (rb->parent_count < rb->parent_cap) {
                char *pdup = dup_str(pzone, strlen(pzone));
                if (pdup != NULL) {
                    pc = &rb->parents[rb->parent_count++];
                    pc->parent = pdup;
                    pc->count = 0;
                }
            }
        }
        (void)strset_add(&rb->names, name, name_len);
        if (pc != NULL) pc->count++;
    }
    return true;
}

/* ---- Synthetic IP binding ---- */

static bool bind_hostname(ionosphere_guard_t *g, const char *run_id, const char *hostname,
                          const ionosphere_policy_t *policy, char *out_ip, size_t out_cap) {
    size_t hlen = strlen(hostname);
    char iface[64];
    char own_addr[INET_ADDRSTRLEN];
    uint8_t prefix = 0;

    pthread_mutex_lock(&g->mu);
    run_binding_t *rb = find_run_by_id_locked(g, run_id);
    if (rb == NULL) {
        pthread_mutex_unlock(&g->mu);
        return false;
    }
    host_binding_t *existing = find_binding_by_host(rb, hostname, hlen);
    if (existing != NULL) {
        snprintf(out_ip, out_cap, "%s", existing->ip);
        pthread_mutex_unlock(&g->mu);
        return true;
    }
    snprintf(iface, sizeof(iface), "%s", rb->iface);
    snprintf(own_addr, sizeof(own_addr), "%s", rb->own_address);
    prefix = rb->subnet.prefix;
    pthread_mutex_unlock(&g->mu);

    char **ports = NULL;
    size_t port_count = ionosphere_policy_granted_port_specs(policy, hostname, &ports);
    if (port_count == 0) {
        ionosphere_free_str_list(ports, port_count);
        return false;
    }

    char target[64];
    snprintf(target, sizeof(target), "%s:%u", own_addr, (unsigned)g->cfg.l4_port);

    for (;;) {
        char candidate[INET_ADDRSTRLEN];
        pthread_mutex_lock(&g->mu);
        rb = find_run_by_id_locked(g, run_id);
        if (rb == NULL) {
            pthread_mutex_unlock(&g->mu);
            ionosphere_free_str_list(ports, port_count);
            return false;
        }
        existing = find_binding_by_host(rb, hostname, hlen);
        if (existing != NULL) {
            snprintf(out_ip, out_cap, "%s", existing->ip);
            pthread_mutex_unlock(&g->mu);
            ionosphere_free_str_list(ports, port_count);
            return true;
        }
        if (rb->free_count == 0) {
            pthread_mutex_unlock(&g->mu);
            ionosphere_log(IONOSPHERE_LOG_WARN, "run %s exhausted its synthetic address pool", run_id);
            ionosphere_free_str_list(ports, port_count);
            return false;
        }
        snprintf(candidate, sizeof(candidate), "%s", rb->free_ips[0]);
        free(rb->free_ips[0]);
        if (rb->free_count > 1U) {
            memmove(&rb->free_ips[0], &rb->free_ips[1], (rb->free_count - 1U) * sizeof(char *));
        }
        rb->free_count--;
        pthread_mutex_unlock(&g->mu);

        bool programmed = false;
        if (g->netprog.program_address != NULL) {
            programmed = g->netprog.program_address(
                g->netprog.ctx, iface, candidate, prefix, target,
                (const char *const *)ports, port_count
            );
        }
        if (!programmed) {
            continue;
        }

        bool committed = false;
        bool race_winner_exists = false;
        pthread_mutex_lock(&g->mu);
        rb = find_run_by_id_locked(g, run_id);
        if (rb != NULL) {
            existing = find_binding_by_host(rb, hostname, hlen);
            if (existing != NULL) {
                snprintf(out_ip, out_cap, "%s", existing->ip);
                race_winner_exists = true;
            } else if (add_binding_entry(rb, hostname, hlen, candidate, ports, port_count)) {
                snprintf(out_ip, out_cap, "%s", candidate);
                committed = true;
            }
        }
        pthread_mutex_unlock(&g->mu);

        if (!committed && g->netprog.unprogram_address != NULL) {
            (void)g->netprog.unprogram_address(
                g->netprog.ctx, iface, candidate, prefix, target,
                (const char *const *)ports, port_count
            );
        }
        ionosphere_free_str_list(ports, port_count);
        return committed || race_winner_exists;
    }
}

static size_t release_run_binding(ionosphere_guard_t *g, run_binding_t *rb) {
    char target[64];
    snprintf(target, sizeof(target), "%s:%u", rb->own_address, (unsigned)g->cfg.l4_port);
    size_t released = 0;
    for (size_t i = 0; i < rb->binding_count; i++) {
        if (g->netprog.unprogram_address != NULL) {
            (void)g->netprog.unprogram_address(
                g->netprog.ctx, rb->iface, rb->bindings[i].ip, rb->subnet.prefix,
                target, (const char *const *)rb->bindings[i].ports, rb->bindings[i].port_count
            );
        }
        released++;
    }
    return released;
}

/* ---- Resolution sink ---- */

size_t ionosphere_guard_resolve_real(ionosphere_guard_t *g, const char *host, size_t host_len,
                                     int family, char ***out_ips) {
    *out_ips = NULL;
    if (!ionosphere_valid_qname(host, host_len)) {
        char shown[DNS_MAX_NAME_LEN * 4U + 1U];
        ionosphere_shown_name(host, host_len, shown, sizeof(shown));
        ionosphere_log(IONOSPHERE_LOG_WARN, "refusing to resolve '%s': not a hostname", shown);
        return 0;
    }
    pthread_mutex_lock(&g->mu);
    ionosphere_resolve_fn fn = g->resolve_fn;
    void *ctx = g->resolve_ctx;
    pthread_mutex_unlock(&g->mu);
    return fn(ctx, host, family, out_ips);
}

/* ---- DNS decision engine ---- */

static bool mark_set_once(ionosphere_guard_t *g, const char *run_id,
                          const char *name, size_t len, bool is_onion,
                          size_t max_entries, bool *out_capped) {
    if (out_capped != NULL) *out_capped = false;
    if (len > DNS_MAX_NAME_LEN) len = DNS_MAX_NAME_LEN;
    char low[DNS_MAX_NAME_LEN + 1U];
    for (size_t i = 0; i < len; i++) {
        uint8_t c = (uint8_t)name[i];
        if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') c = (uint8_t)(c + 32U);
        low[i] = (char)c;
    }
    pthread_mutex_lock(&g->mu);
    run_binding_t *rb = find_run_by_id_locked(g, run_id);
    bool added = false;
    if (rb != NULL) {
        strset_t *set = is_onion ? &rb->onion_logged : &rb->logged;
        added = strset_add_capped(set, low, len, max_entries, out_capped);
    }
    pthread_mutex_unlock(&g->mu);
    return added;
}

static bool mark_logged_once(ionosphere_guard_t *g, const char *run_id, const char *name, size_t len) {
    return mark_set_once(g, run_id, name, len, false, MAX_LOGGED_NAMES_PER_RUN, NULL);
}

static bool mark_onion_logged_once(ionosphere_guard_t *g, const char *run_id,
                                   const char *name, size_t len, bool *out_capped) {
    return mark_set_once(g, run_id, name, len, true, MAX_ONION_LOGGED_PER_RUN, out_capped);
}

static bool mark_budget_exhausted_once(ionosphere_guard_t *g, const char *run_id) {
    pthread_mutex_lock(&g->mu);
    run_binding_t *rb = find_run_by_id_locked(g, run_id);
    bool first = false;
    if (rb != NULL && !rb->budget_exhausted) {
        rb->budget_exhausted = true;
        first = true;
    }
    pthread_mutex_unlock(&g->mu);
    if (first) {
        pthread_mutex_lock(&g->metrics_mu);
        g->metrics.budget_exhausted++;
        pthread_mutex_unlock(&g->metrics_mu);
    }
    return first;
}

static bool lookup_static_host_locked(run_binding_t *rb, const char *name, size_t len,
                                      char *out_ip, size_t out_cap) {
    /* Lowercase copy for comparison (hosts are stored lowercased) */
    if (len > DNS_MAX_NAME_LEN) return false;
    char low[DNS_MAX_NAME_LEN + 1U];
    for (size_t i = 0; i < len; i++) {
        uint8_t c = (uint8_t)name[i];
        if (c == 0) return false;
        if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') c = (uint8_t)(c + 32U);
        low[i] = (char)c;
    }
    low[len] = '\0';
    for (size_t i = 0; i < rb->host_count; i++) {
        if (strcmp(rb->hosts[i].host, low) == 0) {
            snprintf(out_ip, out_cap, "%s", rb->hosts[i].ip);
            return true;
        }
    }
    return false;
}

static bool build_reply(const ionosphere_dns_query_t *q, uint8_t rcode,
                        const ionosphere_rdata_t *answers, size_t count,
                        uint32_t ttl, size_t truncate_at,
                        uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    size_t n = ionosphere_dns_build_response(q, rcode, answers, count, ttl, truncate_at, out_buf, out_cap);
    if (n == 0) return false;
    *out_len = n;
    return true;
}

bool ionosphere_guard_answer_query(
    ionosphere_guard_t *g,
    const uint8_t *data,
    size_t len,
    const char *source_ip,
    size_t truncate_at,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
) {
    *out_len = 0;
    ionosphere_dns_query_t q;
    if (!ionosphere_dns_parse_query(data, len, &q)) {
        ionosphere_log(IONOSPHERE_LOG_DEBUG, "dropping malformed DNS query from %s",
                       source_ip != NULL ? source_ip : "?");
        return false;
    }

    char run_id[80];
    char static_ip[INET_ADDRSTRLEN];
    bool has_static = false;

    size_t name_len = q.name_len;
    while (name_len > 0 && q.name[name_len - 1U] == '.') {
        name_len--;
    }
    char name[DNS_MAX_NAME_LEN + 1U];
    for (size_t i = 0; i < name_len; i++) {
        uint8_t c = (uint8_t)q.name[i];
        if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') c = (uint8_t)(c + 32U);
        name[i] = (char)c;
    }
    name[name_len] = '\0';

    pthread_mutex_lock(&g->mu);
    run_binding_t *rb = find_run_by_ip_locked(g, source_ip);
    if (rb == NULL) {
        pthread_mutex_unlock(&g->mu);
        return build_reply(&q, DNS_RCODE_REFUSED, NULL, 0, 30U, truncate_at, out_buf, out_cap, out_len);
    }
    snprintf(run_id, sizeof(run_id), "%s", rb->run_id);
    has_static = lookup_static_host_locked(rb, name, name_len, static_ip, sizeof(static_ip));
    pthread_mutex_unlock(&g->mu);

    ionosphere_policy_t policy;
    bool has_max_bytes = false;
    uint64_t max_bytes = 0;
    load_policy(g, run_id, &policy, &has_max_bytes, &max_bytes);
    uint32_t ttl = (policy.dns_pin_ttl_seconds > 0) ? policy.dns_pin_ttl_seconds : 30U;

    bool ok = false;

    if (q.qclass != DNS_CLASS_IN) {
        ok = build_reply(&q, DNS_RCODE_REFUSED, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
        goto done;
    }

    /* .onion check precedes platform hosts, budget, valid_qname, and qtype filter (RFC 7686) */
    if (memchr(name, '\0', name_len) == NULL && ionosphere_is_onion_name(name)) {
        bool capped = false;
        if (mark_onion_logged_once(g, run_id, name, name_len, &capped)) {
            char shown[DNS_MAX_NAME_LEN * 4U + 1U];
            ionosphere_shown_name(name, name_len, shown, sizeof(shown));
            record_event(g, run_id, "blocked", shown, 53U,
                         "onion names are never resolved locally; reach them through the proxy",
                         "dns", 0, 0);
        } else if (capped) {
            pthread_mutex_lock(&g->metrics_mu);
            g->metrics.dns_blocked++;
            pthread_mutex_unlock(&g->metrics_mu);
        }
        ok = build_reply(&q, DNS_RCODE_NXDOMAIN, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
        goto done;
    }

    /* Platform static hosts shortcut (ahead of policy and budget) */
    if (has_static) {
        if (q.qtype == DNS_TYPE_A) {
            struct in_addr ia;
            if (inet_pton(AF_INET, static_ip, &ia) == 1) {
                uint8_t raw4[4];
                memcpy(raw4, &ia.s_addr, 4U);
                ionosphere_rdata_t ans = {raw4, 4U};
                ok = build_reply(&q, DNS_RCODE_NOERROR, &ans, 1U, ttl, truncate_at, out_buf, out_cap, out_len);
                goto done;
            }
        } else if (q.qtype == DNS_TYPE_AAAA) {
            ok = build_reply(&q, DNS_RCODE_NOERROR, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
            goto done;
        }
    }

    /* Charge resolver query/distinct-name/per-parent budget */
    char budget_reason[DNS_MAX_NAME_LEN * 4U + 128U];
    bool budget_ok = false;
    pthread_mutex_lock(&g->mu);
    rb = find_run_by_id_locked(g, run_id);
    if (rb != NULL) {
        budget_ok = charge_query_locked(g, rb, name, name_len, budget_reason, sizeof(budget_reason));
    }
    pthread_mutex_unlock(&g->mu);
    if (!budget_ok) {
        if (mark_budget_exhausted_once(g, run_id)) {
            char shown[DNS_MAX_NAME_LEN * 4U + 1U];
            ionosphere_shown_name(name, name_len, shown, sizeof(shown));
            record_event(g, run_id, "blocked", shown, 53U, budget_reason, "dns", 0, 0);
        }
        ok = build_reply(&q, DNS_RCODE_REFUSED, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
        goto done;
    }

    /* Shared byte cap check (fails closed on store read error) */
    if (has_max_bytes) {
        uint64_t used = 0;
        bool read_ok = bytes_used(g, run_id, &used);
        if (!read_ok || used >= max_bytes) {
            if (mark_budget_exhausted_once(g, run_id)) {
                char shown[DNS_MAX_NAME_LEN * 4U + 1U];
                ionosphere_shown_name(name, name_len, shown, sizeof(shown));
                record_event(g, run_id, "blocked", shown, 53U,
                             read_ok ? "egress byte cap exhausted" : "egress byte counter unavailable",
                             "dns", 0, 0);
            }
            ok = build_reply(&q, DNS_RCODE_REFUSED, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
            goto done;
        }
    }

    meter_dns(g, run_id, (uint64_t)len, false);

    /* QNAME validation gate (blocks embedded NUL smuggling before any matcher) */
    if (!ionosphere_valid_qname(name, name_len)) {
        char shown[DNS_MAX_NAME_LEN * 4U + 1U];
        ionosphere_shown_name(name, name_len, shown, sizeof(shown));
        char reason[DNS_MAX_NAME_LEN * 4U + 128U];
        snprintf(reason, sizeof(reason),
                 "'%s' is not a hostname (labels are [A-Za-z0-9_-], none empty); "
                 "refused before any policy check", shown);
        record_event(g, run_id, "blocked", shown, 53U, reason, "dns", 0, 0);
        ok = build_reply(&q, DNS_RCODE_NXDOMAIN, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
        goto done;
    }

    if (q.qtype != DNS_TYPE_A && q.qtype != DNS_TYPE_AAAA) {
        if (mark_logged_once(g, run_id, name, name_len)) {
            char reason[128];
            snprintf(reason, sizeof(reason),
                     "qtype %u refused (only A and AAAA are answered)", (unsigned)q.qtype);
            record_event(g, run_id, "blocked", name, 53U, reason, "dns", 0, 0);
        }
        ok = build_reply(&q, DNS_RCODE_REFUSED, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
        goto done;
    }

    if (!ionosphere_policy_dns_allowed(&policy, name)) {
        char reason[DNS_MAX_NAME_LEN + 64U];
        snprintf(reason, sizeof(reason), "'%s' is not resolvable under this policy", name);
        record_event(g, run_id, "blocked", name, 53U, reason, "dns", 0, 0);
        ok = build_reply(&q, DNS_RCODE_NXDOMAIN, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
        goto done;
    }

    if (ionosphere_policy_is_intercepted(&policy, name)) {
        if (q.qtype == DNS_TYPE_AAAA) {
            ok = build_reply(&q, DNS_RCODE_NOERROR, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
            goto done;
        }
        char synthetic[INET_ADDRSTRLEN];
        if (!bind_hostname(g, run_id, name, &policy, synthetic, sizeof(synthetic))) {
            record_event(g, run_id, "blocked", name, 53U,
                         "no synthetic address left for this run", "dns", 0, 0);
            ok = build_reply(&q, DNS_RCODE_SERVFAIL, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
            goto done;
        }
        if (mark_logged_once(g, run_id, name, name_len)) {
            char reason[96];
            snprintf(reason, sizeof(reason), "intercepted at %s", synthetic);
            record_event(g, run_id, "allowed", name, 53U, reason, "dns", 0, 0);
        }
        struct in_addr ia;
        uint8_t raw4[4];
        (void)inet_pton(AF_INET, synthetic, &ia);
        memcpy(raw4, &ia.s_addr, 4U);
        ionosphere_rdata_t ans = {raw4, 4U};
        ok = build_reply(&q, DNS_RCODE_NOERROR, &ans, 1U, ttl, truncate_at, out_buf, out_cap, out_len);
        goto done;
    }

    {
        /* Use identical reply code for unresolved, reserved, and denied results per qtype
         * (NXDOMAIN for A; empty NOERROR for AAAA to stay RFC 4074 NODATA-safe). */
        uint8_t empty_rcode = (q.qtype == DNS_TYPE_AAAA) ? DNS_RCODE_NOERROR : DNS_RCODE_NXDOMAIN;
        if (ionosphere_platform_reserved_host(name)) {
            char reason[DNS_MAX_NAME_LEN + 128U];
            snprintf(reason, sizeof(reason),
                     "'%s' is platform infrastructure and is never reachable from a run", name);
            record_event(g, run_id, "blocked", name, 53U, reason, "dns", 0, 0);
            ok = build_reply(&q, empty_rcode, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
            goto done;
        }
        int family = (q.qtype == DNS_TYPE_A) ? AF_INET : AF_INET6;
        char **addrs = NULL;
        size_t acount = ionosphere_guard_resolve_real(g, name, name_len, family, &addrs);
        if (acount == 0) {
            ionosphere_free_str_list(addrs, acount);
            ok = build_reply(&q, empty_rcode, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
            goto done;
        }
        bool domain_matched = ionosphere_policy_match_domain(&policy, name);
        for (size_t i = 0; i < acount; i++) {
            if (ionosphere_guard_is_platform_address_for_run(g, addrs[i], run_id)) {
                char reason[DNS_MAX_NAME_LEN + 160U];
                snprintf(reason, sizeof(reason),
                         "'%s' resolves to %s, which is platform infrastructure and is never reachable from a run",
                         name, addrs[i]);
                record_event(g, run_id, "blocked", name, 53U, reason, "dns", 0, 0);
                ionosphere_free_str_list(addrs, acount);
                ok = build_reply(&q, empty_rcode, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
                goto done;
            }
            if (ionosphere_hard_denied(addrs[i]) ||
                !ionosphere_policy_check_ip(&policy, addrs[i], domain_matched)) {
                char reason[DNS_MAX_NAME_LEN + 128U];
                snprintf(reason, sizeof(reason), "'%s' resolved to denied address %s", name, addrs[i]);
                record_event(g, run_id, "blocked", name, 53U, reason, "dns", 0, 0);
                ionosphere_free_str_list(addrs, acount);
                ok = build_reply(&q, empty_rcode, NULL, 0, ttl, truncate_at, out_buf, out_cap, out_len);
                goto done;
            }
        }
        if (mark_logged_once(g, run_id, name, name_len)) {
            record_event(g, run_id, "allowed", name, 53U, "resolved", "dns", 0, 0);
        }

        size_t rlen = (q.qtype == DNS_TYPE_A) ? 4U : 16U;
        uint8_t *raw_all = (uint8_t *)calloc(acount, rlen);
        ionosphere_rdata_t *ans = (ionosphere_rdata_t *)calloc(acount, sizeof(*ans));
        size_t ans_count = 0;
        if (raw_all != NULL && ans != NULL) {
            for (size_t i = 0; i < acount; i++) {
                if (inet_pton(family, addrs[i], raw_all + ans_count * rlen) == 1) {
                    ans[ans_count].data = raw_all + ans_count * rlen;
                    ans[ans_count].len = rlen;
                    ans_count++;
                }
            }
        }
        ok = build_reply(&q, DNS_RCODE_NOERROR, ans, ans_count, ttl, truncate_at, out_buf, out_cap, out_len);
        free(ans);
        free(raw_all);
        ionosphere_free_str_list(addrs, acount);
    }

done:
    ionosphere_policy_free(&policy);
    return ok;
}

/* ---- L4 gateway ---- */

bool ionosphere_unpack_original_dst(const uint8_t raw[16], char *ip_buf, size_t ip_cap, uint16_t *out_port) {
    if (raw == NULL || ip_buf == NULL || ip_cap < INET_ADDRSTRLEN || out_port == NULL) return false;
    uint16_t port = (uint16_t)(((uint16_t)raw[2] << 8U) | (uint16_t)raw[3]);
    if (inet_ntop(AF_INET, &raw[4], ip_buf, (socklen_t)ip_cap) == NULL) return false;
    *out_port = port;
    return true;
}

bool ionosphere_original_destination(int fd, char *ip_buf, size_t ip_cap, uint16_t *out_port) {
    uint8_t raw[16];
    memset(raw, 0, sizeof(raw));
    socklen_t len = sizeof(raw);
    if (getsockopt(fd, SOL_IP, SO_ORIGINAL_DST, raw, &len) != 0 || len < 8U) {
        return false;
    }
    return ionosphere_unpack_original_dst(raw, ip_buf, ip_cap, out_port);
}

void ionosphere_guard_l4_decide(
    ionosphere_guard_t *g,
    const char *source_ip,
    const char *synthetic_ip,
    uint16_t port,
    ionosphere_l4_decision_t *out
) {
    memset(out, 0, sizeof(*out));
    out->port = port;

    char run_id[80];
    char hostname[DNS_MAX_NAME_LEN + 1U];
    size_t hostname_len = 0;
    bool found_host = false;

    pthread_mutex_lock(&g->mu);
    run_binding_t *rb = find_run_by_ip_locked(g, source_ip);
    if (rb == NULL) {
        pthread_mutex_unlock(&g->mu);
        return; /* unregistered source: close silently */
    }
    snprintf(run_id, sizeof(run_id), "%s", rb->run_id);
    host_binding_t *hb = find_binding_by_ip(rb, synthetic_ip);
    if (hb != NULL) {
        hostname_len = hb->hostname_len;
        if (hostname_len > DNS_MAX_NAME_LEN) hostname_len = DNS_MAX_NAME_LEN;
        memcpy(hostname, hb->hostname, hostname_len);
        hostname[hostname_len] = '\0';
        found_host = true;
    }
    pthread_mutex_unlock(&g->mu);

    snprintf(out->run_id, sizeof(out->run_id), "%s", run_id);

    if (!found_host) {
        record_event(g, run_id, "blocked", synthetic_ip, port, "no binding for this address", "l4", 0, 0);
        return;
    }

    if (!ionosphere_valid_qname(hostname, hostname_len)) {
        char shown[DNS_MAX_NAME_LEN * 4U + 1U];
        ionosphere_shown_name(hostname, hostname_len, shown, sizeof(shown));
        char reason[DNS_MAX_NAME_LEN * 4U + 64U];
        snprintf(reason, sizeof(reason), "'%s' is not a hostname; refused before any policy check", shown);
        record_event(g, run_id, "blocked", shown, port, reason, "l4", 0, 0);
        return;
    }

    snprintf(out->hostname, sizeof(out->hostname), "%s", hostname);

    ionosphere_policy_t policy;
    bool has_max = false;
    uint64_t max_bytes = 0;
    load_policy(g, run_id, &policy, &has_max, &max_bytes);
    out->has_max_bytes = has_max;
    out->max_bytes = max_bytes;

    char reason[256];
    if (!ionosphere_policy_check_l4(&policy, hostname, port, reason, sizeof(reason))) {
        record_event(g, run_id, "blocked", hostname, port, reason, "l4", 0, 0);
        ionosphere_policy_free(&policy);
        return;
    }

    const ionosphere_network_rule_t *rule = ionosphere_policy_match_network_rule(&policy, hostname, port, NULL);
    if (rule == NULL) {
        record_event(g, run_id, "blocked", hostname, port, "no rule", "l4", 0, 0);
        ionosphere_policy_free(&policy);
        return;
    }

    if (has_max) {
        uint64_t used = 0;
        if (!bytes_used(g, run_id, &used)) {
            record_event(g, run_id, "blocked", hostname, port, "egress byte counter unavailable", "l4", 0, 0);
            ionosphere_policy_free(&policy);
            return;
        }
        if (used >= max_bytes) {
            record_event(g, run_id, "blocked", hostname, port, "egress byte cap exhausted", "l4", 0, 0);
            ionosphere_policy_free(&policy);
            return;
        }
    }

    char **addrs = NULL;
    size_t acount = ionosphere_guard_resolve_real(g, hostname, hostname_len, AF_UNSPEC, &addrs);
    if (acount == 0) {
        char rbuf[DNS_MAX_NAME_LEN + 64U];
        snprintf(rbuf, sizeof(rbuf), "cannot resolve '%s'", hostname);
        record_event(g, run_id, "blocked", hostname, port, rbuf, "l4", 0, 0);
        ionosphere_free_str_list(addrs, acount);
        ionosphere_policy_free(&policy);
        return;
    }

    for (size_t i = 0; i < acount; i++) {
        if (ionosphere_guard_is_platform_address_for_run(g, addrs[i], run_id)) {
            char rbuf[DNS_MAX_NAME_LEN + 160U];
            snprintf(rbuf, sizeof(rbuf),
                     "'%s' resolves to %s, which is platform infrastructure and is never reachable from a run",
                     hostname, addrs[i]);
            record_event(g, run_id, "blocked", hostname, port, rbuf, "l4", 0, 0);
            ionosphere_free_str_list(addrs, acount);
            ionosphere_policy_free(&policy);
            return;
        }
        char why[256];
        if (!ionosphere_policy_check_l4_address(&policy, rule, addrs[i], port, why, sizeof(why))) {
            record_event(g, run_id, "blocked", hostname, port, why, "l4", 0, 0);
            ionosphere_free_str_list(addrs, acount);
            ionosphere_policy_free(&policy);
            return;
        }
    }

    out->allow = true;
    snprintf(out->pinned_ip, sizeof(out->pinned_ip), "%s", addrs[0]);
    snprintf(out->reason, sizeof(out->reason), "%s", reason);
    ionosphere_free_str_list(addrs, acount);
    ionosphere_policy_free(&policy);
}

static bool send_all_blocking(const ionosphere_guard_t *g, int fd, const uint8_t *buf,
                              size_t len, uint32_t timeout_sec) {
    size_t off = 0;
    uint64_t deadline = ionosphere_monotonic_ms() + (uint64_t)timeout_sec * 1000U;
    while (off < len) {
        if (g->stopping) return false;
        uint64_t now = ionosphere_monotonic_ms();
        if (now >= deadline) return false;
        int wait_ms = (int)((deadline - now > 500U) ? 500U : (deadline - now));
        struct pollfd pfd = {fd, POLLOUT, 0};
        int pr = poll(&pfd, 1, wait_ms);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            if (pr == 0) continue;
            return false;
        }
        ssize_t n = send(fd, buf + off, len - off, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

void ionosphere_guard_relay_fds(
    ionosphere_guard_t *g,
    const char *run_id,
    bool has_max_bytes,
    uint64_t max_bytes,
    int client_fd,
    int upstream_fd,
    uint64_t *out_sent_rem,
    uint64_t *out_recv_rem
) {
    uint64_t a2b = 0;
    uint64_t b2a = 0;
    uint64_t published = 0;
    uint64_t last_activity = ionosphere_monotonic_ms();
    uint64_t idle_ms = (uint64_t)g->cfg.l4_idle_timeout_sec * 1000U;
    uint64_t flush_bytes = g->cfg.meter_flush_bytes;
    int poll_ms = (idle_ms < 500U) ? (int)idle_ms : 500;
    if (poll_ms < 50) poll_ms = 50;

    uint8_t *buf = (uint8_t *)malloc(65536U);
    if (buf == NULL) {
        *out_sent_rem = 0;
        *out_recv_rem = 0;
        return;
    }

    for (;;) {
        if (g->stopping) break;
        struct pollfd pfds[2];
        pfds[0].fd = client_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = upstream_fd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int pr = poll(pfds, 2, poll_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            if (ionosphere_monotonic_ms() - last_activity >= idle_ms) {
                break;
            }
            continue;
        }

        bool stop = false;
        for (int dir = 0; dir < 2; dir++) {
            if (!(pfds[dir].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            int src_fd = (dir == 0) ? client_fd : upstream_fd;
            int dst_fd = (dir == 0) ? upstream_fd : client_fd;
            ssize_t n = recv(src_fd, buf, 65536U, MSG_DONTWAIT);
            if (n <= 0) {
                if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                stop = true;
                break;
            }
            last_activity = ionosphere_monotonic_ms();
            uint64_t un = (uint64_t)n;
            if (dir == 0) a2b += un;
            else b2a += un;

            uint64_t est = bytes_track_add_inflight(g, run_id, un);
            uint64_t moved = a2b + b2a;
            if (flush_bytes > 0 && (moved - published) >= flush_bytes) {
                uint64_t delta = moved - published;
                uint64_t total = 0;
                if (!publish_bytes(g, run_id, delta, &total)) {
                    if (has_max_bytes) {
                        stop = true;
                        break;
                    }
                } else {
                    published = moved;
                    bytes_track_commit_inflight(g, run_id, delta, true, total);
                    if (has_max_bytes && total > max_bytes) {
                        trip_byte_cap(g, run_id);
                        stop = true;
                        break;
                    }
                }
            } else if (has_max_bytes && (moved > max_bytes || est > max_bytes)) {
                trip_byte_cap(g, run_id);
                stop = true;
                break;
            }

            if (!send_all_blocking(g, dst_fd, buf, un, g->cfg.l4_idle_timeout_sec)) {
                stop = true;
                break;
            }
            pthread_mutex_lock(&g->metrics_mu);
            if (dir == 0) g->metrics.bytes_up += un;
            else g->metrics.bytes_down += un;
            pthread_mutex_unlock(&g->metrics_mu);
        }
        if (stop) break;
    }

    free(buf);
    uint64_t total_moved = a2b + b2a;
    if (total_moved <= published) {
        *out_sent_rem = 0;
        *out_recv_rem = 0;
        return;
    }
    uint64_t owing = total_moved - published;
    bytes_track_commit_inflight(g, run_id, owing, false, 0U);
    if (b2a >= owing) {
        *out_sent_rem = 0;
        *out_recv_rem = owing;
    } else {
        *out_sent_rem = owing - b2a;
        *out_recv_rem = b2a;
    }
}

static int connect_upstream(const char *ip_str, uint16_t port, uint32_t timeout_sec, int *out_errno) {
    *out_errno = 0;
    ionosphere_ip_t ip;
    if (!ionosphere_ip_parse(ip_str, &ip)) {
        *out_errno = EINVAL;
        return -1;
    }
    int fd = socket(ip.family, SOCK_STREAM, 0);
    if (fd < 0) {
        *out_errno = errno;
        return -1;
    }
    ionosphere_set_cloexec(fd);
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    int rc = -1;
    if (ip.family == AF_INET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        memcpy(&sa.sin_addr.s_addr, ip.bytes, 4U);
        rc = connect(fd, (const struct sockaddr *)&sa, sizeof(sa));
    } else {
        struct sockaddr_in6 sa6;
        memset(&sa6, 0, sizeof(sa6));
        sa6.sin6_family = AF_INET6;
        sa6.sin6_port = htons(port);
        memcpy(&sa6.sin6_addr.s6_addr, ip.bytes, 16U);
        rc = connect(fd, (const struct sockaddr *)&sa6, sizeof(sa6));
    }
    if (rc != 0 && errno != EINPROGRESS) {
        *out_errno = errno;
        close(fd);
        return -1;
    }
    if (rc != 0) {
        struct pollfd pfd = {fd, POLLOUT, 0};
        int pr = poll(&pfd, 1, (int)(timeout_sec * 1000U));
        if (pr <= 0) {
            *out_errno = (pr == 0) ? ETIMEDOUT : errno;
            close(fd);
            return -1;
        }
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
            *out_errno = (err != 0) ? err : errno;
            close(fd);
            return -1;
        }
    }
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags);
    return fd;
}

bool ionosphere_guard_try_acquire_l4_slot(ionosphere_guard_t *g, const char *run_id) {
    if (g == NULL || run_id == NULL || run_id[0] == '\0') return false;
    uint32_t max_global = g->cfg.max_l4_connections;
    uint32_t max_run = (g->cfg.max_l4_per_run > 0 && g->cfg.max_l4_per_run < max_global)
                           ? g->cfg.max_l4_per_run
                           : max_global;

    pthread_mutex_lock(&g->l4_mu);
    if (g->stopping || g->active_l4 >= max_global) {
        pthread_mutex_unlock(&g->l4_mu);
        return false;
    }
    l4_run_count_t *entry = NULL;
    for (size_t i = 0; i < g->l4_by_run_count; i++) {
        if (strcmp(g->l4_by_run[i].run_id, run_id) == 0) {
            entry = &g->l4_by_run[i];
            break;
        }
    }
    if (entry != NULL) {
        if (entry->count >= max_run) {
            pthread_mutex_unlock(&g->l4_mu);
            return false;
        }
        entry->count++;
    } else {
        if (g->l4_by_run_count == g->l4_by_run_cap) {
            size_t ncap = (g->l4_by_run_cap == 0) ? 16U : (g->l4_by_run_cap * 2U);
            l4_run_count_t *nl = (l4_run_count_t *)realloc(g->l4_by_run, ncap * sizeof(*nl));
            if (nl == NULL) {
                pthread_mutex_unlock(&g->l4_mu);
                return false;
            }
            g->l4_by_run = nl;
            g->l4_by_run_cap = ncap;
        }
        entry = &g->l4_by_run[g->l4_by_run_count++];
        memset(entry, 0, sizeof(*entry));
        snprintf(entry->run_id, sizeof(entry->run_id), "%s", run_id);
        entry->count = 1U;
    }
    g->active_l4++;
    pthread_mutex_unlock(&g->l4_mu);
    return true;
}

void ionosphere_guard_release_l4_slot(ionosphere_guard_t *g, const char *run_id) {
    if (g == NULL || run_id == NULL || run_id[0] == '\0') return;
    pthread_mutex_lock(&g->l4_mu);
    for (size_t i = 0; i < g->l4_by_run_count; i++) {
        if (strcmp(g->l4_by_run[i].run_id, run_id) == 0) {
            if (g->l4_by_run[i].count > 1U) {
                g->l4_by_run[i].count--;
            } else {
                g->l4_by_run[i] = g->l4_by_run[g->l4_by_run_count - 1U];
                g->l4_by_run_count--;
            }
            if (g->active_l4 > 0) g->active_l4--;
            break;
        }
    }
    pthread_cond_signal(&g->l4_cv);
    pthread_mutex_unlock(&g->l4_mu);
}

void ionosphere_guard_handle_l4(ionosphere_guard_t *g, int client_fd, const char *source_ip) {
    char run_id[80];
    if (!ionosphere_guard_find_run_id(g, source_ip, run_id, sizeof(run_id))) {
        return; /* unregistered source: close silently */
    }

    char synthetic[INET_ADDRSTRLEN];
    uint16_t port = 0;
    if (!ionosphere_original_destination(client_fd, synthetic, sizeof(synthetic), &port)) {
        return;
    }

    if (!ionosphere_guard_try_acquire_l4_slot(g, run_id)) {
        record_event(g, run_id, "blocked", synthetic, port, "l4 connection limit reached", "l4", 0, 0);
        return;
    }

    ionosphere_l4_decision_t dec;
    ionosphere_guard_l4_decide(g, source_ip, synthetic, port, &dec);
    if (dec.allow) {
        int err = 0;
        int up_fd = connect_upstream(dec.pinned_ip, dec.port, g->cfg.upstream_timeout_sec, &err);
        if (up_fd < 0) {
            char rbuf[256];
            snprintf(rbuf, sizeof(rbuf), "connect failed: %s", strerror(err));
            record_event(g, dec.run_id, "blocked", dec.hostname, dec.port, rbuf, "l4", 0, 0);
        } else {
            uint64_t sent_rem = 0;
            uint64_t recv_rem = 0;
            ionosphere_guard_relay_fds(g, dec.run_id, dec.has_max_bytes, dec.max_bytes,
                                       client_fd, up_fd, &sent_rem, &recv_rem);
            close(up_fd);
            char rbuf[384];
            snprintf(rbuf, sizeof(rbuf), "%s -> %s", dec.reason, dec.pinned_ip);
            record_event(g, dec.run_id, "allowed", dec.hostname, dec.port, rbuf, "l4",
                         sent_rem, recv_rem);
        }
    }

    ionosphere_guard_release_l4_slot(g, run_id);
}

/* ---- Admin API ---- */

bool ionosphere_valid_run_id(const char *run_id) {
    if (run_id == NULL) return false;
    size_t len = strlen(run_id);
    if (len < 8U || len > 64U) return false;
    uint8_t first = (uint8_t)run_id[0];
    if (!((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9'))) return false;
    for (size_t i = 1U; i < len; i++) {
        uint8_t c = (uint8_t)run_id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
    }
    return true;
}

bool ionosphere_guard_find_run_id(ionosphere_guard_t *g, const char *source_ip,
                                  char *out_id, size_t out_cap) {
    if (out_id != NULL && out_cap > 0) out_id[0] = '\0';
    if (g == NULL || source_ip == NULL || source_ip[0] == '\0') return false;
    pthread_mutex_lock(&g->mu);
    run_binding_t *rb = find_run_by_ip_locked(g, source_ip);
    bool found = (rb != NULL);
    if (found && out_id != NULL && out_cap > 0) {
        snprintf(out_id, out_cap, "%s", rb->run_id);
    }
    pthread_mutex_unlock(&g->mu);
    return found;
}

bool ionosphere_guard_source_iface_matches(ionosphere_guard_t *g, const char *source_ip,
                                           const char *iface) {
    if (iface == NULL || iface[0] == '\0') return true;
    if (g == NULL || source_ip == NULL || source_ip[0] == '\0') return false;
    pthread_mutex_lock(&g->mu);
    run_binding_t *rb = find_run_by_ip_locked(g, source_ip);
    bool ok = (rb == NULL) || (strcmp(rb->iface, iface) == 0);
    pthread_mutex_unlock(&g->mu);
    return ok;
}

bool ionosphere_guard_admin_source_allowed(ionosphere_guard_t *g, const char *source_ip) {
    if (source_ip == NULL || source_ip[0] == '\0') return false;
    pthread_mutex_lock(&g->mu);
    bool allowed = (find_run_by_ip_locked(g, source_ip) == NULL);
    pthread_mutex_unlock(&g->mu);
    return allowed;
}

int ionosphere_guard_require_admin(ionosphere_guard_t *g, const char *auth_header,
                                   const char **out_detail) {
    if (g->cfg.admin_token[0] == '\0') {
        if (out_detail != NULL) *out_detail = "net-guard is not configured";
        return 503;
    }
    if (auth_header == NULL || strncmp(auth_header, "Bearer ", 7U) != 0) {
        if (out_detail != NULL) *out_detail = "invalid admin credential";
        return 401;
    }
    const char *tok = auth_header + 7U;
    while (*tok == ' ' || *tok == '\t') tok++;
    size_t tlen = strlen(tok);
    while (tlen > 0 && (tok[tlen - 1U] == ' ' || tok[tlen - 1U] == '\t' ||
                        tok[tlen - 1U] == '\r' || tok[tlen - 1U] == '\n')) {
        tlen--;
    }
    if (!ionosphere_consttime_eq(tok, tlen, g->cfg.admin_token, strlen(g->cfg.admin_token))) {
        if (out_detail != NULL) *out_detail = "invalid admin credential";
        return 401;
    }
    if (out_detail != NULL) *out_detail = "";
    return 200;
}

static bool find_interface_on(ionosphere_guard_t *g, const ionosphere_cidr_t *subnet,
                              char *out_iface, size_t iface_cap,
                              char *out_addr, size_t addr_cap) {
    if (g->netprog.list_ipv4_addrs == NULL) return false;
    ionosphere_ifaddr_t *addrs = NULL;
    size_t count = 0;
    if (g->netprog.list_ipv4_addrs(g->netprog.ctx, &addrs, &count) < 0) {
        free(addrs);
        return false;
    }
    bool found = false;
    for (size_t i = 0; i < count; i++) {
        /* Split host IP from CIDR mask */
        char tmp[64];
        snprintf(tmp, sizeof(tmp), "%s", addrs[i].cidr);
        char *slash = strchr(tmp, '/');
        if (slash != NULL) *slash = '\0';
        ionosphere_ip_t ip;
        if (ionosphere_ip_parse(tmp, &ip) && ionosphere_cidr_contains(subnet, &ip)) {
            snprintf(out_iface, iface_cap, "%s", addrs[i].iface);
            (void)ionosphere_ip_format(&ip, out_addr, addr_cap);
            found = true;
            break;
        }
    }
    free(addrs);
    return found;
}

static void write_detail_json(char *out, size_t cap, const char *detail) {
    size_t pos = 0;
    (void)json_append_raw(out, cap, &pos, "{\"detail\":");
    (void)json_append_escaped(out, cap, &pos, detail, strlen(detail));
    (void)json_append_raw(out, cap, &pos, "}");
}

int ionosphere_guard_attach_run(
    ionosphere_guard_t *g,
    const char *run_id,
    const char *body_json,
    size_t body_len,
    char *out_json,
    size_t out_cap
) {
    if (!ionosphere_valid_run_id(run_id)) {
        write_detail_json(out_json, out_cap, "invalid run id");
        return 400;
    }
    json_val_t *root = json_parse(body_json, body_len);
    if (root == NULL || root->type != JSON_OBJECT) {
        json_free(root);
        write_detail_json(out_json, out_cap, "invalid JSON body");
        return 400;
    }
    const json_val_t *sub_v = json_obj_get(root, "subnet");
    ionosphere_cidr_t subnet;
    if (sub_v == NULL || sub_v->type != JSON_STRING ||
        !ionosphere_cidr_parse(sub_v->u.str.s, &subnet) || subnet.family != AF_INET) {
        json_free(root);
        write_detail_json(out_json, out_cap, "a valid subnet is required");
        return 400;
    }

    char iface[64];
    char own_addr[INET_ADDRSTRLEN];
    char sub_str[64];
    (void)ionosphere_cidr_format(&subnet, sub_str, sizeof(sub_str));
    if (!find_interface_on(g, &subnet, iface, sizeof(iface), own_addr, sizeof(own_addr))) {
        json_free(root);
        char msg[128];
        snprintf(msg, sizeof(msg), "net-guard has no interface on %s", sub_str);
        write_detail_json(out_json, out_cap, msg);
        return 502;
    }

    run_binding_t *rb = (run_binding_t *)calloc(1, sizeof(*rb));
    if (rb == NULL) {
        json_free(root);
        write_detail_json(out_json, out_cap, "out of memory");
        return 500;
    }
    snprintf(rb->run_id, sizeof(rb->run_id), "%s", run_id);
    rb->subnet = subnet;
    snprintf(rb->iface, sizeof(rb->iface), "%s", iface);
    snprintf(rb->own_address, sizeof(rb->own_address), "%s", own_addr);

    /* Validate optional hosts map before inserting into _runs */
    const json_val_t *hosts_v = json_obj_get(root, "hosts");
    if (hosts_v != NULL && hosts_v->type != JSON_NULL) {
        if (hosts_v->type != JSON_OBJECT) {
            free_run_binding(rb);
            json_free(root);
            write_detail_json(out_json, out_cap, "hosts must be an object");
            return 400;
        }
        if (hosts_v->u.obj.len > 0) {
            rb->hosts = (static_host_t *)calloc(hosts_v->u.obj.len, sizeof(*rb->hosts));
            if (rb->hosts == NULL) {
                free_run_binding(rb);
                json_free(root);
                write_detail_json(out_json, out_cap, "out of memory");
                return 500;
            }
            for (size_t i = 0; i < hosts_v->u.obj.len; i++) {
                const char *hk = hosts_v->u.obj.entries[i].key;
                const json_val_t *hv = hosts_v->u.obj.entries[i].val;
                if (hv->type != JSON_STRING) {
                    char msg[160];
                    snprintf(msg, sizeof(msg), "invalid address for host '%s'", hk);
                    free_run_binding(rb);
                    json_free(root);
                    write_detail_json(out_json, out_cap, msg);
                    return 400;
                }
                ionosphere_ip_t cand;
                if (!ionosphere_ip_parse(hv->u.str.s, &cand)) {
                    char msg[160];
                    snprintf(msg, sizeof(msg), "invalid address for host '%s'", hk);
                    free_run_binding(rb);
                    json_free(root);
                    write_detail_json(out_json, out_cap, msg);
                    return 400;
                }
                if (!ionosphere_cidr_contains(&subnet, &cand)) {
                    char msg[160];
                    snprintf(msg, sizeof(msg), "host '%s' is outside the run's subnet", hk);
                    free_run_binding(rb);
                    json_free(root);
                    write_detail_json(out_json, out_cap, msg);
                    return 400;
                }
                size_t hs = 0;
                size_t he = strlen(hk);
                while (hs < he && (hk[hs] == ' ' || hk[hs] == '\t')) hs++;
                while (he > hs && (hk[he - 1U] == ' ' || hk[he - 1U] == '\t' || hk[he - 1U] == '.')) he--;
                size_t hn = he - hs;
                char *norm = (char *)malloc(hn + 1U);
                if (norm == NULL) {
                    free_run_binding(rb);
                    json_free(root);
                    write_detail_json(out_json, out_cap, "out of memory");
                    return 500;
                }
                for (size_t j = 0; j < hn; j++) {
                    uint8_t c = (uint8_t)hk[hs + j];
                    if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + 32U);
                    norm[j] = (char)c;
                }
                norm[hn] = '\0';
                rb->hosts[rb->host_count].host = norm;
                (void)ionosphere_ip_format(&cand, rb->hosts[rb->host_count].ip,
                                           sizeof(rb->hosts[rb->host_count].ip));
                rb->host_count++;
            }
        }
    }
    json_free(root);

    /* Plan pool, excluding own_address */
    char **raw_pool = NULL;
    size_t raw_count = ionosphere_plan_pool(&subnet, g->cfg.synthetic_per_run, &raw_pool);
    if (raw_count > 0) {
        rb->pool = (char **)calloc(raw_count, sizeof(*rb->pool));
        rb->free_ips = (char **)calloc(raw_count, sizeof(*rb->free_ips));
        if (rb->pool == NULL || rb->free_ips == NULL) {
            ionosphere_free_str_list(raw_pool, raw_count);
            free_run_binding(rb);
            write_detail_json(out_json, out_cap, "out of memory");
            return 500;
        }
        for (size_t i = 0; i < raw_count; i++) {
            if (strcmp(raw_pool[i], own_addr) == 0) continue;
            size_t ilen = strlen(raw_pool[i]);
            char *ps = dup_str(raw_pool[i], ilen);
            char *fs = dup_str(raw_pool[i], ilen);
            if (ps == NULL || fs == NULL) {
                free(ps);
                free(fs);
                ionosphere_free_str_list(raw_pool, raw_count);
                free_run_binding(rb);
                write_detail_json(out_json, out_cap, "out of memory");
                return 500;
            }
            rb->pool[rb->pool_count++] = ps;
            rb->free_ips[rb->free_count++] = fs;
        }
        ionosphere_free_str_list(raw_pool, raw_count);
    }

    /* Snapshot pool strings for response JSON */
    char **resp_pool = NULL;
    size_t resp_pool_count = rb->pool_count;
    if (resp_pool_count > 0) {
        resp_pool = (char **)calloc(resp_pool_count, sizeof(*resp_pool));
        if (resp_pool == NULL) {
            free_run_binding(rb);
            write_detail_json(out_json, out_cap, "out of memory");
            return 500;
        }
        for (size_t i = 0; i < resp_pool_count; i++) {
            const char *entry = (rb->pool != NULL) ? rb->pool[i] : NULL;
            resp_pool[i] = (entry != NULL) ? dup_str(entry, strlen(entry)) : NULL;
            if (resp_pool[i] == NULL) {
                ionosphere_free_str_list(resp_pool, i);
                free_run_binding(rb);
                write_detail_json(out_json, out_cap, "out of memory");
                return 500;
            }
        }
    }

    /* Replace existing binding if re-attached */
    run_binding_t *old = NULL;
    pthread_mutex_lock(&g->mu);
    for (size_t i = 0; i < g->run_count; i++) {
        if (strcmp(g->runs[i]->run_id, run_id) == 0) {
            old = g->runs[i];
            g->runs[i] = rb;
            break;
        }
    }
    if (old == NULL) {
        if (g->run_count == g->run_cap) {
            size_t ncap = (g->run_cap == 0) ? 16U : (g->run_cap * 2U);
            run_binding_t **nr = (run_binding_t **)realloc(g->runs, ncap * sizeof(*nr));
            if (nr != NULL) {
                g->runs = nr;
                g->run_cap = ncap;
            }
        }
        if (g->run_count < g->run_cap) {
            g->runs[g->run_count++] = rb;
        } else {
            free_run_binding(rb);
            pthread_mutex_unlock(&g->mu);
            ionosphere_free_str_list(resp_pool, resp_pool_count);
            write_detail_json(out_json, out_cap, "out of memory");
            return 500;
        }
    }
    size_t active_runs = g->run_count;
    pthread_mutex_unlock(&g->mu);

    if (old != NULL) {
        (void)release_run_binding(g, old);
        free_run_binding(old);
    }

    pthread_mutex_lock(&g->metrics_mu);
    g->metrics.runs_attached = active_runs;
    pthread_mutex_unlock(&g->metrics_mu);

    /* Pre-bind exact allow-rule hostnames */
    ionosphere_policy_t policy;
    bool has_max = false;
    uint64_t max_bytes = 0;
    load_policy(g, run_id, &policy, &has_max, &max_bytes);
    char **exact = NULL;
    size_t exact_count = ionosphere_policy_l4_exact_hostnames(&policy, &exact);

    size_t pos = 0;
    bool json_ok = true;
    json_ok = json_ok && json_append_raw(out_json, out_cap, &pos, "{\"run_id\":");
    json_ok = json_ok && json_append_escaped(out_json, out_cap, &pos, run_id, strlen(run_id));
    json_ok = json_ok && json_append_raw(out_json, out_cap, &pos, ",\"dns_ip\":");
    json_ok = json_ok && json_append_escaped(out_json, out_cap, &pos, own_addr, strlen(own_addr));
    json_ok = json_ok && json_append_raw(out_json, out_cap, &pos, ",\"subnet\":");
    json_ok = json_ok && json_append_escaped(out_json, out_cap, &pos, sub_str, strlen(sub_str));
    json_ok = json_ok && json_append_raw(out_json, out_cap, &pos, ",\"pool\":[");
    for (size_t i = 0; i < resp_pool_count && resp_pool != NULL && json_ok; i++) {
        if (i > 0) json_ok = json_ok && json_append_raw(out_json, out_cap, &pos, ",");
        json_ok = json_ok && json_append_escaped(out_json, out_cap, &pos, resp_pool[i], strlen(resp_pool[i]));
    }
    json_ok = json_ok && json_append_raw(out_json, out_cap, &pos, "],\"bindings\":{");
    size_t bound_count = 0;
    for (size_t i = 0; i < exact_count && json_ok; i++) {
        char bip[INET_ADDRSTRLEN];
        if (bind_hostname(g, run_id, exact[i], &policy, bip, sizeof(bip))) {
            if (bound_count > 0) json_ok = json_ok && json_append_raw(out_json, out_cap, &pos, ",");
            json_ok = json_ok && json_append_escaped(out_json, out_cap, &pos, exact[i], strlen(exact[i]));
            json_ok = json_ok && json_append_raw(out_json, out_cap, &pos, ":");
            json_ok = json_ok && json_append_escaped(out_json, out_cap, &pos, bip, strlen(bip));
            bound_count++;
        }
    }
    json_ok = json_ok && json_append_raw(out_json, out_cap, &pos, "}}");

    ionosphere_free_str_list(exact, exact_count);
    ionosphere_policy_free(&policy);
    ionosphere_free_str_list(resp_pool, resp_pool_count);

    if (!json_ok) {
        char dummy[128];
        (void)ionosphere_guard_detach_run(g, run_id, dummy, sizeof(dummy));
        write_detail_json(out_json, out_cap, "attach response exceeds buffer capacity");
        return 500;
    }

    ionosphere_log(IONOSPHERE_LOG_INFO, "run %s attached on %s (%s); %zu rule hostnames pre-bound",
                   run_id, sub_str, iface, bound_count);
    return 200;
}

int ionosphere_guard_detach_run(
    ionosphere_guard_t *g,
    const char *run_id,
    char *out_json,
    size_t out_cap
) {
    /* Force-flush pending DNS bytes before removing run */
    meter_dns(g, run_id, 0, true);
    bytes_track_remove(g, run_id);

    run_binding_t *rb = NULL;
    pthread_mutex_lock(&g->mu);
    for (size_t i = 0; i < g->run_count; i++) {
        if (strcmp(g->runs[i]->run_id, run_id) == 0) {
            rb = g->runs[i];
            g->runs[i] = g->runs[g->run_count - 1U];
            g->run_count--;
            break;
        }
    }
    for (size_t i = 0; i < g->policy_count; i++) {
        if (strcmp(g->policies[i].run_id, run_id) == 0) {
            ionosphere_policy_free(&g->policies[i].policy);
            g->policies[i] = g->policies[g->policy_count - 1U];
            g->policy_count--;
            break;
        }
    }
    size_t active_runs = g->run_count;
    pthread_mutex_unlock(&g->mu);

    pthread_mutex_lock(&g->metrics_mu);
    g->metrics.runs_attached = active_runs;
    pthread_mutex_unlock(&g->metrics_mu);

    size_t released = 0;
    if (rb != NULL) {
        released = release_run_binding(g, rb);
        free_run_binding(rb);
    }

    size_t pos = 0;
    (void)json_append_raw(out_json, out_cap, &pos, "{\"run_id\":");
    (void)json_append_escaped(out_json, out_cap, &pos, run_id, strlen(run_id));
    char tail[64];
    snprintf(tail, sizeof(tail), ",\"released\":%zu}", released);
    (void)json_append_raw(out_json, out_cap, &pos, tail);
    return 200;
}

size_t ionosphere_guard_healthz_json(ionosphere_guard_t *g, char *out_json, size_t out_cap) {
    pthread_mutex_lock(&g->mu);
    size_t runs = g->run_count;
    pthread_mutex_unlock(&g->mu);
    int n = snprintf(out_json, out_cap,
                     "{\"status\":\"ok\",\"runs\":%zu,\"dns_port\":%u,\"l4_port\":%u}",
                     runs, (unsigned)g->cfg.dns_port, (unsigned)g->cfg.l4_port);
    if (n < 0) return 0;
    return ((size_t)n >= out_cap) ? (out_cap - 1U) : (size_t)n;
}

size_t ionosphere_guard_metrics_text(ionosphere_guard_t *g, char *out_buf, size_t out_cap) {
    pthread_mutex_lock(&g->metrics_mu);
    metrics_t m = g->metrics;
    pthread_mutex_unlock(&g->metrics_mu);
    int n = snprintf(
        out_buf, out_cap,
        "# HELP agent_netguard_dns_total DNS decisions\n"
        "# TYPE agent_netguard_dns_total counter\n"
        "agent_netguard_dns_total{decision=\"allowed\"} %llu\n"
        "agent_netguard_dns_total{decision=\"blocked\"} %llu\n"
        "# HELP agent_netguard_l4_total L4 gateway decisions\n"
        "# TYPE agent_netguard_l4_total counter\n"
        "agent_netguard_l4_total{decision=\"allowed\"} %llu\n"
        "agent_netguard_l4_total{decision=\"blocked\"} %llu\n"
        "# HELP agent_netguard_bytes_total Bytes relayed through the L4 gateway\n"
        "# TYPE agent_netguard_bytes_total counter\n"
        "agent_netguard_bytes_total{direction=\"up\"} %llu\n"
        "agent_netguard_bytes_total{direction=\"down\"} %llu\n"
        "# HELP agent_netguard_dns_bytes_total Query and response bytes served\n"
        "# TYPE agent_netguard_dns_bytes_total counter\n"
        "agent_netguard_dns_bytes_total %llu\n"
        "# HELP agent_netguard_budget_exhausted_total Runs cut off by a resolver or byte budget\n"
        "# TYPE agent_netguard_budget_exhausted_total counter\n"
        "agent_netguard_budget_exhausted_total %llu\n"
        "# HELP agent_netguard_runs_attached Run networks currently registered\n"
        "# TYPE agent_netguard_runs_attached gauge\n"
        "agent_netguard_runs_attached %llu\n",
        (unsigned long long)m.dns_allowed,
        (unsigned long long)m.dns_blocked,
        (unsigned long long)m.l4_allowed,
        (unsigned long long)m.l4_blocked,
        (unsigned long long)m.bytes_up,
        (unsigned long long)m.bytes_down,
        (unsigned long long)m.dns_bytes,
        (unsigned long long)m.budget_exhausted,
        (unsigned long long)m.runs_attached
    );
    if (n < 0) return 0;
    return ((size_t)n >= out_cap) ? (out_cap - 1U) : (size_t)n;
}

/* ---- Test helpers ---- */

bool ionosphere_guard_bind_hostname_for_run(ionosphere_guard_t *g, const char *run_id,
                                            const char *hostname, char *out_ip, size_t out_cap) {
    ionosphere_policy_t pol;
    bool has_max = false;
    uint64_t max_b = 0;
    load_policy(g, run_id, &pol, &has_max, &max_b);
    bool ok = bind_hostname(g, run_id, hostname, &pol, out_ip, out_cap);
    ionosphere_policy_free(&pol);
    return ok;
}

bool ionosphere_guard_inject_binding(ionosphere_guard_t *g, const char *run_id,
                                     const char *hostname, size_t hostname_len,
                                     char *out_ip, size_t out_cap) {
    pthread_mutex_lock(&g->mu);
    run_binding_t *rb = find_run_by_id_locked(g, run_id);
    if (rb == NULL || rb->free_count == 0) {
        pthread_mutex_unlock(&g->mu);
        return false;
    }
    char ip[INET_ADDRSTRLEN];
    snprintf(ip, sizeof(ip), "%s", rb->free_ips[0]);
    free(rb->free_ips[0]);
    if (rb->free_count > 1U) {
        memmove(&rb->free_ips[0], &rb->free_ips[1], (rb->free_count - 1U) * sizeof(char *));
    }
    rb->free_count--;
    bool ok = add_binding_entry(rb, hostname, hostname_len, ip, NULL, 0);
    if (ok && out_ip != NULL && out_cap > 0) {
        snprintf(out_ip, out_cap, "%s", ip);
    }
    pthread_mutex_unlock(&g->mu);
    return ok;
}

bool ionosphere_guard_get_run_stats(ionosphere_guard_t *g, const char *run_id,
                                    uint64_t *out_queries, uint64_t *out_pending_bytes,
                                    size_t *out_bound_count) {
    pthread_mutex_lock(&g->mu);
    run_binding_t *rb = find_run_by_id_locked(g, run_id);
    if (rb == NULL) {
        pthread_mutex_unlock(&g->mu);
        return false;
    }
    if (out_queries != NULL) *out_queries = rb->queries;
    if (out_pending_bytes != NULL) *out_pending_bytes = rb->pending_bytes;
    if (out_bound_count != NULL) *out_bound_count = rb->binding_count;
    pthread_mutex_unlock(&g->mu);
    return true;
}
