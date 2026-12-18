#ifndef IONOSPHERE_GUARD_H
#define IONOSPHERE_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ionosphere/config.h"
#include "ionosphere/dnswire.h"
#include "ionosphere/netprog.h"
#include "ionosphere/policy.h"
#include "ionosphere/redis.h"

#ifndef SO_ORIGINAL_DST
#define SO_ORIGINAL_DST 80
#endif
#ifndef SOL_IP
#define SOL_IP 0
#endif

/* Injectable DNS resolver for unit tests. Returns count of unique IP strings (caller frees). */
typedef size_t (*ionosphere_resolve_fn)(void *ctx, const char *host, int family, char ***out_ips);

typedef struct ionosphere_guard ionosphere_guard_t;

typedef struct {
    bool allow;
    char run_id[80];
    char hostname[DNS_MAX_NAME_LEN + 1U];
    char pinned_ip[64];
    uint16_t port;
    char reason[256];
    bool has_max_bytes;
    uint64_t max_bytes;
} ionosphere_l4_decision_t;

ionosphere_guard_t *ionosphere_guard_create(
    const ionosphere_config_t *cfg,
    ionosphere_store_t store,
    ionosphere_netprog_t netprog
);
void ionosphere_guard_destroy(ionosphere_guard_t *g);
void ionosphere_guard_request_stop(ionosphere_guard_t *g);

const ionosphere_config_t *ionosphere_guard_config(const ionosphere_guard_t *g);
void ionosphere_guard_set_resolver(ionosphere_guard_t *g, ionosphere_resolve_fn fn, void *ctx);

/* Snapshot platform networks at startup (NET_GUARD_PLATFORM_CIDRS + discovered interfaces).
 * Returns true if interface enumeration succeeded; configured CIDRs remain installed on failure. */
bool ionosphere_guard_snapshot_platform_networks(ionosphere_guard_t *g);
bool ionosphere_guard_is_platform_address(ionosphere_guard_t *g, const char *ip_str);
bool ionosphere_guard_is_platform_address_for_run(ionosphere_guard_t *g, const char *ip_str,
                                                  const char *caller_run_id);

/* Validation helpers */
bool ionosphere_valid_run_id(const char *run_id);
bool ionosphere_guard_find_run_id(ionosphere_guard_t *g, const char *source_ip,
                                  char *out_id, size_t out_cap);
bool ionosphere_guard_source_iface_matches(ionosphere_guard_t *g, const char *source_ip,
                                           const char *iface);
bool ionosphere_guard_admin_source_allowed(ionosphere_guard_t *g, const char *source_ip);
int ionosphere_guard_require_admin(ionosphere_guard_t *g, const char *auth_header,
                                   const char **out_detail);

/* DNS query entrypoint (UDP & TCP). Returns true if a reply was written to out_buf. */
bool ionosphere_guard_answer_query(
    ionosphere_guard_t *g,
    const uint8_t *data,
    size_t len,
    const char *source_ip,
    size_t truncate_at,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);

/* Recover pre-DNAT destination via SO_ORIGINAL_DST. */
bool ionosphere_original_destination(int fd, char *ip_buf, size_t ip_cap, uint16_t *out_port);
bool ionosphere_unpack_original_dst(const uint8_t raw[16], char *ip_buf, size_t ip_cap, uint16_t *out_port);

/* L4 decision (without dialing) for clean unit testing & server use. */
void ionosphere_guard_l4_decide(
    ionosphere_guard_t *g,
    const char *source_ip,
    const char *synthetic_ip,
    uint16_t port,
    ionosphere_l4_decision_t *out
);

/* Bidirectional TCP relay with idle timeout and shared byte cap.
 * Returns only unpublished remainder bytes in out_sent_rem / out_recv_rem. */
void ionosphere_guard_relay_fds(
    ionosphere_guard_t *g,
    const char *run_id,
    bool has_max_bytes,
    uint64_t max_bytes,
    int client_fd,
    int upstream_fd,
    uint64_t *out_sent_rem,
    uint64_t *out_recv_rem
);

/* Acquire/release global + per-run L4 concurrency slot (non-blocking, fail-fast). */
bool ionosphere_guard_try_acquire_l4_slot(ionosphere_guard_t *g, const char *run_id);
void ionosphere_guard_release_l4_slot(ionosphere_guard_t *g, const char *run_id);

/* Full L4 connection handler (acquires L4 slot, reads SO_ORIGINAL_DST, dials, relays). */
void ionosphere_guard_handle_l4(ionosphere_guard_t *g, int client_fd, const char *source_ip);

/* Admin HTTP handlers */
int ionosphere_guard_attach_run(
    ionosphere_guard_t *g,
    const char *run_id,
    const char *body_json,
    size_t body_len,
    char *out_json,
    size_t out_cap
);
int ionosphere_guard_detach_run(
    ionosphere_guard_t *g,
    const char *run_id,
    char *out_json,
    size_t out_cap
);
size_t ionosphere_guard_healthz_json(ionosphere_guard_t *g, char *out_json, size_t out_cap);
size_t ionosphere_guard_metrics_text(ionosphere_guard_t *g, char *out_buf, size_t out_cap);

/* Test / diagnostic accessors */
bool ionosphere_guard_bind_hostname_for_run(ionosphere_guard_t *g, const char *run_id,
                                            const char *hostname, char *out_ip, size_t out_cap);
bool ionosphere_guard_inject_binding(ionosphere_guard_t *g, const char *run_id,
                                     const char *hostname, size_t hostname_len,
                                     char *out_ip, size_t out_cap);
bool ionosphere_guard_get_run_stats(ionosphere_guard_t *g, const char *run_id,
                                    uint64_t *out_queries, uint64_t *out_pending_bytes,
                                    size_t *out_bound_count);
size_t ionosphere_guard_resolve_real(ionosphere_guard_t *g, const char *host, size_t host_len,
                                     int family, char ***out_ips);

#endif /* IONOSPHERE_GUARD_H */
