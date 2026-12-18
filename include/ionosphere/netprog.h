#ifndef IONOSPHERE_NETPROG_H
#define IONOSPHERE_NETPROG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ionosphere/policy.h"

typedef struct {
    char iface[64];
    char cidr[64];
} ionosphere_ifaddr_t;

/* Network programming backend (ip/iptables, AF_NETLINK, or test stub). */
typedef struct ionosphere_netprog {
    void *ctx;
    bool (*program_address)(void *ctx, const char *iface, const char *addr, uint8_t prefix,
                            const char *target, const char *const *ports, size_t port_count);
    bool (*unprogram_address)(void *ctx, const char *iface, const char *addr, uint8_t prefix,
                              const char *target, const char *const *ports, size_t port_count);
    /* Returns count of discovered IPv4/IPv6 interface addresses, or -1 on error. */
    int (*list_ipv4_addrs)(void *ctx, ionosphere_ifaddr_t **out_addrs, size_t *out_count);
} ionosphere_netprog_t;

/* Initialize the default ip/iptables netprog backend (uses fork/execvp, no shell). */
void ionosphere_netprog_init_system(ionosphere_netprog_t *np);

/* Parse `ip -o addr show` output (inet and inet6) into (iface, cidr) pairs. Caller frees *out_addrs. */
size_t ionosphere_parse_ip_addr_output(const char *text, ionosphere_ifaddr_t **out_addrs);

/* Plan top `count` usable IPv4 addresses of `subnet`, highest first.
 * Excludes broadcast and stops above network + 1. Returns 0 if prefix >= 30.
 * Caller frees each string via ionosphere_free_str_list. */
size_t ionosphere_plan_pool(const ionosphere_cidr_t *subnet, size_t count, char ***out_ips);

#endif /* IONOSPHERE_NETPROG_H */
