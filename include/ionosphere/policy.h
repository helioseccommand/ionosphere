#ifndef IONOSPHERE_POLICY_H
#define IONOSPHERE_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ionosphere/json.h"

typedef struct {
    int family; /* AF_INET or AF_INET6 */
    uint8_t bytes[16];
} ionosphere_ip_t;

typedef struct {
    int family; /* AF_INET or AF_INET6 */
    uint8_t net[16];
    uint8_t prefix;
} ionosphere_cidr_t;

typedef struct {
    uint16_t start;
    uint16_t end;
} ionosphere_port_range_t;

typedef enum {
    IONOSPHERE_RULE_DENY = 0,
    IONOSPHERE_RULE_ALLOW = 1
} ionosphere_rule_action_t;

typedef struct {
    ionosphere_rule_action_t action;
    char *destination; /* normalized lowercase, no trailing dot */
    bool is_cidr;
    ionosphere_cidr_t dest_cidr;
    ionosphere_port_range_t *ports;
    size_t port_count;
    ionosphere_cidr_t *resolves_to;
    size_t resolves_to_count;
} ionosphere_network_rule_t;

typedef enum {
    IONOSPHERE_MODE_DENY_ALL = 0,
    IONOSPHERE_MODE_ALLOWLIST = 1,
    IONOSPHERE_MODE_PUBLIC_ONLY = 2
} ionosphere_egress_mode_t;

typedef enum {
    IONOSPHERE_DNS_OFF = 0,
    IONOSPHERE_DNS_INHERIT = 1,
    IONOSPHERE_DNS_ALLOWLIST = 2
} ionosphere_dns_mode_t;

typedef struct {
    ionosphere_egress_mode_t mode;
    ionosphere_dns_mode_t dns_mode;
    bool block_private_ips;
    uint32_t dns_pin_ttl_seconds;
    char **allowed_domains;
    size_t allowed_domain_count;
    char **dns_allowed_domains;
    size_t dns_allowed_domain_count;
    ionosphere_cidr_t *allowed_cidrs;
    size_t allowed_cidr_count;
    ionosphere_cidr_t *denied_cidrs;
    size_t denied_cidr_count;
    ionosphere_network_rule_t *network_rules;
    size_t network_rule_count;
} ionosphere_policy_t;

/* IP / CIDR utilities */
bool ionosphere_ip_parse(const char *s, ionosphere_ip_t *out);
bool ionosphere_ip_format(const ionosphere_ip_t *ip, char *buf, size_t cap);
bool ionosphere_cidr_parse(const char *s, ionosphere_cidr_t *out);
bool ionosphere_cidr_format(const ionosphere_cidr_t *cidr, char *buf, size_t cap);
bool ionosphere_cidr_contains(const ionosphere_cidr_t *cidr, const ionosphere_ip_t *ip);
bool ionosphere_cidr_contains_canonical(const ionosphere_cidr_t *cidr, const ionosphere_ip_t *ip);
bool ionosphere_embedded_ipv4(const uint8_t ip6[16], uint8_t out_ip4[4]);
bool ionosphere_hard_denied(const char *ip_str);
bool ionosphere_hard_denied_ip(const ionosphere_ip_t *ip);
bool ionosphere_ip_is_global(const ionosphere_ip_t *ip);
bool ionosphere_platform_reserved_address(const ionosphere_ip_t *ip);
bool ionosphere_platform_reserved_host(const char *host);
bool ionosphere_is_onion_name(const char *name);
size_t ionosphere_parse_cidr_list(const char *spec, ionosphere_cidr_t **out_list);

/* Policy lifecycle */
void ionosphere_policy_init_deny(ionosphere_policy_t *p);
void ionosphere_policy_free(ionosphere_policy_t *p);
bool ionosphere_policy_clone(const ionosphere_policy_t *src, ionosphere_policy_t *dst);
void ionosphere_policy_from_json(const json_val_t *obj, ionosphere_policy_t *p);

/* Policy evaluation (parity with netpolicy / egress_policy.py) */
bool ionosphere_policy_match_domain(const ionosphere_policy_t *p, const char *host);
bool ionosphere_policy_dns_allowed(const ionosphere_policy_t *p, const char *name);
bool ionosphere_policy_rule_matches_host(const ionosphere_network_rule_t *rule, const char *host);
bool ionosphere_policy_rule_matches_port(const ionosphere_network_rule_t *rule, uint16_t port);
bool ionosphere_policy_check_ip(const ionosphere_policy_t *p, const char *ip_str, bool domain_matched);
const ionosphere_network_rule_t *ionosphere_policy_match_network_rule(
    const ionosphere_policy_t *p,
    const char *host,
    uint16_t port,
    size_t *out_index
);
bool ionosphere_policy_check_l4(
    const ionosphere_policy_t *p,
    const char *host,
    uint16_t port,
    char *reason_buf,
    size_t reason_cap
);
bool ionosphere_policy_check_l4_address(
    const ionosphere_policy_t *p,
    const ionosphere_network_rule_t *rule,
    const char *ip_str,
    uint16_t port,
    char *reason_buf,
    size_t reason_cap
);
bool ionosphere_policy_is_intercepted(const ionosphere_policy_t *p, const char *hostname);

/* Returns count of unique port specs (each formatted as "80" or "5432:5434"). Caller frees each. */
size_t ionosphere_policy_granted_port_specs(
    const ionosphere_policy_t *p,
    const char *hostname,
    char ***out_specs
);
/* Returns count of unique exact non-wildcard, non-CIDR allow rule hostnames. Caller frees each. */
size_t ionosphere_policy_l4_exact_hostnames(
    const ionosphere_policy_t *p,
    char ***out_hosts
);
void ionosphere_free_str_list(char **list, size_t count);

#endif /* IONOSPHERE_POLICY_H */
