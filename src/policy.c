#define _POSIX_C_SOURCE 200809L

#include "ionosphere/policy.h"
#include "ionosphere/config.h"
#include "mesosphere.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static uint8_t ascii_lower(uint8_t c) {
    if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') {
        return (uint8_t)(c + ((uint8_t)'a' - (uint8_t)'A'));
    }
    return c;
}

static bool ascii_isspace(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

static char *str_dup_n(const char *s, size_t n) {
    char *out = (char *)malloc(n + 1U);
    if (out != NULL) {
        if (n > 0) memcpy(out, s, n);
        out[n] = '\0';
    }
    return out;
}

static char *normalize_host_dup(const char *s) {
    if (s == NULL) return NULL;
    size_t start = 0;
    size_t end = strlen(s);
    while (start < end && ascii_isspace((uint8_t)s[start])) start++;
    while (end > start && (ascii_isspace((uint8_t)s[end - 1U]) || s[end - 1U] == '.')) end--;
    size_t n = end - start;
    char *out = (char *)malloc(n + 1U);
    if (out == NULL) return NULL;
    for (size_t i = 0; i < n; i++) {
        out[i] = (char)ascii_lower((uint8_t)s[start + i]);
    }
    out[n] = '\0';
    return out;
}

bool ionosphere_ip_parse(const char *s, ionosphere_ip_t *out) {
    if (s == NULL || out == NULL) return false;
    size_t start = 0;
    size_t end = strlen(s);
    while (start < end && ascii_isspace((uint8_t)s[start])) start++;
    while (end > start && ascii_isspace((uint8_t)s[end - 1U])) end--;
    size_t n = end - start;
    if (n == 0 || n >= INET6_ADDRSTRLEN) return false;
    char tmp[INET6_ADDRSTRLEN];
    memcpy(tmp, s + start, n);
    tmp[n] = '\0';

    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET, tmp, out->bytes) == 1) {
        out->family = AF_INET;
        return true;
    }
    if (inet_pton(AF_INET6, tmp, out->bytes) == 1) {
        out->family = AF_INET6;
        return true;
    }
    return false;
}

bool ionosphere_ip_format(const ionosphere_ip_t *ip, char *buf, size_t cap) {
    if (ip == NULL || buf == NULL || cap == 0) return false;
    return inet_ntop(ip->family, ip->bytes, buf, (socklen_t)cap) != NULL;
}

static void apply_mask(uint8_t *bytes, size_t total_bytes, uint8_t prefix) {
    size_t full = prefix / 8U;
    uint8_t rem = (uint8_t)(prefix % 8U);
    if (full < total_bytes) {
        if (rem > 0) {
            bytes[full] &= (uint8_t)(0xffU << (8U - rem));
            full++;
        }
        for (size_t i = full; i < total_bytes; i++) {
            bytes[i] = 0U;
        }
    }
}

bool ionosphere_cidr_parse(const char *s, ionosphere_cidr_t *out) {
    if (s == NULL || out == NULL) return false;
    size_t start = 0;
    size_t end = strlen(s);
    while (start < end && ascii_isspace((uint8_t)s[start])) start++;
    while (end > start && ascii_isspace((uint8_t)s[end - 1U])) end--;
    size_t n = end - start;
    if (n == 0 || n >= 64U) return false;
    char tmp[64];
    memcpy(tmp, s + start, n);
    tmp[n] = '\0';

    char *slash = strchr(tmp, '/');
    uint8_t prefix = 0;
    bool has_prefix = false;
    if (slash != NULL) {
        *slash = '\0';
        const char *pstr = slash + 1;
        if (pstr[0] == '\0' || pstr[0] == '-') return false;
        errno = 0;
        char *pend = NULL;
        unsigned long pv = strtoul(pstr, &pend, 10);
        if (errno != 0 || pend == pstr || *pend != '\0' || pv > 128U) return false;
        prefix = (uint8_t)pv;
        has_prefix = true;
    }

    ionosphere_ip_t ip;
    if (!ionosphere_ip_parse(tmp, &ip)) return false;

    uint8_t max_prefix = (ip.family == AF_INET) ? 32U : 128U;
    if (!has_prefix) {
        prefix = max_prefix;
    }
    if (prefix > max_prefix) return false;

    memset(out, 0, sizeof(*out));
    out->family = ip.family;
    memcpy(out->net, ip.bytes, sizeof(out->net));
    out->prefix = prefix;
    apply_mask(out->net, (ip.family == AF_INET) ? 4U : 16U, prefix);
    return true;
}

bool ionosphere_cidr_format(const ionosphere_cidr_t *cidr, char *buf, size_t cap) {
    if (cidr == NULL || buf == NULL || cap == 0) return false;
    char ipbuf[INET6_ADDRSTRLEN];
    if (inet_ntop(cidr->family, cidr->net, ipbuf, sizeof(ipbuf)) == NULL) return false;
    int w = snprintf(buf, cap, "%s/%u", ipbuf, (unsigned)cidr->prefix);
    return w > 0 && (size_t)w < cap;
}

bool ionosphere_cidr_contains(const ionosphere_cidr_t *cidr, const ionosphere_ip_t *ip) {
    if (cidr == NULL || ip == NULL || cidr->family != ip->family) return false;
    size_t full = cidr->prefix / 8U;
    uint8_t rem = (uint8_t)(cidr->prefix % 8U);
    if (full > 0 && memcmp(cidr->net, ip->bytes, full) != 0) {
        return false;
    }
    if (rem > 0) {
        uint8_t mask = (uint8_t)(0xffU << (8U - rem));
        if ((cidr->net[full] & mask) != (ip->bytes[full] & mask)) {
            return false;
        }
    }
    return true;
}

bool ionosphere_embedded_ipv4(const uint8_t ip6[16], uint8_t out_ip4[4]) {
    if (ip6 == NULL || out_ip4 == NULL) return false;
    bool first10_zero = true;
    for (size_t i = 0; i < 10U; i++) {
        if (ip6[i] != 0U) {
            first10_zero = false;
            break;
        }
    }
    /* ::ffff:0:0/96 */
    if (first10_zero && ip6[10] == 0xffU && ip6[11] == 0xffU) {
        memcpy(out_ip4, &ip6[12], 4U);
        return true;
    }
    /* ::/96 excluding :: and ::1 */
    if (first10_zero && ip6[10] == 0U && ip6[11] == 0U) {
        if (!(ip6[12] == 0U && ip6[13] == 0U && ip6[14] == 0U && ip6[15] <= 1U)) {
            memcpy(out_ip4, &ip6[12], 4U);
            return true;
        }
        return false;
    }
    /* 2002::/16 6to4 */
    if (ip6[0] == 0x20U && ip6[1] == 0x02U) {
        memcpy(out_ip4, &ip6[2], 4U);
        return true;
    }
    /* 2001::/32 Teredo (RFC 4380): client IPv4 is bitwise inverse of last 4 bytes */
    if (ip6[0] == 0x20U && ip6[1] == 0x01U && ip6[2] == 0x00U && ip6[3] == 0x00U) {
        out_ip4[0] = (uint8_t)(~ip6[12]);
        out_ip4[1] = (uint8_t)(~ip6[13]);
        out_ip4[2] = (uint8_t)(~ip6[14]);
        out_ip4[3] = (uint8_t)(~ip6[15]);
        return true;
    }
    /* 64:ff9b::/96 NAT64 well-known */
    if (ip6[0] == 0x00U && ip6[1] == 0x64U && ip6[2] == 0xffU && ip6[3] == 0x9bU) {
        bool mid_zero = true;
        for (size_t i = 4U; i < 12U; i++) {
            if (ip6[i] != 0U) {
                mid_zero = false;
                break;
            }
        }
        if (mid_zero) {
            memcpy(out_ip4, &ip6[12], 4U);
            return true;
        }
        /* 64:ff9b:1::/48 (RFC 8215 local-use) can use /48, /56, /64, or /96 layouts
         * (RFC 6052 s2.2) and cannot be unwrapped safely without knowing the translator's
         * prefix length; it is hard-denied as a whole in ionosphere_hard_denied_ip. */
    }
    return false;
}

bool ionosphere_cidr_contains_canonical(const ionosphere_cidr_t *cidr, const ionosphere_ip_t *ip) {
    if (ionosphere_cidr_contains(cidr, ip)) {
        return true;
    }
    if (cidr->family == AF_INET && ip->family == AF_INET6) {
        uint8_t v4[4];
        if (ionosphere_embedded_ipv4(ip->bytes, v4)) {
            ionosphere_ip_t emb;
            memset(&emb, 0, sizeof(emb));
            emb.family = AF_INET;
            memcpy(emb.bytes, v4, 4U);
            return ionosphere_cidr_contains(cidr, &emb);
        }
    }
    return false;
}

bool ionosphere_hard_denied_ip(const ionosphere_ip_t *ip) {
    if (ip == NULL) return true;
    if (ip->family == AF_INET) {
        return mesosphere_hard_denied_ipv4(ip->bytes);
    }
    if (ip->family == AF_INET6) {
        /* Hard-deny all of 64:ff9b:1::/48 (RFC 8215 local-use NAT64) to avoid /48,/56,/64 bypasses. */
        if (ip->bytes[0] == 0x00U && ip->bytes[1] == 0x64U &&
            ip->bytes[2] == 0xffU && ip->bytes[3] == 0x9bU &&
            ip->bytes[4] == 0x00U && ip->bytes[5] == 0x01U) {
            return true;
        }
        if (mesosphere_hard_denied_ipv6(ip->bytes)) {
            return true;
        }
        uint8_t v4[4];
        if (ionosphere_embedded_ipv4(ip->bytes, v4)) {
            return mesosphere_hard_denied_ipv4(v4);
        }
        return false;
    }
    return true;
}

bool ionosphere_hard_denied(const char *ip_str) {
    ionosphere_ip_t ip;
    if (!ionosphere_ip_parse(ip_str, &ip)) {
        return true;
    }
    return ionosphere_hard_denied_ip(&ip);
}

static bool ipv4_is_global(const uint8_t b[4]) {
    if (b[0] == 0U) return false;                               /* 0.0.0.0/8 */
    if (b[0] == 10U) return false;                              /* 10.0.0.0/8 */
    if (b[0] == 100U && (b[1] & 0xc0U) == 64U) return false;    /* 100.64.0.0/10 CGNAT */
    if (b[0] == 127U) return false;                             /* 127.0.0.0/8 */
    if (b[0] == 169U && b[1] == 254U) return false;             /* 169.254.0.0/16 */
    if (b[0] == 172U && (b[1] & 0xf0U) == 16U) return false;    /* 172.16.0.0/12 */
    if (b[0] == 192U && b[1] == 0U && b[2] == 0U) return false; /* 192.0.0.0/24 */
    if (b[0] == 192U && b[1] == 0U && b[2] == 2U) return false; /* 192.0.2.0/24 TEST-NET-1 */
    if (b[0] == 192U && b[1] == 168U) return false;             /* 192.168.0.0/16 */
    if (b[0] == 198U && (b[1] & 0xfeU) == 18U) return false;    /* 198.18.0.0/15 */
    if (b[0] == 198U && b[1] == 51U && b[2] == 100U) return false; /* 198.51.100.0/24 TEST-NET-2 */
    if (b[0] == 203U && b[1] == 0U && b[2] == 113U) return false;  /* 203.0.113.0/24 TEST-NET-3 */
    if ((b[0] & 0xf0U) == 224U) return false;                   /* 224.0.0.0/4 multicast */
    if ((b[0] & 0xf0U) == 240U) return false;                   /* 240.0.0.0/4 reserved */
    return true;
}

bool ionosphere_ip_is_global(const ionosphere_ip_t *ip) {
    if (ip == NULL) return false;
    if (ip->family == AF_INET) {
        return ipv4_is_global(ip->bytes);
    }
    if (ip->family == AF_INET6) {
        const uint8_t *b = ip->bytes;
        uint8_t v4[4];
        if (ionosphere_embedded_ipv4(b, v4)) {
            return ipv4_is_global(v4);
        }
        bool first12_zero = true;
        for (size_t i = 0; i < 12U; i++) {
            if (b[i] != 0U) {
                first12_zero = false;
                break;
            }
        }
        /* :: and ::1 */
        if (first12_zero && b[12] == 0U && b[13] == 0U && b[14] == 0U && b[15] <= 1U) {
            return false;
        }
        /* 100::/64 discard-only */
        if (b[0] == 0x01U && b[1] == 0U && b[2] == 0U && b[3] == 0U &&
            b[4] == 0U && b[5] == 0U && b[6] == 0U && b[7] == 0U) {
            return false;
        }
        /* 64:ff9b:1::/48 NAT64 local-use (RFC 8215) */
        if (b[0] == 0x00U && b[1] == 0x64U && b[2] == 0xffU && b[3] == 0x9bU &&
            b[4] == 0x00U && b[5] == 0x01U) {
            return false;
        }
        /* 2001:db8::/32 documentation */
        if (b[0] == 0x20U && b[1] == 0x01U && b[2] == 0x0dU && b[3] == 0xb8U) {
            return false;
        }
        /* fc00::/7 unique local */
        if ((b[0] & 0xfeU) == 0xfcU) return false;
        /* fe80::/10 link-local */
        if (b[0] == 0xfeU && (b[1] & 0xc0U) == 0x80U) return false;
        /* fec0::/10 site-local */
        if (b[0] == 0xfeU && (b[1] & 0xc0U) == 0xc0U) return false;
        /* ff00::/8 multicast */
        if (b[0] == 0xffU) return false;
        return true;
    }
    return false;
}

size_t ionosphere_parse_cidr_list(const char *spec, ionosphere_cidr_t **out_list) {
    *out_list = NULL;
    if (spec == NULL || spec[0] == '\0') return 0;
    size_t count = 0;
    size_t cap = 0;
    const char *p = spec;
    while (*p != '\0') {
        const char *sep = p;
        while (*sep != '\0' && *sep != ',' && *sep != ';') sep++;
        size_t len = (size_t)(sep - p);
        if (len > 0 && len < 128U) {
            char tmp[128];
            memcpy(tmp, p, len);
            tmp[len] = '\0';
            ionosphere_cidr_t cidr;
            if (ionosphere_cidr_parse(tmp, &cidr)) {
                if (count == cap) {
                    size_t ncap = (cap == 0) ? 8U : (cap * 2U);
                    ionosphere_cidr_t *nl = (ionosphere_cidr_t *)realloc(*out_list, ncap * sizeof(*nl));
                    if (nl == NULL) break;
                    *out_list = nl;
                    cap = ncap;
                }
                (*out_list)[count++] = cidr;
            } else {
                /* Skip whitespace-only entries silently */
                bool only_ws = true;
                for (size_t i = 0; i < len; i++) {
                    if (!ascii_isspace((uint8_t)tmp[i])) {
                        only_ws = false;
                        break;
                    }
                }
                if (!only_ws) {
                    ionosphere_log(IONOSPHERE_LOG_WARN, "ignoring invalid CIDR entry '%s'", tmp);
                }
            }
        }
        if (*sep == '\0') break;
        p = sep + 1;
    }
    return count;
}

bool ionosphere_platform_reserved_address(const ionosphere_ip_t *ip) {
    const char *env = getenv(IONOSPHERE_PLATFORM_DENY);
    if (env == NULL || env[0] == '\0' || ip == NULL) return false;
    ionosphere_cidr_t *list = NULL;
    size_t count = ionosphere_parse_cidr_list(env, &list);
    bool hit = false;
    for (size_t i = 0; i < count; i++) {
        if (ionosphere_cidr_contains_canonical(&list[i], ip)) {
            hit = true;
            break;
        }
    }
    free(list);
    return hit;
}

static bool in_str_table(const char *s, size_t len, const char *const *tbl, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (strlen(tbl[i]) == len && memcmp(tbl[i], s, len) == 0) {
            return true;
        }
    }
    return false;
}

bool ionosphere_platform_reserved_host(const char *host) {
    static const char *const reserved[] = {
        "postgres", "redis", "backend", "frontend",
        "egress-proxy", "net-guard", "tor-gateway", "sandbox-broker",
        "memory-broker", "agent-bus", "browser-broker", "records-broker", "mempalace",
        "model-gateway",
        "prometheus", "grafana", "postgres-exporter", "redis-exporter",
        "beat", "migrations",
        "worker-agents", "worker-critical", "worker-default", "worker-imports",
        "worker-low",
    };
    static const char *const networks[] = {
        "default", "agent-internal", "egress-dmz", "memory-internal", "browser-internal",
    };
    if (host == NULL) return false;
    size_t start = 0;
    size_t end = strlen(host);
    while (start < end && ascii_isspace((uint8_t)host[start])) start++;
    while (end > start && (ascii_isspace((uint8_t)host[end - 1U]) || host[end - 1U] == '.')) end--;
    size_t n = end - start;
    if (n == 0 || n >= 256U) return false;

    char norm[256];
    for (size_t i = 0; i < n; i++) {
        norm[i] = (char)ascii_lower((uint8_t)host[start + i]);
    }
    norm[n] = '\0';

    size_t rcnt = sizeof(reserved) / sizeof(reserved[0]);
    size_t ncnt = sizeof(networks) / sizeof(networks[0]);

    if (in_str_table(norm, n, reserved, rcnt)) {
        return true;
    }

    const char *dot1 = strchr(norm, '.');
    if (dot1 != NULL) {
        /* `<service>.<docker-network>` — exactly 2 labels */
        if (strchr(dot1 + 1, '.') == NULL) {
            size_t l1 = (size_t)(dot1 - norm);
            size_t l2 = n - l1 - 1U;
            if (in_str_table(norm, l1, reserved, rcnt) &&
                in_str_table(dot1 + 1, l2, networks, ncnt)) {
                return true;
            }
        }
        return false;
    }

    /* `<project>-<service>-<n>` — compose container name */
    const char *dash_first = strchr(norm, '-');
    const char *dash_last = strrchr(norm, '-');
    if (dash_first != NULL && dash_last != NULL && dash_first < dash_last) {
        const char *ord = dash_last + 1;
        if (*ord != '\0') {
            bool all_digits = true;
            for (const char *p = ord; *p != '\0'; p++) {
                if ((uint8_t)*p < '0' || (uint8_t)*p > '9') {
                    all_digits = false;
                    break;
                }
            }
            if (all_digits) {
                const char *mid = dash_first + 1;
                size_t mlen = (size_t)(dash_last - mid);
                if (in_str_table(mid, mlen, reserved, rcnt)) {
                    return true;
                }
            }
        }
    }
    return false;
}

bool ionosphere_is_onion_name(const char *name) {
    if (name == NULL) return false;
    size_t start = 0;
    size_t end = strlen(name);
    while (start < end && ascii_isspace((uint8_t)name[start])) start++;
    while (end > start && (ascii_isspace((uint8_t)name[end - 1U]) || name[end - 1U] == '.')) end--;
    size_t n = end - start;
    if (n < 6U) return false;
    const char *tail = name + end - 6U;
    return tail[0] == '.' &&
           ascii_lower((uint8_t)tail[1]) == (uint8_t)'o' &&
           ascii_lower((uint8_t)tail[2]) == (uint8_t)'n' &&
           ascii_lower((uint8_t)tail[3]) == (uint8_t)'i' &&
           ascii_lower((uint8_t)tail[4]) == (uint8_t)'o' &&
           ascii_lower((uint8_t)tail[5]) == (uint8_t)'n';
}

/* Rejects IPv6 CIDRs that overlap IPv4-embedding prefixes (::ffff:0:0/96, 2002::/16, etc.). */
static bool cidr_overlaps(const ionosphere_cidr_t *a, const ionosphere_cidr_t *b) {
    if (a->family != b->family) return false;
    uint8_t min_p = (a->prefix < b->prefix) ? a->prefix : b->prefix;
    size_t full = min_p / 8U;
    uint8_t rem = (uint8_t)(min_p % 8U);
    if (full > 0 && memcmp(a->net, b->net, full) != 0) return false;
    if (rem > 0) {
        uint8_t mask = (uint8_t)(0xffU << (8U - rem));
        if ((a->net[full] & mask) != (b->net[full] & mask)) return false;
    }
    return true;
}

static bool is_embedding_ipv6_cidr(const ionosphere_cidr_t *c) {
    if (c->family != AF_INET6) return false;
    static const char *const prefixes[] = {
        "::ffff:0:0/96",
        "::/96",
        "2002::/16",
        "2001::/32",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        ionosphere_cidr_t emb;
        if (ionosphere_cidr_parse(prefixes[i], &emb) && cidr_overlaps(c, &emb)) {
            return true;
        }
    }
    return false;
}

void ionosphere_free_str_list(char **list, size_t count) {
    if (list == NULL) return;
    for (size_t i = 0; i < count; i++) {
        free(list[i]);
    }
    free(list);
}

static void free_rule(ionosphere_network_rule_t *r) {
    if (r == NULL) return;
    free(r->destination);
    free(r->ports);
    free(r->resolves_to);
    memset(r, 0, sizeof(*r));
}

void ionosphere_policy_init_deny(ionosphere_policy_t *p) {
    memset(p, 0, sizeof(*p));
    p->mode = IONOSPHERE_MODE_DENY_ALL;
    p->dns_mode = IONOSPHERE_DNS_OFF;
    p->block_private_ips = true;
    p->dns_pin_ttl_seconds = 30U;
}

void ionosphere_policy_free(ionosphere_policy_t *p) {
    if (p == NULL) return;
    ionosphere_free_str_list(p->allowed_domains, p->allowed_domain_count);
    ionosphere_free_str_list(p->dns_allowed_domains, p->dns_allowed_domain_count);
    free(p->allowed_cidrs);
    free(p->denied_cidrs);
    for (size_t i = 0; i < p->network_rule_count; i++) {
        free_rule(&p->network_rules[i]);
    }
    free(p->network_rules);
    memset(p, 0, sizeof(*p));
}

static char **clone_str_list(char *const *src, size_t count) {
    if (count == 0) return NULL;
    char **out = (char **)calloc(count, sizeof(*out));
    if (out == NULL) return NULL;
    for (size_t i = 0; i < count; i++) {
        out[i] = str_dup_n(src[i], strlen(src[i]));
        if (out[i] == NULL) {
            ionosphere_free_str_list(out, i);
            return NULL;
        }
    }
    return out;
}

bool ionosphere_policy_clone(const ionosphere_policy_t *src, ionosphere_policy_t *dst) {
    ionosphere_policy_init_deny(dst);
    dst->mode = src->mode;
    dst->dns_mode = src->dns_mode;
    dst->block_private_ips = src->block_private_ips;
    dst->dns_pin_ttl_seconds = src->dns_pin_ttl_seconds;

    if (src->allowed_domain_count > 0) {
        dst->allowed_domains = clone_str_list(src->allowed_domains, src->allowed_domain_count);
        if (dst->allowed_domains == NULL) goto fail;
        dst->allowed_domain_count = src->allowed_domain_count;
    }
    if (src->dns_allowed_domain_count > 0) {
        dst->dns_allowed_domains = clone_str_list(src->dns_allowed_domains, src->dns_allowed_domain_count);
        if (dst->dns_allowed_domains == NULL) goto fail;
        dst->dns_allowed_domain_count = src->dns_allowed_domain_count;
    }
    if (src->allowed_cidr_count > 0) {
        dst->allowed_cidrs = (ionosphere_cidr_t *)malloc(src->allowed_cidr_count * sizeof(*dst->allowed_cidrs));
        if (dst->allowed_cidrs == NULL) goto fail;
        memcpy(dst->allowed_cidrs, src->allowed_cidrs, src->allowed_cidr_count * sizeof(*dst->allowed_cidrs));
        dst->allowed_cidr_count = src->allowed_cidr_count;
    }
    if (src->denied_cidr_count > 0) {
        dst->denied_cidrs = (ionosphere_cidr_t *)malloc(src->denied_cidr_count * sizeof(*dst->denied_cidrs));
        if (dst->denied_cidrs == NULL) goto fail;
        memcpy(dst->denied_cidrs, src->denied_cidrs, src->denied_cidr_count * sizeof(*dst->denied_cidrs));
        dst->denied_cidr_count = src->denied_cidr_count;
    }
    if (src->network_rule_count > 0) {
        dst->network_rules = (ionosphere_network_rule_t *)calloc(
            src->network_rule_count, sizeof(*dst->network_rules)
        );
        if (dst->network_rules == NULL) goto fail;
        dst->network_rule_count = src->network_rule_count;
        for (size_t i = 0; i < src->network_rule_count; i++) {
            const ionosphere_network_rule_t *sr = &src->network_rules[i];
            ionosphere_network_rule_t *dr = &dst->network_rules[i];
            dr->action = sr->action;
            dr->is_cidr = sr->is_cidr;
            dr->dest_cidr = sr->dest_cidr;
            if (sr->destination != NULL) {
                dr->destination = str_dup_n(sr->destination, strlen(sr->destination));
                if (dr->destination == NULL) goto fail;
            }
            if (sr->port_count > 0) {
                dr->ports = (ionosphere_port_range_t *)malloc(sr->port_count * sizeof(*dr->ports));
                if (dr->ports == NULL) goto fail;
                memcpy(dr->ports, sr->ports, sr->port_count * sizeof(*dr->ports));
                dr->port_count = sr->port_count;
            }
            if (sr->resolves_to_count > 0) {
                dr->resolves_to = (ionosphere_cidr_t *)malloc(sr->resolves_to_count * sizeof(*dr->resolves_to));
                if (dr->resolves_to == NULL) goto fail;
                memcpy(dr->resolves_to, sr->resolves_to, sr->resolves_to_count * sizeof(*dr->resolves_to));
                dr->resolves_to_count = sr->resolves_to_count;
            }
        }
    }
    return true;
fail:
    ionosphere_policy_free(dst);
    return false;
}

static size_t parse_str_array(const json_val_t *arr, char ***out) {
    *out = NULL;
    if (arr == NULL || arr->type != JSON_ARRAY || arr->u.arr.len == 0) return 0;
    char **list = (char **)calloc(arr->u.arr.len, sizeof(*list));
    if (list == NULL) return 0;
    size_t count = 0;
    for (size_t i = 0; i < arr->u.arr.len; i++) {
        const json_val_t *item = arr->u.arr.items[i];
        if (item->type == JSON_STRING) {
            char *norm = normalize_host_dup(item->u.str.s);
            if (norm != NULL && norm[0] != '\0') {
                list[count++] = norm;
            } else {
                free(norm);
            }
        }
    }
    *out = list;
    return count;
}

static size_t parse_cidr_array(const json_val_t *arr, ionosphere_cidr_t **out) {
    *out = NULL;
    if (arr == NULL || arr->type != JSON_ARRAY || arr->u.arr.len == 0) return 0;
    ionosphere_cidr_t *list = (ionosphere_cidr_t *)calloc(arr->u.arr.len, sizeof(*list));
    if (list == NULL) return 0;
    size_t count = 0;
    for (size_t i = 0; i < arr->u.arr.len; i++) {
        const json_val_t *item = arr->u.arr.items[i];
        if (item->type == JSON_STRING) {
            ionosphere_cidr_t c;
            if (ionosphere_cidr_parse(item->u.str.s, &c)) {
                list[count++] = c;
            }
        }
    }
    *out = list;
    return count;
}

static bool valid_rule_hostname(const char *s, bool allow_qname_chars) {
    if (s == NULL || s[0] == '\0') return false;
    size_t label_len = 0;
    uint8_t prev = 0;
    for (const char *p = s; *p != '\0'; p++) {
        uint8_t c = (uint8_t)*p;
        if (c == '.') {
            if (label_len == 0 || (!allow_qname_chars && prev == '-')) return false;
            label_len = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
                   (allow_qname_chars && c == '_')) {
            if (!allow_qname_chars && label_len == 0 && c == '-') return false;
            label_len++;
            if (label_len > 63U) return false;
        } else {
            return false;
        }
        prev = c;
    }
    return label_len > 0 && (allow_qname_chars || prev != '-');
}

static bool parse_network_rule(const json_val_t *obj, ionosphere_network_rule_t *out) {
    memset(out, 0, sizeof(*out));
    if (obj == NULL || obj->type != JSON_OBJECT) return false;

    const json_val_t *act = json_obj_get(obj, "action");
    if (act == NULL || act->type != JSON_STRING) return false;
    char *anorm = normalize_host_dup(act->u.str.s);
    if (anorm == NULL) return false;
    if (strcmp(anorm, "allow") == 0) {
        out->action = IONOSPHERE_RULE_ALLOW;
    } else if (strcmp(anorm, "deny") == 0) {
        out->action = IONOSPHERE_RULE_DENY;
    } else {
        free(anorm);
        return false;
    }
    free(anorm);

    const json_val_t *proto = json_obj_get(obj, "protocol");
    if (proto != NULL && proto->type != JSON_NULL) {
        if (proto->type != JSON_STRING) return false;
        char *pnorm = normalize_host_dup(proto->u.str.s);
        bool ok = (pnorm != NULL && (pnorm[0] == '\0' || strcmp(pnorm, "tcp") == 0));
        free(pnorm);
        if (!ok) return false;
    }

    const json_val_t *dest = json_obj_get(obj, "destination");
    if (dest == NULL || dest->type != JSON_STRING) return false;
    const char *ds = dest->u.str.s;
    size_t dstart = 0;
    size_t dend = strlen(ds);
    while (dstart < dend && ascii_isspace((uint8_t)ds[dstart])) dstart++;
    while (dend > dstart && ascii_isspace((uint8_t)ds[dend - 1U])) dend--;
    if (dstart == dend) return false;

    char *trimmed_dest = str_dup_n(ds + dstart, dend - dstart);
    if (trimmed_dest == NULL) return false;
    if (ionosphere_cidr_parse(trimmed_dest, &out->dest_cidr)) {
        out->is_cidr = true;
        char cbuf[64];
        if (!ionosphere_cidr_format(&out->dest_cidr, cbuf, sizeof(cbuf))) {
            free(trimmed_dest);
            goto fail;
        }
        out->destination = str_dup_n(cbuf, strlen(cbuf));
        free(trimmed_dest);
        if (out->destination == NULL) goto fail;
    } else {
        bool wildcard = (strncmp(trimmed_dest, "*.", 2U) == 0);
        const char *inner = trimmed_dest;
        while (*inner == '*' || *inner == '.') inner++;
        char *norm = normalize_host_dup(inner);
        free(trimmed_dest);
        bool allow_qname_chars = (out->action == IONOSPHERE_RULE_DENY);
        if (norm == NULL || !valid_rule_hostname(norm, allow_qname_chars)) {
            free(norm);
            goto fail;
        }
        if (wildcard) {
            size_t nl = strlen(norm);
            out->destination = (char *)malloc(nl + 3U);
            if (out->destination == NULL) {
                free(norm);
                goto fail;
            }
            out->destination[0] = '*';
            out->destination[1] = '.';
            memcpy(out->destination + 2U, norm, nl + 1U);
            free(norm);
        } else {
            out->destination = norm;
        }
        out->is_cidr = false;
    }

    const json_val_t *ports = json_obj_get(obj, "ports");
    if (ports != NULL && ports->type != JSON_NULL) {
        if (ports->type != JSON_ARRAY) goto fail;
        if (ports->u.arr.len > 0) {
            out->ports = (ionosphere_port_range_t *)calloc(ports->u.arr.len, sizeof(*out->ports));
            if (out->ports == NULL) goto fail;
            for (size_t i = 0; i < ports->u.arr.len; i++) {
                const json_val_t *pi = ports->u.arr.items[i];
                if (pi->type == JSON_INT) {
                    if (pi->u.i < 1 || pi->u.i > 65535) goto fail;
                    out->ports[out->port_count].start = (uint16_t)pi->u.i;
                    out->ports[out->port_count].end = (uint16_t)pi->u.i;
                    out->port_count++;
                } else if (pi->type == JSON_OBJECT) {
                    const json_val_t *fv = json_obj_get(pi, "from");
                    const json_val_t *tv = json_obj_get(pi, "to");
                    if (fv == NULL || fv->type != JSON_INT || tv == NULL || tv->type != JSON_INT) {
                        goto fail;
                    }
                    if (fv->u.i < 1 || fv->u.i > 65535 || tv->u.i < 1 || tv->u.i > 65535 || fv->u.i > tv->u.i) {
                        goto fail;
                    }
                    out->ports[out->port_count].start = (uint16_t)fv->u.i;
                    out->ports[out->port_count].end = (uint16_t)tv->u.i;
                    out->port_count++;
                } else {
                    goto fail;
                }
            }
        }
    }

    const json_val_t *rto = json_obj_get(obj, "resolves_to");
    if (rto != NULL && rto->type != JSON_NULL) {
        if (rto->type != JSON_ARRAY) goto fail;
        if (rto->u.arr.len > 0) {
            out->resolves_to = (ionosphere_cidr_t *)calloc(rto->u.arr.len, sizeof(*out->resolves_to));
            if (out->resolves_to == NULL) goto fail;
            for (size_t i = 0; i < rto->u.arr.len; i++) {
                const json_val_t *ri = rto->u.arr.items[i];
                if (ri->type != JSON_STRING) goto fail;
                ionosphere_cidr_t c;
                if (!ionosphere_cidr_parse(ri->u.str.s, &c)) goto fail;
                if (is_embedding_ipv6_cidr(&c)) goto fail;
                out->resolves_to[out->resolves_to_count++] = c;
            }
        }
    }
    return true;
fail:
    free_rule(out);
    return false;
}

void ionosphere_policy_from_json(const json_val_t *obj, ionosphere_policy_t *p) {
    ionosphere_policy_init_deny(p);
    /* Defaults match EgressPolicy.from_dict when fields are omitted */
    p->mode = IONOSPHERE_MODE_ALLOWLIST;
    p->dns_mode = IONOSPHERE_DNS_INHERIT;
    if (obj == NULL || obj->type != JSON_OBJECT) {
        return;
    }

    const json_val_t *mode = json_obj_get(obj, "mode");
    if (mode != NULL && mode->type == JSON_STRING) {
        if (strcmp(mode->u.str.s, "allowlist") == 0) {
            p->mode = IONOSPHERE_MODE_ALLOWLIST;
        } else if (strcmp(mode->u.str.s, "public_only") == 0) {
            p->mode = IONOSPHERE_MODE_PUBLIC_ONLY;
        } else {
            p->mode = IONOSPHERE_MODE_DENY_ALL;
        }
    }

    const json_val_t *dmode = json_obj_get(obj, "dns_mode");
    if (dmode != NULL && dmode->type == JSON_STRING) {
        char *dm = normalize_host_dup(dmode->u.str.s);
        if (dm != NULL) {
            if (strcmp(dm, "off") == 0) {
                p->dns_mode = IONOSPHERE_DNS_OFF;
            } else if (strcmp(dm, "allowlist") == 0) {
                p->dns_mode = IONOSPHERE_DNS_ALLOWLIST;
            } else {
                p->dns_mode = IONOSPHERE_DNS_INHERIT;
            }
            free(dm);
        }
    }

    const json_val_t *bpi = json_obj_get(obj, "block_private_ips");
    if (bpi != NULL && bpi->type == JSON_BOOL) {
        p->block_private_ips = bpi->u.b;
    }

    const json_val_t *ttl = json_obj_get(obj, "dns_pin_ttl_seconds");
    if (ttl != NULL && ttl->type == JSON_INT && ttl->u.i > 0) {
        p->dns_pin_ttl_seconds = (ttl->u.i > 86400) ? 86400U : (uint32_t)ttl->u.i;
    }

    p->allowed_domain_count = parse_str_array(json_obj_get(obj, "allowed_domains"), &p->allowed_domains);
    p->dns_allowed_domain_count = parse_str_array(json_obj_get(obj, "dns_allowed_domains"), &p->dns_allowed_domains);
    p->allowed_cidr_count = parse_cidr_array(json_obj_get(obj, "allowed_cidrs"), &p->allowed_cidrs);
    p->denied_cidr_count = parse_cidr_array(json_obj_get(obj, "denied_cidrs"), &p->denied_cidrs);

    const json_val_t *rules = json_obj_get(obj, "network_rules");
    if (rules != NULL && rules->type == JSON_ARRAY && rules->u.arr.len > 0) {
        p->network_rules = (ionosphere_network_rule_t *)calloc(
            rules->u.arr.len, sizeof(*p->network_rules)
        );
        if (p->network_rules != NULL) {
            for (size_t i = 0; i < rules->u.arr.len; i++) {
                const json_val_t *item = rules->u.arr.items[i];
                ionosphere_network_rule_t r;
                if (parse_network_rule(item, &r)) {
                    p->network_rules[p->network_rule_count++] = r;
                } else {
                    bool was_deny = false;
                    if (item != NULL && item->type == JSON_OBJECT) {
                        const json_val_t *act = json_obj_get(item, "action");
                        if (act != NULL && act->type == JSON_STRING) {
                            char *an = normalize_host_dup(act->u.str.s);
                            was_deny = (an != NULL && strcmp(an, "deny") == 0);
                            free(an);
                        }
                    }
                    if (was_deny) {
                        ionosphere_log(IONOSPHERE_LOG_WARN,
                                       "invalid deny network_rule at index %zu; failing policy closed", i);
                        ionosphere_policy_free(p);
                        ionosphere_policy_init_deny(p);
                        return;
                    }
                    ionosphere_log(IONOSPHERE_LOG_WARN,
                                   "ignoring invalid network_rule at index %zu", i);
                }
            }
        }
    }
}

static bool match_any_domain(char *const *patterns, size_t count, const char *host) {
    for (size_t i = 0; i < count; i++) {
        if (mesosphere_match_domain_pattern(patterns[i], host)) {
            return true;
        }
    }
    return false;
}

bool ionosphere_policy_match_domain(const ionosphere_policy_t *p, const char *host) {
    if (p == NULL || host == NULL) return false;
    if (p->mode == IONOSPHERE_MODE_PUBLIC_ONLY) {
        return true;
    }
    if (p->mode == IONOSPHERE_MODE_ALLOWLIST) {
        return match_any_domain(p->allowed_domains, p->allowed_domain_count, host);
    }
    return false;
}

bool ionosphere_policy_rule_matches_host(const ionosphere_network_rule_t *rule, const char *host) {
    if (rule == NULL || host == NULL) return false;
    ionosphere_ip_t ip;
    bool is_ip = ionosphere_ip_parse(host, &ip);
    if (rule->is_cidr) {
        if (!is_ip) return false;
        return ionosphere_cidr_contains_canonical(&rule->dest_cidr, &ip);
    }
    if (is_ip) return false;
    return mesosphere_match_domain_pattern(rule->destination, host);
}

bool ionosphere_policy_rule_matches_port(const ionosphere_network_rule_t *rule, uint16_t port) {
    if (rule == NULL || port == 0) return false;
    for (size_t i = 0; i < rule->port_count; i++) {
        if (port >= rule->ports[i].start && port <= rule->ports[i].end) {
            return true;
        }
    }
    return false;
}

bool ionosphere_policy_dns_allowed(const ionosphere_policy_t *p, const char *name) {
    if (p == NULL || name == NULL) return false;
    if (ionosphere_is_onion_name(name)) {
        return false;
    }
    if (p->dns_mode == IONOSPHERE_DNS_OFF) {
        return false;
    }
    if (p->dns_mode == IONOSPHERE_DNS_ALLOWLIST) {
        return match_any_domain(p->dns_allowed_domains, p->dns_allowed_domain_count, name);
    }
    /* IONOSPHERE_DNS_INHERIT */
    if (ionosphere_policy_match_domain(p, name)) {
        return true;
    }
    for (size_t i = 0; i < p->network_rule_count; i++) {
        const ionosphere_network_rule_t *r = &p->network_rules[i];
        if (r->action == IONOSPHERE_RULE_ALLOW && !r->is_cidr &&
            ionosphere_policy_rule_matches_host(r, name)) {
            return true;
        }
    }
    return false;
}

bool ionosphere_policy_check_ip(const ionosphere_policy_t *p, const char *ip_str, bool domain_matched) {
    if (p == NULL || ip_str == NULL) return false;
    ionosphere_ip_t ip;
    if (!ionosphere_ip_parse(ip_str, &ip)) return false;
    if (ionosphere_hard_denied_ip(&ip)) return false;
    if (ionosphere_platform_reserved_address(&ip)) return false;

    for (size_t i = 0; i < p->allowed_cidr_count; i++) {
        if (ionosphere_cidr_contains_canonical(&p->allowed_cidrs[i], &ip)) {
            return true;
        }
    }
    for (size_t i = 0; i < p->denied_cidr_count; i++) {
        if (ionosphere_cidr_contains_canonical(&p->denied_cidrs[i], &ip)) {
            return false;
        }
    }
    if (p->block_private_ips && !ionosphere_ip_is_global(&ip)) {
        return false;
    }
    if (p->mode == IONOSPHERE_MODE_ALLOWLIST && !domain_matched) {
        return false;
    }
    if (p->mode == IONOSPHERE_MODE_DENY_ALL && !domain_matched) {
        return false;
    }
    return true;
}

const ionosphere_network_rule_t *ionosphere_policy_match_network_rule(
    const ionosphere_policy_t *p,
    const char *host,
    uint16_t port,
    size_t *out_index
) {
    if (p == NULL || host == NULL) return NULL;
    for (size_t i = 0; i < p->network_rule_count; i++) {
        const ionosphere_network_rule_t *r = &p->network_rules[i];
        if (ionosphere_policy_rule_matches_host(r, host) &&
            ionosphere_policy_rule_matches_port(r, port)) {
            if (out_index != NULL) *out_index = i;
            return r;
        }
    }
    return NULL;
}

bool ionosphere_policy_check_l4(
    const ionosphere_policy_t *p,
    const char *host,
    uint16_t port,
    char *reason_buf,
    size_t reason_cap
) {
    if (ionosphere_platform_reserved_host(host)) {
        if (reason_buf != NULL && reason_cap > 0) {
            snprintf(reason_buf, reason_cap,
                     "'%s' is platform infrastructure and is never reachable from a run", host);
        }
        return false;
    }
    size_t idx = 0;
    const ionosphere_network_rule_t *r = ionosphere_policy_match_network_rule(p, host, port, &idx);
    if (r == NULL) {
        if (reason_buf != NULL && reason_cap > 0) {
            snprintf(reason_buf, reason_cap, "no rule matched");
        }
        return false;
    }
    if (r->action == IONOSPHERE_RULE_DENY) {
        if (reason_buf != NULL && reason_cap > 0) {
            snprintf(reason_buf, reason_cap, "denied by rule %zu", idx + 1U);
        }
        return false;
    }
    if (reason_buf != NULL && reason_cap > 0) {
        snprintf(reason_buf, reason_cap, "allowed by rule %zu", idx + 1U);
    }
    return true;
}

bool ionosphere_policy_check_l4_address(
    const ionosphere_policy_t *p,
    const ionosphere_network_rule_t *rule,
    const char *ip_str,
    uint16_t port,
    char *reason_buf,
    size_t reason_cap
) {
    if (p == NULL || rule == NULL || ip_str == NULL) {
        if (reason_buf != NULL && reason_cap > 0) snprintf(reason_buf, reason_cap, "invalid arguments");
        return false;
    }
    ionosphere_ip_t ip;
    if (!ionosphere_ip_parse(ip_str, &ip)) {
        if (reason_buf != NULL && reason_cap > 0) {
            snprintf(reason_buf, reason_cap, "invalid address '%s'", ip_str);
        }
        return false;
    }
    if (ionosphere_hard_denied_ip(&ip)) {
        if (reason_buf != NULL && reason_cap > 0) {
            snprintf(reason_buf, reason_cap, "address %s is hard-denied", ip_str);
        }
        return false;
    }
    if (ionosphere_platform_reserved_address(&ip)) {
        if (reason_buf != NULL && reason_cap > 0) {
            snprintf(reason_buf, reason_cap, "address %s is in platform-reserved space", ip_str);
        }
        return false;
    }
    if (rule->resolves_to_count > 0) {
        for (size_t i = 0; i < rule->resolves_to_count; i++) {
            if (ionosphere_cidr_contains_canonical(&rule->resolves_to[i], &ip)) {
                if (reason_buf != NULL && reason_cap > 0) {
                    snprintf(reason_buf, reason_cap, "within the rule's resolves_to bound");
                }
                return true;
            }
        }
        if (reason_buf != NULL && reason_cap > 0) {
            snprintf(reason_buf, reason_cap, "%s is outside the rule's resolves_to bound", ip_str);
        }
        return false;
    }
    /* Explicit CIDR deny rules */
    for (size_t i = 0; i < p->network_rule_count; i++) {
        const ionosphere_network_rule_t *r = &p->network_rules[i];
        if (r->action == IONOSPHERE_RULE_DENY && r->is_cidr &&
            ionosphere_policy_rule_matches_port(r, port) &&
            ionosphere_cidr_contains_canonical(&r->dest_cidr, &ip)) {
            if (reason_buf != NULL && reason_cap > 0) {
                snprintf(reason_buf, reason_cap, "denied by rule %zu", i + 1U);
            }
            return false;
        }
    }
    if (!ionosphere_policy_check_ip(p, ip_str, true)) {
        if (reason_buf != NULL && reason_cap > 0) {
            snprintf(reason_buf, reason_cap, "address %s denied by policy", ip_str);
        }
        return false;
    }
    if (reason_buf != NULL && reason_cap > 0) {
        snprintf(reason_buf, reason_cap, "allowed");
    }
    return true;
}

bool ionosphere_policy_is_intercepted(const ionosphere_policy_t *p, const char *hostname) {
    if (p == NULL || hostname == NULL) return false;
    for (size_t i = 0; i < p->network_rule_count; i++) {
        const ionosphere_network_rule_t *r = &p->network_rules[i];
        if (r->action == IONOSPHERE_RULE_ALLOW && !r->is_cidr &&
            ionosphere_policy_rule_matches_host(r, hostname)) {
            return true;
        }
    }
    return false;
}

static bool str_list_contains(char *const *list, size_t count, const char *s) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(list[i], s) == 0) return true;
    }
    return false;
}

static bool str_list_push(char ***list, size_t *count, size_t *cap, const char *s) {
    if (*count == *cap) {
        size_t ncap = (*cap == 0) ? 8U : (*cap * 2U);
        char **nl = (char **)realloc(*list, ncap * sizeof(*nl));
        if (nl == NULL) return false;
        *list = nl;
        *cap = ncap;
    }
    char *dup = str_dup_n(s, strlen(s));
    if (dup == NULL) return false;
    (*list)[(*count)++] = dup;
    return true;
}

size_t ionosphere_policy_granted_port_specs(
    const ionosphere_policy_t *p,
    const char *hostname,
    char ***out_specs
) {
    *out_specs = NULL;
    if (p == NULL || hostname == NULL) return 0;
    size_t count = 0;
    size_t cap = 0;
    for (size_t i = 0; i < p->network_rule_count; i++) {
        const ionosphere_network_rule_t *r = &p->network_rules[i];
        if (r->action != IONOSPHERE_RULE_ALLOW || r->is_cidr ||
            !ionosphere_policy_rule_matches_host(r, hostname)) {
            continue;
        }
        for (size_t j = 0; j < r->port_count; j++) {
            char spec[16];
            if (r->ports[j].start == r->ports[j].end) {
                snprintf(spec, sizeof(spec), "%u", (unsigned)r->ports[j].start);
            } else {
                snprintf(spec, sizeof(spec), "%u:%u", (unsigned)r->ports[j].start, (unsigned)r->ports[j].end);
            }
            if (!str_list_contains(*out_specs, count, spec)) {
                (void)str_list_push(out_specs, &count, &cap, spec);
            }
        }
    }
    return count;
}

size_t ionosphere_policy_l4_exact_hostnames(
    const ionosphere_policy_t *p,
    char ***out_hosts
) {
    *out_hosts = NULL;
    if (p == NULL) return 0;
    size_t count = 0;
    size_t cap = 0;
    for (size_t i = 0; i < p->network_rule_count; i++) {
        const ionosphere_network_rule_t *r = &p->network_rules[i];
        if (r->action != IONOSPHERE_RULE_ALLOW || r->is_cidr || r->destination == NULL) {
            continue;
        }
        if (strncmp(r->destination, "*.", 2U) == 0 || strchr(r->destination, '*') != NULL) {
            continue;
        }
        if (!str_list_contains(*out_hosts, count, r->destination)) {
            (void)str_list_push(out_hosts, &count, &cap, r->destination);
        }
    }
    return count;
}
