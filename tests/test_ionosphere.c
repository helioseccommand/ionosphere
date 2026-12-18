#define _POSIX_C_SOURCE 200809L

#include "ionosphere/config.h"
#include "ionosphere/dnswire.h"
#include "ionosphere/guard.h"
#include "ionosphere/json.h"
#include "ionosphere/netprog.h"
#include "ionosphere/policy.h"
#include "ionosphere/redis.h"
#include "ionosphere/server.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* ---- Test DNS packet helpers ---- */

static size_t build_query_raw(const char *name, size_t name_len, uint16_t qtype,
                              uint16_t txid, uint8_t *out, size_t cap) {
    assert(cap >= 512U);
    memset(out, 0, 12U);
    out[0] = (uint8_t)(txid >> 8U);
    out[1] = (uint8_t)(txid & 0xffU);
    out[2] = 0x01U; /* RD=1 */
    out[5] = 1U;    /* QDCOUNT=1 */
    size_t pos = 12U;

    size_t end = name_len;
    while (end > 0 && name[end - 1U] == '.') end--;
    size_t start = 0;
    while (start < end) {
        size_t dot = start;
        while (dot < end && name[dot] != '.') dot++;
        size_t llen = dot - start;
        if (llen > 0) {
            assert(llen <= 63U && pos + 1U + llen < cap);
            out[pos++] = (uint8_t)llen;
            memcpy(&out[pos], &name[start], llen);
            pos += llen;
        }
        start = (dot < end) ? (dot + 1U) : end;
    }
    out[pos++] = 0U;
    out[pos++] = (uint8_t)(qtype >> 8U);
    out[pos++] = (uint8_t)(qtype & 0xffU);
    out[pos++] = 0U;
    out[pos++] = 1U; /* IN */
    return pos;
}

static size_t build_query(const char *name, uint16_t qtype, uint8_t *out, size_t cap) {
    return build_query_raw(name, strlen(name), qtype, 0x1234U, out, cap);
}

static void parse_reply(const uint8_t *data, size_t len, uint8_t *out_rcode,
                        uint16_t *out_ancount, uint32_t *out_ttl,
                        char out_ips[8][INET6_ADDRSTRLEN]) {
    assert(len >= 12U);
    *out_rcode = (uint8_t)(data[3] & 0x0fU);
    *out_ancount = (uint16_t)(((uint16_t)data[6] << 8U) | data[7]);
    if (out_ttl != NULL) *out_ttl = 0;

    size_t pos = 12U;
    while (pos < len) {
        uint8_t t = data[pos++];
        if (t == 0U) break;
        if ((t & 0xc0U) == 0xc0U) {
            pos++;
            break;
        }
        pos += t;
    }
    pos += 4U; /* qtype + qclass */
    for (uint16_t i = 0; i < *out_ancount && i < 8U; i++) {
        assert(pos + 12U <= len);
        pos += 2U; /* 0xc00c */
        uint16_t rtype = (uint16_t)(((uint16_t)data[pos] << 8U) | data[pos + 1U]);
        uint32_t ttl = ((uint32_t)data[pos + 4U] << 24U) |
                       ((uint32_t)data[pos + 5U] << 16U) |
                       ((uint32_t)data[pos + 6U] << 8U) |
                       (uint32_t)data[pos + 7U];
        uint16_t rdlen = (uint16_t)(((uint16_t)data[pos + 8U] << 8U) | data[pos + 9U]);
        if (i == 0 && out_ttl != NULL) *out_ttl = ttl;
        pos += 10U;
        assert(pos + rdlen <= len);
        if (out_ips != NULL) {
            if (rtype == DNS_TYPE_A && rdlen == 4U) {
                inet_ntop(AF_INET, &data[pos], out_ips[i], INET6_ADDRSTRLEN);
            } else if (rtype == DNS_TYPE_AAAA && rdlen == 16U) {
                inet_ntop(AF_INET6, &data[pos], out_ips[i], INET6_ADDRSTRLEN);
            }
        }
        pos += rdlen;
    }
}

/* ---- Fake store ---- */

typedef struct {
    char key[160];
    char val[4096];
    bool used;
} fake_kv_t;

typedef struct {
    char run_id[80];
    char decision[32];
    char host[1024];
    uint16_t port;
    char reason[1024];
    char component[16];
    uint64_t sent;
    uint64_t recv;
} fake_event_t;

typedef struct {
    fake_kv_t kvs[64];
    fake_event_t events[128];
    size_t event_count;
    char last_setex_key[160];
    char last_setex_val[64];
    uint64_t incrby_total;
    int incrby_calls;
    bool fail_get;
    bool fail_incrby;
} fake_store_t;

static void fstore_set(fake_store_t *fs, const char *key, const char *val) {
    for (size_t i = 0; i < 64U; i++) {
        if (fs->kvs[i].used && strcmp(fs->kvs[i].key, key) == 0) {
            snprintf(fs->kvs[i].val, sizeof(fs->kvs[i].val), "%s", val);
            return;
        }
    }
    for (size_t i = 0; i < 64U; i++) {
        if (!fs->kvs[i].used) {
            fs->kvs[i].used = true;
            snprintf(fs->kvs[i].key, sizeof(fs->kvs[i].key), "%s", key);
            snprintf(fs->kvs[i].val, sizeof(fs->kvs[i].val), "%s", val);
            return;
        }
    }
    assert(0 && "fake_store full");
}

static int fstore_get(void *ctx, const char *key, char **out_val, size_t *out_len) {
    fake_store_t *fs = (fake_store_t *)ctx;
    if (fs->fail_get) return -1;
    for (size_t i = 0; i < 64U; i++) {
        if (fs->kvs[i].used && strcmp(fs->kvs[i].key, key) == 0) {
            size_t n = strlen(fs->kvs[i].val);
            *out_val = (char *)malloc(n + 1U);
            assert(*out_val != NULL);
            memcpy(*out_val, fs->kvs[i].val, n + 1U);
            if (out_len != NULL) *out_len = n;
            return 1;
        }
    }
    return 0;
}

static bool fstore_incrby(void *ctx, const char *key, uint64_t delta, uint64_t *out_val) {
    (void)key;
    fake_store_t *fs = (fake_store_t *)ctx;
    if (fs->fail_incrby) return false;
    fs->incrby_calls++;
    fs->incrby_total += delta;
    if (out_val != NULL) *out_val = fs->incrby_total;
    return true;
}

static bool fstore_setex(void *ctx, const char *key, uint32_t ttl_sec, const char *value) {
    (void)ttl_sec;
    fake_store_t *fs = (fake_store_t *)ctx;
    snprintf(fs->last_setex_key, sizeof(fs->last_setex_key), "%s", key);
    snprintf(fs->last_setex_val, sizeof(fs->last_setex_val), "%s", value);
    return true;
}

static void fstore_record(void *ctx, const char *run_id, const char *decision, const char *host,
                          uint16_t port, const char *reason, const char *component,
                          uint64_t sent, uint64_t received, uint64_t em, uint64_t dm) {
    (void)em;
    (void)dm;
    fake_store_t *fs = (fake_store_t *)ctx;
    if (fs->event_count >= 128U) return;
    fake_event_t *e = &fs->events[fs->event_count++];
    snprintf(e->run_id, sizeof(e->run_id), "%s", run_id);
    snprintf(e->decision, sizeof(e->decision), "%s", decision);
    snprintf(e->host, sizeof(e->host), "%s", host);
    e->port = port;
    snprintf(e->reason, sizeof(e->reason), "%s", reason);
    snprintf(e->component, sizeof(e->component), "%s", component);
    e->sent = sent;
    e->recv = received;
}

static ionosphere_store_t make_fstore(fake_store_t *fs) {
    ionosphere_store_t s = {fs, fstore_get, fstore_incrby, fstore_setex, fstore_record};
    return s;
}

/* ---- Fake netprog ---- */

typedef struct {
    char programmed[32][INET_ADDRSTRLEN];
    size_t prog_count;
    size_t unprog_count;
    const char *ifaddr_text;
    bool fail_list;
} fake_netprog_t;

static bool fnp_prog(void *ctx, const char *iface, const char *addr, uint8_t prefix,
                     const char *target, const char *const *ports, size_t port_count) {
    (void)iface; (void)prefix; (void)target; (void)ports; (void)port_count;
    fake_netprog_t *fn = (fake_netprog_t *)ctx;
    if (fn->prog_count < 32U) {
        snprintf(fn->programmed[fn->prog_count++], INET_ADDRSTRLEN, "%s", addr);
    }
    return true;
}

static bool fnp_unprog(void *ctx, const char *iface, const char *addr, uint8_t prefix,
                       const char *target, const char *const *ports, size_t port_count) {
    (void)iface; (void)addr; (void)prefix; (void)target; (void)ports; (void)port_count;
    fake_netprog_t *fn = (fake_netprog_t *)ctx;
    fn->unprog_count++;
    return true;
}

static int fnp_list(void *ctx, ionosphere_ifaddr_t **out_addrs, size_t *out_count) {
    fake_netprog_t *fn = (fake_netprog_t *)ctx;
    if (fn->fail_list) return -1;
    *out_count = ionosphere_parse_ip_addr_output(fn->ifaddr_text, out_addrs);
    return (int)*out_count;
}

static ionosphere_netprog_t make_fnp(fake_netprog_t *fn) {
    ionosphere_netprog_t np = {fn, fnp_prog, fnp_unprog, fnp_list};
    return np;
}

/* ---- Fake resolver ---- */

typedef struct {
    const char *ips[4];
    size_t count;
    int calls;
    char last_host[256];
} fake_resolver_t;

static size_t fres_fn(void *ctx, const char *host, int family, char ***out_ips) {
    (void)family;
    fake_resolver_t *fr = (fake_resolver_t *)ctx;
    fr->calls++;
    snprintf(fr->last_host, sizeof(fr->last_host), "%s", host);
    *out_ips = NULL;
    if (fr->count == 0) return 0;
    *out_ips = (char **)calloc(fr->count, sizeof(char *));
    for (size_t i = 0; i < fr->count; i++) {
        size_t n = strlen(fr->ips[i]);
        (*out_ips)[i] = (char *)malloc(n + 1U);
        memcpy((*out_ips)[i], fr->ips[i], n + 1U);
    }
    return fr->count;
}

/* ---- Tests ---- */

static void test_redis_url_parser(void) {
    ionosphere_redis_url_t u;
    assert(ionosphere_redis_parse_url("redis://redis:6379/0", &u));
    assert(strcmp(u.host, "redis") == 0 && u.port == 6379U && u.db == 0 && !u.has_auth);

    assert(ionosphere_redis_parse_url("redis://:s3cr%40t@127.0.0.1:6380/2", &u));
    assert(strcmp(u.host, "127.0.0.1") == 0 && u.port == 6380U && u.db == 2);
    assert(u.has_auth && !u.has_user && strcmp(u.password, "s3cr@t") == 0);

    assert(ionosphere_redis_parse_url("redis://alice:bob@cache.local/5", &u));
    assert(u.has_auth && u.has_user && strcmp(u.user, "alice") == 0 && strcmp(u.password, "bob") == 0);

    /* Empty password (e.g. unset REDIS_PASSWORD in compose) must not trigger AUTH "" */
    assert(ionosphere_redis_parse_url("redis://:@redis:6379/0", &u));
    assert(!u.has_auth && !u.has_user && strcmp(u.host, "redis") == 0 && u.port == 6379U);
    assert(ionosphere_redis_parse_url("redis://@redis:6379/0", &u));
    assert(!u.has_auth && !u.has_user);

    assert(!ionosphere_redis_parse_url("http://redis:6379", &u));
    assert(!ionosphere_redis_parse_url("rediss://redis:6379", &u));
}

static void test_json_and_shown_name(void) {
    const char *s = "{\"a\":\"hi\\n\\\"x\\\"\",\"b\":42,\"c\":true,\"d\":[1,null,-5]}";
    json_val_t *v = json_parse(s, strlen(s));
    assert(v != NULL && v->type == JSON_OBJECT);
    assert(strcmp(json_obj_get(v, "a")->u.str.s, "hi\n\"x\"") == 0);
    assert(json_obj_get(v, "b")->u.i == 42);
    assert(json_obj_get(v, "c")->u.b == true);
    assert(json_obj_get(v, "d")->u.arr.len == 3U);
    assert(json_obj_get(v, "d")->u.arr.items[2]->u.i == -5);
    json_free(v);

    assert(json_parse("{bad", 4U) == NULL);
    /* Embedded NUL in JSON string rejected to prevent C-string truncation */
    assert(json_parse("{\"a\":\"evil\\u0000.example.com\"}", 30U) == NULL);

    const char spoof[] = "evil.com\0.corp.example.com";
    char shown[128];
    ionosphere_shown_name(spoof, sizeof(spoof) - 1U, shown, sizeof(shown));
    assert(strcmp(shown, "evil.com\\x00.corp.example.com") == 0);
}

static void test_address_plan_and_ifaddr(void) {
    ionosphere_cidr_t sub;
    assert(ionosphere_cidr_parse("172.31.0.0/16", &sub));
    char **pool = NULL;
    size_t n = ionosphere_plan_pool(&sub, 3U, &pool);
    assert(n == 3U);
    assert(strcmp(pool[0], "172.31.255.254") == 0);
    assert(strcmp(pool[1], "172.31.255.253") == 0);
    assert(strcmp(pool[2], "172.31.255.252") == 0);
    ionosphere_free_str_list(pool, n);

    assert(ionosphere_cidr_parse("10.1.2.0/24", &sub));
    n = ionosphere_plan_pool(&sub, 2U, &pool);
    assert(n == 2U && strcmp(pool[0], "10.1.2.254") == 0);
    ionosphere_free_str_list(pool, n);

    assert(ionosphere_cidr_parse("10.0.0.0/31", &sub));
    assert(ionosphere_plan_pool(&sub, 4U, &pool) == 0);
    assert(ionosphere_cidr_parse("10.0.0.0/30", &sub));
    assert(ionosphere_plan_pool(&sub, 4U, &pool) == 0);

    const char *text =
        "1: lo    inet 127.0.0.1/8 scope host lo\\ valid_lft forever\n"
        "12: eth1    inet 172.31.0.3/16 brd 172.31.255.255 scope global eth1\\ valid_lft forever\n"
        "garbage\n2: eth0 mtu 1500\n";
    ionosphere_ifaddr_t *ifas = NULL;
    size_t ic = ionosphere_parse_ip_addr_output(text, &ifas);
    assert(ic == 2U);
    assert(strcmp(ifas[0].iface, "lo") == 0 && strcmp(ifas[0].cidr, "127.0.0.1/8") == 0);
    assert(strcmp(ifas[1].iface, "eth1") == 0 && strcmp(ifas[1].cidr, "172.31.0.3/16") == 0);
    free(ifas);
}

static void test_policy_engine(void) {
    /* First-match-wins, ports, resolves_to, embedded IPv4, exact hostnames, unparseable dropped */
    const char *pj =
        "{"
        "\"mode\":\"allowlist\","
        "\"allowed_domains\":[\"api.anthropic.com\",\"*.example.com\"],"
        "\"denied_cidrs\":[\"10.0.0.0/8\"],"
        "\"allowed_cidrs\":[\"10.5.0.0/16\"],"
        "\"block_private_ips\":true,"
        "\"dns_mode\":\"inherit\","
        "\"dns_pin_ttl_seconds\":7,"
        "\"network_rules\":["
        "  {\"action\":\"deny\",\"protocol\":\"tcp\",\"destination\":\"*.corp.example.com\",\"ports\":[5432]},"
        "  {\"action\":\"allow\",\"protocol\":\"tcp\",\"destination\":\"db.corp.example.com\",\"ports\":[22,{\"from\":5432,\"to\":5434}],\"resolves_to\":[\"10.20.0.0/16\"]},"
        "  {\"action\":\"allow\",\"protocol\":\"tcp\",\"destination\":\"cache.corp.example.com\",\"ports\":[6379]},"
        "  {\"action\":\"allow\",\"protocol\":\"tcp\",\"destination\":\"db.corp.example.com\",\"ports\":[5435]},"
        "  {\"action\":\"allow\",\"protocol\":\"udp\",\"destination\":\"bad-udp.example.com\",\"ports\":[53]},"
        "  {\"action\":\"allow\",\"protocol\":\"tcp\",\"destination\":\"bad-emb.example.com\",\"ports\":[443],\"resolves_to\":[\"::ffff:0:0/96\"]},"
        "  {\"action\":\"deny\",\"protocol\":\"tcp\",\"destination\":\"93.184.216.0/24\",\"ports\":[6379]},"
        "  {\"action\":\"allow\",\"protocol\":\"tcp\",\"destination\":\"bad-port.example.com\",\"ports\":[\"nope\"]}"
        "]"
        "}";
    json_val_t *jv = json_parse(pj, strlen(pj));
    assert(jv != NULL);
    ionosphere_policy_t p;
    ionosphere_policy_from_json(jv, &p);
    json_free(jv);

    assert(p.dns_pin_ttl_seconds == 7U);
    assert(p.network_rule_count == 5U); /* 3 invalid rules dropped */

    /* First match wins: rule 1 denies 5432, rule 2 allows 22 */
    char reason[256];
    assert(!ionosphere_policy_check_l4(&p, "db.corp.example.com", 5432U, reason, sizeof(reason)));
    assert(strstr(reason, "denied by rule 1") != NULL);
    assert(ionosphere_policy_check_l4(&p, "db.corp.example.com", 22U, reason, sizeof(reason)));

    /* Granted ports unioned, deny excluded */
    char **specs = NULL;
    size_t sc = ionosphere_policy_granted_port_specs(&p, "db.corp.example.com", &specs);
    assert(sc == 3U);
    assert(strcmp(specs[0], "22") == 0);
    assert(strcmp(specs[1], "5432:5434") == 0);
    assert(strcmp(specs[2], "5435") == 0);
    ionosphere_free_str_list(specs, sc);

    /* Exact hostnames deduplicated, wildcards/CIDRs/denies excluded */
    char **exact = NULL;
    size_t ec = ionosphere_policy_l4_exact_hostnames(&p, &exact);
    assert(ec == 2U);
    assert(strcmp(exact[0], "db.corp.example.com") == 0);
    assert(strcmp(exact[1], "cache.corp.example.com") == 0);
    ionosphere_free_str_list(exact, ec);

    /* check_ip: allowed_cidr beats denied_cidr, hard_denied beats everything */
    assert(ionosphere_policy_check_ip(&p, "10.5.1.2", false));
    assert(ionosphere_policy_check_ip(&p, "::ffff:10.5.1.2", false));
    assert(!ionosphere_policy_check_ip(&p, "10.6.1.2", true));
    assert(!ionosphere_policy_check_ip(&p, "169.254.169.254", true));
    assert(!ionosphere_policy_check_ip(&p, "::ffff:169.254.169.254", true));
    assert(!ionosphere_policy_check_ip(&p, "2002:a9fe:a9fe::", true));
    assert(!ionosphere_policy_check_ip(&p, "64:ff9b::7f00:1", true));
    assert(ionosphere_policy_check_ip(&p, "93.184.216.34", true));
    assert(!ionosphere_policy_check_ip(&p, "93.184.216.34", false));

    /* resolves_to permits 10.20/16 and mapped form, rejects outside and metadata */
    const ionosphere_network_rule_t *r_db = &p.network_rules[1];
    assert(ionosphere_policy_check_l4_address(&p, r_db, "10.20.30.40", 22U, reason, sizeof(reason)));
    assert(ionosphere_policy_check_l4_address(&p, r_db, "::ffff:10.20.30.40", 22U, reason, sizeof(reason)));
    assert(!ionosphere_policy_check_l4_address(&p, r_db, "10.99.0.1", 22U, reason, sizeof(reason)));
    assert(!ionosphere_policy_check_l4_address(&p, r_db, "169.254.169.254", 22U, reason, sizeof(reason)));
    assert(!ionosphere_policy_check_l4_address(&p, r_db, "::ffff:169.254.169.254", 22U, reason, sizeof(reason)));

    /* CIDR deny rule blocks matching IP on its port (including mapped IPv4), not other ports */
    const ionosphere_network_rule_t *r_cache = &p.network_rules[2];
    assert(!ionosphere_policy_check_l4_address(&p, r_cache, "93.184.216.34", 6379U, reason, sizeof(reason)));
    assert(!ionosphere_policy_check_l4_address(&p, r_cache, "::ffff:93.184.216.34", 6379U, reason, sizeof(reason)));
    assert(ionosphere_policy_check_l4_address(&p, r_cache, "93.184.216.34", 80U, reason, sizeof(reason)));

    /* AGENT_PLATFORM_DENY_CIDRS */
    setenv("AGENT_PLATFORM_DENY_CIDRS", "172.28.0.0/16", 1);
    assert(!ionosphere_policy_check_ip(&p, "172.28.0.5", true));
    assert(!ionosphere_policy_check_ip(&p, "::ffff:172.28.0.5", true));
    unsetenv("AGENT_PLATFORM_DENY_CIDRS");

    /* Onion classification & standalone dns_allowed */
    assert(ionosphere_is_onion_name("2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"));
    assert(ionosphere_is_onion_name("SHORT.ONION."));
    assert(ionosphere_is_onion_name(".onion"));
    assert(!ionosphere_is_onion_name("a.onion.example.com"));
    assert(!ionosphere_is_onion_name("example.com"));
    assert(!ionosphere_policy_dns_allowed(&p, "short.onion"));

    /* Teredo (2001::/32) unwrapping: ~169.254.169.254 = 0x56.0x01.0x56.0x01 */
    assert(ionosphere_hard_denied("2001:0000:4136:e378:8000:63bf:5601:5601"));
    assert(!ionosphere_policy_check_ip(&p, "2001:0000:4136:e378:8000:63bf:5601:5601", true));
    /* Teredo client 10.20.30.40 -> ~0x0a141e28 = 0xf5ebe1d7 matches resolves_to 10.20.0.0/16 */
    assert(ionosphere_policy_check_l4_address(&p, r_db, "2001:0000:4136:e378:8000:63bf:f5eb:e1d7", 22U, reason, sizeof(reason)));
    /* Platform reserved hostnames (bare, <svc>.<platform-net>, <any-proj>-<svc>-<n>) */
    assert(ionosphere_platform_reserved_host("redis"));
    assert(ionosphere_platform_reserved_host("PROMETHEUS."));
    assert(ionosphere_platform_reserved_host("redis.agent-internal"));
    assert(!ionosphere_platform_reserved_host("redis.example.com"));
    assert(ionosphere_platform_reserved_host("myproj-worker-agents-2"));
    assert(!ionosphere_platform_reserved_host("my-redis-cluster"));
    assert(!ionosphere_platform_reserved_host("postgres.corp.example.com"));

    ionosphere_policy_free(&p);

    /* resolves_to beats CIDR deny; platform_reserved_host blocks L4 even if explicitly allowed;
     * null/empty protocol & ports, case-insensitive action, Teredo resolves_to rejected, invalid host dropped */
    const char *pj2 =
        "{"
        "\"mode\":\"allowlist\","
        "\"dns_mode\":\"unknown_val\","
        "\"network_rules\":["
        "  {\"action\":\" ALLOW \",\"protocol\":null,\"destination\":\"redis\",\"ports\":[6379]},"
        "  {\"action\":\"allow\",\"protocol\":\"\",\"destination\":\"app.example.com\",\"ports\":[443],\"resolves_to\":[\"10.20.0.0/16\"]},"
        "  {\"action\":\"deny\",\"destination\":\"10.20.0.0/16\",\"ports\":[443]},"
        "  {\"action\":\"allow\",\"destination\":\"emptyports.example.com\",\"ports\":null},"
        "  {\"action\":\"allow\",\"destination\":\"bad_host.example.com\",\"ports\":[443]},"
        "  {\"action\":\"allow\",\"destination\":\"teredo.example.com\",\"ports\":[443],\"resolves_to\":[\"2001::/32\"]}"
        "]"
        "}";
    jv = json_parse(pj2, strlen(pj2));
    assert(jv != NULL);
    ionosphere_policy_from_json(jv, &p);
    json_free(jv);
    assert(p.dns_mode == IONOSPHERE_DNS_INHERIT);
    assert(p.network_rule_count == 4U); /* bad_host and teredo resolves_to dropped */
    assert(!ionosphere_policy_check_l4(&p, "redis", 6379U, reason, sizeof(reason)));
    assert(strstr(reason, "platform") != NULL);
    assert(ionosphere_policy_check_l4_address(&p, &p.network_rules[1], "10.20.1.5", 443U, reason, sizeof(reason)));
    assert(!ionosphere_policy_check_l4(&p, "emptyports.example.com", 443U, reason, sizeof(reason)));
    ionosphere_policy_free(&p);
}

static void attach_run(ionosphere_guard_t *g, const char *run_id, const char *subnet, const char *hosts_json) {
    char body[512];
    if (hosts_json != NULL) {
        snprintf(body, sizeof(body), "{\"subnet\":\"%s\",\"hosts\":%s}", subnet, hosts_json);
    } else {
        snprintf(body, sizeof(body), "{\"subnet\":\"%s\"}", subnet);
    }
    char resp[4096];
    int code = ionosphere_guard_attach_run(g, run_id, body, strlen(body), resp, sizeof(resp));
    assert(code == 200);
}

static void test_dns_decisions_and_budgets(void) {
    ionosphere_config_t cfg;
    ionosphere_config_defaults(&cfg);
    snprintf(cfg.admin_token, sizeof(cfg.admin_token), "secret-token");
    cfg.synthetic_per_run = 4U;

    fake_store_t fs;
    memset(&fs, 0, sizeof(fs));
    fake_netprog_t fn;
    memset(&fn, 0, sizeof(fn));
    fn.ifaddr_text = "12: eth1 inet 172.31.0.3/16 brd 172.31.255.255 scope global eth1\n"
                     "13: eth2 inet 172.30.0.3/16 brd 172.30.255.255 scope global eth2\n";
    fake_resolver_t fr;
    memset(&fr, 0, sizeof(fr));
    fr.ips[0] = "93.184.216.34";
    fr.count = 1U;

    fstore_set(&fs, "agent:egress:policy:run-aaaaaaaa",
               "{\"policy\":{\"mode\":\"allowlist\",\"allowed_domains\":[\"good.example.com\",\"mixed.example.com\",\"*.corp.example.com\",\"*.onion.example.com\"],"
               "\"dns_pin_ttl_seconds\":7,"
               "\"network_rules\":[{\"action\":\"allow\",\"protocol\":\"tcp\",\"destination\":\"db.corp.example.com\",\"ports\":[5432]}]}}");

    ionosphere_guard_t *g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));
    ionosphere_guard_set_resolver(g, fres_fn, &fr);
    attach_run(g, "run-aaaaaaaa", "172.31.0.0/16", "{\"egress-proxy\":\"172.31.0.2\"}");
    attach_run(g, "run-bbbbbbbb", "172.30.0.0/16", NULL);

    uint8_t q[512], r[512];
    size_t qlen, rlen;
    uint8_t rcode;
    uint16_t an;
    uint32_t ttl;
    char ips[8][INET6_ADDRSTRLEN];

    /* Unregistered source -> REFUSED */
    qlen = build_query("good.example.com", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "10.9.9.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, &ttl, ips);
    assert(rcode == DNS_RCODE_REFUSED);

    /* Platform host answered outside policy, scoped to run */
    qlen = build_query("egress-proxy", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, &ttl, ips);
    assert(rcode == DNS_RCODE_NOERROR && an == 1U && strcmp(ips[0], "172.31.0.2") == 0);

    assert(ionosphere_guard_answer_query(g, q, qlen, "172.30.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, &ttl, ips);
    assert(rcode == DNS_RCODE_NXDOMAIN);

    /* .onion NXDOMAIN even for TXT (precedes qtype filter) */
    qlen = build_query("short.onion", 16U, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, &ttl, ips);
    assert(rcode == DNS_RCODE_NXDOMAIN);

    /* Clearnet containing onion works */
    qlen = build_query("a.onion.example.com", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, &ttl, ips);
    assert(rcode == DNS_RCODE_NOERROR);

    /* Non A/AAAA -> REFUSED */
    qlen = build_query("txt-check.corp.example.com", 16U, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, &ttl, ips);
    assert(rcode == DNS_RCODE_REFUSED);

    /* Intercepted A -> synthetic IP (no resolver call); AAAA -> NOERROR empty */
    int prev_calls = fr.calls;
    qlen = build_query("db.corp.example.com", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, &ttl, ips);
    assert(rcode == DNS_RCODE_NOERROR && an == 1U && strcmp(ips[0], "172.31.255.254") == 0);
    assert(fr.calls == prev_calls);

    qlen = build_query("db.corp.example.com", DNS_TYPE_AAAA, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, &ttl, ips);
    assert(rcode == DNS_RCODE_NOERROR && an == 0U);

    /* Clean resolution + TTL pin + deduplicated allow event */
    fs.event_count = 0;
    for (int i = 0; i < 4; i++) {
        qlen = build_query("good.example.com", DNS_TYPE_A, q, sizeof(q));
        assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
        parse_reply(r, rlen, &rcode, &an, &ttl, ips);
        assert(rcode == DNS_RCODE_NOERROR && an == 1U && ttl == 7U);
        assert(strcmp(ips[0], "93.184.216.34") == 0);
    }
    size_t allow_cnt = 0;
    for (size_t i = 0; i < fs.event_count; i++) {
        if (strcmp(fs.events[i].decision, "allowed") == 0) allow_cnt++;
    }
    assert(allow_cnt == 1U);

    /* Mixed public + private -> all-or-nothing NXDOMAIN */
    fr.ips[0] = "93.184.216.34";
    fr.ips[1] = "10.0.0.5";
    fr.count = 2U;
    qlen = build_query("mixed.example.com", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, &ttl, ips);
    assert(rcode == DNS_RCODE_NXDOMAIN && an == 0U);

    /* NUL smuggling under wildcard -> NXDOMAIN, never resolves, escaped in event */
    const char spoof[] = "evil.com\0.corp.example.com";
    prev_calls = fr.calls;
    fs.event_count = 0;
    qlen = build_query_raw(spoof, sizeof(spoof) - 1U, DNS_TYPE_A, 0x2222U, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, &ttl, ips);
    assert(rcode == DNS_RCODE_NXDOMAIN && fr.calls == prev_calls);
    assert(fs.event_count == 1U);
    assert(strcmp(fs.events[0].host, "evil.com\\x00.corp.example.com") == 0);

    /* Pending DNS bytes recorded */
    uint64_t queries = 0, pending = 0;
    assert(ionosphere_guard_get_run_stats(g, "run-aaaaaaaa", &queries, &pending, NULL));
    assert(queries > 0 && pending > 0);

    /* Detach force-flushes pending bytes and unprograms synthetic IP */
    char dresp[256];
    assert(ionosphere_guard_detach_run(g, "run-aaaaaaaa", dresp, sizeof(dresp)) == 200);
    assert(strstr(dresp, "\"released\":1") != NULL);
    assert(fs.incrby_total == pending);
    assert(fn.unprog_count == 1U);

    ionosphere_guard_destroy(g);
}

static void test_dns_budget_limits(void) {
    ionosphere_config_t cfg;
    ionosphere_config_defaults(&cfg);
    snprintf(cfg.admin_token, sizeof(cfg.admin_token), "tok");
    cfg.dns_max_distinct_names = 2U;
    cfg.dns_max_names_per_parent = 1U;
    cfg.dns_max_queries = 5U;

    fake_store_t fs;
    memset(&fs, 0, sizeof(fs));
    fstore_set(&fs, "agent:egress:policy:run-budget01", "{\"policy\":{\"mode\":\"public_only\"}}");
    fake_netprog_t fn;
    memset(&fn, 0, sizeof(fn));
    fn.ifaddr_text = "12: eth1 inet 172.31.0.3/16\n";
    fake_resolver_t fr;
    memset(&fr, 0, sizeof(fr));
    fr.ips[0] = "93.184.216.34";
    fr.count = 1U;

    ionosphere_guard_t *g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));
    ionosphere_guard_set_resolver(g, fres_fn, &fr);
    attach_run(g, "run-budget01", "172.31.0.0/16", "{\"egress-proxy\":\"172.31.0.2\"}");

    uint8_t q[512], r[512];
    size_t qlen, rlen;
    uint8_t rcode;
    uint16_t an;

    /* 1st name under tunnel.test succeeds */
    qlen = build_query("n0.tunnel.test", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.5", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NOERROR);

    /* 2nd name under tunnel.test REFUSED (per-parent=1) */
    qlen = build_query("n1.tunnel.test", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.5", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_REFUSED);

    /* Different parent succeeds (distinct=2) */
    qlen = build_query("api.example.com", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.5", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NOERROR);

    /* 3rd distinct name REFUSED */
    qlen = build_query("x.other.org", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.5", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_REFUSED);

    /* Already-seen name still works while under total queries */
    qlen = build_query("n0.tunnel.test", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.5", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NOERROR);

    /* Total queries (5) exceeded -> REFUSED even for seen name */
    qlen = build_query("n0.tunnel.test", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.5", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_REFUSED);

    /* Platform host still resolves when budget exhausted */
    qlen = build_query("egress-proxy", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.5", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NOERROR);

    /* Exhaustion event recorded only once */
    size_t exh = 0;
    for (size_t i = 0; i < fs.event_count; i++) {
        if (strstr(fs.events[i].reason, "budget") != NULL) exh++;
    }
    assert(exh == 1U);

    ionosphere_guard_destroy(g);
}

static void test_l4_and_platform_floor(void) {
    ionosphere_config_t cfg;
    ionosphere_config_defaults(&cfg);
    snprintf(cfg.admin_token, sizeof(cfg.admin_token), "tok");
    snprintf(cfg.platform_cidrs, sizeof(cfg.platform_cidrs), "10.250.0.0/24;not-a-cidr, 10.251.0.0/24");

    fake_store_t fs;
    memset(&fs, 0, sizeof(fs));
    fstore_set(&fs, "agent:egress:policy:run-l4test01",
               "{\"policy\":{\"mode\":\"deny_all\",\"block_private_ips\":false,"
               "\"network_rules\":["
               "  {\"action\":\"allow\",\"protocol\":\"tcp\",\"destination\":\"db.corp.example.com\",\"ports\":[5432,6379]},"
               "  {\"action\":\"allow\",\"protocol\":\"tcp\",\"destination\":\"*.corp.example.com\",\"ports\":[443]}"
               "]}}");
    fake_netprog_t fn;
    memset(&fn, 0, sizeof(fn));
    fn.ifaddr_text = "2: eth0 inet 172.20.0.4/16 brd 172.20.255.255 scope global eth0\n";
    fake_resolver_t fr;
    memset(&fr, 0, sizeof(fr));

    ionosphere_guard_t *g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));
    ionosphere_guard_set_resolver(g, fres_fn, &fr);
    ionosphere_guard_snapshot_platform_networks(g);

    assert(ionosphere_guard_is_platform_address(g, "172.20.0.99"));
    assert(ionosphere_guard_is_platform_address(g, "10.250.0.1"));
    assert(!ionosphere_guard_is_platform_address(g, "93.184.216.34"));

    /* Now attach a run interface */
    fn.ifaddr_text = "2: eth0 inet 172.20.0.4/16\n12: eth1 inet 172.31.0.3/16\n";
    attach_run(g, "run-l4test01", "172.31.0.0/16", NULL);

    /* Run's own subnet is excluded from platform space */
    assert(!ionosphere_guard_is_platform_address(g, "172.31.0.3"));

    /* Resolving into platform space refused even with block_private_ips=false */
    fr.ips[0] = "172.20.0.4";
    fr.count = 1U;
    ionosphere_l4_decision_t dec;
    ionosphere_guard_l4_decide(g, "172.31.0.9", "172.31.255.254", 6379U, &dec);
    assert(!dec.allow);
    assert(strstr(fs.events[fs.event_count - 1U].reason, "platform") != NULL);

    /* Ordinary public IP allowed & pinned */
    fr.ips[0] = "93.184.216.34";
    fr.count = 1U;
    ionosphere_guard_l4_decide(g, "172.31.0.9", "172.31.255.254", 5432U, &dec);
    assert(dec.allow && strcmp(dec.pinned_ip, "93.184.216.34") == 0);

    /* Uncovered port denied */
    ionosphere_guard_l4_decide(g, "172.31.0.9", "172.31.255.254", 22U, &dec);
    assert(!dec.allow);

    /* Injected NUL binding refused before policy/resolver */
    const char spoof[] = "evil.com\0.corp.example.com";
    char bad_ip[INET_ADDRSTRLEN];
    assert(ionosphere_guard_inject_binding(g, "run-l4test01", spoof, sizeof(spoof) - 1U, bad_ip, sizeof(bad_ip)));
    int prev = fr.calls;
    ionosphere_guard_l4_decide(g, "172.31.0.9", bad_ip, 443U, &dec);
    assert(!dec.allow && fr.calls == prev);
    assert(strcmp(fs.events[fs.event_count - 1U].host, "evil.com\\x00.corp.example.com") == 0);

    /* SO_ORIGINAL_DST unpacking */
    uint8_t raw[16];
    memset(raw, 0, sizeof(raw));
    raw[2] = (uint8_t)(5432U >> 8U);
    raw[3] = (uint8_t)(5432U & 0xffU);
    raw[4] = 172U; raw[5] = 31U; raw[6] = 255U; raw[7] = 254U;
    char oip[INET_ADDRSTRLEN];
    uint16_t oport = 0;
    assert(ionosphere_unpack_original_dst(raw, oip, sizeof(oip), &oport));
    assert(strcmp(oip, "172.31.255.254") == 0 && oport == 5432U);

    /* Configured CIDRs survive failed interface scan, and snapshot returns false */
    fn.fail_list = true;
    assert(!ionosphere_guard_snapshot_platform_networks(g));
    assert(ionosphere_guard_is_platform_address(g, "10.250.0.7"));

    ionosphere_guard_destroy(g);
}

static void test_relay_byte_cap(void) {
    ionosphere_config_t cfg;
    ionosphere_config_defaults(&cfg);
    cfg.meter_flush_bytes = 10U;
    cfg.l4_idle_timeout_sec = 2U;

    fake_store_t fs;
    memset(&fs, 0, sizeof(fs));
    fake_netprog_t fn;
    memset(&fn, 0, sizeof(fn));
    ionosphere_guard_t *g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));

    int c_pair[2], u_pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, c_pair) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, u_pair) == 0);

    const char *msg = "0123456789ABCDEF"; /* 16 bytes > max_bytes=12 */
    assert(send(c_pair[1], msg, 16U, 0) == 16);
    close(c_pair[1]);

    uint64_t srem = 0, rrem = 0;
    ionosphere_guard_relay_fds(g, "run-cap00001", true, 12U, c_pair[0], u_pair[0], &srem, &rrem);
    assert(strcmp(fs.last_setex_key, "agent:run:cancel:run-cap00001") == 0);
    assert(strcmp(fs.last_setex_val, "egress_cap") == 0);
    assert(fs.incrby_total == 16U);
    assert(srem == 0 && rrem == 0);

    close(c_pair[0]);
    close(u_pair[0]);
    close(u_pair[1]);

    /* request_stop interrupts an idle relay promptly */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, c_pair) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, u_pair) == 0);
    ionosphere_guard_request_stop(g);
    ionosphere_guard_relay_fds(g, "run-cap00001", false, 0U, c_pair[0], u_pair[0], &srem, &rrem);
    close(c_pair[0]);
    close(c_pair[1]);
    close(u_pair[0]);
    close(u_pair[1]);

    ionosphere_guard_destroy(g);
}

static void *srv_thread(void *arg) {
    ionosphere_server_t *srv = (ionosphere_server_t *)arg;
    ionosphere_server_run(srv, NULL);
    return NULL;
}

static int http_call(uint16_t port, const char *req, char *resp, size_t resp_cap) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    size_t rlen = strlen(req);
    assert(send(fd, req, rlen, 0) == (ssize_t)rlen);
    size_t got = 0;
    while (got + 1U < resp_cap) {
        ssize_t n = recv(fd, resp + got, resp_cap - 1U - got, 0);
        if (n <= 0) break;
        got += (size_t)n;
    }
    resp[got] = '\0';
    close(fd);
    int code = 0;
    (void)sscanf(resp, "HTTP/1.1 %d", &code);
    return code;
}

static void test_admin_and_live_server(void) {
    ionosphere_config_t cfg;
    ionosphere_config_defaults(&cfg);
    snprintf(cfg.admin_token, sizeof(cfg.admin_token), "super-secret");

    fake_store_t fs;
    memset(&fs, 0, sizeof(fs));
    fake_netprog_t fn;
    memset(&fn, 0, sizeof(fn));
    fn.ifaddr_text = "12: eth1 inet 172.31.0.3/16\n";

    ionosphere_guard_t *g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));

    ionosphere_listen_opts_t opts = {"127.0.0.1", 0, 0, 0, 0};
    ionosphere_server_t *srv = ionosphere_server_start(g, &opts);
    assert(srv != NULL);

    pthread_t tid;
    assert(pthread_create(&tid, NULL, srv_thread, srv) == 0);

    uint16_t ap = ionosphere_server_admin_port(srv);
    uint16_t mp = ionosphere_server_metrics_port(srv);
    uint16_t dp_udp = ionosphere_server_dns_udp_port(srv);
    uint16_t dp_tcp = ionosphere_server_dns_tcp_port(srv);

    char resp[4096];
    /* GET /healthz */
    assert(http_call(ap, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", resp, sizeof(resp)) == 200);
    assert(strstr(resp, "\"status\":\"ok\"") != NULL);

    /* Missing auth -> 401 */
    assert(http_call(ap, "POST /runs/run-12345678/attach HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}",
                     resp, sizeof(resp)) == 401);

    /* HTTP smuggling / parser hardening checks */
    assert(http_call(ap, "POST /healthz HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
                     resp, sizeof(resp)) == 400);
    assert(http_call(ap, "POST /healthz HTTP/1.1\r\nContent-Length: 10abc\r\n\r\n",
                     resp, sizeof(resp)) == 400);
    assert(http_call(ap, "POST /healthz HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
                     resp, sizeof(resp)) == 501);
    {
        char long_req[400];
        memset(long_req, 'a', sizeof(long_req));
        memcpy(long_req, "GET /", 5U);
        memcpy(long_req + 300U, " HTTP/1.1\r\n\r\n", 14U);
        assert(http_call(ap, long_req, resp, sizeof(resp)) == 414);
    }
    {
        /* Embedded NUL in HTTP header -> 400 */
        int nfd = socket(AF_INET, SOCK_STREAM, 0);
        assert(nfd >= 0);
        struct sockaddr_in nsa;
        memset(&nsa, 0, sizeof(nsa));
        nsa.sin_family = AF_INET;
        nsa.sin_port = htons(ap);
        nsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(connect(nfd, (const struct sockaddr *)&nsa, sizeof(nsa)) == 0);
        const char bad_hdr[] = "GET /healthz\0/x HTTP/1.1\r\n\r\n";
        assert(send(nfd, bad_hdr, sizeof(bad_hdr) - 1U, 0) == (ssize_t)(sizeof(bad_hdr) - 1U));
        ssize_t ng = recv(nfd, resp, sizeof(resp) - 1U, 0);
        assert(ng > 0);
        resp[ng] = '\0';
        close(nfd);
        assert(strncmp(resp, "HTTP/1.1 400", 12U) == 0);
    }

    /* Valid attach -> 200 */
    const char *body = "{\"subnet\":\"172.31.0.0/16\",\"hosts\":{\"egress-proxy\":\"172.31.0.2\"}}";
    char req[1024];
    snprintf(req, sizeof(req),
             "POST /runs/run-12345678/attach HTTP/1.1\r\n"
             "Authorization: Bearer super-secret\r\n"
             "Content-Length: %zu\r\n\r\n%s",
             strlen(body), body);
    assert(http_call(ap, req, resp, sizeof(resp)) == 200);
    assert(strstr(resp, "\"dns_ip\":\"172.31.0.3\"") != NULL);

    /* Host outside subnet -> 400 */
    const char *bad_body = "{\"subnet\":\"172.31.0.0/16\",\"hosts\":{\"x\":\"10.0.0.1\"}}";
    snprintf(req, sizeof(req),
             "POST /runs/run-badhost1/attach HTTP/1.1\r\n"
             "Authorization: Bearer super-secret\r\n"
             "Content-Length: %zu\r\n\r\n%s",
             strlen(bad_body), bad_body);
    assert(http_call(ap, req, resp, sizeof(resp)) == 400);

    /* Oversized attach response returns 500 instead of truncated 200 JSON, and cleans up */
    char tiny[128];
    const char *ov_body = "{\"subnet\":\"172.31.0.0/16\"}";
    assert(ionosphere_guard_attach_run(g, "run-overflow", ov_body, strlen(ov_body),
                                       tiny, sizeof(tiny)) == 500);
    assert(strstr(tiny, "buffer capacity") != NULL);
    assert(!ionosphere_guard_get_run_stats(g, "run-overflow", NULL, NULL, NULL));

    /* Run subnet source refused from admin API */
    assert(!ionosphere_guard_admin_source_allowed(g, "172.31.0.7"));
    assert(ionosphere_guard_admin_source_allowed(g, "127.0.0.1"));
    assert(ionosphere_guard_admin_source_allowed(g, "172.20.0.4"));
    assert(!ionosphere_guard_admin_source_allowed(g, ""));

    /* DNS UDP query from unregistered loopback -> REFUSED */
    uint8_t q[512], r[512];
    size_t qlen = build_query("example.com", DNS_TYPE_A, q, sizeof(q));
    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(ufd >= 0);
    struct sockaddr_in usa;
    memset(&usa, 0, sizeof(usa));
    usa.sin_family = AF_INET;
    usa.sin_port = htons(dp_udp);
    usa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(sendto(ufd, q, qlen, 0, (const struct sockaddr *)&usa, sizeof(usa)) == (ssize_t)qlen);
    ssize_t rn = recv(ufd, r, sizeof(r), 0);
    assert(rn >= 12);
    assert((r[3] & 0x0fU) == DNS_RCODE_REFUSED);
    close(ufd);

    /* DNS TCP query from unregistered loopback -> REFUSED */
    int tfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(tfd >= 0);
    usa.sin_port = htons(dp_tcp);
    assert(connect(tfd, (const struct sockaddr *)&usa, sizeof(usa)) == 0);
    uint8_t tbuf[514];
    tbuf[0] = (uint8_t)(qlen >> 8U);
    tbuf[1] = (uint8_t)(qlen & 0xffU);
    memcpy(tbuf + 2U, q, qlen);
    assert(send(tfd, tbuf, qlen + 2U, 0) == (ssize_t)(qlen + 2U));
    uint8_t thdr[2];
    assert(recv(tfd, thdr, 2U, MSG_WAITALL) == 2);
    uint16_t tlen = (uint16_t)(((uint16_t)thdr[0] << 8U) | thdr[1]);
    assert(tlen >= 12U && recv(tfd, r, tlen, MSG_WAITALL) == (ssize_t)tlen);
    assert((r[3] & 0x0fU) == DNS_RCODE_REFUSED);
    close(tfd);

    /* Metrics endpoint */
    assert(http_call(mp, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n", resp, sizeof(resp)) == 200);
    assert(strstr(resp, "agent_netguard_runs_attached 1") != NULL);

    /* DELETE /runs/run-12345678 -> 200 */
    assert(http_call(ap,
                     "DELETE /runs/run-12345678 HTTP/1.1\r\n"
                     "Authorization: Bearer super-secret\r\n\r\n",
                     resp, sizeof(resp)) == 200);
    assert(strstr(resp, "\"released\":0") != NULL);

    ionosphere_server_stop(srv);
    pthread_join(tid, NULL);
    assert(ionosphere_server_destroy(srv));
    ionosphere_guard_destroy(g);
}

static void test_onion_log_cap_and_escaping(void) {
    ionosphere_config_t cfg;
    ionosphere_config_defaults(&cfg);
    snprintf(cfg.admin_token, sizeof(cfg.admin_token), "tok");

    fake_store_t fs;
    memset(&fs, 0, sizeof(fs));
    fstore_set(&fs, "agent:egress:policy:run-onion001",
               "{\"policy\":{\"mode\":\"allowlist\",\"allowed_domains\":[\"good.example.com\"]}}");
    fake_netprog_t fn;
    memset(&fn, 0, sizeof(fn));
    fn.ifaddr_text = "12: eth1 inet 172.31.0.3/16\n";
    fake_resolver_t fr;
    memset(&fr, 0, sizeof(fr));
    fr.ips[0] = "93.184.216.34";
    fr.count = 1U;

    ionosphere_guard_t *g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));
    ionosphere_guard_set_resolver(g, fres_fn, &fr);
    attach_run(g, "run-onion001", "172.31.0.0/16", NULL);

    uint8_t q[512], r[512];
    size_t qlen, rlen;
    uint8_t rcode;
    uint16_t an;

    /* F13: non-printable bytes in .onion name are escaped in the recorded event */
    const char raw_lo[] = "bad\x01\nname.onion";
    qlen = build_query_raw(raw_lo, sizeof(raw_lo) - 1U, DNS_TYPE_A, 0x1111U, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NXDOMAIN);
    assert(fs.event_count == 1U);
    assert(strcmp(fs.events[0].host, "bad\\x01\\nname.onion") == 0);

    /* Mixed-case variant is deduplicated and does not add a second event */
    const char raw_hi[] = "BAD\x01\nNAME.ONION";
    qlen = build_query_raw(raw_hi, sizeof(raw_hi) - 1U, DNS_TYPE_A, 0x1112U, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NXDOMAIN);
    assert(fs.event_count == 1U);

    /* F1: 100 more unique .onion names stay capped at 64 events and still bypass query budget */
    for (int i = 0; i < 100; i++) {
        char host[64];
        snprintf(host, sizeof(host), "o%d.onion", i);
        qlen = build_query(host, DNS_TYPE_A, q, sizeof(q));
        assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
        parse_reply(r, rlen, &rcode, &an, NULL, NULL);
        assert(rcode == DNS_RCODE_NXDOMAIN);
    }
    assert(fs.event_count == 64U);
    uint64_t queries = 999U;
    assert(ionosphere_guard_get_run_stats(g, "run-onion001", &queries, NULL, NULL));
    assert(queries == 0U);

    /* Blocked counter still reflects suppressed .onion queries (1 + 100 = 101) */
    char mbuf[4096];
    (void)ionosphere_guard_metrics_text(g, mbuf, sizeof(mbuf));
    assert(strstr(mbuf, "agent_netguard_dns_total{decision=\"blocked\"} 101\n") != NULL);

    /* Separate onion set does not crowd out legitimate allowed logging */
    qlen = build_query("good.example.com", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NOERROR);
    assert(fs.event_count == 65U);
    assert(strcmp(fs.events[64].decision, "allowed") == 0);

    ionosphere_guard_destroy(g);
}

static void test_metrics_isolation_and_run_refusal(void) {
    ionosphere_config_t cfg;
    ionosphere_config_defaults(&cfg);
    snprintf(cfg.admin_token, sizeof(cfg.admin_token), "super-secret");

    fake_store_t fs;
    memset(&fs, 0, sizeof(fs));
    fake_netprog_t fn;
    memset(&fn, 0, sizeof(fn));
    fn.ifaddr_text = "1: lo inet 127.0.0.1/8\n";

    ionosphere_guard_t *g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));
    ionosphere_listen_opts_t opts = {"127.0.0.1", 0, 0, 0, 0};
    ionosphere_server_t *srv = ionosphere_server_start(g, &opts);
    assert(srv != NULL);

    pthread_t tid;
    assert(pthread_create(&tid, NULL, srv_thread, srv) == 0);

    uint16_t ap = ionosphere_server_admin_port(srv);
    uint16_t mp = ionosphere_server_metrics_port(srv);

    /* Saturate metrics worker pool (16) with 24 idle sockets; admin API must still answer 200 */
    int idle[24];
    for (int i = 0; i < 24; i++) {
        idle[i] = socket(AF_INET, SOCK_STREAM, 0);
        assert(idle[i] >= 0);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(mp);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(connect(idle[i], (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    }
    (void)poll(NULL, 0, 50);

    char resp[4096];
    assert(http_call(ap, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", resp, sizeof(resp)) == 200);

    for (int i = 0; i < 24; i++) {
        close(idle[i]);
    }
    (void)poll(NULL, 0, 50);

    /* Metrics endpoint rejects non-zero request body */
    assert(http_call(mp, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\ntest",
                     resp, sizeof(resp)) == 413);

    /* Register loopback as a run subnet; both metrics and admin must return 403 immediately */
    attach_run(g, "run-loopback", "127.0.0.0/8", NULL);

    int mfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(mfd >= 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(mp);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(connect(mfd, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    ssize_t n = recv(mfd, resp, sizeof(resp) - 1U, 0);
    assert(n > 0);
    resp[n] = '\0';
    assert(strncmp(resp, "HTTP/1.1 403", 12U) == 0);
    assert(strstr(resp, "agent_netguard_") == NULL);
    close(mfd);

    int afd = socket(AF_INET, SOCK_STREAM, 0);
    assert(afd >= 0);
    sa.sin_port = htons(ap);
    assert(connect(afd, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    n = recv(afd, resp, sizeof(resp) - 1U, 0);
    assert(n > 0);
    resp[n] = '\0';
    assert(strncmp(resp, "HTTP/1.1 403", 12U) == 0);
    assert(strstr(resp, "not reachable from a run network") != NULL);
    close(afd);

    char dresp[256];
    assert(ionosphere_guard_detach_run(g, "run-loopback", dresp, sizeof(dresp)) == 200);

    ionosphere_server_stop(srv);
    pthread_join(tid, NULL);
    assert(ionosphere_server_destroy(srv));
    ionosphere_guard_destroy(g);
}

static void test_dns_tcp_isolation_and_caps(void) {
    ionosphere_config_t cfg;
    ionosphere_config_defaults(&cfg);
    snprintf(cfg.admin_token, sizeof(cfg.admin_token), "tok");

    fake_store_t fs;
    memset(&fs, 0, sizeof(fs));
    fstore_set(&fs, "agent:egress:policy:run-dnstcp01",
               "{\"policy\":{\"mode\":\"allowlist\",\"allowed_domains\":[\"good.example.com\"]}}");
    fake_netprog_t fn;
    memset(&fn, 0, sizeof(fn));
    fn.ifaddr_text = "1: lo inet 127.0.0.1/8\n";
    fake_resolver_t fr;
    memset(&fr, 0, sizeof(fr));
    fr.ips[0] = "93.184.216.34";
    fr.count = 1U;

    ionosphere_guard_t *g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));
    ionosphere_guard_set_resolver(g, fres_fn, &fr);

    ionosphere_listen_opts_t opts = {"127.0.0.1", 0, 0, 0, 0};
    ionosphere_server_t *srv = ionosphere_server_start(g, &opts);
    assert(srv != NULL);

    pthread_t tid;
    assert(pthread_create(&tid, NULL, srv_thread, srv) == 0);

    uint16_t dp_udp = ionosphere_server_dns_udp_port(srv);
    uint16_t dp_tcp = ionosphere_server_dns_tcp_port(srv);
    uint16_t lp = ionosphere_server_l4_port(srv);

    /* Unregistered L4 connection is closed immediately at accept */
    {
        int lfd = socket(AF_INET, SOCK_STREAM, 0);
        assert(lfd >= 0);
        struct sockaddr_in lsa;
        memset(&lsa, 0, sizeof(lsa));
        lsa.sin_family = AF_INET;
        lsa.sin_port = htons(lp);
        lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(connect(lfd, (const struct sockaddr *)&lsa, sizeof(lsa)) == 0);
        char dummy[16];
        assert(recv(lfd, dummy, sizeof(dummy), 0) == 0);
        close(lfd);
    }

    /* Saturate unregistered DNS-TCP cap (4) with 6 idle sockets */
    int idle[6];
    for (int i = 0; i < 6; i++) {
        idle[i] = socket(AF_INET, SOCK_STREAM, 0);
        assert(idle[i] >= 0);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(dp_tcp);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(connect(idle[i], (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    }
    (void)poll(NULL, 0, 50);

    /* 7th unregistered DNS-TCP query is rejected (EOF) */
    {
        int extra = socket(AF_INET, SOCK_STREAM, 0);
        assert(extra >= 0);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(dp_tcp);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(connect(extra, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
        char dummy[16];
        assert(recv(extra, dummy, sizeof(dummy), 0) == 0);
        close(extra);
    }

    /* UDP DNS still answers REFUSED immediately while TCP unregistered slots are full */
    uint8_t q[512], r[512];
    size_t qlen = build_query("good.example.com", DNS_TYPE_A, q, sizeof(q));
    {
        int ufd = socket(AF_INET, SOCK_DGRAM, 0);
        assert(ufd >= 0);
        struct sockaddr_in usa;
        memset(&usa, 0, sizeof(usa));
        usa.sin_family = AF_INET;
        usa.sin_port = htons(dp_udp);
        usa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(sendto(ufd, q, qlen, 0, (const struct sockaddr *)&usa, sizeof(usa)) == (ssize_t)qlen);
        ssize_t rn = recv(ufd, r, sizeof(r), 0);
        assert(rn >= 12);
        assert((r[3] & 0x0fU) == DNS_RCODE_REFUSED);
        close(ufd);
    }

    /* Registered run can still query over DNS-TCP while unregistered slots are held */
    attach_run(g, "run-dnstcp01", "127.0.0.0/8", NULL);
    {
        int tfd = socket(AF_INET, SOCK_STREAM, 0);
        assert(tfd >= 0);
        struct sockaddr_in tsa;
        memset(&tsa, 0, sizeof(tsa));
        tsa.sin_family = AF_INET;
        tsa.sin_port = htons(dp_tcp);
        tsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(connect(tfd, (const struct sockaddr *)&tsa, sizeof(tsa)) == 0);
        uint8_t tbuf[514];
        tbuf[0] = (uint8_t)(qlen >> 8U);
        tbuf[1] = (uint8_t)(qlen & 0xffU);
        memcpy(tbuf + 2U, q, qlen);
        assert(send(tfd, tbuf, qlen + 2U, 0) == (ssize_t)(qlen + 2U));
        uint8_t thdr[2];
        assert(recv(tfd, thdr, 2U, MSG_WAITALL) == 2);
        uint16_t tlen = (uint16_t)(((uint16_t)thdr[0] << 8U) | thdr[1]);
        assert(tlen >= 12U && recv(tfd, r, tlen, MSG_WAITALL) == (ssize_t)tlen);
        uint8_t rcode = 0;
        uint16_t an = 0;
        char ips[8][INET6_ADDRSTRLEN];
        parse_reply(r, tlen, &rcode, &an, NULL, ips);
        assert(rcode == DNS_RCODE_NOERROR && an == 1U && strcmp(ips[0], "93.184.216.34") == 0);
        close(tfd);
    }

    /* Oversized DNS-TCP length prefix (> 4096) is rejected immediately */
    {
        int ofd = socket(AF_INET, SOCK_STREAM, 0);
        assert(ofd >= 0);
        struct sockaddr_in tsa;
        memset(&tsa, 0, sizeof(tsa));
        tsa.sin_family = AF_INET;
        tsa.sin_port = htons(dp_tcp);
        tsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(connect(ofd, (const struct sockaddr *)&tsa, sizeof(tsa)) == 0);
        uint8_t big_hdr[2] = {0x13U, 0x88U}; /* 5000 > 4096 */
        assert(send(ofd, big_hdr, 2U, 0) == 2);
        char dummy[16];
        assert(recv(ofd, dummy, sizeof(dummy), 0) == 0);
        close(ofd);
    }

    char dresp[256];
    assert(ionosphere_guard_detach_run(g, "run-dnstcp01", dresp, sizeof(dresp)) == 200);
    for (int i = 0; i < 6; i++) {
        close(idle[i]);
    }
    (void)poll(NULL, 0, 50);

    /* Once idle unregistered slots close, an unregistered TCP query gets REFUSED again */
    {
        int tfd = socket(AF_INET, SOCK_STREAM, 0);
        assert(tfd >= 0);
        struct sockaddr_in tsa;
        memset(&tsa, 0, sizeof(tsa));
        tsa.sin_family = AF_INET;
        tsa.sin_port = htons(dp_tcp);
        tsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(connect(tfd, (const struct sockaddr *)&tsa, sizeof(tsa)) == 0);
        uint8_t tbuf[514];
        tbuf[0] = (uint8_t)(qlen >> 8U);
        tbuf[1] = (uint8_t)(qlen & 0xffU);
        memcpy(tbuf + 2U, q, qlen);
        assert(send(tfd, tbuf, qlen + 2U, 0) == (ssize_t)(qlen + 2U));
        uint8_t thdr[2];
        assert(recv(tfd, thdr, 2U, MSG_WAITALL) == 2);
        uint16_t tlen = (uint16_t)(((uint16_t)thdr[0] << 8U) | thdr[1]);
        assert(tlen >= 12U && recv(tfd, r, tlen, MSG_WAITALL) == (ssize_t)tlen);
        assert((r[3] & 0x0fU) == DNS_RCODE_REFUSED);
        close(tfd);
    }

    ionosphere_server_stop(srv);
    pthread_join(tid, NULL);
    assert(ionosphere_server_destroy(srv));
    ionosphere_guard_destroy(g);
}

static void test_l4_slots_and_stalled_send(void) {
    ionosphere_config_t cfg;
    ionosphere_config_defaults(&cfg);
    cfg.max_l4_connections = 5U;
    cfg.max_l4_per_run = 3U;
    cfg.l4_idle_timeout_sec = 1U;

    fake_store_t fs;
    memset(&fs, 0, sizeof(fs));
    fake_netprog_t fn;
    memset(&fn, 0, sizeof(fn));
    fn.ifaddr_text = "12: eth1 inet 172.31.0.3/16\n";
    ionosphere_guard_t *g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));

    /* Per-run cap (3) and global cap (5) */
    assert(ionosphere_guard_try_acquire_l4_slot(g, "run-l4aaaa01"));
    assert(ionosphere_guard_try_acquire_l4_slot(g, "run-l4aaaa01"));
    assert(ionosphere_guard_try_acquire_l4_slot(g, "run-l4aaaa01"));
    assert(!ionosphere_guard_try_acquire_l4_slot(g, "run-l4aaaa01"));

    assert(ionosphere_guard_try_acquire_l4_slot(g, "run-l4bbbb01"));
    assert(ionosphere_guard_try_acquire_l4_slot(g, "run-l4bbbb01"));
    assert(!ionosphere_guard_try_acquire_l4_slot(g, "run-l4bbbb01")); /* global cap 5 */

    ionosphere_guard_release_l4_slot(g, "run-l4aaaa01");
    assert(ionosphere_guard_try_acquire_l4_slot(g, "run-l4bbbb01"));
    assert(!ionosphere_guard_try_acquire_l4_slot(g, "run-l4bbbb01")); /* per-run cap 3 */

    /* Release remaining slots across detach-like lifecycle (no UAF, balanced counters) */
    attach_run(g, "run-l4aaaa01", "172.31.0.0/16", NULL);
    char dresp[256];
    assert(ionosphere_guard_detach_run(g, "run-l4aaaa01", dresp, sizeof(dresp)) == 200);
    ionosphere_guard_release_l4_slot(g, "run-l4aaaa01");
    ionosphere_guard_release_l4_slot(g, "run-l4aaaa01");
    assert(ionosphere_guard_try_acquire_l4_slot(g, "run-l4cccc01"));
    assert(ionosphere_guard_try_acquire_l4_slot(g, "run-l4cccc01"));
    assert(!ionosphere_guard_try_acquire_l4_slot(g, "run-l4cccc01"));
    ionosphere_guard_release_l4_slot(g, "run-l4cccc01");
    ionosphere_guard_release_l4_slot(g, "run-l4cccc01");
    ionosphere_guard_release_l4_slot(g, "run-l4bbbb01");
    ionosphere_guard_release_l4_slot(g, "run-l4bbbb01");
    ionosphere_guard_release_l4_slot(g, "run-l4bbbb01");

    /* Stalled send: full client send buffer exits at idle timeout (~1s) instead of blocking */
    int c_pair[2], u_pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, c_pair) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, u_pair) == 0);
    int small = 4096;
    (void)setsockopt(c_pair[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small));
    (void)setsockopt(c_pair[1], SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
    uint8_t pad[4096];
    memset(pad, 'A', sizeof(pad));
    for (;;) {
        ssize_t w = send(c_pair[0], pad, sizeof(pad), MSG_DONTWAIT);
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        assert(w > 0);
    }
    /* Drain 2 KiB so poll() reports POLLOUT while a 64 KiB write still exceeds free space
     * (would block past the timeout without MSG_DONTWAIT). */
    assert(recv(c_pair[1], pad, 2048U, MSG_DONTWAIT) == 2048);
    /* Push upstream data so relay_fds enters send_all_blocking toward the almost-full c_pair[0] */
    static uint8_t big_pad[65536];
    memset(big_pad, 'B', sizeof(big_pad));
    ssize_t pushed = send(u_pair[1], big_pad, sizeof(big_pad), MSG_DONTWAIT);
    assert(pushed >= 16384);

    uint64_t t0 = ionosphere_monotonic_ms();
    uint64_t srem = 0, rrem = 0;
    ionosphere_guard_relay_fds(g, "run-l4stall1", false, 0U, c_pair[0], u_pair[0], &srem, &rrem);
    uint64_t elapsed = ionosphere_monotonic_ms() - t0;
    assert(elapsed >= 800U && elapsed < 4000U);

    close(c_pair[0]);
    close(c_pair[1]);
    close(u_pair[0]);
    close(u_pair[1]);

    /* Stopping rejects new L4 slots */
    ionosphere_guard_request_stop(g);
    assert(!ionosphere_guard_try_acquire_l4_slot(g, "run-l4dddd01"));

    ionosphere_guard_destroy(g);
}

static void test_phase2_policy_and_dns_hardening(void) {
    /* F11: deny rules accept '_' and label-edge '-' ahead of wildcard allow; malformed deny fails closed */
    {
        const char *pj =
            "{"
            "\"mode\":\"allowlist\","
            "\"network_rules\":["
            "  {\"action\":\"deny\",\"protocol\":\"tcp\",\"destination\":\"_secret.example.com\",\"ports\":[443]},"
            "  {\"action\":\"deny\",\"protocol\":\"tcp\",\"destination\":\"-edge.example.com\",\"ports\":[443]},"
            "  {\"action\":\"allow\",\"protocol\":\"tcp\",\"destination\":\"*.example.com\",\"ports\":[443]}"
            "]"
            "}";
        json_val_t *jv = json_parse(pj, strlen(pj));
        assert(jv != NULL);
        ionosphere_policy_t p;
        ionosphere_policy_from_json(jv, &p);
        json_free(jv);
        assert(p.network_rule_count == 3U);
        char reason[256];
        assert(!ionosphere_policy_check_l4(&p, "_secret.example.com", 443U, reason, sizeof(reason)));
        assert(!ionosphere_policy_check_l4(&p, "-edge.example.com", 443U, reason, sizeof(reason)));
        assert(ionosphere_policy_check_l4(&p, "ok.example.com", 443U, reason, sizeof(reason)));
        ionosphere_policy_free(&p);

        const char *bad_deny =
            "{"
            "\"mode\":\"public_only\","
            "\"network_rules\":["
            "  {\"action\":\"deny\",\"protocol\":\"tcp\",\"destination\":\"bad.example.com\",\"ports\":[\"nope\"]},"
            "  {\"action\":\"allow\",\"protocol\":\"tcp\",\"destination\":\"*.example.com\",\"ports\":[443]}"
            "]"
            "}";
        jv = json_parse(bad_deny, strlen(bad_deny));
        assert(jv != NULL);
        ionosphere_policy_from_json(jv, &p);
        json_free(jv);
        assert(p.mode == IONOSPHERE_MODE_DENY_ALL);
        assert(p.dns_mode == IONOSPHERE_DNS_OFF);
        assert(p.network_rule_count == 0U);
        ionosphere_policy_free(&p);
    }

    /* F10, F12, F16, F18 */
    ionosphere_config_t cfg;
    ionosphere_config_defaults(&cfg);
    snprintf(cfg.admin_token, sizeof(cfg.admin_token), "tok");
    cfg.dns_max_names_per_parent = 1U;
    cfg.dns_max_distinct_names = 100U;
    cfg.dns_max_queries = 100U;

    fake_store_t fs;
    memset(&fs, 0, sizeof(fs));
    fstore_set(&fs, "agent:egress:policy:run-iso00001",
               "{\"policy\":{\"mode\":\"public_only\",\"block_private_ips\":false,"
               "\"network_rules\":["
               "  {\"action\":\"allow\",\"protocol\":\"tcp\",\"destination\":\"*.corp.example.com\",\"ports\":[443]}"
               "]}}");
    fstore_set(&fs, "agent:egress:policy:run-iso00002", "{\"policy\":{\"mode\":\"deny_all\"}}");

    fake_netprog_t fn;
    memset(&fn, 0, sizeof(fn));
    fn.ifaddr_text = "2: eth0 inet 172.20.0.4/16\n";
    fake_resolver_t fr;
    memset(&fr, 0, sizeof(fr));

    ionosphere_guard_t *g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));
    ionosphere_guard_set_resolver(g, fres_fn, &fr);
    ionosphere_guard_snapshot_platform_networks(g);

    fn.ifaddr_text = "2: eth0 inet 172.20.0.4/16\n12: eth1 inet 172.31.0.3/16\n13: eth2 inet 172.30.0.3/16\n";
    attach_run(g, "run-iso00001", "172.31.0.0/16", "{\"egress-proxy\":\"172.31.0.2\"}");
    attach_run(g, "run-iso00002", "172.30.0.0/16", NULL);

    /* F10: own subnet allowed, other run subnet (and mapped IPv4) blocked */
    assert(!ionosphere_guard_is_platform_address_for_run(g, "172.31.0.5", "run-iso00001"));
    assert(ionosphere_guard_is_platform_address_for_run(g, "172.30.0.5", "run-iso00001"));
    assert(ionosphere_guard_is_platform_address_for_run(g, "::ffff:172.30.0.5", "run-iso00001"));
    assert(ionosphere_guard_is_platform_address_for_run(g, "172.20.0.9", "run-iso00001"));

    /* F12: mixed-case intercepted host shares one synthetic IP binding */
    uint8_t q[512], r[512];
    size_t qlen, rlen;
    uint8_t rcode;
    uint16_t an;
    char ips1[8][INET6_ADDRSTRLEN], ips2[8][INET6_ADDRSTRLEN];

    qlen = build_query("svc.corp.example.com", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, ips1);
    assert(rcode == DNS_RCODE_NOERROR && an == 1U);

    qlen = build_query("SVC.CORP.EXAMPLE.COM", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, ips2);
    assert(rcode == DNS_RCODE_NOERROR && an == 1U && strcmp(ips1[0], ips2[0]) == 0);
    size_t bound = 0;
    assert(ionosphere_guard_get_run_stats(g, "run-iso00001", NULL, NULL, &bound));
    assert(bound == 1U);

    /* F10 via L4 decision: resolving into run-iso00002 refused even with block_private_ips=false */
    fr.ips[0] = "172.30.0.5";
    fr.count = 1U;
    ionosphere_l4_decision_t dec;
    ionosphere_guard_l4_decide(g, "172.31.0.9", ips1[0], 443U, &dec);
    assert(!dec.allow);

    /* F10 via L4 decision: own subnet allowed when block_private_ips=false */
    fr.ips[0] = "172.31.0.20";
    fr.count = 1U;
    ionosphere_guard_l4_decide(g, "172.31.0.9", ips1[0], 443U, &dec);
    assert(dec.allow);

    /* F16: reserved host blocked before resolver; static host still resolves */
    int prev_calls = fr.calls;
    qlen = build_query("redis", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NXDOMAIN && fr.calls == prev_calls);

    qlen = build_query("redis", DNS_TYPE_AAAA, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NOERROR && an == 0U && fr.calls == prev_calls);

    qlen = build_query("egress-proxy", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, ips1);
    assert(rcode == DNS_RCODE_NOERROR && an == 1U && strcmp(ips1[0], "172.31.0.2") == 0);

    /* F18: unresolved, platform-address, and other-run-address return identical rcodes per qtype */
    fr.count = 0U;
    qlen = build_query("missing.nope.test", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NXDOMAIN && an == 0U);

    qlen = build_query("missing.nope.test", DNS_TYPE_AAAA, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NOERROR && an == 0U);

    fr.ips[0] = "172.20.0.9";
    fr.count = 1U;
    qlen = build_query("plat.other.test", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NXDOMAIN && an == 0U);

    qlen = build_query("plat.other.test", DNS_TYPE_AAAA, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NOERROR && an == 0U);

    fr.ips[0] = "172.30.0.5";
    fr.count = 1U;
    qlen = build_query("peer.third.test", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NXDOMAIN && an == 0U);

    /* F12: mixed-case parent zone shares the per-parent budget (1) */
    fr.ips[0] = "93.184.216.34";
    fr.count = 1U;
    qlen = build_query("a.tunnel.test", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NOERROR);

    qlen = build_query("b.TUNNEL.TEST", DNS_TYPE_A, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_REFUSED);

    ionosphere_guard_destroy(g);

    /* F17: raw bytes in parent zone are escaped in budget_reason */
    cfg.dns_max_names_per_parent = 0U;
    memset(&fs, 0, sizeof(fs));
    fstore_set(&fs, "agent:egress:policy:run-f1700001", "{\"policy\":{\"mode\":\"public_only\"}}");
    g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));
    attach_run(g, "run-f1700001", "172.31.0.0/16", NULL);

    const char raw_q[] = "a.bad\x01\nzone.test";
    qlen = build_query_raw(raw_q, sizeof(raw_q) - 1U, DNS_TYPE_A, 0x3333U, q, sizeof(q));
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_REFUSED);
    assert(fs.event_count == 1U);
    assert(strstr(fs.events[0].reason, "bad\\x01\\nzone.test") != NULL);
    assert(strchr(fs.events[0].reason, '\x01') == NULL);
    assert(strchr(fs.events[0].reason, '\n') == NULL);

    ionosphere_guard_destroy(g);
}

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int active;
    int peak;
    bool release;
} slow_resolver_t;

static size_t slow_res_fn(void *ctx, const char *host, int family, char ***out_ips) {
    (void)host;
    (void)family;
    slow_resolver_t *sr = (slow_resolver_t *)ctx;
    pthread_mutex_lock(&sr->mu);
    sr->active++;
    if (sr->active > sr->peak) sr->peak = sr->active;
    while (!sr->release) {
        pthread_cond_wait(&sr->cv, &sr->mu);
    }
    sr->active--;
    pthread_mutex_unlock(&sr->mu);
    *out_ips = NULL;
    return 0;
}

static void test_phase3_hardening(void) {
    /* F22: all of 64:ff9b:1::/48 is hard-denied and non-global (closes /48,/56,/64 layouts) */
    assert(ionosphere_hard_denied("64:ff9b:1::a9fe:a9fe"));
    assert(ionosphere_hard_denied("64:ff9b:1:a9fe:a9:fe00:808:808"));
    assert(ionosphere_hard_denied("64:ff9b:1::808:808"));
    ionosphere_ip_t ip6;
    assert(ionosphere_ip_parse("64:ff9b:1::808:808", &ip6));
    assert(!ionosphere_ip_is_global(&ip6));
    /* Well-known 64:ff9b::/96 remains unwrapped */
    assert(ionosphere_hard_denied("64:ff9b::7f00:1"));
    assert(!ionosphere_hard_denied("64:ff9b::808:808"));

    /* F5: inet6 interface addresses are parsed and added to the platform floor */
    const char *dual_text =
        "2: eth0 inet 172.20.0.4/16 scope global eth0\\ valid_lft forever\n"
        "2: eth0 inet6 fd00:1::2/64 scope global\\ valid_lft forever\n";
    ionosphere_ifaddr_t *ifas = NULL;
    size_t ic = ionosphere_parse_ip_addr_output(dual_text, &ifas);
    assert(ic == 2U);
    assert(strcmp(ifas[1].cidr, "fd00:1::2/64") == 0);
    free(ifas);

    ionosphere_config_t cfg;
    ionosphere_config_defaults(&cfg);
    snprintf(cfg.admin_token, sizeof(cfg.admin_token), "tok");
    cfg.policy_cache_sec = 60.0;

    fake_store_t fs;
    memset(&fs, 0, sizeof(fs));
    fstore_set(&fs, "agent:egress:policy:run-p3000001",
               "{\"policy\":{\"mode\":\"public_only\",\"block_private_ips\":false,"
               "\"network_rules\":[{\"action\":\"allow\",\"protocol\":\"tcp\",\"destination\":\"svc.example.com\",\"ports\":[443]}]},"
               "\"max_egress_bytes\":10000}");
    fake_netprog_t fn;
    memset(&fn, 0, sizeof(fn));
    fn.ifaddr_text = dual_text;
    fake_resolver_t fr;
    memset(&fr, 0, sizeof(fr));
    fr.ips[0] = "93.184.216.34";
    fr.count = 1U;

    ionosphere_guard_t *g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));
    ionosphere_guard_set_resolver(g, fres_fn, &fr);
    assert(ionosphere_guard_snapshot_platform_networks(g));
    assert(ionosphere_guard_is_platform_address_for_run(g, "fd00:1::99", "run-p3000001"));

    fn.ifaddr_text = "2: eth0 inet 172.20.0.4/16\n12: eth1 inet 172.31.0.3/16\n";
    attach_run(g, "run-p3000001", "172.31.0.0/16", NULL);

    /* F21: source interface matching helper */
    assert(ionosphere_guard_source_iface_matches(g, "172.31.0.9", "eth1"));
    assert(!ionosphere_guard_source_iface_matches(g, "172.31.0.9", "eth2"));
    assert(ionosphere_guard_source_iface_matches(g, "10.9.9.9", "eth2"));

    /* Warm policy cache, then fail Redis GET -> F19 fails closed on DNS & L4 */
    uint8_t q[512], r[512];
    size_t qlen = build_query("ok.example.com", DNS_TYPE_A, q, sizeof(q));
    size_t rlen = 0;
    uint8_t rcode = 0;
    uint16_t an = 0;
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_NOERROR);

    fs.fail_get = true;
    assert(ionosphere_guard_answer_query(g, q, qlen, "172.31.0.9", 512U, r, sizeof(r), &rlen));
    parse_reply(r, rlen, &rcode, &an, NULL, NULL);
    assert(rcode == DNS_RCODE_REFUSED);

    ionosphere_l4_decision_t dec;
    ionosphere_guard_l4_decide(g, "172.31.0.9", "172.31.255.254", 443U, &dec);
    assert(!dec.allow);
    fs.fail_get = false;

    /* F19: publish_bytes INCRBY failure stops relay without forwarding */
    ionosphere_config_t cfg_f = cfg;
    cfg_f.meter_flush_bytes = 10U;
    ionosphere_guard_t *gf = ionosphere_guard_create(&cfg_f, make_fstore(&fs), make_fnp(&fn));
    fs.fail_incrby = true;
    int cp[2], up[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, cp) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, up) == 0);
    const char *chunk = "0123456789ABCDEF";
    assert(send(cp[1], chunk, 16U, 0) == 16);
    close(cp[1]);
    uint64_t srem = 0, rrem = 0;
    ionosphere_guard_relay_fds(gf, "run-p3err001", true, 100U, cp[0], up[0], &srem, &rrem);
    assert(srem == 16U && rrem == 0U);
    char check[32];
    assert(recv(up[1], check, sizeof(check), MSG_DONTWAIT) < 0 &&
           (errno == EAGAIN || errno == EWOULDBLOCK));
    close(cp[0]);
    close(up[0]);
    close(up[1]);
    fs.fail_incrby = false;
    ionosphere_guard_destroy(gf);

    /* F9: shared inflight byte tracking trips cap across connections below flush threshold */
    fs.last_setex_key[0] = '\0';
    static uint8_t buf6k[6000];
    memset(buf6k, 'X', sizeof(buf6k));
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, cp) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, up) == 0);
    assert(send(cp[1], buf6k, sizeof(buf6k), 0) == (ssize_t)sizeof(buf6k));
    close(cp[1]);
    ionosphere_guard_relay_fds(g, "run-par00001", true, 10000U, cp[0], up[0], &srem, &rrem);
    assert(srem == 6000U && fs.last_setex_key[0] == '\0');
    close(cp[0]);
    close(up[0]);
    close(up[1]);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, cp) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, up) == 0);
    assert(send(cp[1], buf6k, sizeof(buf6k), 0) == (ssize_t)sizeof(buf6k));
    close(cp[1]);
    ionosphere_guard_relay_fds(g, "run-par00001", true, 10000U, cp[0], up[0], &srem, &rrem);
    assert(strcmp(fs.last_setex_key, "agent:run:cancel:run-par00001") == 0);
    assert(recv(up[1], check, sizeof(check), MSG_DONTWAIT) < 0 &&
           (errno == EAGAIN || errno == EWOULDBLOCK));
    close(cp[0]);
    close(up[0]);
    close(up[1]);
    ionosphere_guard_destroy(g);

    /* F21 live IP_PKTINFO check + F8 per-run UDP DNS cap */
    memset(&fs, 0, sizeof(fs));
    fstore_set(&fs, "agent:egress:policy:run-spoof001", "{\"policy\":{\"mode\":\"public_only\"}}");
    fstore_set(&fs, "agent:egress:policy:run-udp00001", "{\"policy\":{\"mode\":\"public_only\"}}");
    fn.ifaddr_text = "9: eth99 inet 127.0.0.1/8\n1: lo inet 127.0.0.1/8\n";
    slow_resolver_t sr;
    memset(&sr, 0, sizeof(sr));
    pthread_mutex_init(&sr.mu, NULL);
    pthread_cond_init(&sr.cv, NULL);

    g = ionosphere_guard_create(&cfg, make_fstore(&fs), make_fnp(&fn));
    ionosphere_guard_set_resolver(g, slow_res_fn, &sr);
    ionosphere_listen_opts_t opts = {"127.0.0.1", 0, 0, 0, 0};
    ionosphere_server_t *srv = ionosphere_server_start(g, &opts);
    assert(srv != NULL);
    pthread_t tid;
    assert(pthread_create(&tid, NULL, srv_thread, srv) == 0);
    uint16_t dp_udp = ionosphere_server_dns_udp_port(srv);

    /* Attach on eth99; UDP arriving on lo from 127.0.0.1 must be dropped without charging budget */
    attach_run(g, "run-spoof001", "127.0.0.0/8", NULL);
    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(ufd >= 0);
    struct sockaddr_in usa;
    memset(&usa, 0, sizeof(usa));
    usa.sin_family = AF_INET;
    usa.sin_port = htons(dp_udp);
    usa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(sendto(ufd, q, qlen, 0, (const struct sockaddr *)&usa, sizeof(usa)) == (ssize_t)qlen);
    struct pollfd pfd = {ufd, POLLIN, 0};
    assert(poll(&pfd, 1, 80) == 0);
    uint64_t queries = 99U;
    assert(ionosphere_guard_get_run_stats(g, "run-spoof001", &queries, NULL, NULL));
    assert(queries == 0U);
    char dresp[256];
    assert(ionosphere_guard_detach_run(g, "run-spoof001", dresp, sizeof(dresp)) == 200);

    /* F8: re-attach on lo; 24 concurrent slow UDP queries are capped at 16 per run */
    fn.ifaddr_text = "1: lo inet 127.0.0.1/8\n";
    attach_run(g, "run-udp00001", "127.0.0.0/8", NULL);
    for (int i = 0; i < 24; i++) {
        char host[64];
        snprintf(host, sizeof(host), "s%d.slow%d.example", i, i);
        size_t ql = build_query(host, DNS_TYPE_A, q, sizeof(q));
        assert(sendto(ufd, q, ql, 0, (const struct sockaddr *)&usa, sizeof(usa)) == (ssize_t)ql);
    }
    (void)poll(NULL, 0, 100);
    pthread_mutex_lock(&sr.mu);
    assert(sr.peak <= 16 && sr.active <= 16);
    sr.release = true;
    pthread_cond_broadcast(&sr.cv);
    pthread_mutex_unlock(&sr.mu);
    close(ufd);

    /* F20: burst of refused admin connections completes cleanly (rate-limited log) */
    uint16_t ap = ionosphere_server_admin_port(srv);
    for (int i = 0; i < 10; i++) {
        int afd = socket(AF_INET, SOCK_STREAM, 0);
        assert(afd >= 0);
        struct sockaddr_in asa = usa;
        asa.sin_port = htons(ap);
        assert(connect(afd, (const struct sockaddr *)&asa, sizeof(asa)) == 0);
        char rb[256];
        assert(recv(afd, rb, sizeof(rb), 0) > 0);
        close(afd);
    }

    assert(ionosphere_guard_detach_run(g, "run-udp00001", dresp, sizeof(dresp)) == 200);
    ionosphere_server_stop(srv);
    pthread_join(tid, NULL);
    assert(ionosphere_server_destroy(srv));
    pthread_cond_destroy(&sr.cv);
    pthread_mutex_destroy(&sr.mu);
    ionosphere_guard_destroy(g);
}

int main(void) {
    ionosphere_log_set_level(IONOSPHERE_LOG_ERROR);
    test_redis_url_parser();
    test_json_and_shown_name();
    test_address_plan_and_ifaddr();
    test_policy_engine();
    test_dns_decisions_and_budgets();
    test_dns_budget_limits();
    test_l4_and_platform_floor();
    test_relay_byte_cap();
    test_admin_and_live_server();
    test_onion_log_cap_and_escaping();
    test_metrics_isolation_and_run_refusal();
    test_dns_tcp_isolation_and_caps();
    test_l4_slots_and_stalled_send();
    test_phase2_policy_and_dns_hardening();
    test_phase3_hardening();
    printf("ionosphere full parity tests OK\n");
    return 0;
}
