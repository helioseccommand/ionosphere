#define _POSIX_C_SOURCE 200809L

#include "ionosphere/netprog.h"
#include "ionosphere/config.h"

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static pthread_mutex_t g_iptables_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_iptables_exec_mu = PTHREAD_MUTEX_INITIALIZER;
static const char *g_iptables_bin = NULL;

static int exec_argv_capture(char *const argv[], char *out_buf, size_t out_cap) {
    if (out_buf != NULL && out_cap > 0) {
        out_buf[0] = '\0';
    }
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return -1;
    }
    ionosphere_set_cloexec(pipefd[0]);
    ionosphere_set_cloexec(pipefd[1]);
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[0]);
        (void)dup2(pipefd[1], STDOUT_FILENO);
        (void)dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pipefd[1]);
    size_t pos = 0;
    char discard[256];
    for (;;) {
        char *dst = (out_buf != NULL && pos + 1U < out_cap) ? (out_buf + pos) : discard;
        size_t want = (out_buf != NULL && pos + 1U < out_cap) ? (out_cap - 1U - pos) : sizeof(discard);
        ssize_t n = read(pipefd[0], dst, want);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (out_buf != NULL && dst != discard) {
            pos += (size_t)n;
        }
    }
    if (out_buf != NULL && out_cap > 0) {
        out_buf[pos] = '\0';
    }
    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return 128;
}

static void trim_trailing_ws(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1U] == '\n' || s[n - 1U] == '\r' || s[n - 1U] == ' ' || s[n - 1U] == '\t')) {
        s[--n] = '\0';
    }
}

static const char *probe_iptables_bin(void) {
    pthread_mutex_lock(&g_iptables_mu);
    if (g_iptables_bin == NULL) {
        static const char *const candidates[] = {"iptables", "iptables-legacy", "iptables-nft"};
        char out[512];
        for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
            char *add_argv[] = {
                (char *)candidates[i], "-w", "5", "-t", "nat", "-A", "PREROUTING",
                "-p", "tcp", "-d", "203.0.113.1",
                "-j", "DNAT", "--to-destination", "127.0.0.1:1", NULL
            };
            int rc = exec_argv_capture(add_argv, out, sizeof(out));
            if (rc == 0) {
                char *del_argv[] = {
                    (char *)candidates[i], "-w", "5", "-t", "nat", "-D", "PREROUTING",
                    "-p", "tcp", "-d", "203.0.113.1",
                    "-j", "DNAT", "--to-destination", "127.0.0.1:1", NULL
                };
                (void)exec_argv_capture(del_argv, NULL, 0);
                g_iptables_bin = candidates[i];
                ionosphere_log(IONOSPHERE_LOG_INFO, "iptables backend: %s", g_iptables_bin);
                break;
            }
            trim_trailing_ws(out);
            ionosphere_log(IONOSPHERE_LOG_WARN, "iptables backend %s cannot program nat: %s",
                           candidates[i], out);
        }
        if (g_iptables_bin == NULL) {
            g_iptables_bin = "iptables";
            ionosphere_log(IONOSPHERE_LOG_ERROR,
                           "no iptables backend can program the nat table; L4 interception will not work");
        }
    }
    const char *bin = g_iptables_bin;
    pthread_mutex_unlock(&g_iptables_mu);
    return bin;
}

static int run_nat_rule(const char *op, const char *addr, const char *target,
                        const char *port_spec, char *out, size_t out_cap) {
    const char *bin = probe_iptables_bin();
    char *argv[20];
    size_t k = 0;
    argv[k++] = (char *)bin;
    argv[k++] = "-w";
    argv[k++] = "5";
    argv[k++] = "-t";
    argv[k++] = "nat";
    argv[k++] = (char *)op;
    argv[k++] = "PREROUTING";
    argv[k++] = "-p";
    argv[k++] = "tcp";
    argv[k++] = "-d";
    argv[k++] = (char *)addr;
    if (port_spec != NULL && port_spec[0] != '\0') {
        argv[k++] = "--dport";
        argv[k++] = (char *)port_spec;
    }
    argv[k++] = "-j";
    argv[k++] = "DNAT";
    argv[k++] = "--to-destination";
    argv[k++] = (char *)target;
    argv[k] = NULL;
    pthread_mutex_lock(&g_iptables_exec_mu);
    int rc = exec_argv_capture(argv, out, out_cap);
    pthread_mutex_unlock(&g_iptables_exec_mu);
    return rc;
}

static bool sys_program_address(void *ctx, const char *iface, const char *addr, uint8_t prefix,
                                const char *target, const char *const *ports, size_t port_count) {
    (void)ctx;
    char cidr[80];
    snprintf(cidr, sizeof(cidr), "%s/%u", addr, (unsigned)prefix);
    char out[512];
    char *ip_add[] = {"ip", "addr", "add", cidr, "dev", (char *)iface, NULL};
    int rc = exec_argv_capture(ip_add, out, sizeof(out));
    if (rc != 0 && strstr(out, "File exists") == NULL) {
        trim_trailing_ws(out);
        ionosphere_log(IONOSPHERE_LOG_ERROR, "could not add %s to %s: %s", addr, iface, out);
        return false;
    }

    for (size_t i = 0; i < port_count; i++) {
        rc = run_nat_rule("-A", addr, target, ports[i], out, sizeof(out));
        if (rc != 0) {
            trim_trailing_ws(out);
            ionosphere_log(IONOSPHERE_LOG_ERROR, "could not add nat rule for %s:%s: %s",
                           addr, ports[i], out);
            for (size_t j = 0; j < i; j++) {
                (void)run_nat_rule("-D", addr, target, ports[j], NULL, 0);
            }
            char *ip_del[] = {"ip", "addr", "del", cidr, "dev", (char *)iface, NULL};
            (void)exec_argv_capture(ip_del, NULL, 0);
            return false;
        }
    }
    return true;
}

static bool sys_unprogram_address(void *ctx, const char *iface, const char *addr, uint8_t prefix,
                                  const char *target, const char *const *ports, size_t port_count) {
    (void)ctx;
    for (size_t i = 0; i < port_count; i++) {
        (void)run_nat_rule("-D", addr, target, ports[i], NULL, 0);
    }
    char cidr[80];
    snprintf(cidr, sizeof(cidr), "%s/%u", addr, (unsigned)prefix);
    char *ip_del[] = {"ip", "addr", "del", cidr, "dev", (char *)iface, NULL};
    (void)exec_argv_capture(ip_del, NULL, 0);
    return true;
}

static bool is_ws(char c) {
    return c == ' ' || c == '\t';
}

size_t ionosphere_parse_ip_addr_output(const char *text, ionosphere_ifaddr_t **out_addrs) {
    *out_addrs = NULL;
    if (text == NULL) return 0;
    size_t count = 0;
    size_t cap = 0;
    const char *p = text;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        const char *end = (eol != NULL) ? eol : (p + strlen(p));
        /* Tokenize first 4 whitespace-separated fields */
        const char *tok_s[4] = {NULL, NULL, NULL, NULL};
        size_t tok_l[4] = {0, 0, 0, 0};
        const char *c = p;
        size_t nt = 0;
        while (c < end && nt < 4U) {
            while (c < end && is_ws(*c)) c++;
            if (c >= end || *c == '\r') break;
            tok_s[nt] = c;
            while (c < end && !is_ws(*c) && *c != '\r') c++;
            tok_l[nt] = (size_t)(c - tok_s[nt]);
            nt++;
        }
        bool is_inet = (tok_l[2] == 4U && memcmp(tok_s[2], "inet", 4U) == 0);
        bool is_inet6 = (tok_l[2] == 5U && memcmp(tok_s[2], "inet6", 5U) == 0);
        if (nt >= 4U && (is_inet || is_inet6)) {
            if (tok_l[1] < sizeof((*out_addrs)->iface) && tok_l[3] < sizeof((*out_addrs)->cidr)) {
                if (count == cap) {
                    size_t ncap = (cap == 0) ? 8U : (cap * 2U);
                    ionosphere_ifaddr_t *nl = (ionosphere_ifaddr_t *)realloc(*out_addrs, ncap * sizeof(*nl));
                    if (nl == NULL) break;
                    *out_addrs = nl;
                    cap = ncap;
                }
                memcpy((*out_addrs)[count].iface, tok_s[1], tok_l[1]);
                (*out_addrs)[count].iface[tok_l[1]] = '\0';
                memcpy((*out_addrs)[count].cidr, tok_s[3], tok_l[3]);
                (*out_addrs)[count].cidr[tok_l[3]] = '\0';
                count++;
            }
        }
        if (eol == NULL) break;
        p = eol + 1;
    }
    return count;
}

static int sys_list_ipv4_addrs(void *ctx, ionosphere_ifaddr_t **out_addrs, size_t *out_count) {
    (void)ctx;
    *out_addrs = NULL;
    *out_count = 0;
    size_t cap = 65536U;
    char *buf = (char *)malloc(cap);
    if (buf == NULL) return -1;
    char *argv[] = {"ip", "-o", "addr", "show", NULL};
    int rc = exec_argv_capture(argv, buf, cap);
    if (rc != 0) {
        trim_trailing_ws(buf);
        ionosphere_log(IONOSPHERE_LOG_ERROR, "could not enumerate interfaces: %s", buf);
        free(buf);
        return -1;
    }
    *out_count = ionosphere_parse_ip_addr_output(buf, out_addrs);
    free(buf);
    return (int)*out_count;
}

void ionosphere_netprog_init_system(ionosphere_netprog_t *np) {
    memset(np, 0, sizeof(*np));
    np->ctx = NULL;
    np->program_address = sys_program_address;
    np->unprogram_address = sys_unprogram_address;
    np->list_ipv4_addrs = sys_list_ipv4_addrs;
}

size_t ionosphere_plan_pool(const ionosphere_cidr_t *subnet, size_t count, char ***out_ips) {
    *out_ips = NULL;
    if (subnet == NULL || subnet->family != AF_INET || count == 0 || subnet->prefix >= 30U) {
        return 0;
    }
    uint32_t net = ((uint32_t)subnet->net[0] << 24U) |
                   ((uint32_t)subnet->net[1] << 16U) |
                   ((uint32_t)subnet->net[2] << 8U) |
                   (uint32_t)subnet->net[3];
    uint32_t host_bits = 32U - (uint32_t)subnet->prefix;
    uint32_t bcast = (host_bits == 32U) ? 0xffffffffU : (net | ((1U << host_bits) - 1U));
    uint32_t top = bcast - 1U;
    uint32_t floor = net + 1U;
    if (top <= floor) {
        return 0;
    }
    uint32_t avail = top - floor;
    size_t want = ((size_t)avail < count) ? (size_t)avail : count;
    char **list = (char **)calloc(want, sizeof(*list));
    if (list == NULL) return 0;
    size_t n = 0;
    for (size_t i = 0; i < want; i++) {
        uint32_t val = top - (uint32_t)i;
        struct in_addr ia;
        ia.s_addr = htonl(val);
        char ipbuf[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &ia, ipbuf, sizeof(ipbuf)) != NULL) {
            size_t len = strlen(ipbuf);
            list[n] = (char *)malloc(len + 1U);
            if (list[n] != NULL) {
                memcpy(list[n], ipbuf, len + 1U);
                n++;
            }
        }
    }
    *out_ips = list;
    return n;
}
