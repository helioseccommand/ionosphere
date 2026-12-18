#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "ionosphere/server.h"
#include "ionosphere/config.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_CONCURRENT_DNS_UDP_WORKERS 128U
#define MAX_DNS_UDP_PER_RUN            16U
#define MAX_DNS_UDP_UNREGISTERED       8U
#define MAX_CONCURRENT_DNS_TCP_WORKERS 32U
#define MAX_DNS_TCP_PER_RUN            4U
#define MAX_DNS_TCP_UNREGISTERED       4U
#define MAX_DNS_TCP_QUERY_BYTES        4096U
#define MAX_DNS_TCP_UNREG_QUERY_BYTES  512U
#define MAX_CONCURRENT_ADMIN_WORKERS   64U
#define MAX_CONCURRENT_METRICS_WORKERS 16U
#define ADMIN_REFUSE_LOG_WINDOW_MS     10000U
#define ADMIN_REFUSE_LOG_BURST         5U
#define L4_WORKER_QUEUE_SLACK          32U
#define SERVER_DRAIN_TIMEOUT_SEC       5
#define MAX_HTTP_HEADER_BYTES          16384U
#define MAX_HTTP_BODY_BYTES            65536U
#define HTTP_IO_TIMEOUT_MS             10000
#define METRICS_IO_TIMEOUT_MS          2000
#define DNS_TCP_IO_TIMEOUT_MS          3000

struct ionosphere_server {
    ionosphere_guard_t *guard;
    int dns_udp_fd;
    int dns_tcp_fd;
    int l4_fd;
    int admin_fd;
    int metrics_fd;

    uint16_t dns_udp_port;
    uint16_t dns_tcp_port;
    uint16_t l4_port;
    uint16_t admin_port;
    uint16_t metrics_port;

    volatile sig_atomic_t stop;

    pthread_mutex_t mu;
    pthread_cond_t workers_cv;
    uint32_t dns_udp_workers;
    bool dns_udp_slot_used[MAX_CONCURRENT_DNS_UDP_WORKERS];
    char dns_udp_slot_owner[MAX_CONCURRENT_DNS_UDP_WORKERS][80];
    uint32_t dns_tcp_workers;
    bool dns_tcp_slot_used[MAX_CONCURRENT_DNS_TCP_WORKERS];
    char dns_tcp_slot_owner[MAX_CONCURRENT_DNS_TCP_WORKERS][80];
    uint32_t admin_workers;
    uint32_t metrics_workers;
    uint32_t l4_workers;

    uint64_t admin_refuse_window_ms;
    uint32_t admin_refuse_logged;
    uint64_t admin_refuse_suppressed;
};

static bool try_acquire_worker(ionosphere_server_t *srv, uint32_t *counter, uint32_t limit) {
    bool ok = false;
    pthread_mutex_lock(&srv->mu);
    if (*counter < limit) {
        (*counter)++;
        ok = true;
    }
    pthread_mutex_unlock(&srv->mu);
    return ok;
}

static void release_worker(ionosphere_server_t *srv, uint32_t *counter) {
    pthread_mutex_lock(&srv->mu);
    if (*counter > 0) (*counter)--;
    if (srv->dns_udp_workers == 0 && srv->dns_tcp_workers == 0 &&
        srv->admin_workers == 0 && srv->metrics_workers == 0 && srv->l4_workers == 0) {
        pthread_cond_broadcast(&srv->workers_cv);
    }
    pthread_mutex_unlock(&srv->mu);
}

static bool try_acquire_owned_slot(ionosphere_server_t *srv,
                                   uint32_t *counter, bool *used, char (*owners)[80],
                                   size_t total_slots, uint32_t per_run_cap, uint32_t unreg_cap,
                                   const char *owner, size_t *out_slot) {
    const char *key = (owner != NULL) ? owner : "";
    uint32_t cap = (key[0] == '\0') ? unreg_cap : per_run_cap;
    pthread_mutex_lock(&srv->mu);
    if (*counter >= (uint32_t)total_slots) {
        pthread_mutex_unlock(&srv->mu);
        return false;
    }
    uint32_t owned = 0;
    size_t free_idx = total_slots;
    for (size_t i = 0; i < total_slots; i++) {
        if (used[i]) {
            if (strcmp(owners[i], key) == 0) owned++;
        } else if (free_idx == total_slots) {
            free_idx = i;
        }
    }
    if (owned >= cap || free_idx == total_slots) {
        pthread_mutex_unlock(&srv->mu);
        return false;
    }
    used[free_idx] = true;
    snprintf(owners[free_idx], sizeof(owners[free_idx]), "%s", key);
    (*counter)++;
    *out_slot = free_idx;
    pthread_mutex_unlock(&srv->mu);
    return true;
}

static void release_owned_slot(ionosphere_server_t *srv,
                               uint32_t *counter, bool *used, char (*owners)[80],
                               size_t total_slots, size_t slot) {
    pthread_mutex_lock(&srv->mu);
    if (slot < total_slots && used[slot]) {
        used[slot] = false;
        owners[slot][0] = '\0';
        if (*counter > 0) (*counter)--;
    }
    if (srv->dns_udp_workers == 0 && srv->dns_tcp_workers == 0 &&
        srv->admin_workers == 0 && srv->metrics_workers == 0 && srv->l4_workers == 0) {
        pthread_cond_broadcast(&srv->workers_cv);
    }
    pthread_mutex_unlock(&srv->mu);
}

static bool try_acquire_dns_udp_slot(ionosphere_server_t *srv, const char *owner, size_t *out_slot) {
    return try_acquire_owned_slot(srv, &srv->dns_udp_workers, srv->dns_udp_slot_used,
                                  srv->dns_udp_slot_owner, MAX_CONCURRENT_DNS_UDP_WORKERS,
                                  MAX_DNS_UDP_PER_RUN, MAX_DNS_UDP_UNREGISTERED, owner, out_slot);
}

static void release_dns_udp_slot(ionosphere_server_t *srv, size_t slot) {
    release_owned_slot(srv, &srv->dns_udp_workers, srv->dns_udp_slot_used,
                       srv->dns_udp_slot_owner, MAX_CONCURRENT_DNS_UDP_WORKERS, slot);
}

static bool try_acquire_dns_tcp_slot(ionosphere_server_t *srv, const char *owner, size_t *out_slot) {
    return try_acquire_owned_slot(srv, &srv->dns_tcp_workers, srv->dns_tcp_slot_used,
                                  srv->dns_tcp_slot_owner, MAX_CONCURRENT_DNS_TCP_WORKERS,
                                  MAX_DNS_TCP_PER_RUN, MAX_DNS_TCP_UNREGISTERED, owner, out_slot);
}

static void release_dns_tcp_slot(ionosphere_server_t *srv, size_t slot) {
    release_owned_slot(srv, &srv->dns_tcp_workers, srv->dns_tcp_slot_used,
                       srv->dns_tcp_slot_owner, MAX_CONCURRENT_DNS_TCP_WORKERS, slot);
}

static void log_admin_refused(ionosphere_server_t *srv, const char *src_ip) {
    uint64_t now = ionosphere_monotonic_ms();
    bool emit = false;
    uint64_t suppressed = 0;
    pthread_mutex_lock(&srv->mu);
    if (srv->admin_refuse_window_ms == 0 ||
        now - srv->admin_refuse_window_ms >= ADMIN_REFUSE_LOG_WINDOW_MS) {
        suppressed = srv->admin_refuse_suppressed;
        srv->admin_refuse_suppressed = 0;
        srv->admin_refuse_window_ms = now;
        srv->admin_refuse_logged = 1U;
        emit = true;
    } else if (srv->admin_refuse_logged < ADMIN_REFUSE_LOG_BURST) {
        srv->admin_refuse_logged++;
        emit = true;
    } else {
        srv->admin_refuse_suppressed++;
    }
    pthread_mutex_unlock(&srv->mu);

    if (!emit) return;
    const char *shown_ip = (src_ip != NULL && src_ip[0] != '\0') ? src_ip : "?";
    if (suppressed > 0) {
        ionosphere_log(IONOSPHERE_LOG_WARN,
                       "refused admin request from %s: address belongs to a registered run "
                       "(%llu prior refusal(s) suppressed)",
                       shown_ip, (unsigned long long)suppressed);
    } else {
        ionosphere_log(IONOSPHERE_LOG_WARN,
                       "refused admin request from %s: address belongs to a registered run",
                       shown_ip);
    }
}

static bool spawn_detached(void *(*fn)(void *), void *arg) {
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) return false;
    (void)pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t tid;
    int rc = pthread_create(&tid, &attr, fn, arg);
    pthread_attr_destroy(&attr);
    return rc == 0;
}

static int bind_socket(const char *host, uint16_t port, int type, uint16_t *out_port) {
    int fd = socket(AF_INET, type, 0);
    if (fd < 0) return -1;
    ionosphere_set_cloexec(fd);
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef IP_PKTINFO
    if (type == SOCK_DGRAM) {
        (void)setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));
    }
#endif

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (host == NULL || host[0] == '\0' || strcmp(host, "0.0.0.0") == 0) {
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
        close(fd);
        return -1;
    }
    if (bind(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    if (type == SOCK_STREAM && listen(fd, 128) != 0) {
        close(fd);
        return -1;
    }
    if (out_port != NULL) {
        struct sockaddr_in bound;
        socklen_t blen = sizeof(bound);
        if (getsockname(fd, (struct sockaddr *)&bound, &blen) == 0) {
            *out_port = ntohs(bound.sin_port);
        }
    }
    return fd;
}

static bool recv_exact_timeout(int fd, uint8_t *buf, size_t n, int timeout_ms) {
    size_t got = 0;
    uint64_t deadline = ionosphere_monotonic_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);
    while (got < n) {
        uint64_t now = ionosphere_monotonic_ms();
        if (now >= deadline) return false;
        int wait_ms = (int)(deadline - now);
        struct pollfd pfd = {fd, POLLIN, 0};
        int pr = poll(&pfd, 1, wait_ms);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            return false;
        }
        ssize_t r = recv(fd, buf + got, n - got, MSG_DONTWAIT);
        if (r <= 0) {
            if (r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            return false;
        }
        got += (size_t)r;
    }
    return true;
}

static bool send_all_timeout(int fd, const uint8_t *buf, size_t n, int timeout_ms) {
    size_t off = 0;
    uint64_t deadline = ionosphere_monotonic_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);
    while (off < n) {
        uint64_t now = ionosphere_monotonic_ms();
        if (now >= deadline) return false;
        int wait_ms = (int)(deadline - now);
        struct pollfd pfd = {fd, POLLOUT, 0};
        int pr = poll(&pfd, 1, wait_ms);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            return false;
        }
        ssize_t w = send(fd, buf + off, n - off, MSG_DONTWAIT);
        if (w <= 0) {
            if (w < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

/* ---- DNS UDP ---- */

typedef struct {
    ionosphere_server_t *srv;
    struct sockaddr_in peer;
    char src_ip[INET_ADDRSTRLEN];
    uint8_t *data;
    size_t len;
    size_t slot;
} dns_udp_task_t;

static void *dns_udp_worker(void *arg) {
    dns_udp_task_t *t = (dns_udp_task_t *)arg;
    uint8_t reply[DNS_MAX_UDP_PAYLOAD];
    size_t rlen = 0;
    if (ionosphere_guard_answer_query(t->srv->guard, t->data, t->len, t->src_ip,
                                      DNS_MAX_UDP_PAYLOAD, reply, sizeof(reply), &rlen)) {
        (void)sendto(t->srv->dns_udp_fd, reply, rlen, 0,
                     (const struct sockaddr *)&t->peer, sizeof(t->peer));
    }
    release_dns_udp_slot(t->srv, t->slot);
    free(t->data);
    free(t);
    return NULL;
}

static void on_dns_udp(ionosphere_server_t *srv) {
    uint8_t buf[4096];
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    char in_iface[IF_NAMESIZE];
    in_iface[0] = '\0';

#ifdef IP_PKTINFO
    struct iovec iov = {buf, sizeof(buf)};
    uint8_t cbuf[CMSG_SPACE(sizeof(struct in_pktinfo))];
    memset(cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &peer;
    msg.msg_namelen = sizeof(peer);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1U;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    ssize_t n = recvmsg(srv->dns_udp_fd, &msg, 0);
    if (n <= 0) return;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO &&
            cm->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
            struct in_pktinfo pi;
            memcpy(&pi, CMSG_DATA(cm), sizeof(pi));
            if (pi.ipi_ifindex > 0) {
                (void)if_indextoname((unsigned int)pi.ipi_ifindex, in_iface);
            }
            break;
        }
    }
#else
    socklen_t plen = sizeof(peer);
    ssize_t n = recvfrom(srv->dns_udp_fd, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &plen);
    if (n <= 0) return;
#endif

    char src_ip[INET_ADDRSTRLEN];
    src_ip[0] = '\0';
    (void)inet_ntop(AF_INET, &peer.sin_addr, src_ip, sizeof(src_ip));

    /* F21: drop spoofed UDP datagrams arriving on the wrong run interface. */
    if (in_iface[0] != '\0' && !ionosphere_guard_source_iface_matches(srv->guard, src_ip, in_iface)) {
        return;
    }

    char run_id[80];
    bool registered = ionosphere_guard_find_run_id(srv->guard, src_ip, run_id, sizeof(run_id));
    size_t slot = 0;
    if (!try_acquire_dns_udp_slot(srv, registered ? run_id : "", &slot)) {
        return;
    }
    dns_udp_task_t *t = (dns_udp_task_t *)calloc(1, sizeof(*t));
    uint8_t *copy = (uint8_t *)malloc((size_t)n);
    if (t == NULL || copy == NULL) {
        free(t);
        free(copy);
        release_dns_udp_slot(srv, slot);
        return;
    }
    memcpy(copy, buf, (size_t)n);
    t->srv = srv;
    t->peer = peer;
    memcpy(t->src_ip, src_ip, sizeof(t->src_ip));
    t->data = copy;
    t->len = (size_t)n;
    t->slot = slot;
    if (!spawn_detached(dns_udp_worker, t)) {
        free(copy);
        free(t);
        release_dns_udp_slot(srv, slot);
    }
}

/* ---- DNS TCP ---- */

typedef struct {
    ionosphere_server_t *srv;
    int fd;
    char src_ip[INET_ADDRSTRLEN];
} conn_task_t;

typedef struct {
    ionosphere_server_t *srv;
    int fd;
    char src_ip[INET_ADDRSTRLEN];
    size_t slot;
    bool registered;
} dns_tcp_task_t;

static void *dns_tcp_worker(void *arg) {
    dns_tcp_task_t *t = (dns_tcp_task_t *)arg;
    uint64_t deadline = ionosphere_monotonic_ms() + (uint64_t)DNS_TCP_IO_TIMEOUT_MS;
    uint8_t hdr[2];
    if (recv_exact_timeout(t->fd, hdr, 2U, DNS_TCP_IO_TIMEOUT_MS)) {
        uint16_t qlen = (uint16_t)(((uint16_t)hdr[0] << 8U) | (uint16_t)hdr[1]);
        uint16_t max_qlen = t->registered ? (uint16_t)MAX_DNS_TCP_QUERY_BYTES
                                          : (uint16_t)MAX_DNS_TCP_UNREG_QUERY_BYTES;
        uint64_t now = ionosphere_monotonic_ms();
        int rem_ms = (now < deadline) ? (int)(deadline - now) : 0;
        if (qlen > 0 && qlen <= max_qlen && rem_ms > 0) {
            uint8_t *qbuf = (uint8_t *)malloc(qlen);
            if (qbuf != NULL && recv_exact_timeout(t->fd, qbuf, qlen, rem_ms)) {
                size_t cap = 65535U;
                uint8_t *rbuf = (uint8_t *)malloc(cap + 2U);
                if (rbuf != NULL) {
                    size_t rlen = 0;
                    if (ionosphere_guard_answer_query(t->srv->guard, qbuf, qlen, t->src_ip,
                                                      0U, rbuf + 2U, cap, &rlen) &&
                        rlen <= 65535U) {
                        rbuf[0] = (uint8_t)((rlen >> 8U) & 0xffU);
                        rbuf[1] = (uint8_t)(rlen & 0xffU);
                        (void)send_all_timeout(t->fd, rbuf, rlen + 2U, DNS_TCP_IO_TIMEOUT_MS);
                    }
                    free(rbuf);
                }
            }
            free(qbuf);
        }
    }
    close(t->fd);
    release_dns_tcp_slot(t->srv, t->slot);
    free(t);
    return NULL;
}

static void on_dns_tcp(ionosphere_server_t *srv) {
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    int cfd = accept(srv->dns_tcp_fd, (struct sockaddr *)&peer, &plen);
    if (cfd < 0) return;
    ionosphere_set_cloexec(cfd);

    char src_ip[INET_ADDRSTRLEN];
    src_ip[0] = '\0';
    (void)inet_ntop(AF_INET, &peer.sin_addr, src_ip, sizeof(src_ip));

    char run_id[80];
    bool registered = ionosphere_guard_find_run_id(srv->guard, src_ip, run_id, sizeof(run_id));
    size_t slot = 0;
    if (!try_acquire_dns_tcp_slot(srv, registered ? run_id : "", &slot)) {
        close(cfd);
        return;
    }
    dns_tcp_task_t *t = (dns_tcp_task_t *)calloc(1, sizeof(*t));
    if (t == NULL) {
        close(cfd);
        release_dns_tcp_slot(srv, slot);
        return;
    }
    t->srv = srv;
    t->fd = cfd;
    memcpy(t->src_ip, src_ip, sizeof(t->src_ip));
    t->slot = slot;
    t->registered = registered;
    if (!spawn_detached(dns_tcp_worker, t)) {
        close(cfd);
        free(t);
        release_dns_tcp_slot(srv, slot);
    }
}

/* ---- L4 TCP ---- */

static void *l4_worker(void *arg) {
    conn_task_t *t = (conn_task_t *)arg;
    ionosphere_guard_handle_l4(t->srv->guard, t->fd, t->src_ip);
    close(t->fd);
    release_worker(t->srv, &t->srv->l4_workers);
    free(t);
    return NULL;
}

/* ---- Minimal HTTP/1.1 helpers (Admin & Metrics) ---- */

static const char *status_text(int code) {
    switch (code) {
        case 200: return "OK";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 413: return "Payload Too Large";
        case 414: return "URI Too Long";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        default:  return "Error";
    }
}

static bool ascii_ieq_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint8_t ca = (uint8_t)a[i];
        uint8_t cb = (uint8_t)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (uint8_t)(ca + 32U);
        if (cb >= 'A' && cb <= 'Z') cb = (uint8_t)(cb + 32U);
        if (ca != cb) return false;
    }
    return true;
}

static void send_http_response_timeout(int fd, int status, const char *content_type,
                                       const char *body, size_t body_len, int timeout_ms) {
    char hdr[512];
    int n = snprintf(
        hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n",
        status, status_text(status), content_type, body_len
    );
    if (n > 0) {
        size_t hlen = ((size_t)n < sizeof(hdr)) ? (size_t)n : (sizeof(hdr) - 1U);
        (void)send_all_timeout(fd, (const uint8_t *)hdr, hlen, timeout_ms);
    }
    if (body_len > 0 && body != NULL) {
        (void)send_all_timeout(fd, (const uint8_t *)body, body_len, timeout_ms);
    }
}

static void send_http_response(int fd, int status, const char *content_type,
                               const char *body, size_t body_len) {
    send_http_response_timeout(fd, status, content_type, body, body_len, HTTP_IO_TIMEOUT_MS);
}

static void send_http_403_nonblock(int fd, const char *content_type, const char *body) {
    char resp[512];
    int n = snprintf(
        resp, sizeof(resp),
        "HTTP/1.1 403 Forbidden\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        content_type, strlen(body), body
    );
    if (n > 0) {
        size_t slen = ((size_t)n < sizeof(resp)) ? (size_t)n : (sizeof(resp) - 1U);
        (void)send(fd, resp, slen, MSG_DONTWAIT | MSG_NOSIGNAL);
    }
}

typedef struct {
    char method[16];
    char path[256];
    char auth[1024];
    bool has_auth;
    char *body;
    size_t body_len;
} http_req_t;

static int read_http_request(int fd, http_req_t *req, int timeout_ms, size_t max_body_bytes) {
    memset(req, 0, sizeof(*req));
    char *hbuf = (char *)malloc(MAX_HTTP_HEADER_BYTES + 1U);
    if (hbuf == NULL) return 500;
    size_t hlen = 0;
    char *hend = NULL;
    uint64_t deadline = ionosphere_monotonic_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);

    while (hlen < MAX_HTTP_HEADER_BYTES) {
        uint64_t now = ionosphere_monotonic_ms();
        if (now >= deadline) {
            free(hbuf);
            return -1;
        }
        int wait_ms = (int)(deadline - now);
        struct pollfd pfd = {fd, POLLIN, 0};
        int pr = poll(&pfd, 1, wait_ms);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            free(hbuf);
            return -1;
        }
        ssize_t r = recv(fd, hbuf + hlen, MAX_HTTP_HEADER_BYTES - hlen, MSG_DONTWAIT);
        if (r <= 0) {
            if (r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            free(hbuf);
            return -1;
        }
        if (memchr(hbuf + hlen, '\0', (size_t)r) != NULL) {
            free(hbuf);
            return 400;
        }
        hlen += (size_t)r;
        hbuf[hlen] = '\0';
        hend = strstr(hbuf, "\r\n\r\n");
        if (hend != NULL) break;
    }
    if (hend == NULL) {
        free(hbuf);
        return 413;
    }

    size_t header_section_len = (size_t)(hend - hbuf) + 4U;
    char *line_end = strstr(hbuf, "\r\n");
    if (line_end == NULL) {
        free(hbuf);
        return 400;
    }
    *line_end = '\0';

    /* Parse "METHOD /path HTTP/1.1" */
    char *sp1 = strchr(hbuf, ' ');
    if (sp1 == NULL) {
        free(hbuf);
        return 400;
    }
    *sp1 = '\0';
    char *sp2 = strchr(sp1 + 1, ' ');
    if (sp2 == NULL) {
        free(hbuf);
        return 400;
    }
    *sp2 = '\0';
    /* Strip query string if present */
    char *qm = strchr(sp1 + 1, '?');
    if (qm != NULL) *qm = '\0';

    if (strlen(hbuf) == 0 || strlen(hbuf) >= sizeof(req->method)) {
        free(hbuf);
        return 400;
    }
    if (strlen(sp1 + 1) >= sizeof(req->path)) {
        free(hbuf);
        return 414;
    }
    snprintf(req->method, sizeof(req->method), "%s", hbuf);
    snprintf(req->path, sizeof(req->path), "%s", sp1 + 1);

    size_t content_length = 0;
    bool seen_content_length = false;
    char *cur = line_end + 2;
    while (cur < hend) {
        char *next = strstr(cur, "\r\n");
        if (next == NULL || next > hend) break;
        *next = '\0';
        char *colon = strchr(cur, ':');
        if (colon != NULL) {
            size_t klen = (size_t)(colon - cur);
            char *val = colon + 1;
            while (*val == ' ' || *val == '\t') val++;
            size_t vlen = strlen(val);
            while (vlen > 0 && (val[vlen - 1U] == ' ' || val[vlen - 1U] == '\t')) {
                val[--vlen] = '\0';
            }
            if (klen == 14U && ascii_ieq_n(cur, "content-length", 14U)) {
                if (seen_content_length || vlen == 0) {
                    free(hbuf);
                    return 400;
                }
                for (size_t i = 0; i < vlen; i++) {
                    if ((uint8_t)val[i] < '0' || (uint8_t)val[i] > '9') {
                        free(hbuf);
                        return 400;
                    }
                }
                errno = 0;
                unsigned long cl = strtoul(val, NULL, 10);
                if (errno != 0 || cl > max_body_bytes) {
                    free(hbuf);
                    return 413;
                }
                content_length = (size_t)cl;
                seen_content_length = true;
            } else if (klen == 17U && ascii_ieq_n(cur, "transfer-encoding", 17U)) {
                free(hbuf);
                return 501;
            } else if (klen == 13U && ascii_ieq_n(cur, "authorization", 13U)) {
                if (vlen >= sizeof(req->auth)) {
                    free(hbuf);
                    return 400;
                }
                memcpy(req->auth, val, vlen + 1U);
                req->has_auth = true;
            }
        }
        cur = next + 2;
    }

    if (content_length > 0) {
        req->body = (char *)malloc(content_length + 1U);
        if (req->body == NULL) {
            free(hbuf);
            return 500;
        }
        size_t already = hlen - header_section_len;
        if (already > content_length) already = content_length;
        if (already > 0) {
            memcpy(req->body, hbuf + header_section_len, already);
        }
        if (already < content_length) {
            uint64_t now = ionosphere_monotonic_ms();
            int rem_ms = (now < deadline) ? (int)(deadline - now) : 0;
            if (rem_ms <= 0 || !recv_exact_timeout(fd, (uint8_t *)req->body + already,
                                                   content_length - already, rem_ms)) {
                free(req->body);
                req->body = NULL;
                free(hbuf);
                return -1;
            }
        }
        req->body[content_length] = '\0';
        req->body_len = content_length;
    }
    free(hbuf);
    return 0;
}

static void *admin_worker(void *arg) {
    conn_task_t *t = (conn_task_t *)arg;

    /* Refuse ANY request from a registered run subnet with 403 before reading body/headers */
    if (!ionosphere_guard_admin_source_allowed(t->srv->guard, t->src_ip)) {
        log_admin_refused(t->srv, t->src_ip);
        send_http_403_nonblock(t->fd, "application/json",
                               "{\"detail\":\"the admin API is not reachable from a run network\"}");
        close(t->fd);
        release_worker(t->srv, &t->srv->admin_workers);
        free(t);
        return NULL;
    }

    http_req_t req;
    int parse_err = read_http_request(t->fd, &req, HTTP_IO_TIMEOUT_MS, MAX_HTTP_BODY_BYTES);
    if (parse_err != 0) {
        if (parse_err > 0) {
            const char *msg = "{\"detail\":\"invalid request\"}";
            send_http_response(t->fd, parse_err, "application/json", msg, strlen(msg));
        }
        ionosphere_secure_zero(req.auth, sizeof(req.auth));
        close(t->fd);
        release_worker(t->srv, &t->srv->admin_workers);
        free(t);
        return NULL;
    }

    if (strcmp(req.method, "GET") == 0 && strcmp(req.path, "/healthz") == 0) {
        char resp[256];
        size_t rlen = ionosphere_guard_healthz_json(t->srv->guard, resp, sizeof(resp));
        send_http_response(t->fd, 200, "application/json", resp, rlen);
    } else if (strncmp(req.path, "/runs/", 6U) == 0) {
        const char *rest = req.path + 6U;
        const char *slash = strchr(rest, '/');
        if (slash != NULL && strcmp(slash, "/attach") == 0 && strcmp(req.method, "POST") == 0) {
            const char *detail = NULL;
            int auth_code = ionosphere_guard_require_admin(
                t->srv->guard, req.has_auth ? req.auth : NULL, &detail
            );
            if (auth_code != 200) {
                char resp[256];
                int n = snprintf(resp, sizeof(resp), "{\"detail\":\"%s\"}", detail);
                send_http_response(t->fd, auth_code, "application/json", resp, (size_t)n);
            } else {
                size_t id_len = (size_t)(slash - rest);
                char run_id[128];
                if (id_len >= sizeof(run_id)) id_len = sizeof(run_id) - 1U;
                memcpy(run_id, rest, id_len);
                run_id[id_len] = '\0';
                size_t rcap = 65536U;
                char *resp = (char *)calloc(1, rcap);
                if (resp != NULL) {
                    int code = ionosphere_guard_attach_run(
                        t->srv->guard, run_id,
                        req.body != NULL ? req.body : "", req.body_len,
                        resp, rcap
                    );
                    send_http_response(t->fd, code, "application/json", resp, strlen(resp));
                    free(resp);
                } else {
                    const char *msg = "{\"detail\":\"out of memory\"}";
                    send_http_response(t->fd, 500, "application/json", msg, strlen(msg));
                }
            }
        } else if (slash == NULL && rest[0] != '\0' && strcmp(req.method, "DELETE") == 0) {
            const char *detail = NULL;
            int auth_code = ionosphere_guard_require_admin(
                t->srv->guard, req.has_auth ? req.auth : NULL, &detail
            );
            if (auth_code != 200) {
                char resp[256];
                int n = snprintf(resp, sizeof(resp), "{\"detail\":\"%s\"}", detail);
                send_http_response(t->fd, auth_code, "application/json", resp, (size_t)n);
            } else {
                char resp[2048];
                resp[0] = '\0';
                int code = ionosphere_guard_detach_run(t->srv->guard, rest, resp, sizeof(resp));
                send_http_response(t->fd, code, "application/json", resp, strlen(resp));
            }
        } else {
            const char *msg = "{\"detail\":\"Not Found\"}";
            send_http_response(t->fd, 404, "application/json", msg, strlen(msg));
        }
    } else {
        const char *msg = "{\"detail\":\"Not Found\"}";
        send_http_response(t->fd, 404, "application/json", msg, strlen(msg));
    }

    ionosphere_secure_zero(req.auth, sizeof(req.auth));
    free(req.body);
    close(t->fd);
    release_worker(t->srv, &t->srv->admin_workers);
    free(t);
    return NULL;
}

static void *metrics_worker(void *arg) {
    conn_task_t *t = (conn_task_t *)arg;
    if (!ionosphere_guard_admin_source_allowed(t->srv->guard, t->src_ip)) {
        send_http_403_nonblock(t->fd, "text/plain", "Forbidden\n");
        close(t->fd);
        release_worker(t->srv, &t->srv->metrics_workers);
        free(t);
        return NULL;
    }
    http_req_t req;
    int parse_err = read_http_request(t->fd, &req, METRICS_IO_TIMEOUT_MS, 0U);
    if (parse_err == 0 && strcmp(req.method, "GET") == 0 &&
        (strcmp(req.path, "/metrics") == 0 || strcmp(req.path, "/") == 0)) {
        char buf[4096];
        size_t len = ionosphere_guard_metrics_text(t->srv->guard, buf, sizeof(buf));
        send_http_response_timeout(t->fd, 200, "text/plain; version=0.0.4; charset=utf-8",
                                   buf, len, METRICS_IO_TIMEOUT_MS);
    } else if (parse_err == 0) {
        const char *msg = "Not Found\n";
        send_http_response_timeout(t->fd, 404, "text/plain", msg, strlen(msg),
                                   METRICS_IO_TIMEOUT_MS);
    } else if (parse_err > 0) {
        const char *msg = "Bad Request\n";
        send_http_response_timeout(t->fd, parse_err, "text/plain", msg, strlen(msg),
                                   METRICS_IO_TIMEOUT_MS);
    }
    ionosphere_secure_zero(req.auth, sizeof(req.auth));
    free(req.body);
    close(t->fd);
    release_worker(t->srv, &t->srv->metrics_workers);
    free(t);
    return NULL;
}

typedef enum {
    ACCEPT_REGISTERED_ONLY = 0,
    ACCEPT_ADMIN_ONLY,
    ACCEPT_METRICS_ONLY,
} accept_policy_t;

static void accept_and_spawn(ionosphere_server_t *srv, int listen_fd,
                             void *(*worker)(void *), uint32_t *counter, uint32_t limit,
                             accept_policy_t policy) {
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    int cfd = accept(listen_fd, (struct sockaddr *)&peer, &plen);
    if (cfd < 0) return;
    ionosphere_set_cloexec(cfd);

    char src_ip[INET_ADDRSTRLEN];
    src_ip[0] = '\0';
    (void)inet_ntop(AF_INET, &peer.sin_addr, src_ip, sizeof(src_ip));

    if (policy == ACCEPT_REGISTERED_ONLY) {
        if (!ionosphere_guard_find_run_id(srv->guard, src_ip, NULL, 0U)) {
            close(cfd);
            return;
        }
    } else if (!ionosphere_guard_admin_source_allowed(srv->guard, src_ip)) {
        if (policy == ACCEPT_ADMIN_ONLY) {
            log_admin_refused(srv, src_ip);
            send_http_403_nonblock(cfd, "application/json",
                                   "{\"detail\":\"the admin API is not reachable from a run network\"}");
        } else {
            send_http_403_nonblock(cfd, "text/plain", "Forbidden\n");
        }
        close(cfd);
        return;
    }

    if (counter != NULL && !try_acquire_worker(srv, counter, limit)) {
        close(cfd);
        return;
    }
    conn_task_t *t = (conn_task_t *)calloc(1, sizeof(*t));
    if (t == NULL) {
        close(cfd);
        if (counter != NULL) release_worker(srv, counter);
        return;
    }
    t->srv = srv;
    t->fd = cfd;
    memcpy(t->src_ip, src_ip, sizeof(t->src_ip));
    if (!spawn_detached(worker, t)) {
        close(cfd);
        free(t);
        if (counter != NULL) release_worker(srv, counter);
    }
}

/* ---- Server lifecycle ---- */

ionosphere_server_t *ionosphere_server_start(
    ionosphere_guard_t *guard,
    const ionosphere_listen_opts_t *opts
) {
    (void)signal(SIGPIPE, SIG_IGN);
    ionosphere_server_t *srv = (ionosphere_server_t *)calloc(1, sizeof(*srv));
    if (srv == NULL) return NULL;
    srv->guard = guard;
    srv->dns_udp_fd = -1;
    srv->dns_tcp_fd = -1;
    srv->l4_fd = -1;
    srv->admin_fd = -1;
    srv->metrics_fd = -1;
    pthread_mutex_init(&srv->mu, NULL);
    pthread_cond_init(&srv->workers_cv, NULL);

    const char *host = (opts != NULL) ? opts->bind_host : "0.0.0.0";
    const ionosphere_config_t *cfg = ionosphere_guard_config(guard);
    uint16_t dns_p = (opts != NULL) ? opts->dns_port : cfg->dns_port;
    uint16_t l4_p = (opts != NULL) ? opts->l4_port : cfg->l4_port;
    uint16_t admin_p = (opts != NULL) ? opts->admin_port : cfg->admin_port;
    uint16_t met_p = (opts != NULL) ? opts->metrics_port : cfg->metrics_port;

    srv->dns_udp_fd = bind_socket(host, dns_p, SOCK_DGRAM, &srv->dns_udp_port);
    if (srv->dns_udp_fd < 0) {
        ionosphere_log(IONOSPHERE_LOG_ERROR, "failed to bind DNS UDP :%u: %s",
                       (unsigned)dns_p, strerror(errno));
        goto fail;
    }
    srv->dns_tcp_fd = bind_socket(host, dns_p, SOCK_STREAM, &srv->dns_tcp_port);
    if (srv->dns_tcp_fd < 0) {
        ionosphere_log(IONOSPHERE_LOG_ERROR, "failed to bind DNS TCP :%u: %s",
                       (unsigned)dns_p, strerror(errno));
        goto fail;
    }
    srv->l4_fd = bind_socket(host, l4_p, SOCK_STREAM, &srv->l4_port);
    if (srv->l4_fd < 0) {
        ionosphere_log(IONOSPHERE_LOG_ERROR, "failed to bind L4 TCP :%u: %s",
                       (unsigned)l4_p, strerror(errno));
        goto fail;
    }
    srv->admin_fd = bind_socket(host, admin_p, SOCK_STREAM, &srv->admin_port);
    if (srv->admin_fd < 0) {
        ionosphere_log(IONOSPHERE_LOG_ERROR, "failed to bind admin HTTP :%u: %s",
                       (unsigned)admin_p, strerror(errno));
        goto fail;
    }
    srv->metrics_fd = bind_socket(host, met_p, SOCK_STREAM, &srv->metrics_port);
    if (srv->metrics_fd < 0) {
        ionosphere_log(IONOSPHERE_LOG_ERROR, "failed to bind metrics HTTP :%u: %s",
                       (unsigned)met_p, strerror(errno));
        goto fail;
    }

    ionosphere_log(IONOSPHERE_LOG_INFO,
                   "listening: DNS UDP :%u, DNS TCP :%u, L4 :%u, admin :%u, metrics :%u",
                   (unsigned)srv->dns_udp_port, (unsigned)srv->dns_tcp_port,
                   (unsigned)srv->l4_port, (unsigned)srv->admin_port,
                   (unsigned)srv->metrics_port);
    return srv;

fail:
    ionosphere_server_destroy(srv);
    return NULL;
}

uint16_t ionosphere_server_dns_udp_port(const ionosphere_server_t *srv) { return srv->dns_udp_port; }
uint16_t ionosphere_server_dns_tcp_port(const ionosphere_server_t *srv) { return srv->dns_tcp_port; }
uint16_t ionosphere_server_l4_port(const ionosphere_server_t *srv) { return srv->l4_port; }
uint16_t ionosphere_server_admin_port(const ionosphere_server_t *srv) { return srv->admin_port; }
uint16_t ionosphere_server_metrics_port(const ionosphere_server_t *srv) { return srv->metrics_port; }

void ionosphere_server_stop(ionosphere_server_t *srv) {
    if (srv != NULL) {
        srv->stop = 1;
        ionosphere_guard_request_stop(srv->guard);
    }
}

void ionosphere_server_run(ionosphere_server_t *srv, volatile sig_atomic_t *stop_flag) {
    struct pollfd pfds[5];
    pfds[0].fd = srv->dns_udp_fd; pfds[0].events = POLLIN;
    pfds[1].fd = srv->dns_tcp_fd; pfds[1].events = POLLIN;
    pfds[2].fd = srv->l4_fd;      pfds[2].events = POLLIN;
    pfds[3].fd = srv->admin_fd;   pfds[3].events = POLLIN;
    pfds[4].fd = srv->metrics_fd; pfds[4].events = POLLIN;

    while (!srv->stop && (stop_flag == NULL || !(*stop_flag))) {
        for (size_t i = 0; i < 5U; i++) pfds[i].revents = 0;
        int pr = poll(pfds, 5, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;

        if (pfds[0].revents & POLLIN) {
            on_dns_udp(srv);
        }
        if (pfds[1].revents & POLLIN) {
            on_dns_tcp(srv);
        }
        if (pfds[2].revents & POLLIN) {
            uint32_t l4_cap = ionosphere_guard_config(srv->guard)->max_l4_connections +
                              L4_WORKER_QUEUE_SLACK;
            accept_and_spawn(srv, srv->l4_fd, l4_worker, &srv->l4_workers, l4_cap,
                             ACCEPT_REGISTERED_ONLY);
        }
        if (pfds[3].revents & POLLIN) {
            accept_and_spawn(srv, srv->admin_fd, admin_worker,
                             &srv->admin_workers, MAX_CONCURRENT_ADMIN_WORKERS,
                             ACCEPT_ADMIN_ONLY);
        }
        if (pfds[4].revents & POLLIN) {
            accept_and_spawn(srv, srv->metrics_fd, metrics_worker,
                             &srv->metrics_workers, MAX_CONCURRENT_METRICS_WORKERS,
                             ACCEPT_METRICS_ONLY);
        }
    }
}

bool ionosphere_server_destroy(ionosphere_server_t *srv) {
    if (srv == NULL) return true;
    srv->stop = 1;
    if (srv->guard != NULL) {
        ionosphere_guard_request_stop(srv->guard);
    }
    /* Close TCP listening sockets first; keep dns_udp_fd open until DNS workers exit. */
    if (srv->dns_tcp_fd >= 0) { close(srv->dns_tcp_fd); srv->dns_tcp_fd = -1; }
    if (srv->l4_fd >= 0)      { close(srv->l4_fd);      srv->l4_fd = -1; }
    if (srv->admin_fd >= 0)   { close(srv->admin_fd);   srv->admin_fd = -1; }
    if (srv->metrics_fd >= 0) { close(srv->metrics_fd); srv->metrics_fd = -1; }

    struct timespec deadline;
    memset(&deadline, 0, sizeof(deadline));
    (void)clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += SERVER_DRAIN_TIMEOUT_SEC;

    pthread_mutex_lock(&srv->mu);
    while (srv->dns_udp_workers > 0 || srv->dns_tcp_workers > 0 ||
           srv->admin_workers > 0 || srv->metrics_workers > 0 || srv->l4_workers > 0) {
        int rc = pthread_cond_timedwait(&srv->workers_cv, &srv->mu, &deadline);
        if (rc == ETIMEDOUT) break;
    }
    uint32_t remaining = srv->dns_udp_workers + srv->dns_tcp_workers +
                         srv->admin_workers + srv->metrics_workers + srv->l4_workers;
    pthread_mutex_unlock(&srv->mu);

    if (remaining > 0) {
        ionosphere_log(IONOSPHERE_LOG_WARN,
                       "shutdown timed out with %u worker(s) still active; skipping free",
                       (unsigned)remaining);
        return false;
    }

    if (srv->dns_udp_fd >= 0) close(srv->dns_udp_fd);
    pthread_cond_destroy(&srv->workers_cv);
    pthread_mutex_destroy(&srv->mu);
    free(srv);
    return true;
}
