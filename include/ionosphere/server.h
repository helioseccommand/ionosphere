#ifndef IONOSPHERE_SERVER_H
#define IONOSPHERE_SERVER_H

#include <signal.h>
#include <stdbool.h>
#include <stdint.h>

#include "ionosphere/guard.h"

typedef struct {
    const char *bind_host; /* NULL or "0.0.0.0" for all interfaces */
    uint16_t dns_port;
    uint16_t l4_port;
    uint16_t admin_port;
    uint16_t metrics_port;
} ionosphere_listen_opts_t;

typedef struct ionosphere_server ionosphere_server_t;

ionosphere_server_t *ionosphere_server_start(
    ionosphere_guard_t *guard,
    const ionosphere_listen_opts_t *opts
);

/* Actual bound ports (useful when opts specifies port 0 in tests). */
uint16_t ionosphere_server_dns_udp_port(const ionosphere_server_t *srv);
uint16_t ionosphere_server_dns_tcp_port(const ionosphere_server_t *srv);
uint16_t ionosphere_server_l4_port(const ionosphere_server_t *srv);
uint16_t ionosphere_server_admin_port(const ionosphere_server_t *srv);
uint16_t ionosphere_server_metrics_port(const ionosphere_server_t *srv);

/* Runs the poll/accept loop until *stop_flag becomes non-zero or server_stop() is called. */
void ionosphere_server_run(ionosphere_server_t *srv, volatile sig_atomic_t *stop_flag);
void ionosphere_server_stop(ionosphere_server_t *srv);
/* Stops listeners, waits up to 5s for active workers to exit, and frees srv.
 * Returns true if all workers drained cleanly; if false, srv is intentionally
 * not freed to avoid use-after-free in a wedged worker during process exit. */
bool ionosphere_server_destroy(ionosphere_server_t *srv);

#endif /* IONOSPHERE_SERVER_H */
