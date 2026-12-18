#define _POSIX_C_SOURCE 200809L

#include "ionosphere/config.h"
#include "ionosphere/guard.h"
#include "ionosphere/netprog.h"
#include "ionosphere/redis.h"
#include "ionosphere/server.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static int check_resolv_conf(const char *path) {
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        fprintf(stderr, "ionosphere healthcheck: cannot open %s\n", path);
        return 1;
    }
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1U, f);
    buf[n] = '\0';
    fclose(f);
    if (strstr(buf, "NO EXTERNAL NAMESERVERS") != NULL) {
        fprintf(stderr, "ionosphere healthcheck: container started before host DNS was ready\n");
        return 1;
    }
    return 0;
}

static int run_healthcheck(void) {
    const char *port_env = getenv("NET_GUARD_ADMIN_PORT");
    long port_l = (port_env != NULL && port_env[0] != '\0') ? strtol(port_env, NULL, 10) : 8771L;
    if (port_l <= 0 || port_l > 65535L) {
        port_l = 8771L;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port_l);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    close(fd);
    if (rc != 0) {
        fprintf(stderr, "ionosphere healthcheck: admin port %ld unreachable\n", port_l);
        return 1;
    }
    return check_resolv_conf("/etc/resolv.conf");
}

static int run_check_ca(void) {
    const char *ca = getenv("SSL_CERT_FILE");
    if (ca == NULL || ca[0] == '\0') {
        return 0;
    }
    struct stat st;
    if (stat(ca, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        fprintf(stderr, "ionosphere check-ca: SSL_CERT_FILE unreadable or empty: %s\n", ca);
        return 1;
    }
    return 0;
}

static int run_daemon(void) {
    ionosphere_config_t cfg;
    ionosphere_config_load_env(&cfg);

    if (cfg.admin_token[0] == '\0') {
        ionosphere_log(IONOSPHERE_LOG_ERROR, "NET_GUARD_ADMIN_TOKEN is required; refusing to start");
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)signal(SIGPIPE, SIG_IGN);

    ionosphere_redis_t *redis = ionosphere_redis_create(cfg.redis_url);
    if (redis == NULL) {
        ionosphere_log(IONOSPHERE_LOG_ERROR, "failed to initialize Redis client");
        return 1;
    }
    ionosphere_store_t store = ionosphere_redis_as_store(redis);

    ionosphere_netprog_t netprog;
    ionosphere_netprog_init_system(&netprog);

    ionosphere_guard_t *guard = ionosphere_guard_create(&cfg, store, netprog);
    if (guard == NULL) {
        ionosphere_log(IONOSPHERE_LOG_ERROR, "failed to initialize guard");
        ionosphere_redis_destroy(redis);
        return 1;
    }

    /* Snapshot platform networks before any run attaches; fail closed if enumeration fails. */
    if (!ionosphere_guard_snapshot_platform_networks(guard)) {
        ionosphere_log(IONOSPHERE_LOG_ERROR,
                       "platform network enumeration failed; refusing to start without complete floor");
        ionosphere_guard_destroy(guard);
        ionosphere_redis_destroy(redis);
        return 1;
    }

    ionosphere_server_t *srv = ionosphere_server_start(guard, NULL);
    if (srv == NULL) {
        ionosphere_guard_destroy(guard);
        ionosphere_redis_destroy(redis);
        return 1;
    }

    ionosphere_server_run(srv, &g_stop);
    ionosphere_log(IONOSPHERE_LOG_INFO, "shutting down");

    if (ionosphere_server_destroy(srv)) {
        ionosphere_guard_destroy(guard);
        ionosphere_redis_destroy(redis);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "healthcheck") == 0) {
        return run_healthcheck();
    }
    if (argc > 1 && strcmp(argv[1], "check-ca") == 0) {
        return run_check_ca();
    }
    if (argc > 1) {
        fprintf(stderr, "usage: ionosphere [healthcheck|check-ca]\n");
        return 2;
    }
    return run_daemon();
}
