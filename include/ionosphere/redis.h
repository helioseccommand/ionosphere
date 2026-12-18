#ifndef IONOSPHERE_REDIS_H
#define IONOSPHERE_REDIS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char host[256];
    uint16_t port;
    char user[256];
    char password[512];
    int db;
    bool has_auth;
    bool has_user;
} ionosphere_redis_url_t;

bool ionosphere_redis_parse_url(const char *url, ionosphere_redis_url_t *out);

/* Abstract store interface (implemented by Redis RESP2 client or unit test stub). */
typedef struct ionosphere_store {
    void *ctx;
    /* Returns 1 on key found (*out_val heap-allocated, NUL-terminated), 0 on miss, -1 on error. */
    int (*get)(void *ctx, const char *key, char **out_val, size_t *out_len);
    /* Returns true on success with updated counter in *out_val (optional). */
    bool (*incrby)(void *ctx, const char *key, uint64_t delta, uint64_t *out_val);
    /* SETEX key ttl value */
    bool (*setex)(void *ctx, const char *key, uint32_t ttl_sec, const char *value);
    /* Record event into Redis stream + counters (pipelined in Redis implementation). */
    void (*record_event)(
        void *ctx,
        const char *run_id,
        const char *decision,
        const char *host,
        uint16_t port,
        const char *reason,
        const char *component,
        uint64_t sent,
        uint64_t received,
        uint64_t events_maxlen,
        uint64_t denials_maxlen
    );
} ionosphere_store_t;

typedef struct ionosphere_redis ionosphere_redis_t;

ionosphere_redis_t *ionosphere_redis_create(const char *url);
void ionosphere_redis_destroy(ionosphere_redis_t *r);
ionosphere_store_t ionosphere_redis_as_store(ionosphere_redis_t *r);

#endif /* IONOSPHERE_REDIS_H */
