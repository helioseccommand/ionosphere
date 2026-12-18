#ifndef IONOSPHERE_JSON_H
#define IONOSPHERE_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    JSON_NULL = 0,
    JSON_BOOL,
    JSON_INT,
    JSON_DOUBLE,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
} json_type_t;

typedef struct json_val json_val_t;

typedef struct {
    char *key;
    json_val_t *val;
} json_kv_t;

struct json_val {
    json_type_t type;
    union {
        bool b;
        int64_t i;
        double d;
        struct {
            char *s;
            size_t len;
        } str;
        struct {
            json_val_t **items;
            size_t len;
        } arr;
        struct {
            json_kv_t *entries;
            size_t len;
        } obj;
    } u;
};

json_val_t *json_parse(const char *input, size_t len);
void json_free(json_val_t *v);

const json_val_t *json_obj_get(const json_val_t *obj, const char *key);

/* Append a JSON-quoted & escaped string to dst at *pos (up to cap). Returns true if it fit. */
bool json_append_escaped(char *dst, size_t cap, size_t *pos, const char *s, size_t len);
bool json_append_raw(char *dst, size_t cap, size_t *pos, const char *s);

#endif /* IONOSPHERE_JSON_H */
