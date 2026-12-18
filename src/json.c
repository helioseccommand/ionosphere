#define _POSIX_C_SOURCE 200809L

#include "ionosphere/json.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define JSON_MAX_DEPTH 64U

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    size_t depth;
} parser_t;

static void skip_ws(parser_t *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p->pos++;
        } else {
            break;
        }
    }
}

static json_val_t *alloc_val(json_type_t type) {
    json_val_t *v = (json_val_t *)calloc(1, sizeof(*v));
    if (v != NULL) {
        v->type = type;
    }
    return v;
}

static int hex_val(uint8_t c) {
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') return (int)(c - (uint8_t)'0');
    if (c >= (uint8_t)'a' && c <= (uint8_t)'f') return 10 + (int)(c - (uint8_t)'a');
    if (c >= (uint8_t)'A' && c <= (uint8_t)'F') return 10 + (int)(c - (uint8_t)'A');
    return -1;
}

static bool parse_hex4(parser_t *p, uint32_t *out) {
    if (p->pos + 4U > p->len) {
        return false;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < 4U; i++) {
        int h = hex_val((uint8_t)p->src[p->pos + i]);
        if (h < 0) {
            return false;
        }
        v = (v << 4U) | (uint32_t)h;
    }
    p->pos += 4U;
    *out = v;
    return true;
}

static bool buf_push(char **buf, size_t *len, size_t *cap, char c) {
    if (*len + 2U > *cap) {
        size_t ncap = (*cap == 0) ? 32U : (*cap * 2U);
        char *nb = (char *)realloc(*buf, ncap);
        if (nb == NULL) {
            return false;
        }
        *buf = nb;
        *cap = ncap;
    }
    (*buf)[(*len)++] = c;
    return true;
}

static bool buf_push_utf8(char **buf, size_t *len, size_t *cap, uint32_t cp) {
    if (cp <= 0x7fU) {
        return buf_push(buf, len, cap, (char)cp);
    } else if (cp <= 0x7ffU) {
        return buf_push(buf, len, cap, (char)(0xc0U | (cp >> 6U))) &&
               buf_push(buf, len, cap, (char)(0x80U | (cp & 0x3fU)));
    } else if (cp <= 0xffffU) {
        return buf_push(buf, len, cap, (char)(0xe0U | (cp >> 12U))) &&
               buf_push(buf, len, cap, (char)(0x80U | ((cp >> 6U) & 0x3fU))) &&
               buf_push(buf, len, cap, (char)(0x80U | (cp & 0x3fU)));
    } else if (cp <= 0x10ffffU) {
        return buf_push(buf, len, cap, (char)(0xf0U | (cp >> 18U))) &&
               buf_push(buf, len, cap, (char)(0x80U | ((cp >> 12U) & 0x3fU))) &&
               buf_push(buf, len, cap, (char)(0x80U | ((cp >> 6U) & 0x3fU))) &&
               buf_push(buf, len, cap, (char)(0x80U | (cp & 0x3fU)));
    }
    return false;
}

static char *parse_string_raw(parser_t *p, size_t *out_len) {
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        return NULL;
    }
    p->pos++;
    char *buf = (char *)malloc(32U);
    if (buf == NULL) {
        return NULL;
    }
    size_t len = 0;
    size_t cap = 32U;

    while (p->pos < p->len) {
        uint8_t c = (uint8_t)p->src[p->pos++];
        if (c == (uint8_t)'"') {
            buf[len] = '\0';
            if (out_len != NULL) {
                *out_len = len;
            }
            return buf;
        }
        if (c < 0x20U) {
            free(buf);
            return NULL;
        }
        if (c == (uint8_t)'\\') {
            if (p->pos >= p->len) {
                free(buf);
                return NULL;
            }
            uint8_t esc = (uint8_t)p->src[p->pos++];
            switch (esc) {
                case '"':  if (!buf_push(&buf, &len, &cap, '"')) goto fail; break;
                case '\\': if (!buf_push(&buf, &len, &cap, '\\')) goto fail; break;
                case '/':  if (!buf_push(&buf, &len, &cap, '/')) goto fail; break;
                case 'b':  if (!buf_push(&buf, &len, &cap, '\b')) goto fail; break;
                case 'f':  if (!buf_push(&buf, &len, &cap, '\f')) goto fail; break;
                case 'n':  if (!buf_push(&buf, &len, &cap, '\n')) goto fail; break;
                case 'r':  if (!buf_push(&buf, &len, &cap, '\r')) goto fail; break;
                case 't':  if (!buf_push(&buf, &len, &cap, '\t')) goto fail; break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!parse_hex4(p, &cp)) goto fail;
                    if (cp >= 0xd800U && cp <= 0xdbffU) {
                        if (p->pos + 2U > p->len || p->src[p->pos] != '\\' || p->src[p->pos + 1U] != 'u') {
                            goto fail;
                        }
                        p->pos += 2U;
                        uint32_t lo = 0;
                        if (!parse_hex4(p, &lo) || lo < 0xdc00U || lo > 0xdfffU) {
                            goto fail;
                        }
                        cp = 0x10000U + (((cp - 0xd800U) << 10U) | (lo - 0xdc00U));
                    } else if (cp >= 0xdc00U && cp <= 0xdfffU) {
                        goto fail;
                    }
                    if (cp == 0U || !buf_push_utf8(&buf, &len, &cap, cp)) goto fail;
                    break;
                }
                default:
                    goto fail;
            }
        } else {
            if (!buf_push(&buf, &len, &cap, (char)c)) goto fail;
        }
    }
fail:
    free(buf);
    return NULL;
}

static json_val_t *parse_value(parser_t *p);

static json_val_t *parse_number(parser_t *p) {
    size_t start = p->pos;
    if (p->pos < p->len && p->src[p->pos] == '-') {
        p->pos++;
    }
    if (p->pos >= p->len) return NULL;
    if (p->src[p->pos] == '0') {
        p->pos++;
    } else if (p->src[p->pos] >= '1' && p->src[p->pos] <= '9') {
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    } else {
        return NULL;
    }
    bool is_float = false;
    if (p->pos < p->len && p->src[p->pos] == '.') {
        is_float = true;
        p->pos++;
        size_t dstart = p->pos;
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
        if (p->pos == dstart) return NULL;
    }
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        is_float = true;
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) {
            p->pos++;
        }
        size_t dstart = p->pos;
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
        if (p->pos == dstart) return NULL;
    }

    size_t nlen = p->pos - start;
    if (nlen >= 128U) return NULL;
    char tmp[128];
    memcpy(tmp, &p->src[start], nlen);
    tmp[nlen] = '\0';

    if (!is_float) {
        errno = 0;
        char *end = NULL;
        long long iv = strtoll(tmp, &end, 10);
        if (errno == 0 && end == tmp + nlen) {
            json_val_t *v = alloc_val(JSON_INT);
            if (v != NULL) v->u.i = (int64_t)iv;
            return v;
        }
    }
    errno = 0;
    char *end = NULL;
    double dv = strtod(tmp, &end);
    if (errno != 0 || end != tmp + nlen) return NULL;
    json_val_t *v = alloc_val(JSON_DOUBLE);
    if (v != NULL) v->u.d = dv;
    return v;
}

static json_val_t *parse_array(parser_t *p) {
    p->pos++; /* '[' */
    json_val_t *v = alloc_val(JSON_ARRAY);
    if (v == NULL) return NULL;
    skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return v;
    }
    size_t cap = 0;
    for (;;) {
        skip_ws(p);
        json_val_t *item = parse_value(p);
        if (item == NULL) {
            json_free(v);
            return NULL;
        }
        if (v->u.arr.len == cap) {
            size_t ncap = (cap == 0) ? 8U : (cap * 2U);
            json_val_t **ni = (json_val_t **)realloc(v->u.arr.items, ncap * sizeof(*ni));
            if (ni == NULL) {
                json_free(item);
                json_free(v);
                return NULL;
            }
            memset(ni + cap, 0, (ncap - cap) * sizeof(*ni));
            v->u.arr.items = ni;
            cap = ncap;
        }
        v->u.arr.items[v->u.arr.len++] = item;
        skip_ws(p);
        if (p->pos >= p->len) {
            json_free(v);
            return NULL;
        }
        if (p->src[p->pos] == ']') {
            p->pos++;
            return v;
        }
        if (p->src[p->pos] != ',') {
            json_free(v);
            return NULL;
        }
        p->pos++;
    }
}

static json_val_t *parse_object(parser_t *p) {
    p->pos++; /* '{' */
    json_val_t *v = alloc_val(JSON_OBJECT);
    if (v == NULL) return NULL;
    skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        return v;
    }
    size_t cap = 0;
    for (;;) {
        skip_ws(p);
        char *key = parse_string_raw(p, NULL);
        if (key == NULL) {
            json_free(v);
            return NULL;
        }
        skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            free(key);
            json_free(v);
            return NULL;
        }
        p->pos++;
        skip_ws(p);
        json_val_t *val = parse_value(p);
        if (val == NULL) {
            free(key);
            json_free(v);
            return NULL;
        }
        if (v->u.obj.len == cap) {
            size_t ncap = (cap == 0) ? 8U : (cap * 2U);
            json_kv_t *ne = (json_kv_t *)realloc(v->u.obj.entries, ncap * sizeof(*ne));
            if (ne == NULL) {
                free(key);
                json_free(val);
                json_free(v);
                return NULL;
            }
            memset(ne + cap, 0, (ncap - cap) * sizeof(*ne));
            v->u.obj.entries = ne;
            cap = ncap;
        }
        v->u.obj.entries[v->u.obj.len].key = key;
        v->u.obj.entries[v->u.obj.len].val = val;
        v->u.obj.len++;
        skip_ws(p);
        if (p->pos >= p->len) {
            json_free(v);
            return NULL;
        }
        if (p->src[p->pos] == '}') {
            p->pos++;
            return v;
        }
        if (p->src[p->pos] != ',') {
            json_free(v);
            return NULL;
        }
        p->pos++;
    }
}

static json_val_t *parse_value(parser_t *p) {
    skip_ws(p);
    if (p->pos >= p->len || p->depth >= JSON_MAX_DEPTH) {
        return NULL;
    }
    char c = p->src[p->pos];
    if (c == '"') {
        size_t slen = 0;
        char *s = parse_string_raw(p, &slen);
        if (s == NULL) return NULL;
        json_val_t *v = alloc_val(JSON_STRING);
        if (v == NULL) {
            free(s);
            return NULL;
        }
        v->u.str.s = s;
        v->u.str.len = slen;
        return v;
    }
    if (c == '{') {
        p->depth++;
        json_val_t *v = parse_object(p);
        p->depth--;
        return v;
    }
    if (c == '[') {
        p->depth++;
        json_val_t *v = parse_array(p);
        p->depth--;
        return v;
    }
    if (c == 't' && p->pos + 4U <= p->len && memcmp(&p->src[p->pos], "true", 4U) == 0) {
        p->pos += 4U;
        json_val_t *v = alloc_val(JSON_BOOL);
        if (v != NULL) v->u.b = true;
        return v;
    }
    if (c == 'f' && p->pos + 5U <= p->len && memcmp(&p->src[p->pos], "false", 5U) == 0) {
        p->pos += 5U;
        json_val_t *v = alloc_val(JSON_BOOL);
        if (v != NULL) v->u.b = false;
        return v;
    }
    if (c == 'n' && p->pos + 4U <= p->len && memcmp(&p->src[p->pos], "null", 4U) == 0) {
        p->pos += 4U;
        return alloc_val(JSON_NULL);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        return parse_number(p);
    }
    return NULL;
}

json_val_t *json_parse(const char *input, size_t len) {
    if (input == NULL) return NULL;
    parser_t p = {input, len, 0, 0};
    json_val_t *v = parse_value(&p);
    if (v == NULL) return NULL;
    skip_ws(&p);
    if (p.pos != p.len) {
        json_free(v);
        return NULL;
    }
    return v;
}

void json_free(json_val_t *v) {
    if (v == NULL) return;
    switch (v->type) {
        case JSON_STRING:
            free(v->u.str.s);
            break;
        case JSON_ARRAY:
            for (size_t i = 0; i < v->u.arr.len; i++) {
                json_free(v->u.arr.items[i]);
            }
            free(v->u.arr.items);
            break;
        case JSON_OBJECT:
            for (size_t i = 0; i < v->u.obj.len; i++) {
                free(v->u.obj.entries[i].key);
                json_free(v->u.obj.entries[i].val);
            }
            free(v->u.obj.entries);
            break;
        default:
            break;
    }
    free(v);
}

const json_val_t *json_obj_get(const json_val_t *obj, const char *key) {
    if (obj == NULL || obj->type != JSON_OBJECT || key == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < obj->u.obj.len; i++) {
        if (strcmp(obj->u.obj.entries[i].key, key) == 0) {
            return obj->u.obj.entries[i].val;
        }
    }
    return NULL;
}

bool json_append_raw(char *dst, size_t cap, size_t *pos, const char *s) {
    if (dst == NULL || pos == NULL || s == NULL) return false;
    size_t n = strlen(s);
    if (*pos + n >= cap) return false;
    memcpy(dst + *pos, s, n);
    *pos += n;
    dst[*pos] = '\0';
    return true;
}

bool json_append_escaped(char *dst, size_t cap, size_t *pos, const char *s, size_t len) {
    if (!json_append_raw(dst, cap, pos, "\"")) return false;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = (uint8_t)s[i];
        char esc[8];
        if (c == '"') {
            if (!json_append_raw(dst, cap, pos, "\\\"")) return false;
        } else if (c == '\\') {
            if (!json_append_raw(dst, cap, pos, "\\\\")) return false;
        } else if (c == '\b') {
            if (!json_append_raw(dst, cap, pos, "\\b")) return false;
        } else if (c == '\f') {
            if (!json_append_raw(dst, cap, pos, "\\f")) return false;
        } else if (c == '\n') {
            if (!json_append_raw(dst, cap, pos, "\\n")) return false;
        } else if (c == '\r') {
            if (!json_append_raw(dst, cap, pos, "\\r")) return false;
        } else if (c == '\t') {
            if (!json_append_raw(dst, cap, pos, "\\t")) return false;
        } else if (c < 0x20U) {
            snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
            if (!json_append_raw(dst, cap, pos, esc)) return false;
        } else {
            if (*pos + 1U >= cap) return false;
            dst[(*pos)++] = (char)c;
            dst[*pos] = '\0';
        }
    }
    return json_append_raw(dst, cap, pos, "\"");
}
