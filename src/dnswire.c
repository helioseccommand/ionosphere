#include "ionosphere/dnswire.h"

#include <string.h>

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8U) & 0xffU);
    p[1] = (uint8_t)(v & 0xffU);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24U) & 0xffU);
    p[1] = (uint8_t)((v >> 16U) & 0xffU);
    p[2] = (uint8_t)((v >> 8U) & 0xffU);
    p[3] = (uint8_t)(v & 0xffU);
}

static bool is_qname_label_byte(uint8_t b) {
    return (b >= (uint8_t)'A' && b <= (uint8_t)'Z') ||
           (b >= (uint8_t)'a' && b <= (uint8_t)'z') ||
           (b >= (uint8_t)'0' && b <= (uint8_t)'9') ||
           b == (uint8_t)'_' || b == (uint8_t)'-';
}

/* Matches guard.py QNAME_RE; rejects embedded NUL bytes to block getaddrinfo truncation. */
bool ionosphere_valid_qname(const char *name, size_t len) {
    if (name == NULL || len == 0 || len > DNS_MAX_NAME_LEN + 1U) {
        return false;
    }
    size_t end = len;
    if (name[end - 1U] == '.') {
        end--;
    }
    if (end == 0) {
        return false;
    }
    size_t label_len = 0;
    for (size_t i = 0; i < end; i++) {
        uint8_t b = (uint8_t)name[i];
        if (b == (uint8_t)'.') {
            if (label_len == 0 || label_len > DNS_MAX_LABEL_LEN) {
                return false;
            }
            label_len = 0;
        } else if (is_qname_label_byte(b)) {
            label_len++;
            if (label_len > DNS_MAX_LABEL_LEN) {
                return false;
            }
        } else {
            return false;
        }
    }
    return label_len > 0 && label_len <= DNS_MAX_LABEL_LEN;
}

size_t ionosphere_shown_name(const char *name, size_t len, char *out, size_t out_cap) {
    if (out == NULL || out_cap == 0) {
        return 0;
    }
    size_t pos = 0;
    for (size_t i = 0; i < len && name != NULL; i++) {
        uint8_t b = (uint8_t)name[i];
        char esc[8];
        const char *add = NULL;
        size_t add_len = 0;
        if (b == (uint8_t)'\\') {
            add = "\\\\";
            add_len = 2U;
        } else if (b == (uint8_t)'\n') {
            add = "\\n";
            add_len = 2U;
        } else if (b == (uint8_t)'\r') {
            add = "\\r";
            add_len = 2U;
        } else if (b == (uint8_t)'\t') {
            add = "\\t";
            add_len = 2U;
        } else if (b >= 0x20U && b <= 0x7eU) {
            if (pos + 1U >= out_cap) break;
            out[pos++] = (char)b;
            continue;
        } else {
            static const char hex[] = "0123456789abcdef";
            esc[0] = '\\';
            esc[1] = 'x';
            esc[2] = hex[(b >> 4U) & 0x0fU];
            esc[3] = hex[b & 0x0fU];
            add = esc;
            add_len = 4U;
        }
        if (pos + add_len >= out_cap) break;
        memcpy(&out[pos], add, add_len);
        pos += add_len;
    }
    out[pos] = '\0';
    return pos;
}

static bool decode_name(
    const uint8_t *data,
    size_t len,
    size_t offset,
    char *out_name,
    size_t *out_name_len,
    size_t *out_end
) {
    size_t cursor = offset;
    size_t end_of_name = 0;
    bool end_recorded = false;
    size_t jumps = 0;
    size_t out_pos = 0;
    size_t wire_total = 0;

    for (;;) {
        if (cursor >= len) {
            return false;
        }
        uint8_t tag = data[cursor];

        if ((tag & 0xc0U) == 0xc0U) {
            if (cursor + 1U >= len) {
                return false;
            }
            size_t ptr = (size_t)(((uint16_t)(tag & 0x3fU) << 8U) | (uint16_t)data[cursor + 1U]);
            if (!end_recorded) {
                end_of_name = cursor + 2U;
                end_recorded = true;
            }
            jumps++;
            if (jumps > DNS_MAX_JUMPS || ptr >= len) {
                return false;
            }
            cursor = ptr;
            continue;
        }

        if ((tag & 0xc0U) != 0U) {
            return false;
        }

        cursor++;
        if (tag == 0U) {
            if (!end_recorded) {
                end_of_name = cursor;
            }
            break;
        }

        size_t llen = (size_t)tag;
        if (llen > DNS_MAX_LABEL_LEN || cursor + llen > len) {
            return false;
        }
        wire_total += llen + 1U;
        if (wire_total > DNS_MAX_NAME_LEN) {
            return false;
        }
        if (out_pos > 0) {
            if (out_pos >= DNS_MAX_NAME_LEN) {
                return false;
            }
            out_name[out_pos++] = '.';
        }
        if (out_pos + llen > DNS_MAX_NAME_LEN) {
            return false;
        }
        for (size_t i = 0; i < llen; i++) {
            out_name[out_pos++] = (char)data[cursor + i];
        }
        cursor += llen;
    }

    out_name[out_pos] = '\0';
    *out_name_len = out_pos;
    *out_end = end_of_name;
    return true;
}

bool ionosphere_dns_parse_query(const uint8_t *data, size_t len, ionosphere_dns_query_t *out) {
    if (data == NULL || out == NULL || len < DNS_HEADER_SIZE) {
        return false;
    }
    uint16_t txid = read_be16(&data[0]);
    uint16_t flags = read_be16(&data[2]);
    uint16_t qdcount = read_be16(&data[4]);

    if ((flags & DNS_FLAG_QR) != 0U) {
        return false;
    }
    uint16_t opcode = (uint16_t)((flags >> 11U) & 0x0fU);
    if (opcode != 0U || qdcount != 1U) {
        return false;
    }

    size_t name_len = 0;
    size_t cursor = 0;
    if (!decode_name(data, len, DNS_HEADER_SIZE, out->name, &name_len, &cursor)) {
        return false;
    }
    if (cursor + 4U > len) {
        return false;
    }

    out->txid = txid;
    out->flags = flags;
    out->qtype = read_be16(&data[cursor]);
    out->qclass = read_be16(&data[cursor + 2U]);
    out->name_len = name_len;
    out->question = &data[DNS_HEADER_SIZE];
    out->question_len = (cursor + 4U) - DNS_HEADER_SIZE;
    return true;
}

size_t ionosphere_dns_build_response(
    const ionosphere_dns_query_t *query,
    uint8_t rcode,
    const ionosphere_rdata_t *answers,
    size_t answer_count,
    uint32_t ttl,
    size_t truncate_at,
    uint8_t *out_buf,
    size_t out_cap
) {
    if (query == NULL || out_buf == NULL) {
        return 0;
    }
    size_t base_len = DNS_HEADER_SIZE + query->question_len;
    if (base_len > out_cap) {
        return 0;
    }

    uint16_t flags = (uint16_t)(
        DNS_FLAG_QR | DNS_FLAG_AA | (query->flags & DNS_FLAG_RD) | DNS_FLAG_RA | (uint16_t)(rcode & 0x0fU)
    );
    if (rcode != DNS_RCODE_NOERROR) {
        answer_count = 0;
    }

    memcpy(&out_buf[DNS_HEADER_SIZE], query->question, query->question_len);
    size_t pos = base_len;
    uint16_t included = 0;

    for (size_t i = 0; i < answer_count; i++) {
        size_t rlen = answers[i].len;
        size_t rr_len = 12U + rlen;
        if (rlen > 0xffffU || pos + rr_len > out_cap) {
            flags |= DNS_FLAG_TC;
            break;
        }
        if (truncate_at > 0 && pos + rr_len > truncate_at) {
            flags |= DNS_FLAG_TC;
            break;
        }
        write_be16(&out_buf[pos], 0xc00cU);
        write_be16(&out_buf[pos + 2U], query->qtype);
        write_be16(&out_buf[pos + 4U], DNS_CLASS_IN);
        write_be32(&out_buf[pos + 6U], ttl);
        write_be16(&out_buf[pos + 10U], (uint16_t)rlen);
        if (rlen > 0) {
            memcpy(&out_buf[pos + 12U], answers[i].data, rlen);
        }
        pos += rr_len;
        included++;
    }

    write_be16(&out_buf[0], query->txid);
    write_be16(&out_buf[2], flags);
    write_be16(&out_buf[4], 1U);
    write_be16(&out_buf[6], included);
    write_be16(&out_buf[8], 0U);
    write_be16(&out_buf[10], 0U);
    return pos;
}
