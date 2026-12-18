#ifndef IONOSPHERE_DNSWIRE_H
#define IONOSPHERE_DNSWIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DNS_HEADER_SIZE     12U
#define DNS_MAX_NAME_LEN    253U
#define DNS_MAX_LABEL_LEN   63U
#define DNS_MAX_UDP_PAYLOAD 512U
#define DNS_MAX_JUMPS       16U

#define DNS_FLAG_QR 0x8000U
#define DNS_FLAG_AA 0x0400U
#define DNS_FLAG_TC 0x0200U
#define DNS_FLAG_RD 0x0100U
#define DNS_FLAG_RA 0x0080U

#define DNS_TYPE_A     1U
#define DNS_TYPE_AAAA  28U
#define DNS_CLASS_IN   1U

#define DNS_RCODE_NOERROR  0U
#define DNS_RCODE_FORMERR  1U
#define DNS_RCODE_SERVFAIL 2U
#define DNS_RCODE_NXDOMAIN 3U
#define DNS_RCODE_NOTIMP   4U
#define DNS_RCODE_REFUSED  5U

typedef struct {
    uint16_t txid;
    uint16_t flags;
    uint16_t qtype;
    uint16_t qclass;
    char name[DNS_MAX_NAME_LEN + 1U];
    size_t name_len;
    const uint8_t *question;
    size_t question_len;
} ionosphere_dns_query_t;

typedef struct {
    const uint8_t *data;
    size_t len;
} ionosphere_rdata_t;

bool ionosphere_valid_qname(const char *name, size_t len);
size_t ionosphere_shown_name(const char *name, size_t len, char *out, size_t out_cap);
bool ionosphere_dns_parse_query(const uint8_t *data, size_t len, ionosphere_dns_query_t *out);
size_t ionosphere_dns_build_response(
    const ionosphere_dns_query_t *query,
    uint8_t rcode,
    const ionosphere_rdata_t *answers,
    size_t answer_count,
    uint32_t ttl,
    size_t truncate_at,
    uint8_t *out_buf,
    size_t out_cap
);

#endif /* IONOSPHERE_DNSWIRE_H */
