#include "ionosphere/dnswire.h"
#include "mesosphere.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_valid_qnames(void) {
    assert(ionosphere_valid_qname("db.corp.example.com", strlen("db.corp.example.com")));
    assert(ionosphere_valid_qname("db.corp.example.com.", strlen("db.corp.example.com.")));
    assert(ionosphere_valid_qname("_dmarc.example.com", strlen("_dmarc.example.com")));

    /* Embedded NUL smuggling must be rejected */
    const char nul_attack[] = "evil.example\0.corp.example.com";
    assert(!ionosphere_valid_qname(nul_attack, sizeof(nul_attack) - 1U));
    assert(!ionosphere_valid_qname("db.corp.example.com\n", strlen("db.corp.example.com\n")));
    assert(!ionosphere_valid_qname("a..example.com", strlen("a..example.com")));
    assert(!ionosphere_valid_qname("", 0U));
}

static void test_parse_and_response(void) {
    /* db.corp.example.com IN A, txid=0x1234, RD=1 */
    const uint8_t pkt[] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 'd', 'b', 0x04, 'c', 'o', 'r', 'p', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x03, 'c', 'o', 'm', 0x00,
        0x00, 0x01, 0x00, 0x01
    };
    ionosphere_dns_query_t q;
    assert(ionosphere_dns_parse_query(pkt, sizeof(pkt), &q));
    assert(q.txid == 0x1234U);
    assert(q.qtype == DNS_TYPE_A);
    assert(q.qclass == DNS_CLASS_IN);
    assert(strcmp(q.name, "db.corp.example.com") == 0);

    const uint8_t ip4[4] = {10, 0, 0, 1};
    const ionosphere_rdata_t ans = {ip4, 4U};
    uint8_t reply[512];
    size_t rlen = ionosphere_dns_build_response(&q, DNS_RCODE_NOERROR, &ans, 1U, 30U, 512U, reply, sizeof(reply));
    assert(rlen > DNS_HEADER_SIZE + q.question_len);
    /* Echoes question verbatim */
    assert(memcmp(&reply[DNS_HEADER_SIZE], q.question, q.question_len) == 0);

    /* Error RCODE carries zero answers */
    size_t err_len = ionosphere_dns_build_response(&q, DNS_RCODE_NXDOMAIN, &ans, 1U, 30U, 512U, reply, sizeof(reply));
    assert(err_len == DNS_HEADER_SIZE + q.question_len);
    assert(reply[6] == 0U && reply[7] == 0U);

    /* Truncation sets TC bit instead of overflowing */
    ionosphere_rdata_t many[20];
    for (size_t i = 0; i < 20; i++) {
        many[i] = ans;
    }
    size_t tc_len = ionosphere_dns_build_response(&q, DNS_RCODE_NOERROR, many, 20U, 30U, 120U, reply, sizeof(reply));
    assert(tc_len <= 120U);
    assert((reply[2] & 0x02U) != 0U);
}

static void test_malformed_queries_rejected(void) {
    ionosphere_dns_query_t q;
    /* Short header */
    const uint8_t short_hdr[] = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01};
    assert(!ionosphere_dns_parse_query(short_hdr, sizeof(short_hdr), &q));

    /* QR=1 response */
    const uint8_t qr_resp[] = {
        0x12, 0x34, 0x81, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 'x', 0x00, 0x00, 0x01, 0x00, 0x01
    };
    assert(!ionosphere_dns_parse_query(qr_resp, sizeof(qr_resp), &q));

    /* QDCOUNT=2 */
    const uint8_t multi_q[] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 'x', 0x00, 0x00, 0x01, 0x00, 0x01
    };
    assert(!ionosphere_dns_parse_query(multi_q, sizeof(multi_q), &q));

    /* Compression pointer self-loop */
    const uint8_t loop[] = {
        0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01
    };
    assert(!ionosphere_dns_parse_query(loop, sizeof(loop), &q));
}

static void test_mesosphere_c_twin(void) {
    assert(mesosphere_match_domain_pattern("*.example.com", "db.corp.example.com."));
    assert(!mesosphere_match_domain_pattern("*.example.com", "example.com"));
    const uint8_t meta_v4[4] = {169, 254, 169, 254};
    const uint8_t pub_v4[4] = {1, 1, 1, 1};
    assert(mesosphere_hard_denied_ipv4(meta_v4));
    assert(!mesosphere_hard_denied_ipv4(pub_v4));

    /* ::ffff:169.254.169.254 */
    const uint8_t mapped[16] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff,169,254,169,254};
    assert(mesosphere_hard_denied_ipv6(mapped));
}

int main(void) {
    test_valid_qnames();
    test_parse_and_response();
    test_malformed_queries_rejected();
    test_mesosphere_c_twin();
    printf("ionosphere dnswire + mesosphere C tests OK\n");
    return 0;
}
