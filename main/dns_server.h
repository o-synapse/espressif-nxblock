#pragma once
#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

typedef struct {
    uint32_t queries;
    uint32_t blocked_queries;
    uint32_t blocked_responses;
    uint32_t conntest_answers;
    uint32_t forwarded;
    uint32_t parse_failures;
} nxb_dns_stats_t;

esp_err_t nxb_dns_start(uint32_t ap_ip);
void nxb_dns_set_upstream(uint32_t upstream_ip);
uint32_t nxb_dns_get_upstream(void);
uint32_t nxb_dns_last_alive_ms(void);
void nxb_dns_get_stats(nxb_dns_stats_t *out);

int nxb_dns_build_query(uint8_t *buf, int buflen, uint16_t id, const char *name, uint16_t qtype);

int nxb_dns_extract_a(const uint8_t *msg, int len, uint16_t expect_id, uint32_t *ips, int max_ips);

int nxb_dns_extract(const uint8_t *msg, int len, uint16_t expect_id, uint16_t type, uint8_t *out, int rdlen,
                    int max, int *total_answers);
