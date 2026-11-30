#pragma once
#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

struct netif;

typedef enum {
    NXB_V_NONE = 0,
    NXB_V_PASS,
    NXB_V_LOCAL,
    NXB_V_DROP_NINTENDO,
    NXB_V_DROP_DNS_BYPASS,
    NXB_V_DROP_TUNNEL,
    NXB_V_DROP_KILL,
    NXB_V_DROP_MALFORMED,
    NXB_V_REDIRECT,
} nxb_verdict_t;

typedef struct {
    uint32_t ap_packets;
    uint32_t ap_forwarded;
    uint32_t drop_nintendo;
    uint32_t drop_dns_bypass;
    uint32_t drop_tunnel;
    uint32_t drop_kill;
    uint32_t drop_malformed;
    uint32_t inbound_nintendo;
    uint32_t dns_redirected;
    uint32_t http_redirected;
    uint32_t replies_rewritten;
    uint32_t nat_evicted;
    uint32_t output_rehooks;
} nxb_filter_stats_t;

#define NXB_PROBE_HOST_OCTET 254

void nxb_filter_init(void);
void nxb_filter_set_netifs(struct netif *ap, struct netif *sta, uint32_t ap_ip, uint32_t ap_mask);

void nxb_filter_kill(const char *reason);
void nxb_filter_allow(void);
bool nxb_filter_is_killed(void);
const char *nxb_filter_kill_reason(void);

bool nxb_ip_is_blocked(uint32_t ip);
bool nxb_filter_learn_ip(uint32_t ip);
uint32_t nxb_filter_learned_count(void);
uint32_t nxb_filter_learned_at(uint32_t index);
void nxb_filter_learned_persist(void);

void nxb_filter_get_stats(nxb_filter_stats_t *out);

nxb_verdict_t nxb_decide(uint32_t dst, uint8_t proto, bool have_ports, uint16_t dport);

nxb_verdict_t nxb_filter_probe(uint32_t dst, uint8_t proto, uint16_t dport, uint32_t timeout_ms);

bool nxb_filter_output_hooked(void);
void nxb_filter_rehook(void);

int nxb_filter_dns_probe(uint32_t server, const uint8_t *query, int qlen, uint8_t *resp, int resp_max,
                         uint32_t timeout_ms, nxb_verdict_t *verdict);
