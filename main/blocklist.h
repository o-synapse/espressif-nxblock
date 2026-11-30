#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t net;
    uint32_t mask;
} nxb_cidr_t;

extern const char *const NXB_BLOCKED_SUFFIXES[];
extern const size_t NXB_BLOCKED_SUFFIX_COUNT;

extern const char *const NXB_BLOCKED_KEYWORDS[];
extern const size_t NXB_BLOCKED_KEYWORD_COUNT;

extern const char *const NXB_CONNTEST_HOSTS[];
extern const size_t NXB_CONNTEST_HOST_COUNT;

extern const char *const NXB_COMPAT_SINKHOLE_SUFFIXES[];
extern const size_t NXB_COMPAT_SINKHOLE_COUNT;

extern const uint32_t NXB_90DNS_IPS[];
extern const size_t NXB_90DNS_IP_COUNT;

#define NXB_SINKHOLE_IP        0x7F000001u
#define NXB_CONNTEST_ANSWER_IP 0x5FD895CDu
#define NXB_CONNTEST_ANSWER_V6 {0x2a, 0x01, 0x04, 0xf9, 0xc0, 0x10, 0x0d, 0xcb, 0, 0, 0, 0, 0, 0, 0, 0x01}

extern const nxb_cidr_t NXB_BLOCKED_CIDRS[];
extern const size_t NXB_BLOCKED_CIDR_COUNT;

extern const uint32_t NXB_PUBLIC_RESOLVERS[];
extern const size_t NXB_PUBLIC_RESOLVER_COUNT;

extern const char *const NXB_LEARN_HOSTNAMES[];
extern const size_t NXB_LEARN_HOSTNAME_COUNT;

bool nxb_normalise_name(const char *in, char *out, size_t outlen);

bool nxb_domain_is_blocked(const char *name);

bool nxb_domain_is_conntest(const char *name);

bool nxb_domain_is_compat_sinkhole(const char *name);

bool nxb_ip_is_90dns(uint32_t ip);

bool nxb_ip_in_static_blocklist(uint32_t ip);

bool nxb_ip_is_public_resolver(uint32_t ip);

uint32_t nxb_blocklist_crc(void);
