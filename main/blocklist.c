#include "blocklist.h"

#include <ctype.h>
#include <string.h>

#include "esp_rom_crc.h"

const char *const NXB_BLOCKED_SUFFIXES[] = {
    "nintendo.com",
    "nintendo.net",
    "nintendo.jp",
    "nintendo.co.jp",
    "nintendo.co.uk",
    "nintendo-europe.com",
    "nintendowifi.net",
    "nintendo.es",
    "nintendo.co.kr",
    "nintendo.tw",
    "nintendo.com.hk",
    "nintendo.com.au",
    "nintendo.co.nz",
    "nintendo.at",
    "nintendo.be",
    "nintendods.cz",
    "nintendo.dk",
    "nintendo.de",
    "nintendo.fi",
    "nintendo.fr",
    "nintendo.gr",
    "nintendo.hu",
    "nintendo.it",
    "nintendo.nl",
    "nintendo.no",
    "nintendo.pt",
    "nintendo.ru",
    "nintendo.co.za",
    "nintendo.se",
    "nintendo.ch",
    "nintendo.pl",
    "nintendoswitch.com",
    "nintendoswitch.com.cn",
    "nintendoswitch.cn",
    "nega-lp1-upload.s3.us-east-1.amazonaws.com",
    "scsi-upload-lp1.s3.us-west-2.amazonaws.com",
    "nintendo.cn",
    "nintendo.com.cn",
    "nintendo.ca",
    "nintendo.com.mx",
    "nintendo.com.br",
    "nintendo.co",
    "nintendo.eu",
    "nintendo.org",
    "nintendo.ie",
    "nintendo.lu",
    "nintendo.cz",
    "nintendo.sk",
    "nintendo.com.tw",
    "nintendo.com.sg",
    "nintendo.co.in",
    "nintendo-switch.com",
    "nintendo.games",
    "nintendo.tv",
    "nintendo.cdn.akamai.net",
    "nintendo.akamaized.net",
    "nintendo.edgekey.net",
    "nintendo.edgesuite.net",
};
const size_t NXB_BLOCKED_SUFFIX_COUNT = sizeof(NXB_BLOCKED_SUFFIXES) / sizeof(NXB_BLOCKED_SUFFIXES[0]);

const char *const NXB_BLOCKED_KEYWORDS[] = {
    "nintendo",
};
const size_t NXB_BLOCKED_KEYWORD_COUNT = sizeof(NXB_BLOCKED_KEYWORDS) / sizeof(NXB_BLOCKED_KEYWORDS[0]);

const char *const NXB_CONNTEST_HOSTS[] = {
    "conntest.nintendowifi.net",
    "ctest.cdn.nintendo.net",
    "90dns.test",
    "api-ipv6.p01.lp1.ctest.srv.nintendo.net",
    "api.p01.lp1.ctest.srv.nintendo.net",
    "ctest-dl.p01.lp1.ctest.srv.nintendo.net",
    "ctest-ul.p01.lp1.ctest.srv.nintendo.net",
    "ctest.p01.ctest.srv.nintendo.net",
};
const size_t NXB_CONNTEST_HOST_COUNT = sizeof(NXB_CONNTEST_HOSTS) / sizeof(NXB_CONNTEST_HOSTS[0]);

const char *const NXB_COMPAT_SINKHOLE_SUFFIXES[] = {
    "sonycoment.loris-e.llnwd.net",
    "playstation.net.edgesuite.net",
    "playstation.net",
    "playstation.com",
    "sie-rd.com",
    "sonyentertainmentnetwork.com",
    "scea.com",
};
const size_t NXB_COMPAT_SINKHOLE_COUNT = sizeof(NXB_COMPAT_SINKHOLE_SUFFIXES) / sizeof(NXB_COMPAT_SINKHOLE_SUFFIXES[0]);

#define IP4(a, b, c, d) (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (uint32_t)(d))
#define CIDR(a, b, c, d, len) { IP4(a, b, c, d), (uint32_t)(0xFFFFFFFFull << (32 - (len))) }

const nxb_cidr_t NXB_BLOCKED_CIDRS[] = {
    CIDR(8, 14, 212, 0, 24),
    CIDR(8, 45, 177, 0, 24),
    CIDR(173, 226, 198, 0, 24),
    CIDR(192, 159, 184, 0, 23),
    CIDR(192, 159, 186, 0, 24),
    CIDR(192, 159, 188, 0, 22),
    CIDR(192, 159, 190, 0, 24),
    CIDR(192, 159, 191, 0, 24),
    CIDR(192, 195, 204, 0, 24),
    CIDR(205, 166, 76, 0, 24),
    CIDR(207, 108, 201, 0, 24),
    CIDR(151, 158, 220, 0, 24),
    CIDR(151, 158, 221, 0, 24),
    CIDR(212, 52, 17, 0, 24),
    CIDR(85, 137, 183, 0, 24),
    CIDR(79, 108, 226, 0, 24),
    CIDR(95, 216, 149, 205, 32),
    CIDR(163, 172, 141, 219, 32),
    CIDR(207, 246, 121, 77, 32),
    CIDR(157, 230, 80, 146, 32),
};
const size_t NXB_BLOCKED_CIDR_COUNT = sizeof(NXB_BLOCKED_CIDRS) / sizeof(NXB_BLOCKED_CIDRS[0]);

const uint32_t NXB_90DNS_IPS[] = {
    IP4(95, 216, 149, 205),
    IP4(163, 172, 141, 219),
    IP4(207, 246, 121, 77),
    IP4(157, 230, 80, 146),
};
const size_t NXB_90DNS_IP_COUNT = sizeof(NXB_90DNS_IPS) / sizeof(NXB_90DNS_IPS[0]);

const uint32_t NXB_PUBLIC_RESOLVERS[] = {
    IP4(1, 1, 1, 1),       IP4(1, 0, 0, 1),         IP4(1, 1, 1, 2),       IP4(1, 0, 0, 2),
    IP4(1, 1, 1, 3),       IP4(1, 0, 0, 3),         IP4(8, 8, 8, 8),       IP4(8, 8, 4, 4),
    IP4(9, 9, 9, 9),       IP4(149, 112, 112, 112), IP4(9, 9, 9, 10),      IP4(149, 112, 112, 10),
    IP4(9, 9, 9, 11),      IP4(149, 112, 112, 11),  IP4(208, 67, 222, 222), IP4(208, 67, 220, 220),
    IP4(208, 67, 222, 123), IP4(208, 67, 220, 123), IP4(94, 140, 14, 14),  IP4(94, 140, 15, 15),
    IP4(94, 140, 14, 140), IP4(94, 140, 14, 141),   IP4(76, 76, 2, 0),     IP4(76, 76, 10, 0),
    IP4(185, 228, 168, 9), IP4(185, 228, 169, 9),   IP4(76, 76, 19, 19),   IP4(76, 223, 122, 150),
    IP4(64, 6, 64, 6),     IP4(64, 6, 65, 6),       IP4(84, 200, 69, 80),  IP4(84, 200, 70, 40),
    IP4(8, 26, 56, 26),    IP4(8, 20, 247, 20),     IP4(77, 88, 8, 8),     IP4(77, 88, 8, 1),
    IP4(156, 154, 70, 1),  IP4(156, 154, 71, 1),    IP4(45, 90, 28, 0),    IP4(45, 90, 30, 0),
    IP4(194, 242, 2, 2),   IP4(193, 110, 81, 0),    IP4(185, 253, 5, 0),   IP4(4, 2, 2, 1),
    IP4(4, 2, 2, 2),       IP4(195, 46, 39, 39),    IP4(195, 46, 39, 40),  IP4(223, 5, 5, 5),
    IP4(223, 6, 6, 6),     IP4(119, 29, 29, 29),    IP4(180, 76, 76, 76),  IP4(101, 101, 101, 101),
};
const size_t NXB_PUBLIC_RESOLVER_COUNT = sizeof(NXB_PUBLIC_RESOLVERS) / sizeof(NXB_PUBLIC_RESOLVERS[0]);

const char *const NXB_LEARN_HOSTNAMES[] = {
    "conntest.nintendowifi.net",
    "ctest.cdn.nintendo.net",
    "nintendo.com",
    "www.nintendo.com",
    "nintendo.net",
    "nintendowifi.net",
    "nintendoswitch.com",
    "accounts.nintendo.com",
    "api.accounts.nintendo.com",
    "atum.hac.lp1.d4c.nintendo.net",
    "sun.hac.lp1.d4c.nintendo.net",
    "aqua.hac.lp1.d4c.nintendo.net",
    "superfly.hac.lp1.d4c.nintendo.net",
    "tagaya.hac.lp1.eshop.nintendo.net",
    "bugyo.hac.lp1.eshop.nintendo.net",
    "ecs-lp1.hac.shop.nintendo.net",
    "dauth-lp1.ndas.srv.nintendo.net",
    "aauth-lp1.ndas.srv.nintendo.net",
    "receive-lp1.dg.srv.nintendo.net",
    "receive-lp1.er.srv.nintendo.net",
    "bcat-list-lp1.cdn.nintendo.net",
    "e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com",
    "nasc.nintendowifi.net",
    "ec.nintendo.com",
    "nega-lp1-upload.s3.us-east-1.amazonaws.com",
    "scsi-upload-lp1.s3.us-west-2.amazonaws.com",
};
const size_t NXB_LEARN_HOSTNAME_COUNT = sizeof(NXB_LEARN_HOSTNAMES) / sizeof(NXB_LEARN_HOSTNAMES[0]);

bool nxb_normalise_name(const char *in, char *out, size_t outlen)
{
    size_t n = strnlen(in, 256);
    if (n >= outlen || n > 253 + 1) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        out[i] = (char)tolower((unsigned char)in[i]);
    }
    while (n > 0 && out[n - 1] == '.') {
        n--;
    }
    out[n] = '\0';
    return true;
}

static bool suffix_match(const char *name, size_t nlen, const char *suf)
{
    size_t slen = strlen(suf);
    if (nlen < slen || memcmp(name + nlen - slen, suf, slen) != 0) {
        return false;
    }
    return nlen == slen || name[nlen - slen - 1] == '.';
}

bool nxb_domain_is_blocked(const char *name)
{
    char buf[260];
    if (!nxb_normalise_name(name, buf, sizeof(buf))) {
        return true;
    }
    size_t n = strlen(buf);
    for (size_t i = 0; i < NXB_BLOCKED_SUFFIX_COUNT; i++) {
        if (suffix_match(buf, n, NXB_BLOCKED_SUFFIXES[i])) {
            return true;
        }
    }
    for (size_t i = 0; i < NXB_BLOCKED_KEYWORD_COUNT; i++) {
        if (strstr(buf, NXB_BLOCKED_KEYWORDS[i]) != NULL) {
            return true;
        }
    }
    return false;
}

bool nxb_domain_is_conntest(const char *name)
{
    char buf[260];
    if (!nxb_normalise_name(name, buf, sizeof(buf))) {
        return false;
    }
    for (size_t i = 0; i < NXB_CONNTEST_HOST_COUNT; i++) {
        if (strcmp(buf, NXB_CONNTEST_HOSTS[i]) == 0) {
            return true;
        }
    }
    return false;
}

bool nxb_domain_is_compat_sinkhole(const char *name)
{
    char buf[260];
    if (!nxb_normalise_name(name, buf, sizeof(buf))) {
        return false;
    }
    size_t n = strlen(buf);
    for (size_t i = 0; i < NXB_COMPAT_SINKHOLE_COUNT; i++) {
        if (suffix_match(buf, n, NXB_COMPAT_SINKHOLE_SUFFIXES[i])) {
            return true;
        }
    }
    return false;
}

bool nxb_ip_is_90dns(uint32_t ip)
{
    for (size_t i = 0; i < NXB_90DNS_IP_COUNT; i++) {
        if (NXB_90DNS_IPS[i] == ip) {
            return true;
        }
    }
    return false;
}

bool nxb_ip_in_static_blocklist(uint32_t ip)
{
    for (size_t i = 0; i < NXB_BLOCKED_CIDR_COUNT; i++) {
        if ((ip & NXB_BLOCKED_CIDRS[i].mask) == NXB_BLOCKED_CIDRS[i].net) {
            return true;
        }
    }
    return false;
}

bool nxb_ip_is_public_resolver(uint32_t ip)
{
    for (size_t i = 0; i < NXB_PUBLIC_RESOLVER_COUNT; i++) {
        if (NXB_PUBLIC_RESOLVERS[i] == ip) {
            return true;
        }
    }
    return false;
}

static uint32_t crc_strings(uint32_t crc, const char *const *list, size_t count)
{
    crc = esp_rom_crc32_le(crc, (const uint8_t *)&count, sizeof(count));
    for (size_t i = 0; i < count; i++) {
        crc = esp_rom_crc32_le(crc, (const uint8_t *)list[i], strlen(list[i]) + 1);
    }
    return crc;
}

uint32_t nxb_blocklist_crc(void)
{
    uint32_t crc = 0;
    crc = crc_strings(crc, NXB_BLOCKED_SUFFIXES, NXB_BLOCKED_SUFFIX_COUNT);
    crc = crc_strings(crc, NXB_BLOCKED_KEYWORDS, NXB_BLOCKED_KEYWORD_COUNT);
    crc = crc_strings(crc, NXB_CONNTEST_HOSTS, NXB_CONNTEST_HOST_COUNT);
    crc = esp_rom_crc32_le(crc, (const uint8_t *)NXB_BLOCKED_CIDRS, sizeof(NXB_BLOCKED_CIDRS));
    crc = esp_rom_crc32_le(crc, (const uint8_t *)NXB_PUBLIC_RESOLVERS, sizeof(NXB_PUBLIC_RESOLVERS));
    crc = crc_strings(crc, NXB_COMPAT_SINKHOLE_SUFFIXES, NXB_COMPAT_SINKHOLE_COUNT);
    crc = esp_rom_crc32_le(crc, (const uint8_t *)NXB_90DNS_IPS, sizeof(NXB_90DNS_IPS));
    return crc;
}
