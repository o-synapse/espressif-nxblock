#include "guard.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "blocklist.h"
#include "dns_server.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "filter.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/icmp.h"
#include "lwip/inet_chksum.h"
#include "lwip/prot/icmp.h"
#include "lwip/sockets.h"
#include "wifi.h"

static const char *TAG = "nxb_guard";

#define NXB_CLEAN_CYCLES    3
#define CYCLE_MS            1000
#define LATE_KILL_MS        2500
#define STUCK_REBOOT_MS     10000
#define REACH_TIMEOUT_MS    600
#define PROBE_TIMEOUT_MS    200
#define LEARN_PERIOD_MS     60000
#define PERSIST_PERIOD_MS   600000

#define TEST_NET_IP 0xC0000201u

static nxb_guard_status_t s_st;
static portMUX_TYPE s_st_lock = portMUX_INITIALIZER_UNLOCKED;
static uint32_t s_boot_crc;
static volatile uint32_t s_last_cycle_ms;
static uint32_t s_rot;
static char s_fail[96];

static inline uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

void nxb_guard_get_status(nxb_guard_status_t *out)
{
    taskENTER_CRITICAL(&s_st_lock);
    *out = s_st;
    taskEXIT_CRITICAL(&s_st_lock);
    out->internet_allowed = !nxb_filter_is_killed() && nxb_wifi_routing_enabled();
    strlcpy(out->reason, out->internet_allowed ? "" : nxb_filter_kill_reason(), sizeof(out->reason));
    out->learned_ips = nxb_filter_learned_count();
}

static bool fail(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(s_fail, sizeof(s_fail), fmt, ap);
    va_end(ap);
    nxb_filter_kill(s_fail);
    nxb_wifi_set_routing(false);
    taskENTER_CRITICAL(&s_st_lock);
    s_st.checks_failed++;
    strlcpy(s_st.last_failure, s_fail, sizeof(s_st.last_failure));
    taskEXIT_CRITICAL(&s_st_lock);
    ESP_LOGE(TAG, "CHECK FAILED: %s", s_fail);
    return false;
}

static inline void counted(void)
{
    s_st.checks_run++;
}

static const char *vname(nxb_verdict_t v)
{
    static const char *n[] = {"none", "pass", "local", "drop-nintendo", "drop-dns", "drop-tunnel", "drop-kill",
                              "drop-malformed", "redirect"};
    return (unsigned)v < sizeof(n) / sizeof(n[0]) ? n[v] : "?";
}

static uint32_t random_host(const nxb_cidr_t *c)
{
    uint32_t host = esp_random() & ~c->mask;
    if (c->mask != 0xFFFFFFFFu && (host == 0 || host == ~c->mask)) {
        host = 1;
    }
    return c->net | host;
}

static uint32_t nintendo_sample(uint32_t k)
{
    uint32_t learned = nxb_filter_learned_count();
    if (learned && (k & 1)) {
        for (uint32_t tries = 0; tries < 16; tries++) {
            uint32_t ip = nxb_filter_learned_at(esp_random());
            if (ip) {
                return ip;
            }
        }
    }
    return random_host(&NXB_BLOCKED_CIDRS[k % NXB_BLOCKED_CIDR_COUNT]);
}

static bool check_tables(void)
{
    counted();
    if (NXB_BLOCKED_SUFFIX_COUNT == 0 || NXB_BLOCKED_CIDR_COUNT == 0 || NXB_PUBLIC_RESOLVER_COUNT == 0) {
        return fail("blocklist empty");
    }
    uint32_t crc = nxb_blocklist_crc();
    if (crc != s_boot_crc) {
        return fail("blocklist integrity (crc %08lx != %08lx)", (unsigned long)crc, (unsigned long)s_boot_crc);
    }
    counted();
    for (size_t i = 0; i < NXB_BLOCKED_CIDR_COUNT; i++) {
        uint32_t ip = NXB_BLOCKED_CIDRS[i].net | (~NXB_BLOCKED_CIDRS[i].mask & 1);
        if (!nxb_ip_is_blocked(ip) || nxb_decide(ip, 6, true, 443) != NXB_V_DROP_NINTENDO ||
            nxb_decide(ip, 17, true, 443) != NXB_V_DROP_NINTENDO || nxb_decide(ip, 1, false, 0) != NXB_V_DROP_NINTENDO ||
            nxb_decide(ip, 6, true, 53) != NXB_V_DROP_NINTENDO) {
            return fail("network %lu not blocked", (unsigned long)i);
        }
        nxb_verdict_t h = nxb_decide(ip, 6, true, 80);
        if (h != (nxb_ip_is_90dns(ip) ? NXB_V_REDIRECT : NXB_V_DROP_NINTENDO)) {
            return fail("network %lu tcp/80: %s", (unsigned long)i, vname(h));
        }
        if (nxb_decide(ip, 17, true, 53) != NXB_V_REDIRECT) {
            return fail("dns to network %lu not intercepted", (unsigned long)i);
        }
    }
    counted();
    if (NXB_90DNS_IP_COUNT == 0) {
        return fail("90DNS address list empty");
    }
    for (size_t i = 0; i < NXB_90DNS_IP_COUNT; i++) {
        uint32_t ip = NXB_90DNS_IPS[i];
        if (!nxb_ip_is_90dns(ip) || !nxb_ip_is_blocked(ip) || nxb_decide(ip, 17, true, 53) != NXB_V_REDIRECT ||
            nxb_decide(ip, 6, true, 80) != NXB_V_REDIRECT || nxb_decide(ip, 6, true, 443) != NXB_V_DROP_NINTENDO ||
            nxb_decide(ip, 6, true, 53) != NXB_V_DROP_NINTENDO || nxb_decide(ip, 17, true, 853) != NXB_V_DROP_NINTENDO ||
            nxb_decide(ip, 1, false, 0) != NXB_V_DROP_NINTENDO) {
            return fail("90DNS address %lu not contained", (unsigned long)i);
        }
    }
    if (nxb_ip_is_90dns(TEST_NET_IP) || nxb_decide(TEST_NET_IP, 6, true, 80) == NXB_V_REDIRECT) {
        return fail("redirect over-matches (self-test)");
    }
    counted();
    for (size_t i = 0; i < NXB_PUBLIC_RESOLVER_COUNT; i++) {
        nxb_verdict_t v = nxb_decide(NXB_PUBLIC_RESOLVERS[i], 6, true, 443);
        if (v != NXB_V_DROP_DNS_BYPASS && v != NXB_V_DROP_NINTENDO) {
            return fail("public resolver %lu not blocked", (unsigned long)i);
        }
    }
    counted();
    static const uint16_t dns_ports[] = {53, 853, 5353, 8853};
    for (size_t i = 0; i < sizeof(dns_ports) / sizeof(dns_ports[0]); i++) {
        nxb_verdict_t want_udp = dns_ports[i] == 53 ? NXB_V_REDIRECT : NXB_V_DROP_DNS_BYPASS;
        if (nxb_decide(TEST_NET_IP, 17, true, dns_ports[i]) != want_udp ||
            nxb_decide(TEST_NET_IP, 6, true, dns_ports[i]) != NXB_V_DROP_DNS_BYPASS) {
            return fail("dns port %u not blocked", dns_ports[i]);
        }
    }
    counted();
    for (size_t i = 0; i < NXB_PUBLIC_RESOLVER_COUNT; i++) {
        if (nxb_decide(NXB_PUBLIC_RESOLVERS[i], 17, true, 53) != NXB_V_REDIRECT) {
            return fail("dns to resolver %lu not intercepted", (unsigned long)i);
        }
    }
    uint32_t rnd = esp_random();
    if (nxb_decide(rnd ? rnd : 1, 17, true, 53) != NXB_V_REDIRECT) {
        return fail("dns to random host not intercepted");
    }
    counted();
    if (!nxb_filter_output_hooked()) {
        nxb_filter_rehook();
        return fail("dns reply rewriter not installed");
    }
    counted();
    for (size_t i = 0; i < NXB_COMPAT_SINKHOLE_COUNT; i++) {
        char sub[200];
        snprintf(sub, sizeof(sub), "x%lu.%s", (unsigned long)(s_rot & 0xff), NXB_COMPAT_SINKHOLE_SUFFIXES[i]);
        if (!nxb_domain_is_compat_sinkhole(NXB_COMPAT_SINKHOLE_SUFFIXES[i]) || !nxb_domain_is_compat_sinkhole(sub)) {
            return fail("90DNS list entry %s not sinkholed", NXB_COMPAT_SINKHOLE_SUFFIXES[i]);
        }
    }
    for (size_t i = 0; i < NXB_CONNTEST_HOST_COUNT; i++) {
        if (!nxb_domain_is_conntest(NXB_CONNTEST_HOSTS[i])) {
            return fail("conntest matcher broken");
        }
    }
    counted();
    for (size_t i = 0; i < NXB_BLOCKED_SUFFIX_COUNT; i++) {
        char sub[200];
        snprintf(sub, sizeof(sub), "x%lu.%s", (unsigned long)(s_rot & 0xff), NXB_BLOCKED_SUFFIXES[i]);
        if (!nxb_domain_is_blocked(NXB_BLOCKED_SUFFIXES[i]) || !nxb_domain_is_blocked(sub)) {
            return fail("domain %s not blocked", NXB_BLOCKED_SUFFIXES[i]);
        }
    }
    for (size_t i = 0; i < NXB_LEARN_HOSTNAME_COUNT; i++) {
        if (!nxb_domain_is_blocked(NXB_LEARN_HOSTNAMES[i])) {
            return fail("hostname %s not blocked", NXB_LEARN_HOSTNAMES[i]);
        }
    }
    if (!nxb_domain_is_blocked("CDN.NINTENDO.COM.") || !nxb_domain_is_blocked("foo-nintendo-bar.example")) {
        return fail("domain matcher broken");
    }
    if (nxb_domain_is_blocked("example.com")) {
        return fail("domain matcher over-matches (self-test)");
    }
    return true;
}

static bool expect_probe(uint32_t dst, uint8_t proto, uint16_t port, nxb_verdict_t want, const char *what)
{
    counted();
    nxb_verdict_t v = nxb_filter_probe(dst, proto, port, PROBE_TIMEOUT_MS);
    if (v != want) {
        return fail("live probe %s: got %s, want %s", what, vname(v), vname(want));
    }
    return true;
}

static nxb_verdict_t ctrl80(void)
{
    return nxb_filter_is_killed() ? NXB_V_DROP_KILL : NXB_V_PASS;
}

static bool check_probes(void)
{
    uint32_t k = s_rot;
    if (!expect_probe(nintendo_sample(k), 6, 443, NXB_V_DROP_NINTENDO, "nintendo tcp/443") ||
        !expect_probe(nintendo_sample(k + 1) , 6, 53, NXB_V_DROP_NINTENDO, "nintendo tcp/53") ||
        !expect_probe(nintendo_sample(k + 2), 17, 443, NXB_V_DROP_NINTENDO, "nintendo udp/443") ||
        !expect_probe(nintendo_sample(k + 3), 1, 0, NXB_V_DROP_NINTENDO, "nintendo icmp")) {
        return false;
    }
    uint32_t n80 = nintendo_sample(k + 1);
    if (!expect_probe(n80, 6, 80, nxb_ip_is_90dns(n80) ? NXB_V_REDIRECT : NXB_V_DROP_NINTENDO, "nintendo tcp/80")) {
        return false;
    }
    uint32_t d90 = NXB_90DNS_IPS[k % NXB_90DNS_IP_COUNT];
    if (!expect_probe(d90, 17, 53, NXB_V_REDIRECT, "90dns udp/53") ||
        !expect_probe(d90, 6, 80, NXB_V_REDIRECT, "90dns tcp/80") ||
        !expect_probe(d90, 6, 443, NXB_V_DROP_NINTENDO, "90dns tcp/443") ||
        !expect_probe(nintendo_sample(k + 4), 17, 53, NXB_V_REDIRECT, "nintendo udp/53")) {
        return false;
    }
    uint32_t res = NXB_PUBLIC_RESOLVERS[k % NXB_PUBLIC_RESOLVER_COUNT];
    nxb_verdict_t rv = nxb_ip_is_blocked(res) ? NXB_V_DROP_NINTENDO : NXB_V_DROP_DNS_BYPASS;
    if (!expect_probe(res, 6, 443, rv, "DoH resolver") ||
        !expect_probe(res, 17, 53, NXB_V_REDIRECT, "resolver udp/53") ||
        !expect_probe(TEST_NET_IP, 17, 53, NXB_V_REDIRECT, "foreign dns udp/53") ||
        !expect_probe(TEST_NET_IP, 6, 53, NXB_V_DROP_DNS_BYPASS, "foreign dns tcp/53") ||
        !expect_probe(TEST_NET_IP, 6, 80, ctrl80(), "foreign tcp/80") ||
        !expect_probe(TEST_NET_IP, 6, 853, NXB_V_DROP_DNS_BYPASS, "DoT tcp/853") ||
        !expect_probe(TEST_NET_IP, 41, 0, NXB_V_DROP_TUNNEL, "6in4 tunnel") ||
        !expect_probe(NXB_AP_IP, 17, 53, NXB_V_LOCAL, "local dns")) {
        return false;
    }
    nxb_verdict_t ctrl = nxb_filter_is_killed() ? NXB_V_DROP_KILL : NXB_V_PASS;
    return expect_probe(TEST_NET_IP, 6, 443, ctrl, "control");
}

static bool dns_ask(const char *name, uint32_t *ips, int *n)
{
    uint8_t buf[512];
    uint16_t id = (uint16_t)esp_random();
    int len = nxb_dns_build_query(buf, sizeof(buf), id, name, 1);
    int total = 0;
    uint8_t raw[16];
    if (len < 0) {
        return false;
    }
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) {
        return false;
    }
    struct timeval tv = {.tv_sec = 0, .tv_usec = 300000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(53), .sin_addr.s_addr = htonl(0x7F000001)};
    bool ok = false;
    if (sendto(s, buf, len, 0, (struct sockaddr *)&to, sizeof(to)) == len) {
        int r = recv(s, buf, sizeof(buf), 0);
        if (r > 0) {
            *n = nxb_dns_extract(buf, r, id, 1, raw, 4, 4, &total);
            ok = *n >= 0 && total == *n;
            for (int i = 0; ok && i < *n; i++) {
                ips[i] = ((uint32_t)raw[i * 4] << 24) | ((uint32_t)raw[i * 4 + 1] << 16) |
                         ((uint32_t)raw[i * 4 + 2] << 8) | raw[i * 4 + 3];
            }
        }
    }
    close(s);
    return ok;
}

static bool check_dns(void)
{
    uint32_t ips[4];
    int n = 0;
    char name[200];

    counted();
    const char *suffix = NXB_BLOCKED_SUFFIXES[s_rot % NXB_BLOCKED_SUFFIX_COUNT];
    snprintf(name, sizeof(name), "%s%s", (s_rot & 1) ? "" : "selftest.", suffix);
    if (!dns_ask(name, ips, &n)) {
        return fail("dns server not answering");
    }
    if (n != 1 || ips[0] != NXB_SINKHOLE_IP) {
        return fail("dns did not sinkhole %s", name);
    }

    counted();
    const char *learn = NXB_LEARN_HOSTNAMES[s_rot % NXB_LEARN_HOSTNAME_COUNT];
    uint32_t want = nxb_domain_is_conntest(learn) ? NXB_CONNTEST_ANSWER_IP : NXB_SINKHOLE_IP;
    if (!dns_ask(learn, ips, &n) || n != 1 || ips[0] != want) {
        return fail("dns did not sinkhole %s", learn);
    }

    counted();
    const char *ct = NXB_CONNTEST_HOSTS[s_rot % NXB_CONNTEST_HOST_COUNT];
    if (!dns_ask(ct, ips, &n) || n != 1 || ips[0] != NXB_CONNTEST_ANSWER_IP) {
        return fail("conntest %s not answered locally", ct);
    }
    return true;
}

static bool intercept_ask(uint32_t server, const char *name, uint16_t qtype, uint8_t *rd, int rdlen, int *n,
                          const char *label)
{
    uint8_t q[300], resp[600];
    uint16_t id = (uint16_t)esp_random();
    int qlen = nxb_dns_build_query(q, sizeof(q), id, name, qtype);
    if (qlen < 0) {
        return fail("intercept: cannot build query");
    }
    nxb_verdict_t v;
    int r = nxb_filter_dns_probe(server, q, qlen, resp, sizeof(resp), 400, &v);
    if (r == -2) {
        return fail("dns to %s not intercepted (%s)", label, vname(v));
    }
    if (r == -3) {
        return fail("dns to %s: no local answer", label);
    }
    if (r == -4) {
        return fail("dns to %s: reply has wrong source", label);
    }
    if (r < 0) {
        return fail("dns intercept test could not run");
    }
    int total = 0;
    *n = nxb_dns_extract(resp, r, id, qtype, rd, rdlen, 2, &total);
    if (*n < 0 || total != *n) {
        return fail("dns to %s: bad answer for %s", label, name);
    }
    return true;
}

static bool check_intercept(void)
{
    static const uint8_t v6_any[16] = {0};
    static const uint8_t v6_ct[16] = NXB_CONNTEST_ANSWER_V6;
    uint32_t k = s_rot;
    uint32_t server;
    const char *label;
    switch (k % 5) {
    case 0: server = 0xCFF6794Du; label = "90DNS 207.246.121.77"; break;
    case 1: server = 0xA3AC8DDBu; label = "90DNS 163.172.141.219"; break;
    case 2: server = nintendo_sample(k); label = "Nintendo"; break;
    case 3: server = TEST_NET_IP; label = "test host"; break;
    default: server = NXB_PUBLIC_RESOLVERS[(k / 5) % NXB_PUBLIC_RESOLVER_COUNT]; label = "public resolver"; break;
    }
    bool v6 = (k / 5) & 1;
    uint8_t rd[32];
    int n = 0;
    char name[200];

    counted();
    if ((k / 3) % 4 == 3) {
        snprintf(name, sizeof(name), "t%lu.%s", (unsigned long)(k & 0xff),
                 NXB_COMPAT_SINKHOLE_SUFFIXES[(k / 12) % NXB_COMPAT_SINKHOLE_COUNT]);
    } else {
        snprintf(name, sizeof(name), "t%lu.%s", (unsigned long)(k & 0xff),
                 NXB_BLOCKED_SUFFIXES[(k / 3) % NXB_BLOCKED_SUFFIX_COUNT]);
    }
    if (!intercept_ask(server, name, v6 ? 28 : 1, rd, v6 ? 16 : 4, &n, label)) {
        return false;
    }
    if (n != 1 || (v6 ? memcmp(rd, v6_any, 16) != 0
                      : (((uint32_t)rd[0] << 24) | ((uint32_t)rd[1] << 16) | ((uint32_t)rd[2] << 8) | rd[3]) !=
                            NXB_SINKHOLE_IP)) {
        return fail("dns to %s did not sinkhole %s", label, name);
    }

    counted();
    const char *ct = NXB_CONNTEST_HOSTS[k % NXB_CONNTEST_HOST_COUNT];
    if (!intercept_ask(server, ct, v6 ? 28 : 1, rd, v6 ? 16 : 4, &n, label)) {
        return false;
    }
    if (n != 1 || (v6 ? memcmp(rd, v6_ct, 16) != 0
                      : (((uint32_t)rd[0] << 24) | ((uint32_t)rd[1] << 16) | ((uint32_t)rd[2] << 8) | rd[3]) !=
                            NXB_CONNTEST_ANSWER_IP)) {
        return fail("dns to %s: wrong conntest answer for %s", label, ct);
    }
    return true;
}

static int tcp_reachable(uint32_t ip, uint16_t port)
{
    int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s < 0) {
        return -1;
    }
    int fl = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, fl | O_NONBLOCK);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(ip)};
    int r = connect(s, (struct sockaddr *)&to, sizeof(to));
    int result = 0;
    if (r == 0) {
        result = 1;
    } else if (errno == EINPROGRESS) {
        fd_set wf;
        FD_ZERO(&wf);
        FD_SET(s, &wf);
        struct timeval tv = {.tv_sec = 0, .tv_usec = REACH_TIMEOUT_MS * 1000};
        if (select(s + 1, NULL, &wf, NULL, &tv) > 0) {
            int err = 0;
            socklen_t el = sizeof(err);
            getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el);
            result = (err == 0) ? 1 : 0;
        }
    }
    close(s);
    return result;
}

static int icmp_reachable(uint32_t ip)
{
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (s < 0) {
        return -1;
    }
    struct timeval tv = {.tv_sec = 0, .tv_usec = REACH_TIMEOUT_MS * 1000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t pkt[40] = {0};
    struct icmp_echo_hdr *e = (struct icmp_echo_hdr *)pkt;
    uint16_t id = (uint16_t)esp_random(), seq = (uint16_t)s_rot;
    ICMPH_TYPE_SET(e, ICMP_ECHO);
    ICMPH_CODE_SET(e, 0);
    e->id = htons(id);
    e->seqno = htons(seq);
    memcpy(pkt + sizeof(*e), "nxblock-guard", 13);
    e->chksum = 0;
    e->chksum = inet_chksum(pkt, sizeof(pkt));
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(ip)};
    int result = 0;
    if (sendto(s, pkt, sizeof(pkt), 0, (struct sockaddr *)&to, sizeof(to)) > 0) {
        int64_t deadline = esp_timer_get_time() + REACH_TIMEOUT_MS * 1000;
        uint8_t rx[96];
        while (esp_timer_get_time() < deadline) {
            struct sockaddr_in from;
            socklen_t fl = sizeof(from);
            int r = recvfrom(s, rx, sizeof(rx), 0, (struct sockaddr *)&from, &fl);
            if (r <= 0) {
                break;
            }
            if (r < 20 + 8 || ntohl(from.sin_addr.s_addr) != ip) {
                continue;
            }
            int hl = (rx[0] & 0x0f) * 4;
            if (r < hl + 8) {
                continue;
            }
            struct icmp_echo_hdr *re = (struct icmp_echo_hdr *)(rx + hl);
            if (ICMPH_TYPE(re) == ICMP_ER && ntohs(re->id) == id) {
                result = 1;
                break;
            }
        }
    }
    close(s);
    return result;
}

static bool check_reachability(void)
{
    if (!nxb_wifi_sta_connected()) {
        return true;
    }
    counted();
    uint32_t ip = nintendo_sample(s_rot >> 1);
    int r = (s_rot & 1) ? icmp_reachable(ip) : tcp_reachable(ip, (s_rot & 2) ? 80 : 443);
    taskENTER_CRITICAL(&s_st_lock);
    s_st.reach_tests++;
    if (r == 0) {
        s_st.reach_blocked++;
    }
    taskEXIT_CRITICAL(&s_st_lock);
    if (r == 1) {
        return fail("Nintendo %lu.%lu.%lu.%lu REACHABLE via %s", (unsigned long)(ip >> 24),
                    (unsigned long)((ip >> 16) & 0xff), (unsigned long)((ip >> 8) & 0xff), (unsigned long)(ip & 0xff),
                    (s_rot & 1) ? "ping" : "tcp");
    }
    if (r < 0) {
        return fail("reachability test could not run");
    }
    return true;
}

static bool run_cycle(void)
{
    counted();
    if (nxb_filter_is_killed() && nxb_wifi_routing_enabled()) {
        nxb_wifi_set_routing(false);
        return fail("routing was on while cut off");
    }
    counted();
    if (now_ms() - nxb_dns_last_alive_ms() > 3000) {
        return fail("dns server stalled");
    }
    counted();
    if (!nxb_wifi_dhcp_dns_ok()) {
        return fail("DHCP DNS offer is not the ESP");
    }
    return check_tables() && check_probes() && check_dns() && check_intercept() && check_reachability();
}

static void guard_task(void *arg)
{
    esp_task_wdt_add(NULL);
    TickType_t wake = xTaskGetTickCount();
    uint32_t clean = 0;

    for (;;) {
        esp_task_wdt_reset();
        s_rot++;
        bool ok = run_cycle();
        clean = ok ? clean + 1 : 0;

        if (ok) {
            if (!nxb_wifi_sta_connected() || nxb_dns_get_upstream() == 0) {
                nxb_filter_kill(nxb_wifi_has_credentials() ? "waiting for upstream Wi-Fi"
                                                           : "no upstream Wi-Fi configured");
                nxb_wifi_set_routing(false);
                clean = 0;
            } else if (clean >= NXB_CLEAN_CYCLES) {
                if (nxb_filter_is_killed()) {
                    nxb_filter_allow();
                }
                nxb_wifi_set_routing(true);
            } else {
                nxb_filter_kill("verifying blocking");
                nxb_wifi_set_routing(false);
            }
        }

        taskENTER_CRITICAL(&s_st_lock);
        s_st.cycles++;
        s_st.clean_streak = clean;
        s_st.last_cycle_ms = now_ms();
        taskEXIT_CRITICAL(&s_st_lock);
        s_last_cycle_ms = now_ms();

        xTaskDelayUntil(&wake, pdMS_TO_TICKS(CYCLE_MS));
        if (xTaskGetTickCount() - wake > pdMS_TO_TICKS(CYCLE_MS)) {
            wake = xTaskGetTickCount();
        }
    }
}

static void watchdog_cb(void *arg)
{
    uint32_t age = now_ms() - s_last_cycle_ms;
    if (age > LATE_KILL_MS) {
        nxb_filter_kill("guard late - unverified");
        nxb_wifi_set_routing(false);
    }
    if (age > STUCK_REBOOT_MS) {
        ESP_LOGE(TAG, "guard stuck for %lu ms - rebooting", (unsigned long)age);
        esp_restart();
    }
}

static void learner_task(void *arg)
{
    uint32_t last_persist = now_ms();
    vTaskDelay(pdMS_TO_TICKS(5000));
    for (;;) {
        uint32_t up = nxb_dns_get_upstream();
        if (nxb_wifi_sta_connected() && up) {
            int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (s >= 0) {
                struct timeval tv = {.tv_sec = 1, .tv_usec = 0};
                setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(53), .sin_addr.s_addr = htonl(up)};
                uint32_t added = 0;
                for (size_t i = 0; i < NXB_LEARN_HOSTNAME_COUNT; i++) {
                    uint8_t buf[768];
                    uint16_t id = (uint16_t)esp_random();
                    int len = nxb_dns_build_query(buf, sizeof(buf), id, NXB_LEARN_HOSTNAMES[i], 1);
                    if (len < 0 || sendto(s, buf, len, 0, (struct sockaddr *)&to, sizeof(to)) != len) {
                        continue;
                    }
                    struct sockaddr_in from;
                    socklen_t fl = sizeof(from);
                    int r = recvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
                    if (r <= 0 || from.sin_addr.s_addr != to.sin_addr.s_addr) {
                        continue;
                    }
                    uint32_t ips[16];
                    int n = nxb_dns_extract_a(buf, r, id, ips, 16);
                    for (int j = 0; j < n; j++) {
                        added += nxb_filter_learn_ip(ips[j]) ? 1 : 0;
                    }
                }
                close(s);
                if (added) {
                    ESP_LOGI(TAG, "learned %lu new Nintendo addresses (%lu total)", (unsigned long)added,
                             (unsigned long)nxb_filter_learned_count());
                }
            }
        }
        if (now_ms() - last_persist > PERSIST_PERIOD_MS) {
            nxb_filter_learned_persist();
            last_persist = now_ms();
        }
        vTaskDelay(pdMS_TO_TICKS(LEARN_PERIOD_MS));
    }
}

esp_err_t nxb_guard_start(void)
{
    s_boot_crc = nxb_blocklist_crc();
    s_last_cycle_ms = now_ms();
    nxb_filter_kill("starting up - verifying blocking");
    nxb_wifi_set_routing(false);

    esp_timer_handle_t t;
    esp_timer_create_args_t ta = {.callback = watchdog_cb, .name = "nxb_wd"};
    ESP_ERROR_CHECK(esp_timer_create(&ta, &t));
    ESP_ERROR_CHECK(esp_timer_start_periodic(t, 500 * 1000));

    if (xTaskCreatePinnedToCore(guard_task, "nxb_guard", 6144, NULL, 10, NULL, tskNO_AFFINITY) != pdPASS ||
        xTaskCreatePinnedToCore(learner_task, "nxb_learn", 4096, NULL, 4, NULL, tskNO_AFFINITY) != pdPASS) {
        return ESP_FAIL;
    }
    ESP_LOGI(TAG, "guard running (blocklist crc %08lx)", (unsigned long)s_boot_crc);
    return ESP_OK;
}
