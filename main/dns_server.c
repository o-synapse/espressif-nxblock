#include "dns_server.h"

#include <string.h>

#include "blocklist.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "filter.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"

static const char *TAG = "nxb_dns";

#define DNS_PORT       53
#define MAX_PKT        1232
#define PENDING_MAX    48
#define PENDING_TTL_MS 4000

#define T_A     1
#define T_CNAME 5
#define T_AAAA  28
#define T_DNAME 39

typedef struct {
    bool used;
    uint16_t up_id;
    uint16_t client_id;
    struct sockaddr_in client;
    uint16_t qtype;
    int64_t t_ms;
} pending_t;

static uint32_t s_ap_ip;
static volatile uint32_t s_upstream;
static volatile uint32_t s_alive_ms;
static pending_t s_pending[PENDING_MAX];
static nxb_dns_stats_t s_stats;

static inline uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

void nxb_dns_set_upstream(uint32_t ip)
{
    s_upstream = ip;
}
uint32_t nxb_dns_get_upstream(void)
{
    return s_upstream;
}
uint32_t nxb_dns_last_alive_ms(void)
{
    return s_alive_ms;
}
void nxb_dns_get_stats(nxb_dns_stats_t *out)
{
    *out = s_stats;
}

static inline uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}
static inline void wr16(uint8_t *p, uint16_t v)
{
    p[0] = v >> 8;
    p[1] = v & 0xff;
}

static int read_name(const uint8_t *msg, int len, int off, char *out, int outlen)
{
    int pos = off, end = -1, o = 0, jumps = 0;
    while (true) {
        if (pos >= len) {
            return -1;
        }
        uint8_t l = msg[pos];
        if (l == 0) {
            pos++;
            break;
        }
        if ((l & 0xC0) == 0xC0) {
            if (pos + 1 >= len || ++jumps > 16) {
                return -1;
            }
            if (end < 0) {
                end = pos + 2;
            }
            pos = ((l & 0x3F) << 8) | msg[pos + 1];
            continue;
        }
        if ((l & 0xC0) != 0 || pos + 1 + l > len) {
            return -1;
        }
        if (o + l + 2 > outlen) {
            return -1;
        }
        if (o > 0) {
            out[o++] = '.';
        }
        for (int i = 0; i < l; i++) {
            char c = (char)msg[pos + 1 + i];
            out[o++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        }
        pos += 1 + l;
    }
    out[o] = '\0';
    return end >= 0 ? end : pos;
}

int nxb_dns_build_query(uint8_t *buf, int buflen, uint16_t id, const char *name, uint16_t qtype)
{
    if (buflen < 12 + 256 + 4) {
        return -1;
    }
    memset(buf, 0, 12);
    wr16(buf, id);
    wr16(buf + 2, 0x0100);
    wr16(buf + 4, 1);
    int o = 12;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        int l = dot ? (int)(dot - p) : (int)strlen(p);
        if (l == 0 || l > 63 || o + l + 1 > 12 + 255) {
            return -1;
        }
        buf[o++] = (uint8_t)l;
        memcpy(buf + o, p, l);
        o += l;
        p += l;
        if (*p == '.') {
            p++;
        }
    }
    buf[o++] = 0;
    wr16(buf + o, qtype);
    wr16(buf + o + 2, 1);
    return o + 4;
}

int nxb_dns_extract_a(const uint8_t *msg, int len, uint16_t expect_id, uint32_t *ips, int max_ips)
{
    char name[260];
    if (len < 12 || rd16(msg) != expect_id || !(msg[2] & 0x80)) {
        return -1;
    }
    int qd = rd16(msg + 4), an = rd16(msg + 6);
    int off = 12;
    for (int i = 0; i < qd; i++) {
        off = read_name(msg, len, off, name, sizeof(name));
        if (off < 0 || off + 4 > len) {
            return -1;
        }
        off += 4;
    }
    int n = 0;
    for (int i = 0; i < an; i++) {
        off = read_name(msg, len, off, name, sizeof(name));
        if (off < 0 || off + 10 > len) {
            return -1;
        }
        uint16_t type = rd16(msg + off), rdlen = rd16(msg + off + 8);
        off += 10;
        if (off + rdlen > len) {
            return -1;
        }
        if (type == T_A && rdlen == 4 && n < max_ips) {
            ips[n++] = ((uint32_t)msg[off] << 24) | ((uint32_t)msg[off + 1] << 16) |
                       ((uint32_t)msg[off + 2] << 8) | msg[off + 3];
        }
        off += rdlen;
    }
    return n;
}

static int build_answer6(const uint8_t *q, int qlen, int qend, uint16_t id, uint16_t qtype, const uint32_t *answer_ip,
                         const uint8_t *answer_v6, uint8_t rcode, uint8_t *out, int outlen)
{
    if (qend > qlen || qend + 28 > outlen) {
        return -1;
    }
    memcpy(out, q, qend);
    wr16(out, id);
    uint16_t flags = 0x8000 | 0x0080 | (q[2] & 0x01 ? 0x0100 : 0) | (rcode & 0x0f);
    wr16(out + 2, flags);
    wr16(out + 4, 1);
    wr16(out + 6, 0);
    wr16(out + 8, 0);
    wr16(out + 10, 0);
    int o = qend;
    int rdlen = 0;
    if (rcode == 0 && answer_ip && qtype == T_A) {
        rdlen = 4;
    } else if (rcode == 0 && answer_v6 && qtype == T_AAAA) {
        rdlen = 16;
    }
    if (rdlen) {
        wr16(out + 6, 1);
        wr16(out + o, 0xC00C);
        wr16(out + o + 2, qtype);
        wr16(out + o + 4, 1);
        out[o + 6] = 0;
        out[o + 7] = 0;
        wr16(out + o + 8, (answer_ip && *answer_ip == s_ap_ip) ? 5 : 60);
        wr16(out + o + 10, rdlen);
        if (rdlen == 4) {
            uint32_t ip = *answer_ip;
            out[o + 12] = ip >> 24;
            out[o + 13] = (ip >> 16) & 0xff;
            out[o + 14] = (ip >> 8) & 0xff;
            out[o + 15] = ip & 0xff;
        } else {
            memcpy(out + o + 12, answer_v6, 16);
        }
        o += 12 + rdlen;
    }
    return o;
}

static int build_answer(const uint8_t *q, int qlen, int qend, uint16_t id, uint16_t qtype, const uint32_t *answer_ip,
                        uint8_t rcode, uint8_t *out, int outlen)
{
    return build_answer6(q, qlen, qend, id, qtype, answer_ip, NULL, rcode, out, outlen);
}

static const uint32_t SINK_IP = NXB_SINKHOLE_IP;
static const uint8_t SINK_V6[16] = {0};
static const uint32_t CTEST_IP = NXB_CONNTEST_ANSWER_IP;
static const uint8_t CTEST_V6[16] = NXB_CONNTEST_ANSWER_V6;

static int build_sinkhole(const uint8_t *q, int qlen, int qend, uint16_t id, uint16_t qtype, uint8_t *out, int outlen)
{
    return build_answer6(q, qlen, qend, id, qtype, &SINK_IP, SINK_V6, 0, out, outlen);
}

int nxb_dns_extract(const uint8_t *msg, int len, uint16_t expect_id, uint16_t type, uint8_t *out, int rdlen,
                    int max, int *total_answers)
{
    char name[260];
    if (len < 12 || rd16(msg) != expect_id || !(msg[2] & 0x80) || (msg[3] & 0x0f) != 0) {
        return -1;
    }
    int qd = rd16(msg + 4), an = rd16(msg + 6);
    int off = 12;
    for (int i = 0; i < qd; i++) {
        off = read_name(msg, len, off, name, sizeof(name));
        if (off < 0 || off + 4 > len) {
            return -1;
        }
        off += 4;
    }
    int n = 0;
    for (int i = 0; i < an; i++) {
        off = read_name(msg, len, off, name, sizeof(name));
        if (off < 0 || off + 10 > len) {
            return -1;
        }
        uint16_t t = rd16(msg + off), l = rd16(msg + off + 8);
        off += 10;
        if (off + l > len) {
            return -1;
        }
        if (t == type && l == rdlen && n < max) {
            memcpy(out + n * rdlen, msg + off, rdlen);
            n++;
        }
        off += l;
    }
    if (total_answers) {
        *total_answers = an;
    }
    return n;
}

static int inspect_answer(const uint8_t *msg, int len)
{
    char name[260], target[260];
    uint32_t ips[16];
    int nip = 0;
    bool tainted = false;

    int qd = rd16(msg + 4);
    int rr = rd16(msg + 6) + rd16(msg + 8) + rd16(msg + 10);
    int off = 12;
    for (int i = 0; i < qd; i++) {
        off = read_name(msg, len, off, name, sizeof(name));
        if (off < 0 || off + 4 > len) {
            return -1;
        }
        if (nxb_domain_is_blocked(name)) {
            tainted = true;
        }
        off += 4;
    }
    for (int i = 0; i < rr; i++) {
        off = read_name(msg, len, off, name, sizeof(name));
        if (off < 0 || off + 10 > len) {
            return -1;
        }
        uint16_t type = rd16(msg + off), rdlen = rd16(msg + off + 8);
        off += 10;
        if (off + rdlen > len) {
            return -1;
        }
        if (type != 41  && name[0] && nxb_domain_is_blocked(name)) {
            tainted = true;
        }
        if (type == T_CNAME || type == T_DNAME) {
            if (read_name(msg, len, off, target, sizeof(target)) < 0) {
                return -1;
            }
            if (nxb_domain_is_blocked(target)) {
                tainted = true;
            }
        } else if (type == T_A && rdlen == 4) {
            uint32_t ip = ((uint32_t)msg[off] << 24) | ((uint32_t)msg[off + 1] << 16) |
                          ((uint32_t)msg[off + 2] << 8) | msg[off + 3];
            if (nxb_ip_is_blocked(ip)) {
                tainted = true;
            }
            if (nip < 16) {
                ips[nip++] = ip;
            }
        }
        off += rdlen;
    }
    if (tainted) {
        for (int i = 0; i < nip; i++) {
            nxb_filter_learn_ip(ips[i]);
        }
    }
    return tainted ? 1 : 0;
}

static void reply(int sock, const struct sockaddr_in *to, const uint8_t *buf, int len)
{
    if (len > 0) {
        sendto(sock, buf, len, 0, (const struct sockaddr *)to, sizeof(*to));
    }
}

static void handle_query(int srv, int up, uint8_t *pkt, int len, struct sockaddr_in *from)
{
    static uint8_t out[MAX_PKT];
    char name[260];

    s_stats.queries++;
    if (len < 12 || (pkt[2] & 0x80) || rd16(pkt + 4) != 1) {
        s_stats.parse_failures++;
        return;
    }
    uint16_t id = rd16(pkt);
    int qend = read_name(pkt, len, 12, name, sizeof(name));
    if (qend < 0 || qend + 4 > len) {
        s_stats.parse_failures++;
        return;
    }
    uint16_t qtype = rd16(pkt + qend);
    qend += 4;

    if (nxb_domain_is_conntest(name)) {
        s_stats.conntest_answers++;
        reply(srv, from, out, build_answer6(pkt, len, qend, id, qtype, &CTEST_IP, CTEST_V6, 0, out, sizeof(out)));
        return;
    }
    if (nxb_domain_is_blocked(name)) {
        s_stats.blocked_queries++;
        ESP_LOGI(TAG, "blocked %s", name);
        reply(srv, from, out, build_sinkhole(pkt, len, qend, id, qtype, out, sizeof(out)));
        return;
    }
    if (nxb_domain_is_compat_sinkhole(name)) {
        s_stats.blocked_queries++;
        reply(srv, from, out, build_sinkhole(pkt, len, qend, id, qtype, out, sizeof(out)));
        return;
    }
    if (qtype == T_AAAA) {
        reply(srv, from, out, build_answer(pkt, len, qend, id, qtype, NULL, 0, out, sizeof(out)));
        return;
    }
    uint32_t upstream = s_upstream;
    if (upstream == 0 || nxb_filter_is_killed()) {
        reply(srv, from, out, build_answer(pkt, len, qend, id, qtype, &s_ap_ip, 0, out, sizeof(out)));
        return;
    }

    int64_t t = esp_timer_get_time() / 1000;
    pending_t *slot = NULL;
    for (int i = 0; i < PENDING_MAX; i++) {
        if (!s_pending[i].used || t - s_pending[i].t_ms > PENDING_TTL_MS) {
            slot = &s_pending[i];
            break;
        }
    }
    if (!slot) {
        reply(srv, from, out, build_answer(pkt, len, qend, id, qtype, NULL, 2 , out, sizeof(out)));
        return;
    }
    slot->used = true;
    slot->up_id = (uint16_t)esp_random();
    slot->client_id = id;
    slot->client = *from;
    slot->qtype = qtype;
    slot->t_ms = t;
    wr16(pkt, slot->up_id);

    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(DNS_PORT), .sin_addr.s_addr = htonl(upstream)};
    sendto(up, pkt, len, 0, (struct sockaddr *)&to, sizeof(to));
    s_stats.forwarded++;
}

static void handle_upstream(int srv, uint8_t *pkt, int len, struct sockaddr_in *from)
{
    static uint8_t out[MAX_PKT];
    char name[260];

    if (len < 12 || from->sin_addr.s_addr != htonl(s_upstream) || from->sin_port != htons(DNS_PORT)) {
        return;
    }
    uint16_t up_id = rd16(pkt);
    pending_t *slot = NULL;
    for (int i = 0; i < PENDING_MAX; i++) {
        if (s_pending[i].used && s_pending[i].up_id == up_id) {
            slot = &s_pending[i];
            break;
        }
    }
    if (!slot) {
        return;
    }
    slot->used = false;

    int qend = read_name(pkt, len, 12, name, sizeof(name));
    if (rd16(pkt + 4) != 1 || qend < 0 || qend + 4 > len) {
        s_stats.parse_failures++;
        return;
    }
    qend += 4;

    int verdict = inspect_answer(pkt, len);
    if (verdict != 0) {
        if (verdict < 0) {
            s_stats.parse_failures++;
            len = build_answer(pkt, len, qend, slot->client_id, slot->qtype, NULL, 2, out, sizeof(out));
        } else {
            s_stats.blocked_responses++;
            ESP_LOGW(TAG, "answer for %s pointed at Nintendo - sinkholed", name);
            len = build_sinkhole(pkt, len, qend, slot->client_id, slot->qtype, out, sizeof(out));
        }
        reply(srv, &slot->client, out, len);
        return;
    }
    wr16(pkt, slot->client_id);
    reply(srv, &slot->client, pkt, len);
}

static void dns_task(void *arg)
{
    static uint8_t pkt[MAX_PKT];
    int srv = -1, up = -1;

    for (;;) {
        if (srv < 0) {
            srv = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(DNS_PORT), .sin_addr.s_addr = htonl(INADDR_ANY)};
            if (srv < 0 || bind(srv, (struct sockaddr *)&a, sizeof(a)) < 0) {
                ESP_LOGE(TAG, "cannot bind :53");
                if (srv >= 0) {
                    close(srv);
                }
                srv = -1;
                vTaskDelay(pdMS_TO_TICKS(500));
                continue;
            }
        }
        if (up < 0) {
            up = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (up < 0) {
                vTaskDelay(pdMS_TO_TICKS(500));
                continue;
            }
        }
        s_alive_ms = now_ms();

        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(srv, &rf);
        FD_SET(up, &rf);
        struct timeval tv = {.tv_sec = 0, .tv_usec = 250000};
        int r = select((srv > up ? srv : up) + 1, &rf, NULL, NULL, &tv);
        if (r < 0) {
            close(srv);
            close(up);
            srv = up = -1;
            continue;
        }
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        if (r > 0 && FD_ISSET(srv, &rf)) {
            int n = recvfrom(srv, pkt, sizeof(pkt), 0, (struct sockaddr *)&from, &fl);
            if (n > 0) {
                handle_query(srv, up, pkt, n, &from);
            }
        }
        fl = sizeof(from);
        if (r > 0 && FD_ISSET(up, &rf)) {
            int n = recvfrom(up, pkt, sizeof(pkt), 0, (struct sockaddr *)&from, &fl);
            if (n > 0) {
                handle_upstream(srv, pkt, n, &from);
            }
        }
    }
}

esp_err_t nxb_dns_start(uint32_t ap_ip)
{
    s_ap_ip = ap_ip;
    s_alive_ms = now_ms();
    return xTaskCreatePinnedToCore(dns_task, "nxb_dns", 6144, NULL, 8, NULL, tskNO_AFFINITY) == pdPASS ? ESP_OK
                                                                                                   : ESP_FAIL;
}
