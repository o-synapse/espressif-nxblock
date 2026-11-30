#include "filter.h"

#include <string.h>

#include "blocklist.h"
#include "esp_log.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/inet_chksum.h"
#include "lwip/ip4.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/prot/ip.h"
#include "lwip/prot/ip4.h"
#include "lwip/tcpip.h"
#include "esp_timer.h"
#include "nvs.h"

static const char *TAG = "nxb_filter";

#define LEARNED_SLOTS 1024u
#define LEARNED_MAX   768u
#define NVS_NS        "nxb"
#define NVS_KEY_IPS   "learned"

static struct netif *s_ap;
static struct netif *s_sta;
static uint32_t s_ap_ip;
static uint32_t s_ap_mask;
static uint32_t s_probe_src;
static volatile bool s_ready;

static volatile bool s_killed = true;
static char s_kill_reason[96] = "booting";
static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;

static volatile uint32_t s_learned[LEARNED_SLOTS];
static volatile uint32_t s_learned_count;
static volatile bool s_learned_dirty;

static nxb_filter_stats_t s_stats;

#define NAT_SLOTS      48
#define NAT_UDP_TTL_MS 15000
#define NAT_TCP_TTL_MS 120000

typedef struct {
    uint32_t client;
    uint32_t orig;
    uint32_t t_ms;
    uint16_t cport;
    uint8_t proto;
    uint8_t used;
} nat_t;

static nat_t s_nat[NAT_SLOTS];
static netif_output_fn s_orig_output;

static struct {
    volatile bool armed;
    volatile bool got;
    volatile uint16_t id;
    volatile uint16_t sport;
    volatile nxb_verdict_t verdict;
    uint32_t server;
    uint32_t reply_src;
    uint16_t reply_sport;
    int len;
    uint8_t query[300];
    int qlen;
    uint8_t buf[600];
    SemaphoreHandle_t done;
} s_dnsp;

static struct {
    volatile bool armed;
    volatile uint16_t id;
    volatile nxb_verdict_t verdict;
    uint32_t dst;
    uint8_t proto;
    uint16_t dport;
    SemaphoreHandle_t done;
    SemaphoreHandle_t mutex;
    uint16_t next_id;
} s_probe;

static inline uint32_t hash_ip(uint32_t ip)
{
    ip ^= ip >> 16;
    ip *= 0x7feb352dU;
    ip ^= ip >> 15;
    return ip & (LEARNED_SLOTS - 1);
}

static bool learned_contains(uint32_t ip)
{
    if (ip == 0) {
        return false;
    }
    uint32_t h = hash_ip(ip);
    for (uint32_t i = 0; i < LEARNED_SLOTS; i++) {
        uint32_t v = s_learned[(h + i) & (LEARNED_SLOTS - 1)];
        if (v == ip) {
            return true;
        }
        if (v == 0) {
            return false;
        }
    }
    return false;
}

bool nxb_filter_learn_ip(uint32_t ip)
{
    uint8_t a = ip >> 24, b = (ip >> 16) & 0xff;
    if (ip == 0 || a == 0 || a == 10 || a == 127 || a >= 224 || (a == 192 && b == 168) ||
        (a == 172 && (b & 0xf0) == 16) || (a == 169 && b == 254) || (a == 100 && (b & 0xc0) == 64)) {
        return false;
    }
    if (learned_contains(ip) || nxb_ip_in_static_blocklist(ip)) {
        return false;
    }
    bool added = false;
    taskENTER_CRITICAL(&s_lock);
    if (s_learned_count < LEARNED_MAX) {
        uint32_t h = hash_ip(ip);
        for (uint32_t i = 0; i < LEARNED_SLOTS; i++) {
            volatile uint32_t *slot = &s_learned[(h + i) & (LEARNED_SLOTS - 1)];
            if (*slot == ip) {
                break;
            }
            if (*slot == 0) {
                *slot = ip;
                s_learned_count++;
                s_learned_dirty = true;
                added = true;
                break;
            }
        }
    }
    taskEXIT_CRITICAL(&s_lock);
    if (added) {
        ESP_LOGD(TAG, "learned Nintendo IP %u.%u.%u.%u (total %u)", (unsigned)(ip >> 24),
                 (unsigned)((ip >> 16) & 0xff), (unsigned)((ip >> 8) & 0xff), (unsigned)(ip & 0xff),
                 (unsigned)s_learned_count);
    }
    return added;
}

uint32_t nxb_filter_learned_count(void)
{
    return s_learned_count;
}

uint32_t nxb_filter_learned_at(uint32_t index)
{
    return s_learned[index & (LEARNED_SLOTS - 1)];
}

void nxb_filter_learned_persist(void)
{
    if (!s_learned_dirty) {
        return;
    }
    static uint32_t buf[LEARNED_MAX];
    uint32_t n = 0;
    for (uint32_t i = 0; i < LEARNED_SLOTS && n < LEARNED_MAX; i++) {
        if (s_learned[i]) {
            buf[n++] = s_learned[i];
        }
    }
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        if (nvs_set_blob(h, NVS_KEY_IPS, buf, n * sizeof(uint32_t)) == ESP_OK && nvs_commit(h) == ESP_OK) {
            s_learned_dirty = false;
        }
        nvs_close(h);
    }
}

static void learned_load(void)
{
    static uint32_t buf[LEARNED_MAX];
    size_t len = sizeof(buf);
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) {
        return;
    }
    if (nvs_get_blob(h, NVS_KEY_IPS, buf, &len) == ESP_OK) {
        for (size_t i = 0; i < len / sizeof(uint32_t); i++) {
            nxb_filter_learn_ip(buf[i]);
        }
    }
    nvs_close(h);
    s_learned_dirty = false;
    ESP_LOGI(TAG, "restored %u learned Nintendo IPs", (unsigned)s_learned_count);
}

bool nxb_ip_is_blocked(uint32_t ip)
{
    return nxb_ip_in_static_blocklist(ip) || learned_contains(ip);
}

void nxb_filter_kill(const char *reason)
{
    bool was = s_killed;
    s_killed = true;
    taskENTER_CRITICAL(&s_lock);
    strlcpy(s_kill_reason, reason ? reason : "unspecified", sizeof(s_kill_reason));
    taskEXIT_CRITICAL(&s_lock);
    if (!was) {
        ESP_LOGE(TAG, "INTERNET CUT: %s", reason ? reason : "unspecified");
    }
}

void nxb_filter_allow(void)
{
    if (s_killed) {
        ESP_LOGW(TAG, "internet restored (all checks passing)");
    }
    taskENTER_CRITICAL(&s_lock);
    s_kill_reason[0] = '\0';
    taskEXIT_CRITICAL(&s_lock);
    s_killed = false;
}

bool nxb_filter_is_killed(void)
{
    return s_killed;
}

const char *nxb_filter_kill_reason(void)
{
    return s_kill_reason;
}

void nxb_filter_get_stats(nxb_filter_stats_t *out)
{
    *out = s_stats;
}

static inline bool is_dns_port(uint16_t p)
{
    return p == 53 || p == 853 || p == 5353 || p == 8853 || p == 5053 || p == 9953;
}

nxb_verdict_t nxb_decide(uint32_t dst, uint8_t proto, bool have_ports, uint16_t dport)
{
    if (have_ports && proto == IP_PROTO_UDP && dport == 53) {
        return NXB_V_REDIRECT;
    }
    if (have_ports && proto == IP_PROTO_TCP && dport == 80 && nxb_ip_is_90dns(dst)) {
        return NXB_V_REDIRECT;
    }
    if (nxb_ip_is_blocked(dst)) {
        return NXB_V_DROP_NINTENDO;
    }
    if (nxb_ip_is_public_resolver(dst)) {
        return NXB_V_DROP_DNS_BYPASS;
    }
    if (have_ports && is_dns_port(dport)) {
        return NXB_V_DROP_DNS_BYPASS;
    }
    if (proto == 41 ) {
        return NXB_V_DROP_TUNNEL;
    }
    if (s_killed) {
        return NXB_V_DROP_KILL;
    }
    return NXB_V_PASS;
}

static inline bool is_local_dst(uint32_t dst)
{
    if (dst == s_ap_ip || dst == 0xFFFFFFFFu || (dst >> 28) == 0xE) {
        return true;
    }
    return (dst & s_ap_mask) == (s_ap_ip & s_ap_mask);
}

static int eat(struct pbuf *p)
{
    pbuf_free(p);
    return 1;
}

static inline uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static inline uint16_t get16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}
static inline void put16(uint8_t *p, uint16_t v)
{
    p[0] = v >> 8;
    p[1] = v & 0xff;
}

static uint16_t csum_fix(uint16_t hc, uint32_t from, uint32_t to)
{
    uint32_t s = (uint16_t)~hc;
    s += (uint16_t)~(from >> 16);
    s += (uint16_t)~(from & 0xffff);
    s += to >> 16;
    s += to & 0xffff;
    while (s >> 16) {
        s = (s & 0xffff) + (s >> 16);
    }
    return (uint16_t)~s;
}

static void rewrite_addr(uint8_t *ip, uint16_t hlen, uint8_t proto, bool is_src, uint32_t to)
{
    uint8_t *a = ip + (is_src ? 12 : 16);
    uint32_t from = ((uint32_t)a[0] << 24) | ((uint32_t)a[1] << 16) | ((uint32_t)a[2] << 8) | a[3];
    a[0] = to >> 24;
    a[1] = (to >> 16) & 0xff;
    a[2] = (to >> 8) & 0xff;
    a[3] = to & 0xff;
    put16(ip + 10, csum_fix(get16(ip + 10), from, to));
    uint8_t *l4 = ip + hlen;
    if (proto == IP_PROTO_UDP) {
        uint16_t c = get16(l4 + 6);
        if (c != 0) {
            c = csum_fix(c, from, to);
            put16(l4 + 6, c ? c : 0xFFFF);
        }
    } else {
        put16(l4 + 16, csum_fix(get16(l4 + 16), from, to));
    }
}

static nat_t *nat_find(uint8_t proto, uint32_t client, uint16_t cport)
{
    uint32_t t = now_ms();
    for (int i = 0; i < NAT_SLOTS; i++) {
        nat_t *e = &s_nat[i];
        if (e->used && e->proto == proto && e->client == client && e->cport == cport) {
            uint32_t ttl = proto == IP_PROTO_UDP ? NAT_UDP_TTL_MS : NAT_TCP_TTL_MS;
            if (t - e->t_ms > ttl) {
                e->used = 0;
                return NULL;
            }
            return e;
        }
    }
    return NULL;
}

static void nat_put(uint8_t proto, uint32_t client, uint16_t cport, uint32_t orig)
{
    uint32_t t = now_ms();
    nat_t *e = nat_find(proto, client, cport);
    if (!e) {
        nat_t *oldest = &s_nat[0];
        for (int i = 0; i < NAT_SLOTS; i++) {
            nat_t *c = &s_nat[i];
            uint32_t ttl = c->proto == IP_PROTO_UDP ? NAT_UDP_TTL_MS : NAT_TCP_TTL_MS;
            if (!c->used || t - c->t_ms > ttl) {
                e = c;
                break;
            }
            if (t - c->t_ms > t - oldest->t_ms) {
                oldest = c;
            }
        }
        if (!e) {
            e = oldest;
            s_stats.nat_evicted++;
        }
    }
    e->used = 1;
    e->proto = proto;
    e->client = client;
    e->cport = cport;
    e->orig = orig;
    e->t_ms = t;
}

static void nat_forget(uint8_t proto, uint32_t client, uint16_t cport)
{
    nat_t *e = nat_find(proto, client, cport);
    if (e) {
        e->used = 0;
    }
}

static err_t ap_output(struct netif *n, struct pbuf *p, const ip4_addr_t *ipaddr)
{
    if (p->len >= IP_HLEN) {
        uint8_t *ip = (uint8_t *)p->payload;
        uint16_t hlen = (uint16_t)((ip[0] & 0x0f) * 4);
        uint8_t proto = ip[9];
        uint32_t src = ((uint32_t)ip[12] << 24) | ((uint32_t)ip[13] << 16) | ((uint32_t)ip[14] << 8) | ip[15];
        uint32_t dst = ((uint32_t)ip[16] << 24) | ((uint32_t)ip[17] << 16) | ((uint32_t)ip[18] << 8) | ip[19];
        bool first = (get16(ip + 6) & IP_OFFMASK) == 0;
        uint16_t need = proto == IP_PROTO_TCP ? 20 : 8;
        if (src == s_ap_ip && first && hlen >= IP_HLEN && (proto == IP_PROTO_UDP || proto == IP_PROTO_TCP) &&
            p->len >= hlen + need) {
            uint8_t *l4 = ip + hlen;
            uint16_t sport = get16(l4), dport = get16(l4 + 2);
            if ((proto == IP_PROTO_UDP && sport == 53) || (proto == IP_PROTO_TCP && sport == 80)) {
                nat_t *e = nat_find(proto, dst, dport);
                if (e) {
                    rewrite_addr(ip, hlen, proto, true, e->orig);
                    e->t_ms = now_ms();
                    s_stats.replies_rewritten++;
                    src = e->orig;
                }
            }
            if (dst == s_probe_src) {
                if (s_dnsp.armed && proto == IP_PROTO_UDP && dport == s_dnsp.sport) {
                    int dl = (int)p->tot_len - hlen - 8;
                    if (dl > (int)sizeof(s_dnsp.buf)) {
                        dl = sizeof(s_dnsp.buf);
                    }
                    s_dnsp.len = dl > 0 ? pbuf_copy_partial(p, s_dnsp.buf, (u16_t)dl, hlen + 8) : 0;
                    s_dnsp.reply_src = src;
                    s_dnsp.reply_sport = sport;
                    s_dnsp.got = true;
                    s_dnsp.armed = false;
                    xSemaphoreGive(s_dnsp.done);
                }
            }
        }
        if (dst == s_probe_src) {
            return ERR_OK;
        }
    }
    return s_orig_output ? s_orig_output(n, p, ipaddr) : ERR_IF;
}

static void hook_output(void)
{
    if (s_ap && s_ap->output != ap_output && s_ap->output != NULL) {
        s_orig_output = s_ap->output;
        s_ap->output = ap_output;
        s_stats.output_rehooks++;
    }
}

static void rehook_cb(void *arg)
{
    (void)arg;
    hook_output();
}

bool nxb_filter_output_hooked(void)
{
    return s_ap && s_ap->output == ap_output && s_orig_output != NULL && s_orig_output != ap_output;
}

void nxb_filter_rehook(void)
{
    tcpip_callback(rehook_cb, NULL);
}

static int redirect(struct pbuf *p, uint16_t hlen, uint8_t proto, uint32_t src, uint32_t dst)
{
    uint8_t *ip = (uint8_t *)p->payload;
    uint16_t need = proto == IP_PROTO_TCP ? 20 : 8;
    bool fragmented = (get16(ip + 6) & (IP_OFFMASK | IP_MF)) != 0;
    if (fragmented || p->len < hlen + need) {
        s_stats.drop_malformed++;
        return eat(p);
    }
    uint16_t cport = get16(ip + hlen);
    nat_put(proto, src, cport, dst);
    rewrite_addr(ip, hlen, proto, false, s_ap_ip);
    uint32_t nd = ((uint32_t)ip[16] << 24) | ((uint32_t)ip[17] << 16) | ((uint32_t)ip[18] << 8) | ip[19];
    if (nd != s_ap_ip) {
        s_stats.drop_malformed++;
        return eat(p);
    }
    if (proto == IP_PROTO_UDP) {
        s_stats.dns_redirected++;
    } else {
        s_stats.http_redirected++;
    }
    return 0;
}

static int ap_ingress(struct pbuf *p)
{
    s_stats.ap_packets++;
    hook_output();
    if (p->len < IP_HLEN) {
        s_stats.drop_malformed++;
        return eat(p);
    }
    const struct ip_hdr *ih = (const struct ip_hdr *)p->payload;
    uint16_t hlen = IPH_HL_BYTES(ih);
    if (hlen < IP_HLEN || hlen > p->len) {
        s_stats.drop_malformed++;
        return eat(p);
    }
    uint32_t dst = lwip_ntohl(ih->dest.addr);
    uint32_t src = lwip_ntohl(ih->src.addr);
    uint8_t proto = IPH_PROTO(ih);
    bool first_frag = (lwip_ntohs(IPH_OFFSET(ih)) & IP_OFFMASK) == 0;
    bool l4 = (proto == IP_PROTO_TCP || proto == IP_PROTO_UDP);
    bool have_ports = first_frag && l4 && p->len >= hlen + 4;
    uint16_t dport = 0;
    if (have_ports) {
        const uint8_t *l4h = (const uint8_t *)p->payload + hlen;
        dport = (uint16_t)((l4h[2] << 8) | l4h[3]);
    }

    if (s_probe.armed && src == s_probe_src && IPH_TTL(ih) == 1 && lwip_ntohs(IPH_ID(ih)) == s_probe.id) {
        s_probe.verdict = is_local_dst(dst) ? NXB_V_LOCAL : nxb_decide(dst, proto, have_ports, dport);
        s_probe.armed = false;
        return eat(p);
    }

    bool dns_probe = s_dnsp.armed && src == s_probe_src && IPH_TTL(ih) == 1 && lwip_ntohs(IPH_ID(ih)) == s_dnsp.id;
    if (dns_probe) {
        s_dnsp.verdict = is_local_dst(dst) ? NXB_V_LOCAL : nxb_decide(dst, proto, have_ports, dport);
        if (s_dnsp.verdict != NXB_V_REDIRECT) {
            return eat(p);
        }
    }

    if (is_local_dst(dst)) {
        if (have_ports && dst == s_ap_ip && (proto == IP_PROTO_UDP || proto == IP_PROTO_TCP)) {
            const uint8_t *l4h = (const uint8_t *)p->payload + hlen;
            nat_forget(proto, src, (uint16_t)((l4h[0] << 8) | l4h[1]));
        }
        return 0;
    }
    s_stats.ap_forwarded++;

    if (first_frag && l4 && !have_ports) {
        s_stats.drop_malformed++;
        return eat(p);
    }

    switch (nxb_decide(dst, proto, have_ports, dport)) {
    case NXB_V_PASS:
        return 0;
    case NXB_V_REDIRECT:
        return redirect(p, hlen, proto, src, dst);
    case NXB_V_DROP_NINTENDO:
        s_stats.drop_nintendo++;
        break;
    case NXB_V_DROP_DNS_BYPASS:
        s_stats.drop_dns_bypass++;
        break;
    case NXB_V_DROP_TUNNEL:
        s_stats.drop_tunnel++;
        break;
    default:
        s_stats.drop_kill++;
        break;
    }
    return eat(p);
}

static int sta_ingress(struct pbuf *p)
{
    if (p->len < IP_HLEN) {
        return 0;
    }
    const struct ip_hdr *ih = (const struct ip_hdr *)p->payload;
    if (nxb_ip_is_blocked(lwip_ntohl(ih->src.addr))) {
        s_stats.inbound_nintendo++;
        return eat(p);
    }
    return 0;
}

int nxb_ip4_input_hook(struct pbuf *p, struct netif *inp)
{
    if (!s_ready) {
        if (inp && inp->name[0] == 'l' && inp->name[1] == 'o') {
            return 0;
        }
        return eat(p);
    }
    if (inp == s_ap) {
        return ap_ingress(p);
    }
    if (inp == s_sta) {
        return sta_ingress(p);
    }
    return 0;
}

static void probe_inject_cb(void *arg)
{
    (void)arg;
    struct pbuf *p = pbuf_alloc(PBUF_RAW, IP_HLEN + 8, PBUF_RAM);
    if (p != NULL) {
        memset(p->payload, 0, IP_HLEN + 8);
        struct ip_hdr *ih = (struct ip_hdr *)p->payload;
        IPH_VHL_SET(ih, 4, IP_HLEN / 4);
        IPH_LEN_SET(ih, lwip_htons(IP_HLEN + 8));
        IPH_ID_SET(ih, lwip_htons(s_probe.id));
        IPH_OFFSET_SET(ih, 0);
        IPH_TTL_SET(ih, 1);
        IPH_PROTO_SET(ih, s_probe.proto);
        ih->src.addr = lwip_htonl(s_probe_src);
        ih->dest.addr = lwip_htonl(s_probe.dst);
        IPH_CHKSUM_SET(ih, 0);
        IPH_CHKSUM_SET(ih, inet_chksum(ih, IP_HLEN));
        uint8_t *l4 = (uint8_t *)p->payload + IP_HLEN;
        l4[0] = 0xC3;
        l4[1] = 0x50;
        l4[2] = (uint8_t)(s_probe.dport >> 8);
        l4[3] = (uint8_t)(s_probe.dport & 0xff);
        ip4_input(p, s_ap);
    }
    xSemaphoreGive(s_probe.done);
}

nxb_verdict_t nxb_filter_probe(uint32_t dst, uint8_t proto, uint16_t dport, uint32_t timeout_ms)
{
    if (!s_ready || s_ap == NULL) {
        return NXB_V_NONE;
    }
    nxb_verdict_t v = NXB_V_NONE;
    if (xSemaphoreTake(s_probe.mutex, pdMS_TO_TICKS(timeout_ms)) != pdTRUE) {
        return NXB_V_NONE;
    }
    xSemaphoreTake(s_probe.done, 0);
    s_probe.dst = dst;
    s_probe.proto = proto;
    s_probe.dport = dport;
    s_probe.id = ++s_probe.next_id;
    s_probe.verdict = NXB_V_NONE;
    s_probe.armed = true;
    if (tcpip_callback(probe_inject_cb, NULL) == ERR_OK &&
        xSemaphoreTake(s_probe.done, pdMS_TO_TICKS(timeout_ms)) == pdTRUE) {
        v = s_probe.verdict;
    }
    s_probe.armed = false;
    xSemaphoreGive(s_probe.mutex);
    return v;
}

static uint32_t sum16(const uint8_t *d, int n, uint32_t s)
{
    for (int i = 0; i + 1 < n; i += 2) {
        s += (uint32_t)((d[i] << 8) | d[i + 1]);
    }
    if (n & 1) {
        s += (uint32_t)(d[n - 1] << 8);
    }
    return s;
}

static void dns_probe_inject_cb(void *arg)
{
    (void)arg;
    uint16_t ulen = (uint16_t)(8 + s_dnsp.qlen);
    struct pbuf *p = pbuf_alloc(PBUF_RAW, IP_HLEN + ulen, PBUF_RAM);
    if (p == NULL) {
        return;
    }
    uint8_t *ip = (uint8_t *)p->payload;
    memset(ip, 0, IP_HLEN + 8);
    struct ip_hdr *ih = (struct ip_hdr *)ip;
    IPH_VHL_SET(ih, 4, IP_HLEN / 4);
    IPH_LEN_SET(ih, lwip_htons(IP_HLEN + ulen));
    IPH_ID_SET(ih, lwip_htons(s_dnsp.id));
    IPH_OFFSET_SET(ih, 0);
    IPH_TTL_SET(ih, 1);
    IPH_PROTO_SET(ih, IP_PROTO_UDP);
    ih->src.addr = lwip_htonl(s_probe_src);
    ih->dest.addr = lwip_htonl(s_dnsp.server);
    IPH_CHKSUM_SET(ih, 0);
    IPH_CHKSUM_SET(ih, inet_chksum(ih, IP_HLEN));
    uint8_t *u = ip + IP_HLEN;
    put16(u, s_dnsp.sport);
    put16(u + 2, 53);
    put16(u + 4, ulen);
    memcpy(u + 8, s_dnsp.query, s_dnsp.qlen);
    uint32_t cs = sum16(ip + 12, 8, 0) + IP_PROTO_UDP + ulen;
    cs = sum16(u, ulen, cs);
    while (cs >> 16) {
        cs = (cs & 0xffff) + (cs >> 16);
    }
    uint16_t c = (uint16_t)~cs;
    put16(u + 6, c ? c : 0xFFFF);
    ip4_input(p, s_ap);
}

int nxb_filter_dns_probe(uint32_t server, const uint8_t *query, int qlen, uint8_t *resp, int resp_max,
                         uint32_t timeout_ms, nxb_verdict_t *verdict)
{
    if (verdict) {
        *verdict = NXB_V_NONE;
    }
    if (!s_ready || s_ap == NULL || qlen <= 0 || qlen > (int)sizeof(s_dnsp.query)) {
        return -1;
    }
    if (xSemaphoreTake(s_probe.mutex, pdMS_TO_TICKS(timeout_ms)) != pdTRUE) {
        return -1;
    }
    xSemaphoreTake(s_dnsp.done, 0);
    memcpy(s_dnsp.query, query, qlen);
    s_dnsp.qlen = qlen;
    s_dnsp.server = server;
    s_dnsp.sport = (uint16_t)(20000 + (esp_random() % 40000));
    s_dnsp.id = ++s_probe.next_id;
    s_dnsp.verdict = NXB_V_NONE;
    s_dnsp.got = false;
    s_dnsp.armed = true;
    int r = -3;
    if (tcpip_callback(dns_probe_inject_cb, NULL) == ERR_OK) {
        xSemaphoreTake(s_dnsp.done, pdMS_TO_TICKS(timeout_ms));
    }
    s_dnsp.armed = false;
    vTaskDelay(1);
    if (verdict) {
        *verdict = s_dnsp.verdict;
    }
    if (s_dnsp.verdict != NXB_V_REDIRECT) {
        r = -2;
    } else if (s_dnsp.got) {
        if (s_dnsp.reply_src != server || s_dnsp.reply_sport != 53) {
            r = -4;
        } else {
            r = s_dnsp.len < resp_max ? s_dnsp.len : resp_max;
            memcpy(resp, s_dnsp.buf, r);
        }
    }
    xSemaphoreGive(s_probe.mutex);
    return r;
}

void nxb_filter_init(void)
{
    s_dnsp.done = xSemaphoreCreateBinary();
    s_probe.done = xSemaphoreCreateBinary();
    s_probe.mutex = xSemaphoreCreateMutex();
    s_probe.next_id = (uint16_t)esp_random();
    learned_load();
}

void nxb_filter_set_netifs(struct netif *ap, struct netif *sta, uint32_t ap_ip, uint32_t ap_mask)
{
    s_ap = ap;
    s_sta = sta;
    s_ap_ip = ap_ip;
    s_ap_mask = ap_mask;
    s_probe_src = (ap_ip & ap_mask) | NXB_PROBE_HOST_OCTET;
    s_ready = true;
    nxb_filter_rehook();
}
