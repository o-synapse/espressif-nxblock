#include "wifi.h"

#include <string.h>

#include "dhcpserver/dhcpserver.h"
#include "dns_server.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif_net_stack.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "filter.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/ip4_addr.h"
#include "lwip/netif.h"
#include "nvs.h"

static const char *TAG = "nxb_wifi";

#define NVS_NS        "nxbwifi"
#define K_SSID        "ssid"
#define K_PASS        "pass"
#define K_APPASS      "appass"

static esp_netif_t *s_ap;
static esp_netif_t *s_sta;
static char s_ssid[33];
static char s_pass[65];
static char s_ap_pass[65];
static volatile bool s_sta_up;
static volatile uint32_t s_sta_ip;
static volatile bool s_routing;
static volatile bool s_scanning;
static esp_timer_handle_t s_reconnect_timer;
static SemaphoreHandle_t s_lock;
static uint32_t s_backoff_ms = 1000;

esp_netif_t *nxb_wifi_ap_netif(void)
{
    return s_ap;
}
esp_netif_t *nxb_wifi_sta_netif(void)
{
    return s_sta;
}
bool nxb_wifi_has_credentials(void)
{
    return s_ssid[0] != '\0';
}
bool nxb_wifi_sta_connected(void)
{
    return s_sta_up && s_sta_ip != 0;
}
uint32_t nxb_wifi_sta_ip(void)
{
    return s_sta_ip;
}
const char *nxb_wifi_sta_ssid(void)
{
    return s_ssid;
}
static bool napt_active(void)
{
    struct netif *n = s_ap ? esp_netif_get_netif_impl(s_ap) : NULL;
    return n && n->napt;
}

bool nxb_wifi_routing_enabled(void)
{
    return s_routing || napt_active();
}
bool nxb_wifi_ap_has_password(void)
{
    return s_ap_pass[0] != '\0';
}

int8_t nxb_wifi_sta_rssi(void)
{
    wifi_ap_record_t r;
    return (nxb_wifi_sta_connected() && esp_wifi_sta_get_ap_info(&r) == ESP_OK) ? r.rssi : 0;
}

uint32_t nxb_wifi_ap_clients(void)
{
    wifi_sta_list_t l;
    return esp_wifi_ap_get_sta_list(&l) == ESP_OK ? (uint32_t)l.num : 0;
}

void nxb_wifi_set_routing(bool on)
{
    if (on) {
        if (!nxb_wifi_sta_connected() || nxb_filter_is_killed()) {
            on = false;
        }
    }
    if (on == s_routing) {
        if (!on) {
            esp_netif_napt_disable(s_ap);
            return;
        }
        if (napt_active()) {
            return;
        }
        ESP_LOGW(TAG, "NAPT was reset by the stack - re-enabling");
        s_routing = false;
    }
    if (on) {
        if (esp_netif_napt_enable(s_ap) == ESP_OK) {
            s_routing = true;
            ESP_LOGI(TAG, "routing ON");
        }
    } else {
        s_routing = false;
        esp_netif_napt_disable(s_ap);
        ESP_LOGW(TAG, "routing OFF");
    }
}

static void cut_uplink(const char *why)
{
    nxb_filter_kill(why);
    s_routing = true;
    nxb_wifi_set_routing(false);
    nxb_dns_set_upstream(0);
}

static void apply_sta_config(void)
{
    wifi_config_t c = {0};
    strlcpy((char *)c.sta.ssid, s_ssid, sizeof(c.sta.ssid));
    strlcpy((char *)c.sta.password, s_pass, sizeof(c.sta.password));
    c.sta.threshold.authmode = s_pass[0] ? WIFI_AUTH_WEP : WIFI_AUTH_OPEN;
    c.sta.pmf_cfg.capable = true;
    c.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    c.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    esp_wifi_set_config(WIFI_IF_STA, &c);
}

static void apply_ap_config(void)
{
    wifi_config_t c = {0};
    strlcpy((char *)c.ap.ssid, NXB_AP_SSID_DEFAULT, sizeof(c.ap.ssid));
    c.ap.ssid_len = strlen(NXB_AP_SSID_DEFAULT);
    c.ap.channel = 1;
    c.ap.max_connection = 8;
    if (s_ap_pass[0]) {
        strlcpy((char *)c.ap.password, s_ap_pass, sizeof(c.ap.password));
        c.ap.authmode = WIFI_AUTH_WPA2_PSK;
        c.ap.pmf_cfg.capable = true;
    } else {
        c.ap.authmode = WIFI_AUTH_OPEN;
    }
    esp_wifi_set_config(WIFI_IF_AP, &c);
}

static void reconnect_cb(void *arg)
{
    if (nxb_wifi_has_credentials() && !s_scanning && !s_sta_up) {
        esp_wifi_connect();
    }
}

static void schedule_reconnect(void)
{
    esp_timer_stop(s_reconnect_timer);
    esp_timer_start_once(s_reconnect_timer, (uint64_t)s_backoff_ms * 1000);
    s_backoff_ms = s_backoff_ms < 30000 ? s_backoff_ms * 2 : 30000;
}

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT) {
        switch (id) {
        case WIFI_EVENT_STA_START:
            if (nxb_wifi_has_credentials()) {
                esp_wifi_connect();
            }
            break;
        case WIFI_EVENT_STA_CONNECTED:
            s_sta_up = true;
            break;
        case WIFI_EVENT_STA_DISCONNECTED: {
            wifi_event_sta_disconnected_t *d = data;
            bool was = s_sta_up;
            s_sta_up = false;
            s_sta_ip = 0;
            cut_uplink("uplink lost");
            if (was) {
                ESP_LOGW(TAG, "uplink disconnected (reason %d)", d ? d->reason : -1);
            }
            schedule_reconnect();
            break;
        }
        case WIFI_EVENT_AP_STACONNECTED: {
            wifi_event_ap_staconnected_t *e = data;
            ESP_LOGI(TAG, "client " MACSTR " joined", MAC2STR(e->mac));
            break;
        }
        default:
            break;
        }
    } else if (base == IP_EVENT) {
        if (id == IP_EVENT_STA_GOT_IP) {
            ip_event_got_ip_t *e = data;
            s_backoff_ms = 1000;
            esp_netif_dns_info_t dns = {0};
            uint32_t up = 0;
            if (esp_netif_get_dns_info(s_sta, ESP_NETIF_DNS_MAIN, &dns) == ESP_OK &&
                dns.ip.type == ESP_IPADDR_TYPE_V4) {
                up = lwip_ntohl(dns.ip.u_addr.ip4.addr);
            }
            if (up == 0) {
                up = lwip_ntohl(e->ip_info.gw.addr);
            }
            if (nxb_ip_is_blocked(up)) {
                up = lwip_ntohl(e->ip_info.gw.addr);
            }
            nxb_dns_set_upstream(up);
            s_sta_ip = lwip_ntohl(e->ip_info.ip.addr);
            esp_netif_set_default_netif(s_sta);
            ESP_LOGI(TAG, "uplink up: ip " IPSTR " dns %d.%d.%d.%d", IP2STR(&e->ip_info.ip), (int)(up >> 24),
                     (int)((up >> 16) & 0xff), (int)((up >> 8) & 0xff), (int)(up & 0xff));
        } else if (id == IP_EVENT_STA_LOST_IP) {
            s_sta_ip = 0;
            cut_uplink("uplink lost IP");
        }
    }
}

static void nvs_load(void)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) {
        return;
    }
    size_t l = sizeof(s_ssid);
    if (nvs_get_str(h, K_SSID, s_ssid, &l) != ESP_OK) {
        s_ssid[0] = 0;
    }
    l = sizeof(s_pass);
    if (nvs_get_str(h, K_PASS, s_pass, &l) != ESP_OK) {
        s_pass[0] = 0;
    }
    l = sizeof(s_ap_pass);
    if (nvs_get_str(h, K_APPASS, s_ap_pass, &l) != ESP_OK || strlen(s_ap_pass) < 8) {
        s_ap_pass[0] = 0;
    }
    nvs_close(h);
}

static esp_err_t nvs_save(const char *k, const char *v)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) {
        return e;
    }
    e = (v && v[0]) ? nvs_set_str(h, k, v) : nvs_erase_key(h, k);
    if (e == ESP_ERR_NVS_NOT_FOUND) {
        e = ESP_OK;
    }
    if (e == ESP_OK) {
        e = nvs_commit(h);
    }
    nvs_close(h);
    return e;
}

esp_err_t nxb_wifi_connect(const char *ssid, const char *pass)
{
    if (!ssid || !ssid[0] || strlen(ssid) > 32 || (pass && strlen(pass) > 64)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (pass && pass[0] && strlen(pass) < 8) {
        return ESP_ERR_INVALID_ARG;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    strlcpy(s_ssid, ssid, sizeof(s_ssid));
    strlcpy(s_pass, pass ? pass : "", sizeof(s_pass));
    esp_err_t e = nvs_save(K_SSID, s_ssid);
    if (e == ESP_OK) {
        e = nvs_save(K_PASS, s_pass);
    }
    cut_uplink("changing uplink");
    esp_wifi_disconnect();
    apply_sta_config();
    s_backoff_ms = 1000;
    esp_wifi_connect();
    xSemaphoreGive(s_lock);
    return e;
}

esp_err_t nxb_wifi_forget(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_ssid[0] = 0;
    s_pass[0] = 0;
    nvs_save(K_SSID, NULL);
    nvs_save(K_PASS, NULL);
    cut_uplink("uplink forgotten");
    esp_wifi_disconnect();
    apply_sta_config();
    xSemaphoreGive(s_lock);
    return ESP_OK;
}

esp_err_t nxb_wifi_set_ap_password(const char *pass)
{
    if (pass && pass[0] && (strlen(pass) < 8 || strlen(pass) > 63)) {
        return ESP_ERR_INVALID_ARG;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    strlcpy(s_ap_pass, pass ? pass : "", sizeof(s_ap_pass));
    esp_err_t e = nvs_save(K_APPASS, s_ap_pass);
    apply_ap_config();
    xSemaphoreGive(s_lock);
    return e;
}

wifi_ap_record_t *nxb_wifi_scan(uint16_t *n)
{
    *n = 0;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_scanning = true;
    if (!s_sta_up) {
        esp_timer_stop(s_reconnect_timer);
        esp_wifi_disconnect();
    }
    wifi_scan_config_t sc = {.show_hidden = false};
    esp_err_t e = ESP_FAIL;
    for (int i = 0; i < 3 && e != ESP_OK; i++) {
        e = esp_wifi_scan_start(&sc, true);
        if (e != ESP_OK) {
            vTaskDelay(pdMS_TO_TICKS(300));
        }
    }
    wifi_ap_record_t *recs = NULL;
    if (e == ESP_OK) {
        uint16_t cnt = 0;
        esp_wifi_scan_get_ap_num(&cnt);
        if (cnt > 30) {
            cnt = 30;
        }
        recs = calloc(cnt ? cnt : 1, sizeof(*recs));
        if (recs && esp_wifi_scan_get_ap_records(&cnt, recs) == ESP_OK) {
            *n = cnt;
        }
    } else {
        ESP_LOGW(TAG, "scan failed: %s", esp_err_to_name(e));
    }
    s_scanning = false;
    if (!s_sta_up && nxb_wifi_has_credentials()) {
        s_backoff_ms = 1000;
        schedule_reconnect();
    }
    xSemaphoreGive(s_lock);
    return recs;
}

bool nxb_wifi_dhcp_dns_ok(void)
{
    esp_netif_dns_info_t d = {0};
    if (esp_netif_get_dns_info(s_ap, ESP_NETIF_DNS_MAIN, &d) != ESP_OK) {
        return false;
    }
    if (d.ip.type != ESP_IPADDR_TYPE_V4 || lwip_ntohl(d.ip.u_addr.ip4.addr) != NXB_AP_IP) {
        return false;
    }
    uint8_t offer = 0;
    if (esp_netif_dhcps_option(s_ap, ESP_NETIF_OP_GET, ESP_NETIF_DOMAIN_NAME_SERVER, &offer, sizeof(offer)) !=
        ESP_OK) {
        return false;
    }
    return offer != 0;
}

static void configure_dhcp_server(void)
{
    esp_netif_dhcps_stop(s_ap);
    esp_netif_ip_info_t ip = {0};
    ip.ip.addr = lwip_htonl(NXB_AP_IP);
    ip.gw.addr = lwip_htonl(NXB_AP_IP);
    ip.netmask.addr = lwip_htonl(NXB_AP_MASK);
    ESP_ERROR_CHECK(esp_netif_set_ip_info(s_ap, &ip));

    dhcps_lease_t lease = {.enable = true};
    lease.start_ip.addr = lwip_htonl((NXB_AP_IP & NXB_AP_MASK) | 10);
    lease.end_ip.addr = lwip_htonl((NXB_AP_IP & NXB_AP_MASK) | 100);
    ESP_ERROR_CHECK(esp_netif_dhcps_option(s_ap, ESP_NETIF_OP_SET, ESP_NETIF_REQUESTED_IP_ADDRESS, &lease,
                                           sizeof(lease)));

    uint8_t offer = OFFER_DNS;
    ESP_ERROR_CHECK(esp_netif_dhcps_option(s_ap, ESP_NETIF_OP_SET, ESP_NETIF_DOMAIN_NAME_SERVER, &offer,
                                           sizeof(offer)));
    esp_netif_dns_info_t dns = {0};
    dns.ip.type = ESP_IPADDR_TYPE_V4;
    dns.ip.u_addr.ip4.addr = lwip_htonl(NXB_AP_IP);
    ESP_ERROR_CHECK(esp_netif_set_dns_info(s_ap, ESP_NETIF_DNS_MAIN, &dns));
    ESP_ERROR_CHECK(esp_netif_dhcps_start(s_ap));
}

esp_err_t nxb_wifi_start(void)
{
    s_lock = xSemaphoreCreateMutex();
    nvs_load();

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    s_ap = esp_netif_create_default_wifi_ap();
    s_sta = esp_netif_create_default_wifi_sta();

    nxb_filter_set_netifs(esp_netif_get_netif_impl(s_ap), esp_netif_get_netif_impl(s_sta), NXB_AP_IP, NXB_AP_MASK);

    configure_dhcp_server();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));

    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_LOST_IP, on_event, NULL));

    esp_timer_create_args_t ta = {.callback = reconnect_cb, .name = "nxb_reconn"};
    ESP_ERROR_CHECK(esp_timer_create(&ta, &s_reconnect_timer));

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    apply_ap_config();
    apply_sta_config();
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_LOGI(TAG, "hotspot \"%s\" up at 192.168.4.1 (%s)", NXB_AP_SSID_DEFAULT,
             s_ap_pass[0] ? "WPA2" : "open");
    return ESP_OK;
}
