#pragma once
#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"
#include "esp_netif.h"
#include "esp_wifi_types.h"

#define NXB_AP_SSID_DEFAULT "nxblock"
#define NXB_AP_IP           0xC0A80401u
#define NXB_AP_MASK         0xFFFFFF00u

esp_err_t nxb_wifi_start(void);

esp_netif_t *nxb_wifi_ap_netif(void);
esp_netif_t *nxb_wifi_sta_netif(void);

bool nxb_wifi_has_credentials(void);
bool nxb_wifi_sta_connected(void);
uint32_t nxb_wifi_sta_ip(void);
const char *nxb_wifi_sta_ssid(void);
int8_t nxb_wifi_sta_rssi(void);
uint32_t nxb_wifi_ap_clients(void);

esp_err_t nxb_wifi_connect(const char *ssid, const char *pass);
esp_err_t nxb_wifi_forget(void);
esp_err_t nxb_wifi_set_ap_password(const char *pass);
bool nxb_wifi_ap_has_password(void);

wifi_ap_record_t *nxb_wifi_scan(uint16_t *n);

void nxb_wifi_set_routing(bool on);
bool nxb_wifi_routing_enabled(void);

bool nxb_wifi_dhcp_dns_ok(void);
