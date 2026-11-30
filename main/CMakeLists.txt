idf_component_register(
    SRCS "main.c" "blocklist.c" "filter.c" "dns_server.c" "wifi.c" "portal.c" "guard.c" "health.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES esp_wifi esp_netif esp_event nvs_flash esp_http_server lwip esp_timer driver esp_rom mbedtls
)
