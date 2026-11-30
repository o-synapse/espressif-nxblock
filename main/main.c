#include "dns_server.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_system.h"
#include "filter.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "guard.h"
#include "health.h"
#include "nvs_flash.h"
#include "portal.h"
#include "wifi.h"

static const char *TAG = "nxblock";

#if CONFIG_IDF_TARGET_ESP32 || CONFIG_IDF_TARGET_ESP32S2 || CONFIG_IDF_TARGET_ESP32S3
#define RESET_GPIO    GPIO_NUM_0
#else
#define RESET_GPIO    GPIO_NUM_9
#endif
#define RESET_HOLD_MS 5000

static void button_task(void *arg)
{
    gpio_config_t io = {.pin_bit_mask = 1ULL << RESET_GPIO, .mode = GPIO_MODE_INPUT, .pull_up_en = 1};
    gpio_config(&io);
    uint32_t held = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(100));
        held = gpio_get_level(RESET_GPIO) == 0 ? held + 100 : 0;
        if (held >= RESET_HOLD_MS) {
            ESP_LOGW(TAG, "BOOT held - forgetting Wi-Fi settings");
            nxb_wifi_forget();
            nxb_wifi_set_ap_password("");
            nxb_portal_reset_admin();
            vTaskDelay(pdMS_TO_TICKS(300));
            esp_restart();
        }
    }
}

void app_main(void)
{
    esp_err_t e = nvs_flash_init();
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        e = nvs_flash_init();
    }
    ESP_ERROR_CHECK(e);
    nxb_health_init();

    nxb_filter_init();
    ESP_ERROR_CHECK(nxb_wifi_start());
    ESP_ERROR_CHECK(nxb_dns_start(NXB_AP_IP));
    ESP_ERROR_CHECK(nxb_portal_start());
    ESP_ERROR_CHECK(nxb_guard_start());
    nxb_health_start();
    xTaskCreate(button_task, "nxb_btn", 3072, NULL, 2, NULL);
    ESP_LOGI(TAG, "running - join \"%s\" and open http://192.168.4.1", NXB_AP_SSID_DEFAULT);
}
