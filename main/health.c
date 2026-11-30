#include "health.h"

#include "soc/soc_caps.h"
#if SOC_TEMP_SENSOR_SUPPORTED
#include "driver/temperature_sensor.h"
#endif
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"

static const char *TAG = "nxb_health";

#define NS              "nxbhealth"
#define SAMPLE_MS       5000
#define LOG_EVERY       12

#if SOC_TEMP_SENSOR_SUPPORTED
static temperature_sensor_handle_t s_tsens;
#endif
static volatile bool s_temp_ok;
static volatile float s_temp, s_tmin, s_tmax;
static esp_reset_reason_t s_reason;
static uint32_t s_boots, s_abnormal;
static uint8_t s_last_abnormal = ESP_RST_UNKNOWN;

static const char *reason_str(esp_reset_reason_t r)
{
    switch (r) {
    case ESP_RST_POWERON:   return "power on";
    case ESP_RST_EXT:       return "external reset pin";
    case ESP_RST_SW:        return "software restart";
    case ESP_RST_PANIC:     return "crash (panic)";
    case ESP_RST_INT_WDT:   return "interrupt watchdog";
    case ESP_RST_TASK_WDT:  return "task watchdog";
    case ESP_RST_WDT:       return "watchdog";
    case ESP_RST_DEEPSLEEP: return "wake from deep sleep";
    case ESP_RST_BROWNOUT:  return "brownout (power dipped)";
    case ESP_RST_SDIO:      return "SDIO reset";
    case ESP_RST_USB:       return "USB reset (flashing/serial)";
    case ESP_RST_JTAG:      return "JTAG reset";
    case ESP_RST_EFUSE:     return "eFuse error";
    case ESP_RST_PWR_GLITCH:return "power glitch";
    case ESP_RST_CPU_LOCKUP:return "CPU lockup";
    default:                return "unknown";
    }
}

static bool is_abnormal(esp_reset_reason_t r)
{
    switch (r) {
    case ESP_RST_PANIC:
    case ESP_RST_INT_WDT:
    case ESP_RST_TASK_WDT:
    case ESP_RST_WDT:
    case ESP_RST_BROWNOUT:
    case ESP_RST_PWR_GLITCH:
    case ESP_RST_CPU_LOCKUP:
    case ESP_RST_EFUSE:
        return true;
    default:
        return false;
    }
}

void nxb_health_init(void)
{
    s_reason = esp_reset_reason();
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_get_u32(h, "boots", &s_boots);
        nvs_get_u32(h, "abn", &s_abnormal);
        nvs_get_u8(h, "lastabn", &s_last_abnormal);
        s_boots++;
        if (is_abnormal(s_reason)) {
            s_abnormal++;
            s_last_abnormal = (uint8_t)s_reason;
        }
        nvs_set_u32(h, "boots", s_boots);
        nvs_set_u32(h, "abn", s_abnormal);
        nvs_set_u8(h, "lastabn", s_last_abnormal);
        nvs_commit(h);
        nvs_close(h);
    }
    if (is_abnormal(s_reason)) {
        ESP_LOGW(TAG, "last restart was abnormal: %s (abnormal restarts so far: %lu)", reason_str(s_reason),
                 (unsigned long)s_abnormal);
    } else {
        ESP_LOGI(TAG, "boot #%lu, reset reason: %s", (unsigned long)s_boots, reason_str(s_reason));
    }
}

static void sample(void)
{
#if SOC_TEMP_SENSOR_SUPPORTED
    float t;
    if (!s_tsens || temperature_sensor_get_celsius(s_tsens, &t) != ESP_OK) {
        return;
    }
    if (!s_temp_ok) {
        s_tmin = s_tmax = t;
    }
    s_temp = t;
    if (t < s_tmin) {
        s_tmin = t;
    }
    if (t > s_tmax) {
        s_tmax = t;
    }
    s_temp_ok = true;
#endif
}

static void health_task(void *arg)
{
    (void)arg;
    bool hot = false;
    for (unsigned n = 0;; n++) {
        sample();
        if (s_temp_ok) {
            if (!hot && s_temp > NXB_TEMP_HOT_C) {
                hot = true;
                ESP_LOGW(TAG, "chip is HOT: %.1f C", (double)s_temp);
            } else if (hot && s_temp < NXB_TEMP_HOT_C - 5.0f) {
                hot = false;
                ESP_LOGW(TAG, "chip temperature back to normal: %.1f C", (double)s_temp);
            }
        }
        if (n % LOG_EVERY == 0) {
            nxb_health_t hs;
            nxb_health_get(&hs);
            ESP_LOGI(TAG, "chip %.1f C (min %.1f, max %.1f) | heap %lu free, %lu lowest | up %lus",
                     (double)hs.temp_c, (double)hs.temp_min_c, (double)hs.temp_max_c, (unsigned long)hs.heap_free,
                     (unsigned long)hs.heap_min, (unsigned long)hs.uptime_s);
        }
        vTaskDelay(pdMS_TO_TICKS(SAMPLE_MS));
    }
}

void nxb_health_start(void)
{
#if SOC_TEMP_SENSOR_SUPPORTED
    temperature_sensor_config_t cfg = TEMPERATURE_SENSOR_CONFIG_DEFAULT(20, 100);
    if (temperature_sensor_install(&cfg, &s_tsens) != ESP_OK || temperature_sensor_enable(s_tsens) != ESP_OK) {
        ESP_LOGE(TAG, "temperature sensor unavailable");
        s_tsens = NULL;
    }
#else
    ESP_LOGI(TAG, "this chip has no temperature sensor");
#endif
    xTaskCreate(health_task, "nxb_health", 3072, NULL, 1, NULL);
}

void nxb_health_get(nxb_health_t *out)
{
    out->temp_ok = s_temp_ok;
    out->temp_c = s_temp;
    out->temp_min_c = s_tmin;
    out->temp_max_c = s_tmax;
    out->uptime_s = (uint32_t)(esp_timer_get_time() / 1000000);
    out->heap_free = esp_get_free_heap_size();
    out->heap_min = esp_get_minimum_free_heap_size();
    out->reset_reason = reason_str(s_reason);
    out->reset_abnormal = is_abnormal(s_reason);
    out->boots = s_boots;
    out->abnormal_resets = s_abnormal;
    out->last_abnormal = s_abnormal ? reason_str((esp_reset_reason_t)s_last_abnormal) : "";
}
