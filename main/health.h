#pragma once

#include <stdbool.h>
#include <stdint.h>

#define NXB_TEMP_HOT_C 80.0f

typedef struct {
    bool temp_ok;
    float temp_c;
    float temp_min_c;
    float temp_max_c;
    uint32_t uptime_s;
    uint32_t heap_free;
    uint32_t heap_min;
    const char *reset_reason;
    bool reset_abnormal;
    uint32_t boots;
    uint32_t abnormal_resets;
    const char *last_abnormal;
} nxb_health_t;

void nxb_health_init(void);
void nxb_health_start(void);
void nxb_health_get(nxb_health_t *out);
