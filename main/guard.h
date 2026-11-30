#pragma once
#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

typedef struct {
    bool internet_allowed;
    char reason[96];
    char last_failure[96];
    uint32_t cycles;
    uint32_t checks_run;
    uint32_t checks_failed;
    uint32_t clean_streak;
    uint32_t last_cycle_ms;
    uint32_t reach_tests;
    uint32_t reach_blocked;
    uint32_t learned_ips;
} nxb_guard_status_t;

esp_err_t nxb_guard_start(void);
void nxb_guard_get_status(nxb_guard_status_t *out);
