// SPDX-License-Identifier: Apache-2.0
#include "lwip/opt.h"
#include "lwip/sys.h"

#include <stdint.h>
#include <stdlib.h>
#include <time.h>

#if defined(__linux__) || defined(__ANDROID__)
#include <sys/random.h>
#endif

u32_t sys_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    uint64_t ms = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    return (u32_t)(ms & 0xffffffffULL);
}

uint32_t uims_lwip_rand(void) {
    uint32_t val = 0;
#if defined(__linux__) || defined(__ANDROID__)
    if (getrandom(&val, sizeof(val), 0) == (ssize_t)sizeof(val)) {
        return val;
    }
#endif
    return (uint32_t)rand() ^ sys_now();
}
