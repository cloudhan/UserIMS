// SPDX-License-Identifier: Apache-2.0
#ifndef UIMS_HOSTAP_SHIM_H
#define UIMS_HOSTAP_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 0 on success, -2 on UMTS synchronization failure (auts populated), -1 on error. */
typedef int (*uims_umts_auth_fn)(void* user_ctx,
                                const uint8_t* rand16,
                                const uint8_t* autn16,
                                uint8_t* res,
                                size_t* res_len,
                                uint8_t* ik16,
                                uint8_t* ck16,
                                uint8_t* auts14);

struct uims_scard_ctx {
    uims_umts_auth_fn fn;
    void* user_ctx;
};

#ifdef __cplusplus
}
#endif

#endif /* UIMS_HOSTAP_SHIM_H */
