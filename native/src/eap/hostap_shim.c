// SPDX-License-Identifier: Apache-2.0
#include "hostap_shim.h"

#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#include <mbedtls/sha1.h>
#include <mbedtls/sha256.h>

#include <string.h>

#include "includes.h"
#include "common.h"
#include "crypto/aes_wrap.h"
#include "crypto/crypto.h"
#include "crypto/random.h"
#include "crypto/sha1.h"
#include "crypto/sha256.h"
#include "eap_peer/eap_config.h"
#include "eap_peer/eap_i.h"
#include "utils/pcsc_funcs.h"

int random_get_bytes(void* buf, size_t len) {
    return os_get_random((unsigned char*)buf, len);
}

int sha1_vector(size_t num_elem, const u8* addr[], const size_t* len, u8* mac) {
    mbedtls_sha1_context ctx;
    mbedtls_sha1_init(&ctx);
    if (mbedtls_sha1_starts(&ctx) != 0) {
        mbedtls_sha1_free(&ctx);
        return -1;
    }
    for (size_t i = 0; i < num_elem; ++i) {
        if (len[i] > 0 && mbedtls_sha1_update(&ctx, addr[i], len[i]) != 0) {
            mbedtls_sha1_free(&ctx);
            return -1;
        }
    }
    const int rc = mbedtls_sha1_finish(&ctx, mac);
    mbedtls_sha1_free(&ctx);
    return rc == 0 ? 0 : -1;
}

int hmac_sha1_vector(const u8* key,
                     size_t key_len,
                     size_t num_elem,
                     const u8* addr[],
                     const size_t* len,
                     u8* mac) {
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    if (!info) {
        return -1;
    }
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    if (mbedtls_md_setup(&ctx, info, 1) != 0 ||
        mbedtls_md_hmac_starts(&ctx, key, key_len) != 0) {
        mbedtls_md_free(&ctx);
        return -1;
    }
    for (size_t i = 0; i < num_elem; ++i) {
        if (len[i] > 0 && mbedtls_md_hmac_update(&ctx, addr[i], len[i]) != 0) {
            mbedtls_md_free(&ctx);
            return -1;
        }
    }
    const int rc = mbedtls_md_hmac_finish(&ctx, mac);
    mbedtls_md_free(&ctx);
    return rc == 0 ? 0 : -1;
}

int sha256_vector(size_t num_elem, const u8* addr[], const size_t* len, u8* mac) {
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    if (mbedtls_sha256_starts(&ctx, 0) != 0) {
        mbedtls_sha256_free(&ctx);
        return -1;
    }
    for (size_t i = 0; i < num_elem; ++i) {
        if (len[i] > 0 && mbedtls_sha256_update(&ctx, addr[i], len[i]) != 0) {
            mbedtls_sha256_free(&ctx);
            return -1;
        }
    }
    const int rc = mbedtls_sha256_finish(&ctx, mac);
    mbedtls_sha256_free(&ctx);
    return rc == 0 ? 0 : -1;
}

int hmac_sha256_vector(const u8* key,
                       size_t key_len,
                       size_t num_elem,
                       const u8* addr[],
                       const size_t* len,
                       u8* mac) {
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!info) {
        return -1;
    }
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    if (mbedtls_md_setup(&ctx, info, 1) != 0 ||
        mbedtls_md_hmac_starts(&ctx, key, key_len) != 0) {
        mbedtls_md_free(&ctx);
        return -1;
    }
    for (size_t i = 0; i < num_elem; ++i) {
        if (len[i] > 0 && mbedtls_md_hmac_update(&ctx, addr[i], len[i]) != 0) {
            mbedtls_md_free(&ctx);
            return -1;
        }
    }
    const int rc = mbedtls_md_hmac_finish(&ctx, mac);
    mbedtls_md_free(&ctx);
    return rc == 0 ? 0 : -1;
}

int aes_128_cbc_encrypt(const u8* key, const u8* iv, u8* data, size_t data_len) {
    if ((data_len % 16) != 0) {
        return -1;
    }
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    if (mbedtls_aes_setkey_enc(&ctx, key, 128) != 0) {
        mbedtls_aes_free(&ctx);
        return -1;
    }
    u8 iv_buf[16];
    memcpy(iv_buf, iv, 16);
    const int rc = data_len == 0
                       ? 0
                       : mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_ENCRYPT, data_len, iv_buf, data, data);
    mbedtls_aes_free(&ctx);
    return rc == 0 ? 0 : -1;
}

int aes_128_cbc_decrypt(const u8* key, const u8* iv, u8* data, size_t data_len) {
    if ((data_len % 16) != 0) {
        return -1;
    }
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    if (mbedtls_aes_setkey_dec(&ctx, key, 128) != 0) {
        mbedtls_aes_free(&ctx);
        return -1;
    }
    u8 iv_buf[16];
    memcpy(iv_buf, iv, 16);
    const int rc = data_len == 0
                       ? 0
                       : mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_DECRYPT, data_len, iv_buf, data, data);
    mbedtls_aes_free(&ctx);
    return rc == 0 ? 0 : -1;
}

int scard_umts_auth(struct scard_data* scard,
                    const unsigned char* _rand,
                    const unsigned char* autn,
                    unsigned char* res,
                    size_t* res_len,
                    unsigned char* ik,
                    unsigned char* ck,
                    unsigned char* auts) {
    const struct uims_scard_ctx* ctx = (const struct uims_scard_ctx*)scard;
    if (!ctx || !ctx->fn) {
        return -1;
    }
    return ctx->fn(ctx->user_ctx, _rand, autn, res, res_len, ik, ck, auts);
}

struct eap_peer_config* eap_get_config(struct eap_sm* sm) {
    return sm ? (struct eap_peer_config*)sm->eapol_ctx : NULL;
}

const u8* eap_get_config_identity(struct eap_sm* sm, size_t* len) {
    struct eap_peer_config* cfg = eap_get_config(sm);
    if (!cfg || !cfg->identity) {
        if (len) *len = 0;
        return NULL;
    }
    if (len) *len = cfg->identity_len;
    return cfg->identity;
}

const u8* eap_get_config_password(struct eap_sm* sm, size_t* len) {
    (void)sm;
    if (len) *len = 0;
    return NULL;
}

const u8* eap_get_config_password2(struct eap_sm* sm, size_t* len, int* hash) {
    (void)sm;
    if (len) *len = 0;
    if (hash) *hash = 0;
    return NULL;
}

const u8* eap_get_config_new_password(struct eap_sm* sm, size_t* len) {
    (void)sm;
    if (len) *len = 0;
    return NULL;
}

const u8* eap_get_config_otp(struct eap_sm* sm, size_t* len) {
    (void)sm;
    if (len) *len = 0;
    return NULL;
}

void eap_clear_config_otp(struct eap_sm* sm) {
    (void)sm;
}

const char* eap_get_config_phase1(struct eap_sm* sm) {
    struct eap_peer_config* cfg = eap_get_config(sm);
    return cfg ? cfg->phase1 : NULL;
}

const char* eap_get_config_phase2(struct eap_sm* sm) {
    (void)sm;
    return NULL;
}

int eap_get_config_fragment_size(struct eap_sm* sm) {
    (void)sm;
    return 1400;
}

void eap_set_config_blob(struct eap_sm* sm, struct wpa_config_blob* blob) {
    (void)sm;
    (void)blob;
}

const struct wpa_config_blob* eap_get_config_blob(struct eap_sm* sm, const char* name) {
    (void)sm;
    (void)name;
    return NULL;
}

void eap_notify_pending(struct eap_sm* sm) {
    (void)sm;
}

int eap_allowed_method(struct eap_sm* sm, int vendor, u32 method) {
    (void)sm;
    (void)vendor;
    (void)method;
    return 1;
}

void eap_sm_request_identity(struct eap_sm* sm) {
    (void)sm;
}

void eap_sm_request_sim(struct eap_sm* sm, const char* req) {
    (void)sm;
    (void)req;
}

void eap_set_anon_id(struct eap_sm* sm, const u8* id, size_t len) {
    (void)sm;
    (void)id;
    (void)len;
}
