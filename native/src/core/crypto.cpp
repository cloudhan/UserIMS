// SPDX-License-Identifier: Apache-2.0
#include "uims/crypto.h"

#include <mbedtls/aes.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/des.h>
#include <mbedtls/entropy.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <mutex>

namespace uims::crypto {

namespace {

class RngState {
public:
    static RngState& Instance() {
        static RngState inst;
        return inst;
    }

    bool Generate(std::span<uint8_t> out) {
        if (out.empty()) {
            return true;
        }
        std::lock_guard<std::mutex> lock(mu_);
        if (!EnsureInit()) {
            return false;
        }
        return mbedtls_ctr_drbg_random(&drbg_, out.data(), out.size()) == 0;
    }

private:
    RngState() {
        mbedtls_entropy_init(&entropy_);
        mbedtls_ctr_drbg_init(&drbg_);
    }

    ~RngState() {
        mbedtls_ctr_drbg_free(&drbg_);
        mbedtls_entropy_free(&entropy_);
    }

    bool EnsureInit() {
        if (initialized_) {
            return true;
        }
        static constexpr const char kPers[] = "userims_native_rng";
        const int rc = mbedtls_ctr_drbg_seed(
            &drbg_,
            mbedtls_entropy_func,
            &entropy_,
            reinterpret_cast<const unsigned char*>(kPers),
            sizeof(kPers) - 1);
        initialized_ = (rc == 0);
        return initialized_;
    }

    std::mutex mu_;
    bool initialized_ = false;
    mbedtls_entropy_context entropy_{};
    mbedtls_ctr_drbg_context drbg_{};
};

mbedtls_md_type_t ToMbedMd(HashAlg alg) {
    switch (alg) {
        case HashAlg::kMd5:
            return MBEDTLS_MD_MD5;
        case HashAlg::kSha1:
            return MBEDTLS_MD_SHA1;
        case HashAlg::kSha256:
            return MBEDTLS_MD_SHA256;
        case HashAlg::kSha384:
            return MBEDTLS_MD_SHA384;
        case HashAlg::kSha512:
            return MBEDTLS_MD_SHA512;
    }
    return MBEDTLS_MD_NONE;
}

void XorBlock16(const uint8_t a[16], const uint8_t b[16], uint8_t out[16]) {
    for (size_t i = 0; i < 16; ++i) {
        out[i] = static_cast<uint8_t>(a[i] ^ b[i]);
    }
}

}  // namespace

bool RandomBytes(std::span<uint8_t> out) {
    return RngState::Instance().Generate(out);
}

std::vector<uint8_t> RandomVector(size_t len) {
    std::vector<uint8_t> buf(len);
    if (!RandomBytes(buf)) {
        buf.clear();
    }
    return buf;
}

int MbedtlsRngCallback(void* /*ctx*/, unsigned char* output, size_t len) {
    return RandomBytes(std::span<uint8_t>(output, len)) ? 0 : -1;
}

bool Hash(HashAlg alg, std::span<const uint8_t> data, std::vector<uint8_t>* out) {
    if (!out) {
        return false;
    }
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(ToMbedMd(alg));
    if (!info) {
        return false;
    }
    out->assign(mbedtls_md_get_size(info), 0);
    return mbedtls_md(info, data.data(), data.size(), out->data()) == 0;
}

bool Hmac(HashAlg alg,
          std::span<const uint8_t> key,
          std::span<const uint8_t> data,
          std::vector<uint8_t>* out) {
    if (!out) {
        return false;
    }
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(ToMbedMd(alg));
    if (!info) {
        return false;
    }
    out->assign(mbedtls_md_get_size(info), 0);
    return mbedtls_md_hmac(info, key.data(), key.size(), data.data(), data.size(), out->data()) == 0;
}

bool AesCbcEncrypt(std::span<const uint8_t> key,
                   std::span<const uint8_t> iv16,
                   std::span<const uint8_t> plaintext,
                   std::vector<uint8_t>* out_ciphertext) {
    if (!out_ciphertext || iv16.size() != 16 || (plaintext.size() % 16) != 0) {
        return false;
    }
    if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
        return false;
    }
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    if (mbedtls_aes_setkey_enc(&ctx, key.data(), static_cast<unsigned int>(key.size() * 8)) != 0) {
        mbedtls_aes_free(&ctx);
        return false;
    }
    std::array<uint8_t, 16> iv{};
    std::copy_n(iv16.data(), 16, iv.data());
    out_ciphertext->resize(plaintext.size());
    const int rc = plaintext.empty()
                       ? 0
                       : mbedtls_aes_crypt_cbc(&ctx,
                                               MBEDTLS_AES_ENCRYPT,
                                               plaintext.size(),
                                               iv.data(),
                                               plaintext.data(),
                                               out_ciphertext->data());
    mbedtls_aes_free(&ctx);
    return rc == 0;
}

bool AesCbcDecrypt(std::span<const uint8_t> key,
                   std::span<const uint8_t> iv16,
                   std::span<const uint8_t> ciphertext,
                   std::vector<uint8_t>* out_plaintext) {
    if (!out_plaintext || iv16.size() != 16 || (ciphertext.size() % 16) != 0) {
        return false;
    }
    if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
        return false;
    }
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    if (mbedtls_aes_setkey_dec(&ctx, key.data(), static_cast<unsigned int>(key.size() * 8)) != 0) {
        mbedtls_aes_free(&ctx);
        return false;
    }
    std::array<uint8_t, 16> iv{};
    std::copy_n(iv16.data(), 16, iv.data());
    out_plaintext->resize(ciphertext.size());
    const int rc = ciphertext.empty()
                       ? 0
                       : mbedtls_aes_crypt_cbc(&ctx,
                                               MBEDTLS_AES_DECRYPT,
                                               ciphertext.size(),
                                               iv.data(),
                                               ciphertext.data(),
                                               out_plaintext->data());
    mbedtls_aes_free(&ctx);
    return rc == 0;
}

bool Des3CbcEncrypt(std::span<const uint8_t> key24,
                    std::span<const uint8_t> iv8,
                    std::span<const uint8_t> plaintext,
                    std::vector<uint8_t>* out_ciphertext) {
    if (!out_ciphertext || key24.size() != 24 || iv8.size() != 8 || (plaintext.size() % 8) != 0) {
        return false;
    }
    mbedtls_des3_context ctx;
    mbedtls_des3_init(&ctx);
    if (mbedtls_des3_set3key_enc(&ctx, key24.data()) != 0) {
        mbedtls_des3_free(&ctx);
        return false;
    }
    std::array<uint8_t, 8> iv{};
    std::copy_n(iv8.data(), 8, iv.data());
    out_ciphertext->resize(plaintext.size());
    const int rc = plaintext.empty()
                       ? 0
                       : mbedtls_des3_crypt_cbc(&ctx,
                                                MBEDTLS_DES_ENCRYPT,
                                                plaintext.size(),
                                                iv.data(),
                                                plaintext.data(),
                                                out_ciphertext->data());
    mbedtls_des3_free(&ctx);
    return rc == 0;
}

bool Des3CbcDecrypt(std::span<const uint8_t> key24,
                    std::span<const uint8_t> iv8,
                    std::span<const uint8_t> ciphertext,
                    std::vector<uint8_t>* out_plaintext) {
    if (!out_plaintext || key24.size() != 24 || iv8.size() != 8 || (ciphertext.size() % 8) != 0) {
        return false;
    }
    mbedtls_des3_context ctx;
    mbedtls_des3_init(&ctx);
    if (mbedtls_des3_set3key_dec(&ctx, key24.data()) != 0) {
        mbedtls_des3_free(&ctx);
        return false;
    }
    std::array<uint8_t, 8> iv{};
    std::copy_n(iv8.data(), 8, iv.data());
    out_plaintext->resize(ciphertext.size());
    const int rc = ciphertext.empty()
                       ? 0
                       : mbedtls_des3_crypt_cbc(&ctx,
                                                MBEDTLS_DES_DECRYPT,
                                                ciphertext.size(),
                                                iv.data(),
                                                ciphertext.data(),
                                                out_plaintext->data());
    mbedtls_des3_free(&ctx);
    return rc == 0;
}

bool AesGcmEncrypt(std::span<const uint8_t> key,
                   std::span<const uint8_t> iv12,
                   std::span<const uint8_t> aad,
                   std::span<const uint8_t> plaintext,
                   std::vector<uint8_t>* out_ciphertext,
                   std::vector<uint8_t>* out_tag16) {
    if (!out_ciphertext || !out_tag16 || iv12.size() != 12) {
        return false;
    }
    if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
        return false;
    }
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key.data(),
                           static_cast<unsigned int>(key.size() * 8)) != 0) {
        mbedtls_gcm_free(&ctx);
        return false;
    }
    out_ciphertext->resize(plaintext.size());
    out_tag16->resize(16);
    const int rc = mbedtls_gcm_crypt_and_tag(
        &ctx,
        MBEDTLS_GCM_ENCRYPT,
        plaintext.size(),
        iv12.data(),
        iv12.size(),
        aad.empty() ? nullptr : aad.data(),
        aad.size(),
        plaintext.empty() ? nullptr : plaintext.data(),
        out_ciphertext->empty() ? nullptr : out_ciphertext->data(),
        16,
        out_tag16->data());
    mbedtls_gcm_free(&ctx);
    return rc == 0;
}

bool AesGcmDecrypt(std::span<const uint8_t> key,
                   std::span<const uint8_t> iv12,
                   std::span<const uint8_t> aad,
                   std::span<const uint8_t> ciphertext,
                   std::span<const uint8_t> tag16,
                   std::vector<uint8_t>* out_plaintext) {
    if (!out_plaintext || iv12.size() != 12 || tag16.size() != 16) {
        return false;
    }
    if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
        return false;
    }
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key.data(),
                           static_cast<unsigned int>(key.size() * 8)) != 0) {
        mbedtls_gcm_free(&ctx);
        return false;
    }
    out_plaintext->resize(ciphertext.size());
    const int rc = mbedtls_gcm_auth_decrypt(
        &ctx,
        ciphertext.size(),
        iv12.data(),
        iv12.size(),
        aad.empty() ? nullptr : aad.data(),
        aad.size(),
        tag16.data(),
        tag16.size(),
        ciphertext.empty() ? nullptr : ciphertext.data(),
        out_plaintext->empty() ? nullptr : out_plaintext->data());
    mbedtls_gcm_free(&ctx);
    if (rc != 0) {
        out_plaintext->clear();
        return false;
    }
    return true;
}

bool AesXcbcMac(std::span<const uint8_t> key16,
                std::span<const uint8_t> data,
                std::vector<uint8_t>* out_mac16) {
    if (!out_mac16 || key16.size() != 16) {
        return false;
    }

    static constexpr std::array<uint8_t, 16> kConst1 = {
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1};
    static constexpr std::array<uint8_t, 16> kConst2 = {
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2};
    static constexpr std::array<uint8_t, 16> kConst3 = {
        3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3};

    mbedtls_aes_context key_ctx;
    mbedtls_aes_init(&key_ctx);
    if (mbedtls_aes_setkey_enc(&key_ctx, key16.data(), 128) != 0) {
        mbedtls_aes_free(&key_ctx);
        return false;
    }

    std::array<uint8_t, 16> k1{};
    std::array<uint8_t, 16> k2{};
    std::array<uint8_t, 16> k3{};
    mbedtls_aes_crypt_ecb(&key_ctx, MBEDTLS_AES_ENCRYPT, kConst1.data(), k1.data());
    mbedtls_aes_crypt_ecb(&key_ctx, MBEDTLS_AES_ENCRYPT, kConst2.data(), k2.data());
    mbedtls_aes_crypt_ecb(&key_ctx, MBEDTLS_AES_ENCRYPT, kConst3.data(), k3.data());
    mbedtls_aes_free(&key_ctx);

    mbedtls_aes_context k1_ctx;
    mbedtls_aes_init(&k1_ctx);
    if (mbedtls_aes_setkey_enc(&k1_ctx, k1.data(), 128) != 0) {
        mbedtls_aes_free(&k1_ctx);
        return false;
    }

    std::array<uint8_t, 16> e{};
    std::array<uint8_t, 16> xored{};

    if (data.empty()) {
        std::array<uint8_t, 16> padded{};
        padded[0] = 0x80;
        XorBlock16(padded.data(), k3.data(), xored.data());
        mbedtls_aes_crypt_ecb(&k1_ctx, MBEDTLS_AES_ENCRYPT, xored.data(), e.data());
    } else {
        const size_t full_blocks = (data.size() - 1) / 16;
        for (size_t i = 0; i < full_blocks; ++i) {
            XorBlock16(e.data(), data.data() + i * 16, xored.data());
            mbedtls_aes_crypt_ecb(&k1_ctx, MBEDTLS_AES_ENCRYPT, xored.data(), e.data());
        }
        const size_t rem = data.size() - full_blocks * 16;
        std::array<uint8_t, 16> last{};
        std::copy_n(data.data() + full_blocks * 16, rem, last.data());
        if (rem == 16) {
            XorBlock16(last.data(), k2.data(), last.data());
        } else {
            last[rem] = 0x80;
            XorBlock16(last.data(), k3.data(), last.data());
        }
        XorBlock16(e.data(), last.data(), xored.data());
        mbedtls_aes_crypt_ecb(&k1_ctx, MBEDTLS_AES_ENCRYPT, xored.data(), e.data());
    }

    mbedtls_aes_free(&k1_ctx);
    out_mac16->assign(e.begin(), e.end());
    return true;
}

bool AesXcbcPrf(std::span<const uint8_t> key,
                std::span<const uint8_t> data,
                std::vector<uint8_t>* out_prf16) {
    std::array<uint8_t, 16> normalized{};
    if (key.size() == 16) {
        std::copy_n(key.data(), 16, normalized.data());
    } else if (key.size() < 16) {
        if (!key.empty()) {
            std::copy_n(key.data(), key.size(), normalized.data());
        }
    } else {
        static constexpr std::array<uint8_t, 16> kZeros{};
        std::vector<uint8_t> hashed;
        if (!AesXcbcMac(kZeros, key, &hashed) || hashed.size() != 16) {
            return false;
        }
        std::copy_n(hashed.data(), 16, normalized.data());
    }
    return AesXcbcMac(normalized, data, out_prf16);
}

}  // namespace uims::crypto
