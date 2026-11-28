// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace uims::crypto {

enum class HashAlg {
    kMd5,
    kSha1,
    kSha256,
    kSha384,
    kSha512,
};

bool RandomBytes(std::span<uint8_t> out);
std::vector<uint8_t> RandomVector(size_t len);
int MbedtlsRngCallback(void* ctx, unsigned char* output, size_t len);

bool Hash(HashAlg alg, std::span<const uint8_t> data, std::vector<uint8_t>* out);
bool Hmac(HashAlg alg,
          std::span<const uint8_t> key,
          std::span<const uint8_t> data,
          std::vector<uint8_t>* out);

// AES-CBC without padding: plaintext/ciphertext length must be a multiple of 16 bytes.
bool AesCbcEncrypt(std::span<const uint8_t> key,
                   std::span<const uint8_t> iv16,
                   std::span<const uint8_t> plaintext,
                   std::vector<uint8_t>* out_ciphertext);

bool AesCbcDecrypt(std::span<const uint8_t> key,
                   std::span<const uint8_t> iv16,
                   std::span<const uint8_t> ciphertext,
                   std::vector<uint8_t>* out_plaintext);

// 3DES-CBC (24-byte key, 8-byte IV, block-aligned length; RFC 2451 / TS 33.203).
bool Des3CbcEncrypt(std::span<const uint8_t> key24,
                    std::span<const uint8_t> iv8,
                    std::span<const uint8_t> plaintext,
                    std::vector<uint8_t>* out_ciphertext);

bool Des3CbcDecrypt(std::span<const uint8_t> key24,
                    std::span<const uint8_t> iv8,
                    std::span<const uint8_t> ciphertext,
                    std::vector<uint8_t>* out_plaintext);

bool AesGcmEncrypt(std::span<const uint8_t> key,
                   std::span<const uint8_t> iv12,
                   std::span<const uint8_t> aad,
                   std::span<const uint8_t> plaintext,
                   std::vector<uint8_t>* out_ciphertext,
                   std::vector<uint8_t>* out_tag16);

bool AesGcmDecrypt(std::span<const uint8_t> key,
                   std::span<const uint8_t> iv12,
                   std::span<const uint8_t> aad,
                   std::span<const uint8_t> ciphertext,
                   std::span<const uint8_t> tag16,
                   std::vector<uint8_t>* out_plaintext);

// RFC 3566 AES-XCBC-MAC-96 / RFC 4434 PRF_AES128_XCBC.
bool AesXcbcMac(std::span<const uint8_t> key16,
                std::span<const uint8_t> data,
                std::vector<uint8_t>* out_mac16);

bool AesXcbcPrf(std::span<const uint8_t> key,
                std::span<const uint8_t> data,
                std::vector<uint8_t>* out_prf16);

}  // namespace uims::crypto
