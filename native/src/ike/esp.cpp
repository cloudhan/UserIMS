// SPDX-License-Identifier: Apache-2.0
#include "uims/ike/esp.h"
#include "uims/crypto.h"
#include "uims/ike/wire.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace uims::ike {

namespace {

bool EspIntegInfo(uint16_t integ_id, size_t* out_key_len, size_t* out_icv_len) {
    switch (integ_id) {
        case kIntegHmacSha1_96:
            *out_key_len = 20;
            *out_icv_len = 12;
            return true;
        case kIntegAesXcbc96:
            *out_key_len = 16;
            *out_icv_len = 12;
            return true;
        case kIntegHmacSha2_256_128:
            *out_key_len = 32;
            *out_icv_len = 16;
            return true;
        case kIntegHmacSha2_384_192:
            *out_key_len = 48;
            *out_icv_len = 24;
            return true;
    }
    return false;
}

bool ComputeEspIcv(uint16_t integ_id,
                   std::span<const uint8_t> key,
                   std::span<const uint8_t> data,
                   std::vector<uint8_t>* out_icv) {
    size_t key_len = 0, icv_len = 0;
    if (!EspIntegInfo(integ_id, &key_len, &icv_len) || key.size() != key_len) {
        return false;
    }
    std::vector<uint8_t> full;
    bool ok = false;
    switch (integ_id) {
        case kIntegHmacSha1_96:
            ok = uims::crypto::Hmac(uims::crypto::HashAlg::kSha1, key, data, &full);
            break;
        case kIntegHmacSha2_256_128:
            ok = uims::crypto::Hmac(uims::crypto::HashAlg::kSha256, key, data, &full);
            break;
        case kIntegHmacSha2_384_192:
            ok = uims::crypto::Hmac(uims::crypto::HashAlg::kSha384, key, data, &full);
            break;
        case kIntegAesXcbc96:
            ok = uims::crypto::AesXcbcMac(key, data, &full);
            break;
    }
    if (!ok || full.size() < icv_len) {
        return false;
    }
    full.resize(icv_len);
    *out_icv = std::move(full);
    return true;
}

bool ConstantTimeEq(std::span<const uint8_t> a, std::span<const uint8_t> b) {
    if (a.size() != b.size()) return false;
    uint8_t d = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        d |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return d == 0;
}

uint32_t ReadBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void WriteBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xff);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xff);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xff);
    p[3] = static_cast<uint8_t>(v & 0xff);
}

}  // namespace

EspTunnelSa::EspTunnelSa(EspSaParams params) : params_(std::move(params)) {}

bool EspTunnelSa::IsValid(std::string* out_error) const {
    if (params_.spi == 0) {
        if (out_error) *out_error = "ESP SPI must be non-zero";
        return false;
    }
    if (params_.encr_id == kEncrAesGcm16) {
        if (params_.encr_key.size() != 20 && params_.encr_key.size() != 36) {
            if (out_error) *out_error = "ESP AES-GCM-16 key+salt must be 20 or 36 bytes";
            return false;
        }
        return true;
    }
    if (params_.encr_id == kEncrAesCbc) {
        if (params_.encr_key.size() != 16 && params_.encr_key.size() != 24 &&
            params_.encr_key.size() != 32) {
            if (out_error) *out_error = "ESP AES-CBC key length invalid";
            return false;
        }
        size_t kl = 0, icv = 0;
        if (!EspIntegInfo(params_.integ_id, &kl, &icv) || params_.auth_key.size() != kl) {
            if (out_error) *out_error = "ESP integrity algorithm/key invalid";
            return false;
        }
        return true;
    }
    if (out_error) *out_error = "unsupported ESP cipher";
    return false;
}

bool EspTunnelSa::Encapsulate(std::span<const uint8_t> inner_ip_packet,
                              std::vector<uint8_t>* out_esp,
                              std::string* out_error) {
    if (!IsValid(out_error) || !out_esp || inner_ip_packet.empty()) {
        if (out_error && inner_ip_packet.empty()) *out_error = "empty inner IP packet";
        return false;
    }
    if (tx_seq_ == 0xffffffffU) {
        if (out_error) *out_error = "ESP sequence number overflow";
        return false;
    }
    const uint8_t ver = static_cast<uint8_t>(inner_ip_packet[0] >> 4);
    uint8_t next_hdr = 0;
    if (ver == 4) {
        next_hdr = 4;   // IPv4-in-ESP
    } else if (ver == 6) {
        next_hdr = 41;  // IPv6-in-ESP
    } else {
        if (out_error) *out_error = "inner packet is neither IPv4 nor IPv6";
        return false;
    }

    const uint32_t seq = ++tx_seq_;
    const size_t align = (params_.encr_id == kEncrAesGcm16) ? 4U : 16U;
    const size_t rem = (inner_ip_packet.size() + 2U) % align;
    const size_t pad_len = (rem == 0) ? 0 : (align - rem);

    std::vector<uint8_t> plain;
    plain.reserve(inner_ip_packet.size() + pad_len + 2U);
    plain.insert(plain.end(), inner_ip_packet.begin(), inner_ip_packet.end());
    for (size_t i = 1; i <= pad_len; ++i) {
        plain.push_back(static_cast<uint8_t>(i));
    }
    plain.push_back(static_cast<uint8_t>(pad_len));
    plain.push_back(next_hdr);

    if (params_.encr_id == kEncrAesGcm16) {
        const size_t raw_key_len = params_.encr_key.size() - 4U;
        std::array<uint8_t, 8> aad{};
        WriteBe32(aad.data(), params_.spi);
        WriteBe32(aad.data() + 4, seq);

        std::array<uint8_t, 8> iv8{};
        WriteBe32(iv8.data() + 4, seq);

        std::array<uint8_t, 12> nonce{};
        std::copy_n(params_.encr_key.data() + raw_key_len, 4, nonce.data());
        std::copy_n(iv8.data(), 8, nonce.data() + 4);

        std::vector<uint8_t> ct, tag;
        if (!uims::crypto::AesGcmEncrypt(
                std::span<const uint8_t>(params_.encr_key.data(), raw_key_len),
                nonce, aad, plain, &ct, &tag)) {
            if (out_error) *out_error = "ESP AES-GCM encrypt failed";
            return false;
        }
        out_esp->clear();
        out_esp->reserve(8 + 8 + ct.size() + 16);
        out_esp->insert(out_esp->end(), aad.begin(), aad.end());
        out_esp->insert(out_esp->end(), iv8.begin(), iv8.end());
        out_esp->insert(out_esp->end(), ct.begin(), ct.end());
        out_esp->insert(out_esp->end(), tag.begin(), tag.end());
        return true;
    }

    const std::vector<uint8_t> iv16 = uims::crypto::RandomVector(16);
    if (iv16.size() != 16) {
        if (out_error) *out_error = "RNG failed for ESP IV";
        return false;
    }
    std::vector<uint8_t> ct;
    if (!uims::crypto::AesCbcEncrypt(params_.encr_key, iv16, plain, &ct)) {
        if (out_error) *out_error = "ESP AES-CBC encrypt failed";
        return false;
    }

    size_t kl = 0, icv_len = 0;
    EspIntegInfo(params_.integ_id, &kl, &icv_len);

    out_esp->clear();
    out_esp->reserve(8 + 16 + ct.size() + icv_len);
    out_esp->resize(8);
    WriteBe32(out_esp->data(), params_.spi);
    WriteBe32(out_esp->data() + 4, seq);
    out_esp->insert(out_esp->end(), iv16.begin(), iv16.end());
    out_esp->insert(out_esp->end(), ct.begin(), ct.end());

    std::vector<uint8_t> icv;
    if (!ComputeEspIcv(params_.integ_id, params_.auth_key, *out_esp, &icv)) {
        if (out_error) *out_error = "ESP ICV calculation failed";
        return false;
    }
    out_esp->insert(out_esp->end(), icv.begin(), icv.end());
    return true;
}

bool EspTunnelSa::Decapsulate(std::span<const uint8_t> esp_packet,
                              std::vector<uint8_t>* out_inner_ip,
                              uint8_t* out_next_header,
                              std::string* out_error) {
    if (!IsValid(out_error) || !out_inner_ip || esp_packet.size() < 8) {
        if (out_error && esp_packet.size() < 8) *out_error = "ESP packet shorter than header";
        return false;
    }
    const uint32_t spi = ReadBe32(esp_packet.data());
    const uint32_t seq = ReadBe32(esp_packet.data() + 4);
    if (spi != params_.spi) {
        if (out_error) *out_error = "ESP SPI mismatch";
        return false;
    }
    if (!ReplayCheck(seq)) {
        if (out_error) *out_error = "ESP anti-replay check rejected packet";
        return false;
    }

    std::vector<uint8_t> plain;
    if (params_.encr_id == kEncrAesGcm16) {
        if (esp_packet.size() < 8U + 8U + 16U) {
            if (out_error) *out_error = "ESP GCM packet truncated";
            return false;
        }
        const size_t raw_key_len = params_.encr_key.size() - 4U;
        const auto aad = esp_packet.subspan(0, 8);
        const auto iv8 = esp_packet.subspan(8, 8);
        const size_t ct_len = esp_packet.size() - 8U - 8U - 16U;
        const auto ct = esp_packet.subspan(16, ct_len);
        const auto tag = esp_packet.subspan(esp_packet.size() - 16U, 16);

        std::array<uint8_t, 12> nonce{};
        std::copy_n(params_.encr_key.data() + raw_key_len, 4, nonce.data());
        std::copy_n(iv8.data(), 8, nonce.data() + 4);

        if (!uims::crypto::AesGcmDecrypt(
                std::span<const uint8_t>(params_.encr_key.data(), raw_key_len),
                nonce, aad, ct, tag, &plain)) {
            if (out_error) *out_error = "ESP GCM authentication failed";
            return false;
        }
    } else {
        size_t kl = 0, icv_len = 0;
        EspIntegInfo(params_.integ_id, &kl, &icv_len);
        if (esp_packet.size() < 8U + 16U + icv_len) {
            if (out_error) *out_error = "ESP CBC packet truncated";
            return false;
        }
        const auto auth_data = esp_packet.subspan(0, esp_packet.size() - icv_len);
        const auto icv = esp_packet.subspan(esp_packet.size() - icv_len, icv_len);
        std::vector<uint8_t> expected_icv;
        if (!ComputeEspIcv(params_.integ_id, params_.auth_key, auth_data, &expected_icv) ||
            !ConstantTimeEq(icv, expected_icv)) {
            if (out_error) *out_error = "ESP ICV verification failed";
            return false;
        }
        const auto iv16 = esp_packet.subspan(8, 16);
        const auto ct = esp_packet.subspan(24, esp_packet.size() - 8U - 16U - icv_len);
        if (ct.empty() || (ct.size() % 16U) != 0) {
            if (out_error) *out_error = "ESP CBC ciphertext not block-aligned";
            return false;
        }
        if (!uims::crypto::AesCbcDecrypt(params_.encr_key, iv16, ct, &plain)) {
            if (out_error) *out_error = "ESP AES-CBC decrypt failed";
            return false;
        }
    }

    if (plain.size() < 2) {
        if (out_error) *out_error = "ESP decrypted payload truncated";
        return false;
    }
    const uint8_t next_hdr = plain.back();
    const uint8_t pad_len = plain[plain.size() - 2U];
    if (static_cast<size_t>(pad_len) + 2U > plain.size()) {
        if (out_error) *out_error = "ESP invalid padding length";
        return false;
    }
    for (size_t i = 0; i < pad_len; ++i) {
        if (plain[plain.size() - 2U - pad_len + i] != static_cast<uint8_t>(i + 1)) {
            if (out_error) *out_error = "ESP invalid TFC/padding bytes";
            return false;
        }
    }

    // Commit anti-replay window only after authentication & padding checks pass.
    ReplayCommit(seq);
    if (out_next_header) *out_next_header = next_hdr;
    out_inner_ip->assign(plain.begin(),
                         plain.end() - static_cast<std::ptrdiff_t>(pad_len + 2U));
    return true;
}

bool EspTunnelSa::ReplayCheck(uint32_t seq) const {
    if (seq == 0) {
        return false;
    }
    if (seq > rx_highest_seq_) {
        return true;
    }
    const uint32_t diff = rx_highest_seq_ - seq;
    if (diff >= 64U) {
        return false;
    }
    return (rx_bitmap_ & (1ULL << diff)) == 0ULL;
}

void EspTunnelSa::ReplayCommit(uint32_t seq) {
    if (seq > rx_highest_seq_) {
        const uint32_t shift = seq - rx_highest_seq_;
        if (shift >= 64U) {
            rx_bitmap_ = 1ULL;
        } else {
            rx_bitmap_ = (rx_bitmap_ << shift) | 1ULL;
        }
        rx_highest_seq_ = seq;
    } else {
        const uint32_t diff = rx_highest_seq_ - seq;
        if (diff < 64U) {
            rx_bitmap_ |= (1ULL << diff);
        }
    }
}

}  // namespace uims::ike
