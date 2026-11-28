// SPDX-License-Identifier: Apache-2.0
#include "uims/ike/crypto_ike.h"
#include "uims/crypto.h"

#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>

#include <algorithm>
#include <array>
#include <cstring>

namespace uims::ike {

namespace {

size_t PrfSize(uint16_t prf_id) {
    switch (prf_id) {
        case kPrfHmacSha1: return 20;
        case kPrfAes128Xcbc: return 16;
        case kPrfHmacSha2_256: return 32;
        case kPrfHmacSha2_384: return 48;
    }
    return 0;
}

bool IntegLengths(uint16_t integ_id, size_t* out_key_len, size_t* out_icv_len) {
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

bool ComputeIntegrityIcv(uint16_t integ_id,
                         std::span<const uint8_t> key,
                         std::span<const uint8_t> data,
                         std::vector<uint8_t>* out_icv) {
    size_t key_len = 0, icv_len = 0;
    if (!IntegLengths(integ_id, &key_len, &icv_len) || key.size() != key_len) {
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

bool ConstantTimeEqual(std::span<const uint8_t> a, std::span<const uint8_t> b) {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

uint16_t ReadBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

bool EncryptInnerPayload(const IkeSuite& suite,
                         std::span<const uint8_t> sk_e,
                         std::span<const uint8_t> aad,
                         std::span<const uint8_t> plain,
                         std::vector<uint8_t>* out_iv_ct_tag_prefix,
                         std::string* out_error) {
    if (suite.is_aead()) {
        const size_t raw_key_len = suite.encr_key_bits / 8U;
        if (sk_e.size() != raw_key_len + 4U) {
            if (out_error) *out_error = "invalid AEAD SK_e length";
            return false;
        }
        const size_t rem = (plain.size() + 1U) % 4U;
        const size_t pad_len = (rem == 0) ? 0 : (4U - rem);
        std::vector<uint8_t> padded(plain.begin(), plain.end());
        padded.insert(padded.end(), pad_len, 0x00);
        padded.push_back(static_cast<uint8_t>(pad_len));

        const std::vector<uint8_t> iv8 = uims::crypto::RandomVector(8);
        if (iv8.size() != 8) {
            if (out_error) *out_error = "RNG failed for IKE AEAD IV";
            return false;
        }
        std::array<uint8_t, 12> nonce{};
        std::copy_n(sk_e.data() + raw_key_len, 4, nonce.data());
        std::copy_n(iv8.data(), 8, nonce.data() + 4);

        std::vector<uint8_t> ct, tag;
        if (!uims::crypto::AesGcmEncrypt(sk_e.subspan(0, raw_key_len), nonce, aad, padded, &ct, &tag)) {
            if (out_error) *out_error = "AES-GCM encrypt failed for IKE SK";
            return false;
        }
        out_iv_ct_tag_prefix->clear();
        out_iv_ct_tag_prefix->reserve(8 + ct.size() + 16);
        out_iv_ct_tag_prefix->insert(out_iv_ct_tag_prefix->end(), iv8.begin(), iv8.end());
        out_iv_ct_tag_prefix->insert(out_iv_ct_tag_prefix->end(), ct.begin(), ct.end());
        out_iv_ct_tag_prefix->insert(out_iv_ct_tag_prefix->end(), tag.begin(), tag.end());
        return true;
    }

    const size_t raw_key_len = suite.encr_key_bits / 8U;
    if (sk_e.size() != raw_key_len) {
        if (out_error) *out_error = "invalid CBC SK_e length";
        return false;
    }
    const size_t rem = (plain.size() + 1U) % 16U;
    const size_t pad_len = (rem == 0) ? 0 : (16U - rem);
    std::vector<uint8_t> padded(plain.begin(), plain.end());
    padded.insert(padded.end(), pad_len, 0x00);
    padded.push_back(static_cast<uint8_t>(pad_len));

    const std::vector<uint8_t> iv16 = uims::crypto::RandomVector(16);
    if (iv16.size() != 16) {
        if (out_error) *out_error = "RNG failed for IKE CBC IV";
        return false;
    }
    std::vector<uint8_t> ct;
    if (!uims::crypto::AesCbcEncrypt(sk_e, iv16, padded, &ct)) {
        if (out_error) *out_error = "AES-CBC encrypt failed for IKE SK";
        return false;
    }
    out_iv_ct_tag_prefix->clear();
    out_iv_ct_tag_prefix->reserve(16 + ct.size());
    out_iv_ct_tag_prefix->insert(out_iv_ct_tag_prefix->end(), iv16.begin(), iv16.end());
    out_iv_ct_tag_prefix->insert(out_iv_ct_tag_prefix->end(), ct.begin(), ct.end());
    return true;
}

bool DecryptPayloadBody(const IkeSuite& suite,
                        std::span<const uint8_t> sk_e,
                        std::span<const uint8_t> sk_a,
                        std::span<const uint8_t> full_packet,
                        size_t payload_hdr_offset,
                        size_t extra_subhdr_bytes,
                        std::vector<uint8_t>* out_plain,
                        std::string* out_error) {
    const size_t body_offset = payload_hdr_offset + 4U + extra_subhdr_bytes;
    if (full_packet.size() < body_offset) {
        if (out_error) *out_error = "SK/SKF payload too short";
        return false;
    }

    if (suite.is_aead()) {
        const size_t raw_key_len = suite.encr_key_bits / 8U;
        if (sk_e.size() != raw_key_len + 4U || full_packet.size() < body_offset + 8U + 16U) {
            if (out_error) *out_error = "SK/SKF AEAD payload truncated or key invalid";
            return false;
        }
        const auto iv8 = full_packet.subspan(body_offset, 8);
        const size_t ct_len = full_packet.size() - body_offset - 8U - 16U;
        const auto ct = full_packet.subspan(body_offset + 8U, ct_len);
        const auto tag = full_packet.subspan(full_packet.size() - 16U, 16);
        const auto aad = full_packet.subspan(0, body_offset);

        std::array<uint8_t, 12> nonce{};
        std::copy_n(sk_e.data() + raw_key_len, 4, nonce.data());
        std::copy_n(iv8.data(), 8, nonce.data() + 4);

        std::vector<uint8_t> padded;
        if (!uims::crypto::AesGcmDecrypt(sk_e.subspan(0, raw_key_len), nonce, aad, ct, tag, &padded)) {
            if (out_error) *out_error = "IKE AEAD tag verification failed";
            return false;
        }
        if (padded.empty()) {
            if (out_error) *out_error = "decrypted IKE payload is empty";
            return false;
        }
        const uint8_t pad_len = padded.back();
        if (static_cast<size_t>(pad_len) + 1U > padded.size()) {
            if (out_error) *out_error = "invalid IKE padding length";
            return false;
        }
        out_plain->assign(padded.begin(),
                          padded.end() - static_cast<std::ptrdiff_t>(pad_len + 1U));
        return true;
    }

    size_t auth_key_len = 0, icv_len = 0;
    if (!IntegLengths(suite.integ_id, &auth_key_len, &icv_len) || sk_a.size() != auth_key_len) {
        if (out_error) *out_error = "invalid IKE integrity key";
        return false;
    }
    if (full_packet.size() < body_offset + 16U + icv_len) {
        if (out_error) *out_error = "SK/SKF CBC payload shorter than IV+ICV";
        return false;
    }
    const auto mac_input = full_packet.subspan(0, full_packet.size() - icv_len);
    const auto packet_icv = full_packet.subspan(full_packet.size() - icv_len, icv_len);
    std::vector<uint8_t> expected_icv;
    if (!ComputeIntegrityIcv(suite.integ_id, sk_a, mac_input, &expected_icv) ||
        !ConstantTimeEqual(packet_icv, expected_icv)) {
        if (out_error) *out_error = "IKE encrypted payload integrity mismatch";
        return false;
    }

    const auto iv16 = full_packet.subspan(body_offset, 16);
    const size_t ct_len = full_packet.size() - body_offset - 16U - icv_len;
    if ((ct_len % 16U) != 0 || ct_len == 0) {
        if (out_error) *out_error = "IKE CBC ciphertext not block-aligned";
        return false;
    }
    std::vector<uint8_t> padded;
    if (!uims::crypto::AesCbcDecrypt(sk_e, iv16, full_packet.subspan(body_offset + 16U, ct_len), &padded) ||
        padded.empty()) {
        if (out_error) *out_error = "IKE AES-CBC decrypt failed";
        return false;
    }
    const uint8_t pad_len = padded.back();
    if (static_cast<size_t>(pad_len) + 1U > padded.size()) {
        if (out_error) *out_error = "invalid IKE CBC padding length";
        return false;
    }
    out_plain->assign(padded.begin(),
                      padded.end() - static_cast<std::ptrdiff_t>(pad_len + 1U));
    return true;
}

bool ComputeResponderSignedOctets(const IkeSuite& suite,
                                  std::span<const uint8_t> init_resp_packet,
                                  std::span<const uint8_t> ni,
                                  std::span<const uint8_t> sk_pr,
                                  std::span<const uint8_t> idr_body,
                                  std::vector<uint8_t>* out_signed) {
    std::vector<uint8_t> id_hash;
    if (!IkePrf(suite.prf_id, sk_pr, idr_body, &id_hash)) {
        return false;
    }
    out_signed->clear();
    out_signed->reserve(init_resp_packet.size() + ni.size() + id_hash.size());
    out_signed->insert(out_signed->end(), init_resp_packet.begin(), init_resp_packet.end());
    out_signed->insert(out_signed->end(), ni.begin(), ni.end());
    out_signed->insert(out_signed->end(), id_hash.begin(), id_hash.end());
    return true;
}

}  // namespace

bool IkePrf(uint16_t prf_id,
            std::span<const uint8_t> key,
            std::span<const uint8_t> data,
            std::vector<uint8_t>* out) {
    switch (prf_id) {
        case kPrfHmacSha1:
            return uims::crypto::Hmac(uims::crypto::HashAlg::kSha1, key, data, out);
        case kPrfHmacSha2_256:
            return uims::crypto::Hmac(uims::crypto::HashAlg::kSha256, key, data, out);
        case kPrfHmacSha2_384:
            return uims::crypto::Hmac(uims::crypto::HashAlg::kSha384, key, data, out);
        case kPrfAes128Xcbc:
            return uims::crypto::AesXcbcPrf(key, data, out);
    }
    return false;
}

bool IkePrfPlus(uint16_t prf_id,
                std::span<const uint8_t> key,
                std::span<const uint8_t> seed,
                size_t out_len,
                std::vector<uint8_t>* out) {
    if (!out) return false;
    out->clear();
    out->reserve(out_len);
    std::vector<uint8_t> prev;
    for (uint8_t counter = 1; out->size() < out_len; ++counter) {
        if (counter == 0) {
            out->clear();
            return false;
        }
        std::vector<uint8_t> in;
        in.reserve(prev.size() + seed.size() + 1U);
        in.insert(in.end(), prev.begin(), prev.end());
        in.insert(in.end(), seed.begin(), seed.end());
        in.push_back(counter);
        std::vector<uint8_t> block;
        if (!IkePrf(prf_id, key, in, &block) || block.empty()) {
            out->clear();
            return false;
        }
        out->insert(out->end(), block.begin(), block.end());
        prev = std::move(block);
    }
    out->resize(out_len);
    return true;
}

bool SelectIkeSuite(std::span<const IkeProposal> peer_proposals,
                    IkeSuite* out_suite,
                    std::string* out_error) {
    for (const auto& prop : peer_proposals) {
        if (prop.protocol_id != kProtoIke) continue;
        IkeSuite s{};
        bool has_encr = false, has_prf = false, has_integ = false, has_dh = false;
        for (const auto& tf : prop.transforms) {
            if (!has_encr && tf.type == kTransformEncr &&
                (tf.id == kEncrAesCbc || tf.id == kEncrAesGcm16) &&
                (tf.key_bits == 128 || tf.key_bits == 256)) {
                s.encr_id = tf.id;
                s.encr_key_bits = tf.key_bits;
                has_encr = true;
            } else if (!has_prf && tf.type == kTransformPrf && PrfSize(tf.id) > 0) {
                s.prf_id = tf.id;
                has_prf = true;
            } else if (!has_integ && tf.type == kTransformInteg) {
                size_t kl = 0, il = 0;
                if (IntegLengths(tf.id, &kl, &il)) {
                    s.integ_id = tf.id;
                    has_integ = true;
                }
            } else if (!has_dh && tf.type == kTransformDh && tf.id != 0) {
                s.dh_group = tf.id;
                has_dh = true;
            }
        }
        if (has_encr && has_prf && has_dh && (s.is_aead() || has_integ)) {
            if (s.is_aead()) s.integ_id = 0;
            if (out_suite) *out_suite = s;
            return true;
        }
    }
    if (out_error) *out_error = "unsupported IKE SA suite in responder proposal";
    return false;
}

bool SelectEspSuite(std::span<const IkeProposal> peer_proposals,
                    EspSuite* out_suite,
                    uint32_t* out_peer_spi,
                    std::string* out_error) {
    for (const auto& prop : peer_proposals) {
        if (prop.protocol_id != kProtoEsp || prop.spi.size() != 4) continue;
        EspSuite s{};
        bool has_encr = false, has_integ = false;
        for (const auto& tf : prop.transforms) {
            if (!has_encr && tf.type == kTransformEncr &&
                (tf.id == kEncrAesCbc || tf.id == kEncrAesGcm16) &&
                (tf.key_bits == 128 || tf.key_bits == 256)) {
                s.encr_id = tf.id;
                s.encr_key_bits = tf.key_bits;
                has_encr = true;
            } else if (!has_integ && tf.type == kTransformInteg) {
                size_t kl = 0, il = 0;
                if (IntegLengths(tf.id, &kl, &il)) {
                    s.integ_id = tf.id;
                    has_integ = true;
                }
            } else if (tf.type == kTransformEsn && tf.id == 1) {
                s.esn = true;
            }
        }
        if (has_encr && !s.esn && (s.is_aead() || has_integ)) {
            if (s.is_aead()) s.integ_id = 0;
            if (out_suite) *out_suite = s;
            if (out_peer_spi) {
                *out_peer_spi = (static_cast<uint32_t>(prop.spi[0]) << 24) |
                                (static_cast<uint32_t>(prop.spi[1]) << 16) |
                                (static_cast<uint32_t>(prop.spi[2]) << 8) |
                                static_cast<uint32_t>(prop.spi[3]);
            }
            return true;
        }
    }
    if (out_error) *out_error = "unsupported ESP Child SA suite in responder proposal";
    return false;
}

bool DeriveIkeKeys(const IkeSuite& suite,
                   std::span<const uint8_t> shared_secret,
                   std::span<const uint8_t> ni,
                   std::span<const uint8_t> nr,
                   std::span<const uint8_t> spi_i,
                   std::span<const uint8_t> spi_r,
                   IkeKeys* out_keys,
                   std::string* out_error) {
    if (!out_keys || spi_i.size() != 8 || spi_r.size() != 8) {
        if (out_error) *out_error = "invalid arguments to DeriveIkeKeys";
        return false;
    }
    const size_t prf_len = PrfSize(suite.prf_id);
    if (prf_len == 0) {
        if (out_error) *out_error = "unsupported IKE PRF";
        return false;
    }
    const size_t enc_len = (suite.encr_key_bits / 8U) + (suite.is_aead() ? 4U : 0U);
    size_t auth_len = 0, icv_len = 0;
    if (!suite.is_aead()) {
        if (!IntegLengths(suite.integ_id, &auth_len, &icv_len)) {
            if (out_error) *out_error = "unsupported IKE integrity algorithm";
            return false;
        }
    }

    std::vector<uint8_t> nonce_key;
    nonce_key.reserve(ni.size() + nr.size());
    nonce_key.insert(nonce_key.end(), ni.begin(), ni.end());
    nonce_key.insert(nonce_key.end(), nr.begin(), nr.end());

    std::vector<uint8_t> skeyseed;
    if (!IkePrf(suite.prf_id, nonce_key, shared_secret, &skeyseed)) {
        if (out_error) *out_error = "SKEYSEED computation failed";
        return false;
    }

    std::vector<uint8_t> seed = nonce_key;
    seed.insert(seed.end(), spi_i.begin(), spi_i.end());
    seed.insert(seed.end(), spi_r.begin(), spi_r.end());

    const size_t total = 3U * prf_len + 2U * auth_len + 2U * enc_len;
    std::vector<uint8_t> keymat;
    if (!IkePrfPlus(suite.prf_id, skeyseed, seed, total, &keymat)) {
        if (out_error) *out_error = "PRF+ key expansion failed";
        return false;
    }

    auto take = [&](size_t& off, size_t n) -> std::vector<uint8_t> {
        std::vector<uint8_t> v(keymat.begin() + static_cast<std::ptrdiff_t>(off),
                               keymat.begin() + static_cast<std::ptrdiff_t>(off + n));
        off += n;
        return v;
    };

    size_t off = 0;
    out_keys->sk_d = take(off, prf_len);
    out_keys->sk_ai = take(off, auth_len);
    out_keys->sk_ar = take(off, auth_len);
    out_keys->sk_ei = take(off, enc_len);
    out_keys->sk_er = take(off, enc_len);
    out_keys->sk_pi = take(off, prf_len);
    out_keys->sk_pr = take(off, prf_len);
    return true;
}

bool DeriveChildKeys(const IkeSuite& ike_suite,
                     std::span<const uint8_t> sk_d,
                     std::span<const uint8_t> ni,
                     std::span<const uint8_t> nr,
                     const EspSuite& esp_suite,
                     ChildKeys* out_keys,
                     std::string* out_error) {
    if (!out_keys) return false;
    const size_t enc_len = (esp_suite.encr_key_bits / 8U) + (esp_suite.is_aead() ? 4U : 0U);
    size_t auth_len = 0, icv_len = 0;
    if (!esp_suite.is_aead()) {
        if (!IntegLengths(esp_suite.integ_id, &auth_len, &icv_len)) {
            if (out_error) *out_error = "unsupported ESP integrity algorithm";
            return false;
        }
    }

    std::vector<uint8_t> seed;
    seed.reserve(ni.size() + nr.size());
    seed.insert(seed.end(), ni.begin(), ni.end());
    seed.insert(seed.end(), nr.begin(), nr.end());

    const size_t total = 2U * enc_len + 2U * auth_len;
    std::vector<uint8_t> keymat;
    if (!IkePrfPlus(ike_suite.prf_id, sk_d, seed, total, &keymat)) {
        if (out_error) *out_error = "Child SA PRF+ failed";
        return false;
    }

    auto take = [&](size_t& off, size_t n) -> std::vector<uint8_t> {
        std::vector<uint8_t> v(keymat.begin() + static_cast<std::ptrdiff_t>(off),
                               keymat.begin() + static_cast<std::ptrdiff_t>(off + n));
        off += n;
        return v;
    };

    size_t off = 0;
    out_keys->enc_i = take(off, enc_len);
    out_keys->auth_i = take(off, auth_len);
    out_keys->enc_r = take(off, enc_len);
    out_keys->auth_r = take(off, auth_len);
    return true;
}

bool ProtectSkPacket(const IkeSuite& suite,
                     const IkeKeys& keys,
                     bool is_initiator,
                     const IkeHeader& hdr_template,
                     uint8_t inner_first_payload,
                     std::span<const uint8_t> inner_plain,
                     std::vector<uint8_t>* out_packet,
                     std::string* out_error) {
    if (!out_packet) return false;
    const auto& sk_e = is_initiator ? keys.sk_ei : keys.sk_er;
    const auto& sk_a = is_initiator ? keys.sk_ai : keys.sk_ar;

    IkeHeader hdr = hdr_template;
    hdr.next_payload = kPayloadSK;

    if (suite.is_aead()) {
        const size_t rem = (inner_plain.size() + 1U) % 4U;
        const size_t pad_len = (rem == 0) ? 0 : (4U - rem);
        const size_t ct_len = inner_plain.size() + pad_len + 1U;
        const size_t sk_len = 4U + 8U + ct_len + 16U;
        const uint32_t total_len = static_cast<uint32_t>(kIkeHeaderLength + sk_len);

        hdr.length = total_len;
        std::vector<uint8_t> aad = MarshalPacket(hdr, {});
        // Fix up length field back to total_len + build 4-byte SK header
        aad[24] = static_cast<uint8_t>((total_len >> 24) & 0xff);
        aad[25] = static_cast<uint8_t>((total_len >> 16) & 0xff);
        aad[26] = static_cast<uint8_t>((total_len >> 8) & 0xff);
        aad[27] = static_cast<uint8_t>(total_len & 0xff);
        aad.push_back(inner_first_payload);
        aad.push_back(0x00);
        aad.push_back(static_cast<uint8_t>((sk_len >> 8) & 0xff));
        aad.push_back(static_cast<uint8_t>(sk_len & 0xff));

        std::vector<uint8_t> enc_body;
        if (!EncryptInnerPayload(suite, sk_e, aad, inner_plain, &enc_body, out_error)) {
            return false;
        }
        out_packet->clear();
        out_packet->reserve(total_len);
        out_packet->insert(out_packet->end(), aad.begin(), aad.end());
        out_packet->insert(out_packet->end(), enc_body.begin(), enc_body.end());
        return true;
    }

    size_t auth_key_len = 0, icv_len = 0;
    if (!IntegLengths(suite.integ_id, &auth_key_len, &icv_len)) {
        if (out_error) *out_error = "unsupported integrity algorithm";
        return false;
    }
    std::vector<uint8_t> enc_body;
    if (!EncryptInnerPayload(suite, sk_e, {}, inner_plain, &enc_body, out_error)) {
        return false;
    }
    const size_t sk_len = 4U + enc_body.size() + icv_len;
    std::vector<uint8_t> sk_payload;
    sk_payload.reserve(sk_len);
    sk_payload.push_back(inner_first_payload);
    sk_payload.push_back(0x00);
    sk_payload.push_back(static_cast<uint8_t>((sk_len >> 8) & 0xff));
    sk_payload.push_back(static_cast<uint8_t>(sk_len & 0xff));
    sk_payload.insert(sk_payload.end(), enc_body.begin(), enc_body.end());
    sk_payload.insert(sk_payload.end(), icv_len, 0x00);

    std::vector<uint8_t> pkt = MarshalPacket(hdr, sk_payload);
    std::vector<uint8_t> icv;
    if (!ComputeIntegrityIcv(suite.integ_id, sk_a,
                             std::span<const uint8_t>(pkt.data(), pkt.size() - icv_len),
                             &icv)) {
        if (out_error) *out_error = "HMAC ICV computation failed";
        return false;
    }
    std::copy(icv.begin(), icv.end(), pkt.end() - static_cast<std::ptrdiff_t>(icv_len));
    *out_packet = std::move(pkt);
    return true;
}

bool UnprotectSkPacket(const IkeSuite& suite,
                       const IkeKeys& keys,
                       bool sender_is_initiator,
                       std::span<const uint8_t> raw_packet,
                       IkeHeader* out_hdr,
                       uint8_t* out_inner_first_payload,
                       std::vector<uint8_t>* out_inner_plain,
                       std::string* out_error) {
    IkeHeader hdr{};
    std::span<const uint8_t> body;
    if (!ParsePacket(raw_packet, &hdr, &body, out_error)) {
        return false;
    }
    if (hdr.next_payload != kPayloadSK || body.size() < 4) {
        if (out_error) *out_error = "packet does not start with SK payload";
        return false;
    }
    const uint8_t inner_first = body[0];
    const uint16_t sk_len = ReadBe16(body.data() + 2);
    if (sk_len < 4 || static_cast<size_t>(sk_len) != body.size()) {
        if (out_error) *out_error = "SK payload length mismatch";
        return false;
    }
    const auto& sk_e = sender_is_initiator ? keys.sk_ei : keys.sk_er;
    const auto& sk_a = sender_is_initiator ? keys.sk_ai : keys.sk_ar;

    if (!DecryptPayloadBody(suite, sk_e, sk_a,
                            raw_packet.subspan(0, kIkeHeaderLength + body.size()),
                            kIkeHeaderLength, 0, out_inner_plain, out_error)) {
        return false;
    }
    if (out_hdr) *out_hdr = hdr;
    if (out_inner_first_payload) *out_inner_first_payload = inner_first;
    return true;
}

bool ProtectSkfFragments(const IkeSuite& suite,
                         const IkeKeys& keys,
                         bool is_initiator,
                         const IkeHeader& hdr_template,
                         uint8_t inner_first_payload,
                         std::span<const uint8_t> inner_plain,
                         size_t max_frag_plain_bytes,
                         std::vector<std::vector<uint8_t>>* out_packets,
                         std::string* out_error) {
    if (!out_packets || max_frag_plain_bytes == 0) {
        return false;
    }
    out_packets->clear();

    const size_t total = std::max<size_t>(1, (inner_plain.size() + max_frag_plain_bytes - 1U) / max_frag_plain_bytes);
    if (total > 65535U) {
        if (out_error) *out_error = "too many SKF fragments";
        return false;
    }

    const auto& sk_e = is_initiator ? keys.sk_ei : keys.sk_er;
    const auto& sk_a = is_initiator ? keys.sk_ai : keys.sk_ar;

    for (size_t idx = 0; idx < total; ++idx) {
        const size_t start = idx * max_frag_plain_bytes;
        const size_t count = std::min(max_frag_plain_bytes, inner_plain.size() - start);
        const auto chunk = inner_plain.subspan(start, count);
        const uint8_t next_in_hdr = (idx == 0) ? inner_first_payload : kPayloadNone;
        const uint16_t frag_num = static_cast<uint16_t>(idx + 1);
        const uint16_t frag_total = static_cast<uint16_t>(total);

        IkeHeader hdr = hdr_template;
        hdr.next_payload = kPayloadSKF;

        if (suite.is_aead()) {
            const size_t rem = (chunk.size() + 1U) % 4U;
            const size_t pad_len = (rem == 0) ? 0 : (4U - rem);
            const size_t skf_len = 8U + 8U + chunk.size() + pad_len + 1U + 16U;
            const uint32_t total_len = static_cast<uint32_t>(kIkeHeaderLength + skf_len);

            std::vector<uint8_t> aad = MarshalPacket(hdr, {});
            aad[24] = static_cast<uint8_t>((total_len >> 24) & 0xff);
            aad[25] = static_cast<uint8_t>((total_len >> 16) & 0xff);
            aad[26] = static_cast<uint8_t>((total_len >> 8) & 0xff);
            aad[27] = static_cast<uint8_t>(total_len & 0xff);
            aad.push_back(next_in_hdr);
            aad.push_back(0x00);
            aad.push_back(static_cast<uint8_t>((skf_len >> 8) & 0xff));
            aad.push_back(static_cast<uint8_t>(skf_len & 0xff));
            aad.push_back(static_cast<uint8_t>((frag_num >> 8) & 0xff));
            aad.push_back(static_cast<uint8_t>(frag_num & 0xff));
            aad.push_back(static_cast<uint8_t>((frag_total >> 8) & 0xff));
            aad.push_back(static_cast<uint8_t>(frag_total & 0xff));

            std::vector<uint8_t> enc_body;
            if (!EncryptInnerPayload(suite, sk_e, aad, chunk, &enc_body, out_error)) {
                return false;
            }
            aad.insert(aad.end(), enc_body.begin(), enc_body.end());
            out_packets->push_back(std::move(aad));
        } else {
            size_t auth_key_len = 0, icv_len = 0;
            if (!IntegLengths(suite.integ_id, &auth_key_len, &icv_len)) {
                if (out_error) *out_error = "unsupported integrity algorithm";
                return false;
            }
            std::vector<uint8_t> enc_body;
            if (!EncryptInnerPayload(suite, sk_e, {}, chunk, &enc_body, out_error)) {
                return false;
            }
            const size_t skf_len = 8U + enc_body.size() + icv_len;
            std::vector<uint8_t> skf_payload;
            skf_payload.reserve(skf_len);
            skf_payload.push_back(next_in_hdr);
            skf_payload.push_back(0x00);
            skf_payload.push_back(static_cast<uint8_t>((skf_len >> 8) & 0xff));
            skf_payload.push_back(static_cast<uint8_t>(skf_len & 0xff));
            skf_payload.push_back(static_cast<uint8_t>((frag_num >> 8) & 0xff));
            skf_payload.push_back(static_cast<uint8_t>(frag_num & 0xff));
            skf_payload.push_back(static_cast<uint8_t>((frag_total >> 8) & 0xff));
            skf_payload.push_back(static_cast<uint8_t>(frag_total & 0xff));
            skf_payload.insert(skf_payload.end(), enc_body.begin(), enc_body.end());
            skf_payload.insert(skf_payload.end(), icv_len, 0x00);

            std::vector<uint8_t> pkt = MarshalPacket(hdr, skf_payload);
            std::vector<uint8_t> icv;
            if (!ComputeIntegrityIcv(suite.integ_id, sk_a,
                                     std::span<const uint8_t>(pkt.data(), pkt.size() - icv_len),
                                     &icv)) {
                if (out_error) *out_error = "SKF HMAC computation failed";
                return false;
            }
            std::copy(icv.begin(), icv.end(), pkt.end() - static_cast<std::ptrdiff_t>(icv_len));
            out_packets->push_back(std::move(pkt));
        }
    }
    return true;
}

void SkfReassembler::Reset() {
    msg_id_ = 0;
    total_fragments_ = 0;
    inner_first_payload_ = kPayloadNone;
    initialized_ = false;
    fragments_.clear();
}

SkfReassembler::Status SkfReassembler::AddFragment(const IkeSuite& suite,
                                                   const IkeKeys& keys,
                                                   bool sender_is_initiator,
                                                   std::span<const uint8_t> raw_packet,
                                                   IkeHeader* out_hdr,
                                                   uint8_t* out_inner_first_payload,
                                                   std::vector<uint8_t>* out_reassembled_plain,
                                                   std::string* out_error) {
    IkeHeader hdr{};
    std::span<const uint8_t> body;
    if (!ParsePacket(raw_packet, &hdr, &body, out_error)) {
        return Status::kError;
    }
    if (hdr.next_payload != kPayloadSKF || body.size() < 8) {
        if (out_error) *out_error = "packet is not SKF fragment";
        return Status::kError;
    }
    const uint8_t next_p = body[0];
    const uint16_t skf_len = ReadBe16(body.data() + 2);
    if (skf_len < 8 || static_cast<size_t>(skf_len) != body.size()) {
        if (out_error) *out_error = "SKF payload length mismatch";
        return Status::kError;
    }
    const uint16_t frag_num = ReadBe16(body.data() + 4);
    const uint16_t total_frags = ReadBe16(body.data() + 6);
    if (frag_num == 0 || total_frags == 0 || frag_num > total_frags || total_frags > 64) {
        if (out_error) *out_error = "invalid SKF fragment numbering";
        return Status::kError;
    }

    const auto& sk_e = sender_is_initiator ? keys.sk_ei : keys.sk_er;
    const auto& sk_a = sender_is_initiator ? keys.sk_ai : keys.sk_ar;

    std::vector<uint8_t> plain_chunk;
    if (!DecryptPayloadBody(suite, sk_e, sk_a,
                            raw_packet.subspan(0, kIkeHeaderLength + body.size()),
                            kIkeHeaderLength, 4, &plain_chunk, out_error)) {
        return Status::kError;
    }

    if (!initialized_) {
        initialized_ = true;
        msg_id_ = hdr.message_id;
        total_fragments_ = total_frags;
    } else if (msg_id_ != hdr.message_id || total_fragments_ != total_frags) {
        if (out_error) *out_error = "SKF fragment metadata mismatch";
        return Status::kError;
    }

    if (frag_num == 1) {
        inner_first_payload_ = next_p;
    }
    fragments_[frag_num] = std::move(plain_chunk);

    if (fragments_.size() < total_fragments_) {
        return Status::kNeedMore;
    }

    if (out_reassembled_plain) {
        out_reassembled_plain->clear();
        for (uint16_t i = 1; i <= total_fragments_; ++i) {
            auto it = fragments_.find(i);
            if (it == fragments_.end()) {
                return Status::kNeedMore;
            }
            out_reassembled_plain->insert(out_reassembled_plain->end(),
                                          it->second.begin(), it->second.end());
        }
    }
    if (out_hdr) *out_hdr = hdr;
    if (out_inner_first_payload) *out_inner_first_payload = inner_first_payload_;
    Reset();
    return Status::kComplete;
}

bool ComputeInitiatorEapAuth(const IkeSuite& suite,
                             std::span<const uint8_t> msk,
                             std::span<const uint8_t> init_req_packet,
                             std::span<const uint8_t> nr,
                             std::span<const uint8_t> sk_pi,
                             std::span<const uint8_t> idi_body,
                             IkePayload* out_auth_payload,
                             std::string* out_error) {
    if (!out_auth_payload || msk.size() < 32) {
        if (out_error) *out_error = "invalid MSK for EAP AUTH";
        return false;
    }
    std::vector<uint8_t> id_hash;
    if (!IkePrf(suite.prf_id, sk_pi, idi_body, &id_hash)) {
        if (out_error) *out_error = "IDi PRF failed";
        return false;
    }
    std::vector<uint8_t> signed_octets;
    signed_octets.reserve(init_req_packet.size() + nr.size() + id_hash.size());
    signed_octets.insert(signed_octets.end(), init_req_packet.begin(), init_req_packet.end());
    signed_octets.insert(signed_octets.end(), nr.begin(), nr.end());
    signed_octets.insert(signed_octets.end(), id_hash.begin(), id_hash.end());

    static constexpr const char kKeyPad[] = "Key Pad for IKEv2";
    std::vector<uint8_t> auth_key;
    std::vector<uint8_t> auth_val;
    if (!IkePrf(suite.prf_id, msk,
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(kKeyPad),
                                         sizeof(kKeyPad) - 1),
                &auth_key) ||
        !IkePrf(suite.prf_id, auth_key, signed_octets, &auth_val)) {
        if (out_error) *out_error = "EAP AUTH PRF failed";
        return false;
    }

    std::vector<uint8_t> body(4 + auth_val.size(), 0);
    body[0] = 2;  // Shared Key Message Integrity Code
    std::copy(auth_val.begin(), auth_val.end(), body.begin() + 4);
    *out_auth_payload = IkePayload{kPayloadAUTH, false, std::move(body)};
    return true;
}

bool VerifyResponderEapAuth(const IkeSuite& suite,
                            std::span<const uint8_t> msk,
                            std::span<const uint8_t> init_resp_packet,
                            std::span<const uint8_t> ni,
                            std::span<const uint8_t> sk_pr,
                            std::span<const uint8_t> idr_body,
                            std::span<const uint8_t> auth_body,
                            std::string* out_error) {
    if (auth_body.size() < 4 || auth_body[0] != 2) {
        if (out_error) *out_error = "responder AUTH does not use Shared Key MIC";
        return false;
    }
    std::vector<uint8_t> signed_octets;
    if (!ComputeResponderSignedOctets(suite, init_resp_packet, ni, sk_pr, idr_body, &signed_octets)) {
        if (out_error) *out_error = "responder signed octets failed";
        return false;
    }
    static constexpr const char kKeyPad[] = "Key Pad for IKEv2";
    std::vector<uint8_t> auth_key, expected;
    if (!IkePrf(suite.prf_id, msk,
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(kKeyPad),
                                         sizeof(kKeyPad) - 1),
                &auth_key) ||
        !IkePrf(suite.prf_id, auth_key, signed_octets, &expected)) {
        if (out_error) *out_error = "responder AUTH PRF failed";
        return false;
    }
    if (!ConstantTimeEqual(auth_body.subspan(4), expected)) {
        if (out_error) *out_error = "responder EAP AUTH verification failed";
        return false;
    }
    return true;
}

bool VerifyResponderCertAuth(const IkeSuite& suite,
                             std::span<const uint8_t> init_resp_packet,
                             std::span<const uint8_t> ni,
                             std::span<const uint8_t> sk_pr,
                             std::span<const uint8_t> idr_body,
                             std::span<const uint8_t> cert_body,
                             std::span<const uint8_t> auth_body,
                             std::string* out_error) {
    if (cert_body.size() < 2 || cert_body[0] != 4 || auth_body.size() < 5) {
        if (out_error) *out_error = "invalid responder CERT or AUTH payload";
        return false;
    }

    std::vector<uint8_t> signed_octets;
    if (!ComputeResponderSignedOctets(suite, init_resp_packet, ni, sk_pr, idr_body, &signed_octets)) {
        if (out_error) *out_error = "responder signed octets failed";
        return false;
    }

    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    if (mbedtls_x509_crt_parse_der(&crt, cert_body.data() + 1, cert_body.size() - 1) != 0) {
        mbedtls_x509_crt_free(&crt);
        if (out_error) *out_error = "failed to parse responder X.509 DER certificate";
        return false;
    }

    const uint8_t method = auth_body[0];
    std::span<const uint8_t> sig = auth_body.subspan(4);
    mbedtls_md_type_t md_alg = MBEDTLS_MD_SHA256;
    uims::crypto::HashAlg hash_alg = uims::crypto::HashAlg::kSha256;

    if (method == 1) {
        md_alg = MBEDTLS_MD_SHA1;
        hash_alg = uims::crypto::HashAlg::kSha1;
    } else if (method == 9) {
        md_alg = MBEDTLS_MD_SHA256;
        hash_alg = uims::crypto::HashAlg::kSha256;
    } else if (method == 10) {
        md_alg = MBEDTLS_MD_SHA384;
        hash_alg = uims::crypto::HashAlg::kSha384;
    } else if (method == 11) {
        md_alg = MBEDTLS_MD_SHA512;
        hash_alg = uims::crypto::HashAlg::kSha512;
    } else if (method == 14 && !sig.empty()) {
        // RFC 7427 Digital Signature: 1-byte ASN.1 AlgId len + AlgId + raw signature
        const size_t alg_len = sig[0];
        if (1U + alg_len >= sig.size()) {
            mbedtls_x509_crt_free(&crt);
            if (out_error) *out_error = "malformed RFC 7427 AUTH signature";
            return false;
        }
        sig = sig.subspan(1U + alg_len);
        md_alg = MBEDTLS_MD_SHA256;
        hash_alg = uims::crypto::HashAlg::kSha256;
    } else {
        mbedtls_x509_crt_free(&crt);
        if (out_error) *out_error = "unsupported certificate AUTH method";
        return false;
    }

    std::vector<uint8_t> digest;
    if (!uims::crypto::Hash(hash_alg, signed_octets, &digest)) {
        mbedtls_x509_crt_free(&crt);
        if (out_error) *out_error = "AUTH digest calculation failed";
        return false;
    }
    const int rc = mbedtls_pk_verify(&crt.pk, md_alg, digest.data(), digest.size(),
                                     sig.data(), sig.size());
    mbedtls_x509_crt_free(&crt);
    if (rc != 0) {
        if (out_error) *out_error = "responder certificate signature verification failed";
        return false;
    }
    return true;
}

}  // namespace uims::ike
