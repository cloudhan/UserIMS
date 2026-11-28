// SPDX-License-Identifier: Apache-2.0
#include "uims/crypto.h"
#include "test_util.h"

#include <array>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::string ToHex(const std::vector<uint8_t>& v) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : v) {
        oss << std::setw(2) << static_cast<int>(b);
    }
    return oss.str();
}

std::vector<uint8_t> Bytes(const char* s) {
    std::string sv(s);
    return std::vector<uint8_t>(sv.begin(), sv.end());
}

}  // namespace

int main() {
    // 1. RNG produces non-zero entropy
    {
        auto r = uims::crypto::RandomVector(32);
        UIMS_CHECK(r.size() == 32);
        bool any_nonzero = false;
        for (uint8_t b : r) {
            if (b != 0) any_nonzero = true;
        }
        UIMS_CHECK(any_nonzero);
    }

    // 2. RFC 2202 HMAC-SHA1 Test Case 2
    {
        std::vector<uint8_t> mac;
        UIMS_CHECK(uims::crypto::Hmac(uims::crypto::HashAlg::kSha1,
                                 Bytes("Jefe"),
                                 Bytes("what do ya want for nothing?"),
                                 &mac));
        UIMS_CHECK(ToHex(mac) == "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    }

    // 3. RFC 4231 HMAC-SHA256 Test Case 2
    {
        std::vector<uint8_t> mac;
        UIMS_CHECK(uims::crypto::Hmac(uims::crypto::HashAlg::kSha256,
                                 Bytes("Jefe"),
                                 Bytes("what do ya want for nothing?"),
                                 &mac));
        UIMS_CHECK(ToHex(mac) ==
               "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    // 4. RFC 3566 AES-XCBC-MAC-96 Test Case 1 & 2
    {
        const std::array<uint8_t, 16> key = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
        std::vector<uint8_t> mac1;
        UIMS_CHECK(uims::crypto::AesXcbcMac(key, {}, &mac1));
        UIMS_CHECK(ToHex(mac1) == "75f0251d528ac01c4573dfd584d79f29");

        const std::array<uint8_t, 3> msg2 = {0x00, 0x01, 0x02};
        std::vector<uint8_t> mac2;
        UIMS_CHECK(uims::crypto::AesXcbcMac(key, msg2, &mac2));
        UIMS_CHECK(ToHex(mac2) == "5b376580ae2f19afe7219ceef172756f");
    }

    // 5. AES-128-CBC roundtrip
    {
        const std::array<uint8_t, 16> key = {
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
        const std::array<uint8_t, 16> iv = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
        const std::array<uint8_t, 16> pt = {
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
            0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
        std::vector<uint8_t> ct, dec;
        UIMS_CHECK(uims::crypto::AesCbcEncrypt(key, iv, pt, &ct));
        UIMS_CHECK(uims::crypto::AesCbcDecrypt(key, iv, ct, &dec));
        UIMS_CHECK(dec.size() == pt.size());
        UIMS_CHECK(std::equal(dec.begin(), dec.end(), pt.begin()));
    }

    // 6. AES-128-GCM roundtrip & tamper rejection
    {
        const std::array<uint8_t, 16> key = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        const std::array<uint8_t, 12> iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        const auto aad = Bytes("ikev2-hdr");
        const auto pt = Bytes("secret IKE payload");
        std::vector<uint8_t> ct, tag, dec;
        UIMS_CHECK(uims::crypto::AesGcmEncrypt(key, iv, aad, pt, &ct, &tag));
        UIMS_CHECK(tag.size() == 16);
        UIMS_CHECK(uims::crypto::AesGcmDecrypt(key, iv, aad, ct, tag, &dec));
        UIMS_CHECK(dec == pt);

        ct[0] ^= 0x01;
        UIMS_CHECK(!uims::crypto::AesGcmDecrypt(key, iv, aad, ct, tag, &dec));
    }

    // 7. RFC 1321 MD5 & RFC 2104 HMAC-MD5
    {
        std::vector<uint8_t> md5_out;
        UIMS_CHECK(uims::crypto::Hash(uims::crypto::HashAlg::kMd5, Bytes("abc"), &md5_out));
        UIMS_CHECK(ToHex(md5_out) == "900150983cd24fb0d6963f7d28e17f72");

        std::vector<uint8_t> hmac_out;
        UIMS_CHECK(uims::crypto::Hmac(uims::crypto::HashAlg::kMd5,
                                    Bytes("Jefe"),
                                    Bytes("what do ya want for nothing?"),
                                    &hmac_out));
        UIMS_CHECK(ToHex(hmac_out) == "750c783e6ab0b503eaa86e310a5db738");
    }

    // 8. 3DES-CBC roundtrip
    {
        const std::array<uint8_t, 24> key24 = {
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
            0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23};
        const std::array<uint8_t, 8> iv8 = {0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef};
        const std::vector<uint8_t> pt16 = {
            'N', 'o', 'w', ' ', 'i', 's', ' ', 't',
            'h', 'e', ' ', 't', 'i', 'm', 'e', ' '};
        std::vector<uint8_t> ct, dec;
        UIMS_CHECK(uims::crypto::Des3CbcEncrypt(key24, iv8, pt16, &ct));
        UIMS_CHECK(ct.size() == 16);
        UIMS_CHECK(uims::crypto::Des3CbcDecrypt(key24, iv8, ct, &dec));
        UIMS_CHECK(dec == pt16);
    }

    std::cout << "test_crypto PASSED\n";
    return 0;
}
