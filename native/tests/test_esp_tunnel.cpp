// SPDX-License-Identifier: Apache-2.0
#include "uims/ike/esp.h"
#include "uims/ike/wire.h"
#include "test_util.h"

#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> SampleIpv4() {
    return {
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00,
        0x40, 0x11, 0x00, 0x00, 10, 200, 0, 2, 10, 200, 0, 10,
        0x13, 0xc4, 0x13, 0xc4, 0x00, 0x08, 0x00, 0x00
    };
}

std::vector<uint8_t> SampleIpv6() {
    std::vector<uint8_t> v6(48, 0);
    v6[0] = 0x60;
    v6[5] = 8;
    v6[6] = 17;
    v6[7] = 64;
    v6[8] = 0xfd;
    v6[23] = 2;
    v6[24] = 0x20;
    v6[25] = 0x01;
    v6[39] = 10;
    return v6;
}

void VerifyCipher(const uims::ike::EspSaParams& params) {
    uims::ike::EspTunnelSa tx(params);
    uims::ike::EspTunnelSa rx(params);
    std::string err;
    UIMS_CHECK(tx.IsValid(&err));

    const auto v4 = SampleIpv4();
    const auto v6 = SampleIpv6();

    // Packet 1 (IPv4) & Packet 2 (IPv6) & Packet 3 (IPv4)
    std::vector<uint8_t> e1, e2, e3;
    UIMS_CHECK(tx.Encapsulate(v4, &e1, &err));
    UIMS_CHECK(tx.Encapsulate(v6, &e2, &err));
    UIMS_CHECK(tx.Encapsulate(v4, &e3, &err));

    // Out-of-order: deliver e3 before e1 and e2
    std::vector<uint8_t> out;
    uint8_t nh = 0;
    UIMS_CHECK(rx.Decapsulate(e3, &out, &nh, &err));
    UIMS_CHECK(nh == 4 && out == v4);

    // Tamper e1 -> must fail AND NOT mark seq 1 replayed!
    std::vector<uint8_t> bad = e1;
    bad.back() ^= 0xff;
    UIMS_CHECK(!rx.Decapsulate(bad, &out, &nh, &err));

    // Genuine e1 still succeeds after failed tamper attempt
    UIMS_CHECK(rx.Decapsulate(e1, &out, &nh, &err));
    UIMS_CHECK(nh == 4 && out == v4);

    // Duplicate e1 rejected by anti-replay
    UIMS_CHECK(!rx.Decapsulate(e1, &out, &nh, &err));

    // Genuine e2 succeeds and identifies IPv6 next header 41
    UIMS_CHECK(rx.Decapsulate(e2, &out, &nh, &err));
    UIMS_CHECK(nh == 41 && out == v6);

    // Advance window > 64 packets so old packets are rejected
    for (int i = 0; i < 70; ++i) {
        std::vector<uint8_t> en;
        UIMS_CHECK(tx.Encapsulate(v4, &en, &err));
        if (i == 0) {
            // Keep seq 4 aside
            bad = en;
            continue;
        }
        UIMS_CHECK(rx.Decapsulate(en, &out, &nh, &err));
    }
    UIMS_CHECK(!rx.Decapsulate(bad, &out, &nh, &err));
}

}  // namespace

int main() {
    VerifyCipher({
        0x11223344U,
        uims::ike::kEncrAesCbc,
        std::vector<uint8_t>(16, 0x1a),
        uims::ike::kIntegHmacSha1_96,
        std::vector<uint8_t>(20, 0x2b),
    });
    VerifyCipher({
        0x55667788U,
        uims::ike::kEncrAesCbc,
        std::vector<uint8_t>(32, 0x3c),
        uims::ike::kIntegHmacSha2_256_128,
        std::vector<uint8_t>(32, 0x4d),
    });
    VerifyCipher({
        0x99aabbccU,
        uims::ike::kEncrAesGcm16,
        std::vector<uint8_t>(36, 0x5e),
        0,
        {},
    });

    std::cout << "test_esp_tunnel PASSED\n";
    return 0;
}
