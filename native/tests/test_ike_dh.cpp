// SPDX-License-Identifier: Apache-2.0
#include "uims/ike/dh.h"
#include "test_util.h"

#include <iostream>
#include <string>
#include <vector>

namespace {

void VerifyGroup(uims::ike::DhGroup g) {
    std::string err;
    auto a = uims::ike::DhKeyPair::Generate(g, &err);
    UIMS_CHECK(a != nullptr);
    auto b = uims::ike::DhKeyPair::Generate(g, &err);
    UIMS_CHECK(b != nullptr);
    UIMS_CHECK(a->public_key().size() == uims::ike::DhPublicKeySize(static_cast<uint16_t>(g)));
    UIMS_CHECK(b->public_key().size() == uims::ike::DhPublicKeySize(static_cast<uint16_t>(g)));

    std::vector<uint8_t> sec_a, sec_b;
    UIMS_CHECK(a->ComputeSharedSecret(b->public_key(), &sec_a, &err));
    UIMS_CHECK(b->ComputeSharedSecret(a->public_key(), &sec_b, &err));
    UIMS_CHECK(sec_a.size() == uims::ike::DhSharedSecretSize(static_cast<uint16_t>(g)));
    UIMS_CHECK(sec_a == sec_b);

    // Wrong length or all-zero peer key must be rejected cleanly.
    std::vector<uint8_t> bad_short(10, 0x01);
    std::vector<uint8_t> bad_out;
    UIMS_CHECK(!a->ComputeSharedSecret(bad_short, &bad_out, &err));
    std::vector<uint8_t> bad_zero(a->public_key().size(), 0x00);
    UIMS_CHECK(!a->ComputeSharedSecret(bad_zero, &bad_out, &err));
}

}  // namespace

int main() {
    VerifyGroup(uims::ike::DhGroup::kModp1024);
    VerifyGroup(uims::ike::DhGroup::kModp2048);
    VerifyGroup(uims::ike::DhGroup::kEcp256);
    VerifyGroup(uims::ike::DhGroup::kEcp384);
    std::cout << "test_ike_dh PASSED\n";
    return 0;
}
