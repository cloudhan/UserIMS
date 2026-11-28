// SPDX-License-Identifier: Apache-2.0
#include "uims/crypto.h"
#include "uims/eap_aka.h"
#include "test_util.h"

extern "C" {
int fips186_2_prf(const uint8_t* seed, size_t seed_len, uint8_t* x, size_t xlen);
}

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr uint8_t kEapCodeRequest = 1;
constexpr uint8_t kEapCodeResponse = 2;
constexpr uint8_t kEapTypeAka = 23;

constexpr uint8_t kAkaSubtypeChallenge = 1;
constexpr uint8_t kAkaSubtypeAuthReject = 2;
constexpr uint8_t kAkaSubtypeSyncFailure = 4;
constexpr uint8_t kAkaSubtypeIdentity = 5;

constexpr uint8_t kAttrRand = 1;
constexpr uint8_t kAttrAutn = 2;
constexpr uint8_t kAttrRes = 3;
constexpr uint8_t kAttrAuts = 4;
constexpr uint8_t kAttrMac = 11;
constexpr uint8_t kAttrAnyIdReq = 13;

void AppendAttr(std::vector<uint8_t>* pkt,
                uint8_t attr_type,
                std::span<const uint8_t> body,
                uint8_t len_words) {
    pkt->push_back(attr_type);
    pkt->push_back(len_words);
    pkt->insert(pkt->end(), body.begin(), body.end());
    const size_t expected = static_cast<size_t>(len_words) * 4U;
    while (pkt->size() < 2U + expected) {  // caller handles exact length below
        break;
    }
}

std::vector<uint8_t> BuildAkaIdentityReq(uint8_t id) {
    // Header(8) + AT_ANY_ID_REQ(4)
    return {
        kEapCodeRequest, id, 0x00, 0x0c,
        kEapTypeAka, kAkaSubtypeIdentity, 0x00, 0x00,
        kAttrAnyIdReq, 1, 0x00, 0x00
    };
}

std::vector<uint8_t> BuildAkaChallengeReq(uint8_t id,
                                          std::string_view identity,
                                          const std::array<uint8_t, 16>& rand16,
                                          const std::array<uint8_t, 16>& autn16,
                                          const std::array<uint8_t, 16>& ik16,
                                          const std::array<uint8_t, 16>& ck16) {
    std::vector<uint8_t> pkt = {
        kEapCodeRequest, id, 0x00, 0x00,
        kEapTypeAka, kAkaSubtypeChallenge, 0x00, 0x00
    };

    // AT_RAND: type(1), len=5 (20 bytes), reserved(2), rand(16)
    pkt.push_back(kAttrRand);
    pkt.push_back(5);
    pkt.push_back(0);
    pkt.push_back(0);
    pkt.insert(pkt.end(), rand16.begin(), rand16.end());

    // AT_AUTN: type(2), len=5 (20 bytes), reserved(2), autn(16)
    pkt.push_back(kAttrAutn);
    pkt.push_back(5);
    pkt.push_back(0);
    pkt.push_back(0);
    pkt.insert(pkt.end(), autn16.begin(), autn16.end());

    // AT_MAC: type(11), len=5 (20 bytes), reserved(2), mac(16 zeroed first)
    const size_t mac_offset = pkt.size() + 4U;
    pkt.push_back(kAttrMac);
    pkt.push_back(5);
    pkt.push_back(0);
    pkt.push_back(0);
    pkt.insert(pkt.end(), 16, 0x00);

    pkt[2] = static_cast<uint8_t>((pkt.size() >> 8) & 0xff);
    pkt[3] = static_cast<uint8_t>(pkt.size() & 0xff);

    // Derive MK = SHA1(Identity | IK | CK), then K_aut = prf[16..31]
    std::vector<uint8_t> seed_in(identity.begin(), identity.end());
    seed_in.insert(seed_in.end(), ik16.begin(), ik16.end());
    seed_in.insert(seed_in.end(), ck16.begin(), ck16.end());
    std::vector<uint8_t> mk;
    UIMS_CHECK(uims::crypto::Hash(uims::crypto::HashAlg::kSha1, seed_in, &mk));
    UIMS_CHECK(mk.size() == 20);

    std::array<uint8_t, 160> keying{};
    UIMS_CHECK(fips186_2_prf(mk.data(), mk.size(), keying.data(), keying.size()) == 0);
    std::span<const uint8_t> k_aut(keying.data() + 16, 16);

    std::vector<uint8_t> hmac;
    UIMS_CHECK(uims::crypto::Hmac(uims::crypto::HashAlg::kSha1, k_aut, pkt, &hmac));
    std::copy_n(hmac.data(), 16, pkt.data() + mac_offset);
    return pkt;
}

}  // namespace

int main() {
    (void)AppendAttr;
    (void)kAttrRes;
    (void)kAttrAuts;
    (void)kAttrAnyIdReq;
    (void)kEapCodeResponse;
    (void)kAkaSubtypeAuthReject;

    const std::string nai = "031024000000001@nai.epc.mnc240.mcc310.3gppnetwork.org";
    const std::array<uint8_t, 16> rand16 = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    const std::array<uint8_t, 16> autn16 = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f};
    const std::array<uint8_t, 16> ik16 = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f};
    const std::array<uint8_t, 16> ck16 = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f};
    const std::vector<uint8_t> res8 = {0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8};

    // 1. Happy path: Identity -> Challenge -> MSK/EMSK
    {
        int auth_calls = 0;
        uims::EapAkaPeer peer(nai, false, [&](std::span<const uint8_t> r, std::span<const uint8_t> a) {
            ++auth_calls;
            UIMS_CHECK(std::equal(r.begin(), r.end(), rand16.begin()));
            UIMS_CHECK(std::equal(a.begin(), a.end(), autn16.begin()));
            uims::AkaAuthResult out;
            out.status = uims::AkaAuthResult::Status::kOk;
            out.res = res8;
            out.ik.assign(ik16.begin(), ik16.end());
            out.ck.assign(ck16.begin(), ck16.end());
            return out;
        });

        const std::vector<uint8_t> generic_id_req = {kEapCodeRequest, 0, 0x00, 0x05, 1};
        const auto generic_id_step = peer.ProcessRequest(generic_id_req);
        UIMS_CHECK(generic_id_step.ok);
        UIMS_CHECK(generic_id_step.response.size() == 5U + nai.size());
        UIMS_CHECK(generic_id_step.response[0] == kEapCodeResponse);
        UIMS_CHECK(generic_id_step.response[1] == 0);
        UIMS_CHECK(generic_id_step.response[4] == 1);
        UIMS_CHECK(std::string(generic_id_step.response.begin() + 5, generic_id_step.response.end()) == nai);

        const auto id_req = BuildAkaIdentityReq(1);
        const auto id_step = peer.ProcessRequest(id_req);
        UIMS_CHECK(id_step.ok);
        UIMS_CHECK(!id_step.ignored);
        UIMS_CHECK(id_step.response.size() > 8);
        UIMS_CHECK(id_step.response[0] == kEapCodeResponse);
        UIMS_CHECK(id_step.response[4] == kEapTypeAka);
        UIMS_CHECK(id_step.response[5] == kAkaSubtypeIdentity);
        const std::string resp_str(id_step.response.begin(), id_step.response.end());
        UIMS_CHECK(resp_str.find(nai) != std::string::npos);

        const auto chal_req = BuildAkaChallengeReq(2, nai, rand16, autn16, ik16, ck16);
        const auto chal_step = peer.ProcessRequest(chal_req);
        UIMS_CHECK(auth_calls == 1);
        UIMS_CHECK(chal_step.ok);
        UIMS_CHECK(!chal_step.ignored);
        UIMS_CHECK(chal_step.key_available);
        UIMS_CHECK(chal_step.msk.size() == 64);
        UIMS_CHECK(chal_step.emsk.size() == 64);
        UIMS_CHECK(chal_step.response.size() > 8);
        UIMS_CHECK(chal_step.response[0] == kEapCodeResponse);
        UIMS_CHECK(chal_step.response[4] == kEapTypeAka);
        UIMS_CHECK(chal_step.response[5] == kAkaSubtypeChallenge);
    }

    // 2. Sync failure path: USIM returns AUTS -> Synchronization-Failure response
    {
        const std::vector<uint8_t> auts14 = {
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11,
            0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
        uims::EapAkaPeer peer(nai, false, [&](std::span<const uint8_t>, std::span<const uint8_t>) {
            uims::AkaAuthResult out;
            out.status = uims::AkaAuthResult::Status::kSyncFailure;
            out.auts = auts14;
            return out;
        });

        const auto chal_req = BuildAkaChallengeReq(10, nai, rand16, autn16, ik16, ck16);
        const auto step = peer.ProcessRequest(chal_req);
        UIMS_CHECK(step.ok);
        UIMS_CHECK(!step.key_available);
        UIMS_CHECK(step.response.size() >= 8);
        UIMS_CHECK(step.response[0] == kEapCodeResponse);
        UIMS_CHECK(step.response[4] == kEapTypeAka);
        UIMS_CHECK(step.response[5] == kAkaSubtypeSyncFailure);
        UIMS_CHECK(std::search(step.response.begin(), step.response.end(),
                           auts14.begin(), auts14.end()) != step.response.end());
    }

    std::cout << "test_eap_aka PASSED\n";
    return 0;
}
