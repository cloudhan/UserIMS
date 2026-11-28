// SPDX-License-Identifier: Apache-2.0
#include "uims/ike/crypto_ike.h"
#include "uims/ike/initiator.h"
#include "uims/ike/wire.h"
#include "test_util.h"

#include <array>
#include <iostream>
#include <string>
#include <vector>

namespace {

void TestSuiteRoundtrip(const uims::ike::IkeSuite& suite, uint16_t prf_override = 0) {
    uims::ike::IkeSuite s = suite;
    if (prf_override != 0) s.prf_id = prf_override;

    const std::vector<uint8_t> secret(32, 0x42);
    const std::vector<uint8_t> ni(32, 0x11);
    const std::vector<uint8_t> nr(32, 0x22);
    const std::array<uint8_t, 8> spi_i = {1, 2, 3, 4, 5, 6, 7, 8};
    const std::array<uint8_t, 8> spi_r = {9, 10, 11, 12, 13, 14, 15, 16};

    uims::ike::IkeKeys keys{};
    std::string err;
    UIMS_CHECK(uims::ike::DeriveIkeKeys(s, secret, ni, nr, spi_i, spi_r, &keys, &err));

    std::vector<uims::ike::IkePayload> inner_list = {
        uims::ike::BuildIdPayload(uims::ike::kPayloadIDi, uims::ike::kIdRfc822Addr,
                                 "031024000000001@nai.epc.mnc240.mcc310.3gppnetwork.org"),
        uims::ike::BuildCfgRequestPayload(),
        uims::ike::BuildTrafficSelectorAll(uims::ike::kPayloadTSi),
        uims::ike::BuildTrafficSelectorAll(uims::ike::kPayloadTSr),
    };

    uint8_t first = uims::ike::kPayloadNone;
    std::vector<uint8_t> inner_bytes;
    UIMS_CHECK(uims::ike::MarshalPayloadChain(inner_list, &first, &inner_bytes, &err));

    uims::ike::IkeHeader hdr{};
    hdr.initiator_spi = spi_i;
    hdr.responder_spi = spi_r;
    hdr.exchange = uims::ike::kExchangeIkeAuth;
    hdr.flags = uims::ike::kFlagInitiator;
    hdr.message_id = 1;

    // 1. SK protect/unprotect + tamper rejection
    std::vector<uint8_t> pkt;
    UIMS_CHECK(uims::ike::ProtectSkPacket(s, keys, true, hdr, first, inner_bytes, &pkt, &err));

    uims::ike::IkeHeader out_hdr{};
    uint8_t out_first = uims::ike::kPayloadNone;
    std::vector<uint8_t> out_inner;
    UIMS_CHECK(uims::ike::UnprotectSkPacket(s, keys, true, pkt, &out_hdr, &out_first, &out_inner, &err));
    UIMS_CHECK(out_first == first);
    UIMS_CHECK(out_inner == inner_bytes);

    std::vector<uint8_t> tampered = pkt;
    tampered.back() ^= 0x5a;
    UIMS_CHECK(!uims::ike::UnprotectSkPacket(s, keys, true, tampered, &out_hdr, &out_first, &out_inner, &err));

    // 2. SKF multi-fragment split + out-of-order reassembly (3, 1, 2)
    std::vector<std::vector<uint8_t>> frags;
    UIMS_CHECK(uims::ike::ProtectSkfFragments(s, keys, false, hdr, first, inner_bytes, 48, &frags, &err));
    UIMS_CHECK(frags.size() >= 3);

    uims::ike::SkfReassembler reasm;
    uint8_t rfirst = uims::ike::kPayloadNone;
    std::vector<uint8_t> reassembled;
    UIMS_CHECK(reasm.AddFragment(s, keys, false, frags.back(), &out_hdr, &rfirst, &reassembled, &err) ==
              uims::ike::SkfReassembler::Status::kNeedMore);
    for (size_t i = 0; i + 1 < frags.size(); ++i) {
        const auto st = reasm.AddFragment(s, keys, false, frags[i], &out_hdr, &rfirst, &reassembled, &err);
        if (i + 2 == frags.size()) {
            UIMS_CHECK(st == uims::ike::SkfReassembler::Status::kComplete);
        } else {
            UIMS_CHECK(st == uims::ike::SkfReassembler::Status::kNeedMore);
        }
    }
    UIMS_CHECK(rfirst == first);
    UIMS_CHECK(reassembled == inner_bytes);
}

}  // namespace

int main() {
    // 1. SA Proposal marshal/parse
    {
        const auto props = uims::ike::BuildDefaultIkeSaProposals(false);
        std::vector<uint8_t> body;
        std::string err;
        UIMS_CHECK(uims::ike::MarshalSaPayload(props, &body, &err));
        std::vector<uims::ike::IkeProposal> parsed;
        UIMS_CHECK(uims::ike::ParseSaPayload(body, &parsed, &err));
        UIMS_CHECK(parsed.size() == 2);
        uims::ike::IkeSuite sel{};
        UIMS_CHECK(uims::ike::SelectIkeSuite(parsed, &sel, &err));
        UIMS_CHECK(sel.encr_id == uims::ike::kEncrAesCbc);
        UIMS_CHECK(sel.encr_key_bits == 256);
    }

    // 2. DEVICE_IDENTITY notify (15 & 16 digits synthetic)
    {
        uims::ike::IkePayload p15{}, p16{};
        std::string err;
        UIMS_CHECK(uims::ike::BuildDeviceIdentityNotify("000000000000000", &p15, &err));
        UIMS_CHECK(p15.body.size() == 15);
        UIMS_CHECK(p15.body[6] == 1);  // IMEI
        UIMS_CHECK(uims::ike::BuildDeviceIdentityNotify("0000000000000001", &p16, &err));
        UIMS_CHECK(p16.body[6] == 2);  // IMEISV
        UIMS_CHECK(!uims::ike::BuildDeviceIdentityNotify("123", &p15, &err));
    }

    // 3. CP CFG_REPLY parsing (synthetic addresses + P-CSCF)
    {
        const std::vector<uint8_t> cp_reply = {
            uims::ike::kCfgReply, 0, 0, 0,
            0x00, 1, 0x00, 4, 10, 200, 0, 2,
            0x00, 20, 0x00, 4, 10, 200, 0, 10,
            0x00, 8, 0x00, 17, 0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 64,
            0x00, 21, 0x00, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        };
        uims::ike::CfgConfigAttributes attrs{};
        std::string err;
        UIMS_CHECK(uims::ike::ParseCfgReplyPayload(cp_reply, &attrs, &err));
        UIMS_CHECK(attrs.internal_ipv4 == "10.200.0.2");
        UIMS_CHECK(attrs.internal_ipv6 == "fd00::2");
        UIMS_CHECK(attrs.pcscf_ipv4.size() == 1 && attrs.pcscf_ipv4[0] == "10.200.0.10");
        UIMS_CHECK(attrs.pcscf_ipv6.size() == 1 && attrs.pcscf_ipv6[0] == "2001:db8::10");
    }

    // 4. SK & SKF across AES-CBC+HMAC-SHA256, AES-CBC+AES-XCBC, and AES-GCM-16
    TestSuiteRoundtrip({uims::ike::kEncrAesCbc, 256, uims::ike::kPrfHmacSha2_256,
                        uims::ike::kIntegHmacSha2_256_128, 14});
    TestSuiteRoundtrip({uims::ike::kEncrAesCbc, 128, uims::ike::kPrfAes128Xcbc,
                        uims::ike::kIntegAesXcbc96, 14});
    TestSuiteRoundtrip({uims::ike::kEncrAesGcm16, 256, uims::ike::kPrfHmacSha2_256, 0, 19});

    // 5. CREATE_CHILD_SA handled cleanly with TEMPORARY_FAILURE reply & session teardown signal
    {
        uims::ike::TunnelNegotiationResult sess{};
        sess.ike_spi_i = {1, 2, 3, 4, 5, 6, 7, 8};
        sess.ike_spi_r = {9, 10, 11, 12, 13, 14, 15, 16};
        sess.ike_suite = {uims::ike::kEncrAesCbc, 256, uims::ike::kPrfHmacSha2_256,
                          uims::ike::kIntegHmacSha2_256_128, 14};
        const std::vector<uint8_t> secret(32, 0x42);
        const std::vector<uint8_t> ni(32, 0x11);
        const std::vector<uint8_t> nr(32, 0x22);
        std::string err;
        UIMS_CHECK(uims::ike::DeriveIkeKeys(sess.ike_suite, secret, ni, nr,
                                          sess.ike_spi_i, sess.ike_spi_r,
                                          &sess.ike_keys, &err));

        uims::ike::IkeHeader req_hdr{};
        req_hdr.initiator_spi = sess.ike_spi_i;
        req_hdr.responder_spi = sess.ike_spi_r;
        req_hdr.exchange = uims::ike::kExchangeCreateChildSa;
        req_hdr.flags = 0;  // responder-initiated rekey request
        req_hdr.message_id = 7;

        std::vector<uint8_t> req_pkt;
        UIMS_CHECK(uims::ike::ProtectSkPacket(sess.ike_suite, sess.ike_keys, false, req_hdr,
                                            uims::ike::kPayloadNone, {}, &req_pkt, &err));
        const auto dgram = uims::ike::PrependNonEspMarker(req_pkt);

        std::vector<uint8_t> reply;
        bool is_delete = false;
        UIMS_CHECK(uims::ike::IkeInitiator::HandleInformational(
            sess, dgram, &reply, &is_delete, &err));
        UIMS_CHECK(is_delete);
        UIMS_CHECK(!reply.empty());

        uims::ike::IkeHeader rep_hdr{};
        uint8_t rep_first = uims::ike::kPayloadNone;
        std::vector<uint8_t> rep_plain;
        UIMS_CHECK(uims::ike::UnprotectSkPacket(
            sess.ike_suite, sess.ike_keys, true,
            uims::ike::StripNonEspMarker(reply), &rep_hdr, &rep_first, &rep_plain, &err));
        UIMS_CHECK(rep_hdr.exchange == uims::ike::kExchangeCreateChildSa);
        UIMS_CHECK((rep_hdr.flags & uims::ike::kFlagResponse) != 0);
        UIMS_CHECK(rep_hdr.message_id == 7);

        std::vector<uims::ike::IkePayload> rep_payloads;
        UIMS_CHECK(uims::ike::ParsePayloadChain(rep_first, rep_plain, &rep_payloads, &err));
        UIMS_CHECK(rep_payloads.size() == 1);
        UIMS_CHECK(rep_payloads[0].type == uims::ike::kPayloadNotify);
        uims::ike::IkeNotify notify{};
        UIMS_CHECK(uims::ike::ParseNotifyPayload(rep_payloads[0].body, &notify, &err));
        UIMS_CHECK(notify.notify_type == uims::ike::kNotifyTemporaryFailure);
    }

    std::cout << "test_ike_wire_crypto PASSED\n";
    return 0;
}
