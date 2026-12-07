// SPDX-License-Identifier: Apache-2.0
#include "uims/crypto.h"
#include "uims/ike/dh.h"
#include "uims/ike/initiator.h"
#include "uims/net/transport.h"
#include "test_util.h"

extern "C" {
int fips186_2_prf(const uint8_t* seed, size_t seed_len, uint8_t* x, size_t xlen);
}

#include <arpa/inet.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>
#include <queue>
#include <string>
#include <vector>

namespace {

const std::string kNai = "031024000000001@nai.epc.mnc240.mcc310.3gppnetwork.org";
const std::string kTestImei = "000000000000000";
const std::array<uint8_t, 16> kRand16 = {
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
const std::array<uint8_t, 16> kAutn16 = {
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f};
const std::array<uint8_t, 16> kIk16 = {
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f};
const std::array<uint8_t, 16> kCk16 = {
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f};
const std::vector<uint8_t> kRes8 = {0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8};

std::vector<uint8_t> BuildAkaIdReq(uint8_t id) {
    return {1, id, 0x00, 0x0c, 23, 5, 0x00, 0x00, 13, 1, 0x00, 0x00};
}

std::vector<uint8_t> BuildAkaChallengeReq(uint8_t id, std::vector<uint8_t>* out_msk) {
    std::vector<uint8_t> pkt = {1, id, 0x00, 0x00, 23, 1, 0x00, 0x00};
    pkt.insert(pkt.end(), {1, 5, 0, 0});
    pkt.insert(pkt.end(), kRand16.begin(), kRand16.end());
    pkt.insert(pkt.end(), {2, 5, 0, 0});
    pkt.insert(pkt.end(), kAutn16.begin(), kAutn16.end());
    const size_t mac_off = pkt.size() + 4U;
    pkt.insert(pkt.end(), {11, 5, 0, 0});
    pkt.insert(pkt.end(), 16, 0x00);
    pkt[2] = static_cast<uint8_t>((pkt.size() >> 8) & 0xff);
    pkt[3] = static_cast<uint8_t>(pkt.size() & 0xff);

    std::vector<uint8_t> seed(kNai.begin(), kNai.end());
    seed.insert(seed.end(), kIk16.begin(), kIk16.end());
    seed.insert(seed.end(), kCk16.begin(), kCk16.end());
    std::vector<uint8_t> mk;
    UIMS_CHECK(uims::crypto::Hash(uims::crypto::HashAlg::kSha1, seed, &mk));
    std::array<uint8_t, 160> keying{};
    UIMS_CHECK(fips186_2_prf(mk.data(), mk.size(), keying.data(), keying.size()) == 0);
    std::span<const uint8_t> k_aut(keying.data() + 16, 16);
    out_msk->assign(keying.begin() + 32, keying.begin() + 96);

    std::vector<uint8_t> hmac;
    UIMS_CHECK(uims::crypto::Hmac(uims::crypto::HashAlg::kSha1, k_aut, pkt, &hmac));
    std::copy_n(hmac.data(), 16, pkt.data() + mac_off);
    return pkt;
}

std::vector<uint8_t> BuildCpReplyBody() {
    return {
        uims::ike::kCfgReply, 0, 0, 0,
        0x00, 1, 0x00, 4, 10, 200, 0, 2,
        0x00, 2, 0x00, 4, 255, 255, 255, 0,
        0x00, 20, 0x00, 4, 10, 200, 0, 10,
        0x00, 8, 0x00, 17, 0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 64,
        0x00, 21, 0x00, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    };
}

class MockEpdgTransport final : public uims::ike::IkeDatagramTransport {
public:
    bool saw_cookie_retry = false;
    bool saw_invalid_ke_switch = false;
    bool saw_device_id_response = false;
    bool saw_dpd = false;
    bool saw_delete = false;

    std::unique_ptr<uims::ike::EspTunnelSa> peer_esp_in;
    std::unique_ptr<uims::ike::EspTunnelSa> peer_esp_out;

    bool Send(std::span<const uint8_t> dgram, std::string* /*err*/) override {
        const auto raw = uims::ike::StripNonEspMarker(dgram);
        uims::ike::IkeHeader hdr{};
        std::span<const uint8_t> body;
        UIMS_CHECK(uims::ike::ParsePacket(raw, &hdr, &body, nullptr));

        if (hdr.exchange == uims::ike::kExchangeIkeSaInit) {
            HandleSaInit(raw, hdr, body);
        } else if (hdr.exchange == uims::ike::kExchangeIkeAuth) {
            HandleIkeAuth(raw, hdr);
        } else if (hdr.exchange == uims::ike::kExchangeInformational) {
            HandleInfo(raw);
        }
        return true;
    }

    bool Recv(std::vector<uint8_t>* out, int /*timeout_ms*/, std::string* err) override {
        if (rx_queue_.empty()) {
            if (err) *err = "no mock response queued";
            return false;
        }
        *out = std::move(rx_queue_.front());
        rx_queue_.pop();
        return true;
    }

private:
    void QueueIke(std::span<const uint8_t> raw) {
        rx_queue_.push(uims::ike::PrependNonEspMarker(raw));
    }

    void HandleSaInit(std::span<const uint8_t> raw, const uims::ike::IkeHeader& hdr,
                      std::span<const uint8_t> body) {
        std::vector<uims::ike::IkePayload> plist;
        UIMS_CHECK(uims::ike::ParsePayloadChain(hdr.next_payload, body, &plist, nullptr));

        bool has_cookie = false;
        uint16_t ke_group = 0;
        std::span<const uint8_t> ke_pub;
        std::vector<uint8_t> ni;
        for (const auto& p : plist) {
            if (p.type == uims::ike::kPayloadNotify) {
                uims::ike::IkeNotify n{};
                UIMS_CHECK(uims::ike::ParseNotifyPayload(p.body, &n, nullptr));
                if (n.notify_type == uims::ike::kNotifyCookie) has_cookie = true;
            } else if (p.type == uims::ike::kPayloadKE) {
                UIMS_CHECK(uims::ike::ParseKePayload(p.body, &ke_group, &ke_pub, nullptr));
            } else if (p.type == uims::ike::kPayloadNonce) {
                ni = p.body;
            }
        }

        // First packet: require COOKIE
        if (!has_cookie) {
            const std::vector<uint8_t> cookie = {0xca, 0xfe, 0xba, 0xbe};
            const std::array<uims::ike::IkePayload, 1> rep = {
                uims::ike::BuildNotifyPayload(uims::ike::kNotifyCookie, 0, {}, cookie)};
            uint8_t fp = 0;
            std::vector<uint8_t> rb;
            UIMS_CHECK(uims::ike::MarshalPayloadChain(rep, &fp, &rb, nullptr));
            uims::ike::IkeHeader rh{};
            rh.initiator_spi = hdr.initiator_spi;
            rh.next_payload = fp;
            rh.exchange = uims::ike::kExchangeIkeSaInit;
            rh.flags = uims::ike::kFlagResponse;
            QueueIke(uims::ike::MarshalPacket(rh, rb));
            return;
        }
        saw_cookie_retry = true;

        // Second packet: force DH switch 14 -> 19 (ECP-256)
        if (ke_group != 19) {
            const std::array<uint8_t, 2> want_grp = {0x00, 19};
            const std::array<uims::ike::IkePayload, 1> rep = {
                uims::ike::BuildNotifyPayload(uims::ike::kNotifyInvalidKePayload, 0, {}, want_grp)};
            uint8_t fp = 0;
            std::vector<uint8_t> rb;
            UIMS_CHECK(uims::ike::MarshalPayloadChain(rep, &fp, &rb, nullptr));
            uims::ike::IkeHeader rh{};
            rh.initiator_spi = hdr.initiator_spi;
            rh.next_payload = fp;
            rh.exchange = uims::ike::kExchangeIkeSaInit;
            rh.flags = uims::ike::kFlagResponse;
            QueueIke(uims::ike::MarshalPacket(rh, rb));
            return;
        }
        saw_invalid_ke_switch = true;

        init_req_raw_.assign(raw.begin(), raw.end());
        spi_i_ = hdr.initiator_spi;
        spi_r_ = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02};
        ni_ = ni;
        nr_.assign(32, 0x77);

        auto dh = uims::ike::DhKeyPair::Generate(uims::ike::DhGroup::kEcp256, nullptr);
        UIMS_CHECK(dh != nullptr);
        std::vector<uint8_t> secret;
        UIMS_CHECK(dh->ComputeSharedSecret(ke_pub, &secret, nullptr));

        suite_ = {uims::ike::kEncrAesCbc, 256, uims::ike::kPrfHmacSha2_256,
                  uims::ike::kIntegHmacSha2_256_128, 19};
        UIMS_CHECK(uims::ike::DeriveIkeKeys(suite_, secret, ni_, nr_, spi_i_, spi_r_, &keys_, nullptr));

        const std::vector<uims::ike::IkeProposal> sa_r = {{
            1,
            uims::ike::kProtoIke,
            {},
            {
                {uims::ike::kTransformEncr, uims::ike::kEncrAesCbc, true, 256},
                {uims::ike::kTransformPrf, uims::ike::kPrfHmacSha2_256, false, 0},
                {uims::ike::kTransformInteg, uims::ike::kIntegHmacSha2_256_128, false, 0},
                {uims::ike::kTransformDh, 19, false, 0},
            },
        }};
        std::vector<uint8_t> sa_body;
        UIMS_CHECK(uims::ike::MarshalSaPayload(sa_r, &sa_body, nullptr));

        const std::array<uint8_t, 4> fake_nat = {192, 0, 2, 1};
        const std::vector<uims::ike::IkePayload> rlist = {
            {uims::ike::kPayloadSA, false, sa_body},
            uims::ike::BuildKePayload(19, dh->public_key()),
            {uims::ike::kPayloadNonce, false, nr_},
            uims::ike::BuildNotifyPayload(uims::ike::kNotifyNatDetectionSourceIp, 0, {},
                uims::ike::ComputeNatDetectionHash(spi_i_, spi_r_, fake_nat, 4500)),
            uims::ike::BuildNotifyPayload(uims::ike::kNotifyNatDetectionDestIp, 0, {},
                uims::ike::ComputeNatDetectionHash(spi_i_, spi_r_, fake_nat, 4500)),
            uims::ike::BuildNotifyPayload(uims::ike::kNotifyIkev2FragSupported),
        };
        uint8_t fp = 0;
        std::vector<uint8_t> rb;
        UIMS_CHECK(uims::ike::MarshalPayloadChain(rlist, &fp, &rb, nullptr));

        uims::ike::IkeHeader rh{};
        rh.initiator_spi = spi_i_;
        rh.responder_spi = spi_r_;
        rh.next_payload = fp;
        rh.exchange = uims::ike::kExchangeIkeSaInit;
        rh.flags = uims::ike::kFlagResponse;
        init_resp_raw_ = uims::ike::MarshalPacket(rh, rb);
        QueueIke(init_resp_raw_);
    }

    void HandleIkeAuth(std::span<const uint8_t> raw, const uims::ike::IkeHeader& hdr) {
        uint8_t inner_first = 0;
        std::vector<uint8_t> inner_bytes;
        UIMS_CHECK(uims::ike::UnprotectSkPacket(suite_, keys_, true, raw, nullptr,
                                              &inner_first, &inner_bytes, nullptr));
        std::vector<uims::ike::IkePayload> plist;
        UIMS_CHECK(uims::ike::ParsePayloadChain(inner_first, inner_bytes, &plist, nullptr));

        auto send_sk = [&](std::span<const uims::ike::IkePayload> rlist, bool frag) {
            uint8_t fp = 0;
            std::vector<uint8_t> rb;
            UIMS_CHECK(uims::ike::MarshalPayloadChain(rlist, &fp, &rb, nullptr));
            uims::ike::IkeHeader rh{};
            rh.initiator_spi = spi_i_;
            rh.responder_spi = spi_r_;
            rh.exchange = uims::ike::kExchangeIkeAuth;
            rh.flags = uims::ike::kFlagResponse;
            rh.message_id = hdr.message_id;
            if (frag) {
                std::vector<std::vector<uint8_t>> pkts;
                UIMS_CHECK(uims::ike::ProtectSkfFragments(suite_, keys_, false, rh, fp, rb, 24, &pkts, nullptr));
                UIMS_CHECK(pkts.size() >= 2);
                for (const auto& p : pkts) QueueIke(p);
            } else {
                std::vector<uint8_t> pkt;
                UIMS_CHECK(uims::ike::ProtectSkPacket(suite_, keys_, false, rh, fp, rb, &pkt, nullptr));
                QueueIke(pkt);
            }
        };

        if (hdr.message_id == 1) {
            for (const auto& p : plist) {
                if (p.type == uims::ike::kPayloadIDi) idi_body_ = p.body;
                if (p.type == uims::ike::kPayloadSA) {
                    std::vector<uims::ike::IkeProposal> eps;
                    UIMS_CHECK(uims::ike::ParseSaPayload(p.body, &eps, nullptr));
                    uims::ike::EspSuite unused{};
                    UIMS_CHECK(uims::ike::SelectEspSuite(eps, &unused, &init_inbound_spi_, nullptr));
                }
            }
            idr_payload_ = uims::ike::BuildIdPayload(uims::ike::kPayloadIDr, uims::ike::kIdFqdn, "ims");
            const std::vector<uims::ike::IkePayload> rlist = {
                idr_payload_,
                uims::ike::BuildNotifyPayload(uims::ike::kNotifyDeviceIdentity),
                {uims::ike::kPayloadEAP, false, BuildAkaIdReq(1)},
            };
            send_sk(rlist, true);  // Deliver via multi-fragment SKF!
            return;
        }

        // Check if carrying EAP response or final AUTH
        for (const auto& p : plist) {
            if (p.type == uims::ike::kPayloadNotify) {
                uims::ike::IkeNotify n{};
                UIMS_CHECK(uims::ike::ParseNotifyPayload(p.body, &n, nullptr));
                if (n.notify_type == uims::ike::kNotifyDeviceIdentity && !n.data.empty()) {
                    saw_device_id_response = true;
                }
            }
        }
        for (const auto& p : plist) {
            if (p.type == uims::ike::kPayloadEAP && p.body.size() >= 6 && p.body[5] == 5) {
                // EAP-Response/AKA-Identity -> send EAP-Request/AKA-Challenge
                const std::vector<uims::ike::IkePayload> rlist = {
                    {uims::ike::kPayloadEAP, false, BuildAkaChallengeReq(2, &msk_)},
                };
                send_sk(rlist, false);
                return;
            }
            if (p.type == uims::ike::kPayloadEAP && p.body.size() >= 6 && p.body[5] == 1) {
                // EAP-Response/AKA-Challenge -> send EAP-Success
                const std::vector<uims::ike::IkePayload> rlist = {
                    {uims::ike::kPayloadEAP, false, {3, 2, 0x00, 0x04}},
                };
                send_sk(rlist, false);
                return;
            }
            if (p.type == uims::ike::kPayloadAUTH) {
                // Verify initiator AUTH matches MSK
                uims::ike::IkePayload expected_auth{};
                UIMS_CHECK(uims::ike::ComputeInitiatorEapAuth(
                    suite_, msk_, init_req_raw_, nr_, keys_.sk_pi, idi_body_,
                    &expected_auth, nullptr));
                UIMS_CHECK(p.body == expected_auth.body);

                // Compute responder AUTH & Child SA (AES-GCM-16-256!)
                std::vector<uint8_t> id_hash, auth_key, auth_val;
                UIMS_CHECK(uims::ike::IkePrf(suite_.prf_id, keys_.sk_pr, idr_payload_.body, &id_hash));
                std::vector<uint8_t> signed_oct = init_resp_raw_;
                signed_oct.insert(signed_oct.end(), ni_.begin(), ni_.end());
                signed_oct.insert(signed_oct.end(), id_hash.begin(), id_hash.end());
                static constexpr char kKeyPad[] = "Key Pad for IKEv2";
                UIMS_CHECK(uims::ike::IkePrf(
                    suite_.prf_id, msk_,
                    std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(kKeyPad), 17),
                    &auth_key));
                UIMS_CHECK(uims::ike::IkePrf(suite_.prf_id, auth_key, signed_oct, &auth_val));

                std::vector<uint8_t> rauth_body(4 + auth_val.size(), 0);
                rauth_body[0] = 2;
                std::copy(auth_val.begin(), auth_val.end(), rauth_body.begin() + 4);

                const uint32_t resp_spi = 0xdeadbeefU;
                const std::vector<uims::ike::IkeProposal> child_sa = {{
                    1,
                    uims::ike::kProtoEsp,
                    {0xde, 0xad, 0xbe, 0xef},
                    {
                        {uims::ike::kTransformEncr, uims::ike::kEncrAesGcm16, true, 256},
                        {uims::ike::kTransformEsn, uims::ike::kEsnNo, false, 0},
                    },
                }};
                std::vector<uint8_t> sa_body;
                UIMS_CHECK(uims::ike::MarshalSaPayload(child_sa, &sa_body, nullptr));

                uims::ike::EspSuite esp_suite{uims::ike::kEncrAesGcm16, 256, 0, false};
                uims::ike::ChildKeys ck{};
                UIMS_CHECK(uims::ike::DeriveChildKeys(suite_, keys_.sk_d, ni_, nr_, esp_suite, &ck, nullptr));
                // Responder decapsulates using enc_i (SPI resp_spi), encapsulates using enc_r (SPI init_inbound_spi_)
                peer_esp_in = std::make_unique<uims::ike::EspTunnelSa>(
                    uims::ike::EspSaParams{resp_spi, uims::ike::kEncrAesGcm16, ck.enc_i, 0, {}});
                peer_esp_out = std::make_unique<uims::ike::EspTunnelSa>(
                    uims::ike::EspSaParams{init_inbound_spi_, uims::ike::kEncrAesGcm16, ck.enc_r, 0, {}});

                const std::vector<uims::ike::IkePayload> rlist = {
                    {uims::ike::kPayloadAUTH, false, rauth_body},
                    {uims::ike::kPayloadCP, false, BuildCpReplyBody()},
                    {uims::ike::kPayloadSA, false, sa_body},
                    uims::ike::BuildTrafficSelectorAll(uims::ike::kPayloadTSi),
                    uims::ike::BuildTrafficSelectorAll(uims::ike::kPayloadTSr),
                };
                send_sk(rlist, false);
                return;
            }
        }
        UIMS_CHECK(false && "unhandled IKE_AUTH message");
    }

    void HandleInfo(std::span<const uint8_t> raw) {
        uims::ike::IkeHeader hdr{};
        uint8_t fp = 0;
        std::vector<uint8_t> inner;
        UIMS_CHECK(uims::ike::UnprotectSkPacket(suite_, keys_, true, raw, &hdr, &fp, &inner, nullptr));
        std::vector<uims::ike::IkePayload> plist;
        UIMS_CHECK(uims::ike::ParsePayloadChain(fp, inner, &plist, nullptr));
        if (plist.empty()) {
            saw_dpd = true;
        } else if (plist[0].type == uims::ike::kPayloadDelete) {
            saw_delete = true;
        }
    }

    std::queue<std::vector<uint8_t>> rx_queue_;
    std::array<uint8_t, 8> spi_i_{};
    std::array<uint8_t, 8> spi_r_{};
    std::vector<uint8_t> ni_;
    std::vector<uint8_t> nr_;
    std::vector<uint8_t> init_req_raw_;
    std::vector<uint8_t> init_resp_raw_;
    std::vector<uint8_t> idi_body_;
    uims::ike::IkePayload idr_payload_{};
    uims::ike::IkeSuite suite_{};
    uims::ike::IkeKeys keys_{};
    std::vector<uint8_t> msk_;
    uint32_t init_inbound_spi_ = 0;
};

}  // namespace

int main() {
    MockEpdgTransport mock;

    uims::ike::IkeConfig cfg;
    cfg.identity = kNai;
    cfg.remote_id = "ims";
    cfg.imei = kTestImei;
    cfg.local_ip = "198.51.100.5";
    cfg.remote_ip = "203.0.113.10";
    cfg.umts_auth_cb = [](std::span<const uint8_t> r, std::span<const uint8_t> a) {
        UIMS_CHECK(std::equal(r.begin(), r.end(), kRand16.begin()));
        UIMS_CHECK(std::equal(a.begin(), a.end(), kAutn16.begin()));
        uims::AkaAuthResult res;
        res.status = uims::AkaAuthResult::Status::kOk;
        res.res = kRes8;
        res.ik.assign(kIk16.begin(), kIk16.end());
        res.ck.assign(kCk16.begin(), kCk16.end());
        return res;
    };

    uims::ike::IkeInitiator initiator(cfg);
    uims::ike::TunnelNegotiationResult negotiated{};
    std::string err;
    UIMS_CHECK(initiator.Connect(mock, &negotiated, &err));

    UIMS_CHECK(mock.saw_cookie_retry);
    UIMS_CHECK(mock.saw_invalid_ke_switch);
    UIMS_CHECK(mock.saw_device_id_response);
    UIMS_CHECK(negotiated.nat_detected);
    UIMS_CHECK(negotiated.peer_supports_frag);
    UIMS_CHECK(negotiated.inner_ipv4 == "10.200.0.2");
    UIMS_CHECK(negotiated.inner_ipv6 == "fd00::2");
    UIMS_CHECK(negotiated.pcscf_ipv4.size() == 1 && negotiated.pcscf_ipv4[0] == "10.200.0.10");
    UIMS_CHECK(negotiated.pcscf_ipv6.size() == 1 && negotiated.pcscf_ipv6[0] == "2001:db8::10");

    // Wire TunnelSession + LwipNetstack to bidirectional peer ESP
    uims::LwipNetstack netstack;
    uims::net::TunnelSession session;
    std::vector<std::vector<uint8_t>> captured_esp_tx;
    bool control_seen = false;

    UIMS_CHECK(session.Start(
        negotiated,
        &netstack,
        [&](std::span<const uint8_t> esp_pkt) {
            captured_esp_tx.emplace_back(esp_pkt.begin(), esp_pkt.end());
            return true;
        },
        [&](std::span<const uint8_t> /*ike*/) {
            control_seen = true;
        },
        &err));

    std::vector<std::string> udp_rx;
    const int sock = netstack.BindUdp(5060, [&](std::string_view, uint16_t,
                                                std::span<const uint8_t> payload) {
        udp_rx.emplace_back(reinterpret_cast<const char*>(payload.data()), payload.size());
    });
    UIMS_CHECK(sock > 0);

    // 1. IPv4 UDP outbound (lwIP -> TunnelSession ESP -> peer_esp_in) & inbound echo back
    const std::string ping4 = "HELLO-TUNNEL-V4";
    UIMS_CHECK(netstack.SendUdp(
        sock, "10.200.0.10", 5060,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ping4.data()), ping4.size())));
    UIMS_CHECK(captured_esp_tx.size() == 1);

    std::vector<uint8_t> dec_v4;
    uint8_t nh4 = 0;
    UIMS_CHECK(mock.peer_esp_in->Decapsulate(captured_esp_tx[0], &dec_v4, &nh4, &err));
    UIMS_CHECK(nh4 == 4 && dec_v4.size() > 28);
    // Flip IPv4 src/dst and payload to reply
    std::vector<uint8_t> rep_v4 = dec_v4;
    std::swap_ranges(rep_v4.begin() + 12, rep_v4.begin() + 16, rep_v4.begin() + 16);
    std::copy_n("REPLY-TUNNEL-V4", 15, rep_v4.data() + 28);
    rep_v4[10] = rep_v4[11] = 0;
    uint32_t sum4 = 0;
    for (size_t i = 0; i < 20; i += 2) {
        sum4 += (static_cast<uint32_t>(rep_v4[i]) << 8) | rep_v4[i + 1];
    }
    while (sum4 >> 16) sum4 = (sum4 & 0xffffU) + (sum4 >> 16);
    const uint16_t csum4 = static_cast<uint16_t>(~sum4 & 0xffffU);
    rep_v4[10] = static_cast<uint8_t>(csum4 >> 8);
    rep_v4[11] = static_cast<uint8_t>(csum4 & 0xff);
    rep_v4[26] = rep_v4[27] = 0;  // UDP checksum 0 allowed in IPv4

    std::vector<uint8_t> esp_back_v4;
    UIMS_CHECK(mock.peer_esp_out->Encapsulate(rep_v4, &esp_back_v4, &err));
    UIMS_CHECK(session.OnOuterDatagram(esp_back_v4, &err));
    UIMS_CHECK(udp_rx.size() == 1 && udp_rx[0] == "REPLY-TUNNEL-V4");

    // 2. IPv6 UDP outbound (lwIP -> TunnelSession ESP -> peer_esp_in)
    const std::string ping6 = "HELLO-TUNNEL-V6";
    UIMS_CHECK(netstack.SendUdp(
        sock, "2001:db8::10", 5060,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ping6.data()), ping6.size())));
    UIMS_CHECK(captured_esp_tx.size() == 2);

    std::vector<uint8_t> dec_v6;
    uint8_t nh6 = 0;
    UIMS_CHECK(mock.peer_esp_in->Decapsulate(captured_esp_tx[1], &dec_v6, &nh6, &err));
    UIMS_CHECK(nh6 == 41);
    UIMS_CHECK(std::string(dec_v6.begin() + 48, dec_v6.end()) == "HELLO-TUNNEL-V6");

    // 3. Non-ESP IKE control demux + DPD + DELETE
    std::vector<uint8_t> dpd_dgram, del_dgram;
    UIMS_CHECK(uims::ike::IkeInitiator::BuildDpdRequest(negotiated, negotiated.next_message_id, &dpd_dgram, &err));
    UIMS_CHECK(session.OnOuterDatagram(dpd_dgram, &err));
    UIMS_CHECK(control_seen);
    UIMS_CHECK(mock.Send(dpd_dgram, &err));
    UIMS_CHECK(mock.saw_dpd);

    UIMS_CHECK(uims::ike::IkeInitiator::BuildDeleteIkeRequest(negotiated, negotiated.next_message_id + 1, &del_dgram, &err));
    UIMS_CHECK(mock.Send(del_dgram, &err));
    UIMS_CHECK(mock.saw_delete);

    // 4. Inbound 1-byte NAT-T keepalive & DpdKeepaliveTracker retransmission
    UIMS_CHECK(session.OnOuterDatagram(std::array<uint8_t, 1>{0xFF}, &err));

    {
        uims::ike::DpdKeepaliveTracker tracker(0);
        std::vector<uint8_t> pkt;
        UIMS_CHECK(tracker.Tick(19000, &negotiated, &pkt, &err) ==
                   uims::ike::KeepaliveAction::kNone);
        UIMS_CHECK(tracker.Tick(20000, &negotiated, &pkt, &err) ==
                   uims::ike::KeepaliveAction::kSendNatKeepalive);
        UIMS_CHECK(pkt.size() == 1 && pkt[0] == 0xFF);

        const uint32_t mid_before = negotiated.next_message_id;
        UIMS_CHECK(tracker.Tick(45000, &negotiated, &pkt, &err) ==
                   uims::ike::KeepaliveAction::kSendDpd);
        UIMS_CHECK(negotiated.next_message_id == mid_before + 1);
        const std::vector<uint8_t> pkt1 = pkt;

        // Retransmits must reuse the exact same Message ID / bytes without advancing next_message_id.
        UIMS_CHECK(tracker.Tick(55000, &negotiated, &pkt, &err) ==
                   uims::ike::KeepaliveAction::kSendDpd);
        UIMS_CHECK(pkt == pkt1);
        UIMS_CHECK(negotiated.next_message_id == mid_before + 1);

        UIMS_CHECK(tracker.Tick(65000, &negotiated, &pkt, &err) ==
                   uims::ike::KeepaliveAction::kSendDpd);
        UIMS_CHECK(pkt == pkt1);
        UIMS_CHECK(negotiated.next_message_id == mid_before + 1);

        // Peer reply resets DPD state; next DPD uses a fresh Message ID.
        tracker.OnValidPeerPacket(66000);
        UIMS_CHECK(!tracker.dpd_in_flight());
        UIMS_CHECK(tracker.Tick(111000, &negotiated, &pkt, &err) ==
                   uims::ike::KeepaliveAction::kSendDpd);
        UIMS_CHECK(pkt != pkt1);
        UIMS_CHECK(negotiated.next_message_id == mid_before + 2);

        UIMS_CHECK(tracker.Tick(121000, &negotiated, &pkt, &err) ==
                   uims::ike::KeepaliveAction::kSendDpd);
        UIMS_CHECK(tracker.Tick(131000, &negotiated, &pkt, &err) ==
                   uims::ike::KeepaliveAction::kSendDpd);
        UIMS_CHECK(tracker.Tick(141000, &negotiated, &pkt, &err) ==
                   uims::ike::KeepaliveAction::kDpdTimeout);
    }

    netstack.CloseUdp(sock);
    session.Stop();

    std::cout << "test_ike_e2e_tunnel PASSED\n";
    return 0;
}
