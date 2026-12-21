// SPDX-License-Identifier: Apache-2.0
#include "uims/ike/initiator.h"
#include "uims/crypto.h"
#include "uims/ike/dh.h"

#include <arpa/inet.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <vector>

namespace uims::ike {

namespace {

std::vector<uint8_t> IpBytesForNat(std::string_view ip) {
    std::string s(ip);
    std::array<uint8_t, 4> v4{};
    if (inet_pton(AF_INET, s.c_str(), v4.data()) == 1) {
        return std::vector<uint8_t>(v4.begin(), v4.end());
    }
    std::array<uint8_t, 16> v6{};
    if (inet_pton(AF_INET6, s.c_str(), v6.data()) == 1) {
        return std::vector<uint8_t>(v6.begin(), v6.end());
    }
    return {0, 0, 0, 0};
}

uint16_t ReadBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

bool SendAndRecvPacket(IkeDatagramTransport& transport,
                       std::span<const uint8_t> raw_ike,
                       bool nat_t,
                       int timeout_ms,
                       int max_retransmits,
                       const std::function<bool()>& should_abort,
                       std::function<bool(std::span<const uint8_t> pkt, std::string* err)> on_packet,
                       std::string* out_error) {
    auto is_aborted = [&]() { return should_abort && should_abort(); };
    std::vector<uint8_t> wire = nat_t ? PrependNonEspMarker(raw_ike)
                                      : std::vector<uint8_t>(raw_ike.begin(), raw_ike.end());
    for (int attempt = 0; attempt <= max_retransmits; ++attempt) {
        if (is_aborted()) {
            if (out_error) *out_error = "IKE exchange aborted";
            return false;
        }
        if (!transport.Send(wire, out_error)) {
            return false;
        }
        const auto attempt_deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, timeout_ms));
        for (;;) {
            if (is_aborted()) {
                if (out_error) *out_error = "IKE exchange aborted";
                return false;
            }
            int slice_ms = timeout_ms;
            if (should_abort) {
                const auto now = std::chrono::steady_clock::now();
                const int rem = static_cast<int>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(attempt_deadline - now).count());
                if (rem <= 0) {
                    if (attempt == max_retransmits) {
                        if (out_error) *out_error = "IKE recv timeout";
                        return false;
                    }
                    break;
                }
                slice_ms = std::min(rem, 150);
            }
            std::vector<uint8_t> dgram;
            std::string recv_err;
            if (!transport.Recv(&dgram, slice_ms, &recv_err)) {
                if (is_aborted()) {
                    if (out_error) *out_error = "IKE exchange aborted";
                    return false;
                }
                const bool is_timeout =
                    recv_err.find("timed out") != std::string::npos ||
                    recv_err.find("timeout") != std::string::npos;
                if (should_abort && is_timeout &&
                    std::chrono::steady_clock::now() < attempt_deadline) {
                    continue;
                }
                if (attempt == max_retransmits) {
                    if (out_error) *out_error = recv_err.empty() ? "IKE recv timeout" : recv_err;
                    return false;
                }
                break;  // retransmit
            }
            const auto ike_slice = nat_t ? StripNonEspMarker(dgram)
                                         : std::span<const uint8_t>(dgram);
            std::string parse_err;
            if (on_packet(ike_slice, &parse_err)) {
                return true;
            }
            if (!parse_err.empty()) {
                if (out_error) *out_error = parse_err;
                return false;
            }
            // empty parse_err signals "need more fragments"
        }
    }
    if (out_error && out_error->empty()) {
        *out_error = "IKE exchange exhausted retransmits";
    }
    return false;
}

bool ReceiveProtectedPayloads(IkeDatagramTransport& transport,
                              std::span<const uint8_t> tx_ike,
                              const IkeSuite& suite,
                              const IkeKeys& keys,
                              bool nat_t,
                              uint32_t expected_msg_id,
                              int timeout_ms,
                              int max_retransmits,
                              const std::function<bool()>& should_abort,
                              IkeHeader* out_hdr,
                              std::vector<IkePayload>* out_payloads,
                              std::string* out_error) {
    SkfReassembler reassembler;
    return SendAndRecvPacket(
        transport, tx_ike, nat_t, timeout_ms, max_retransmits, should_abort,
        [&](std::span<const uint8_t> pkt, std::string* err) -> bool {
            IkeHeader hdr{};
            std::span<const uint8_t> body;
            if (!ParsePacket(pkt, &hdr, &body, err)) {
                return false;
            }
            if (hdr.message_id != expected_msg_id || (hdr.flags & kFlagResponse) == 0) {
                err->clear();  // ignore unrelated/stale packet, keep waiting
                return false;
            }
            uint8_t inner_first = kPayloadNone;
            std::vector<uint8_t> inner_plain;
            if (hdr.next_payload == kPayloadSKF) {
                const auto st = reassembler.AddFragment(
                    suite, keys, false, pkt, &hdr, &inner_first, &inner_plain, err);
                if (st == SkfReassembler::Status::kNeedMore) {
                    err->clear();
                    return false;
                }
                if (st == SkfReassembler::Status::kError) {
                    return false;
                }
            } else if (hdr.next_payload == kPayloadSK) {
                if (!UnprotectSkPacket(suite, keys, false, pkt, &hdr, &inner_first, &inner_plain, err)) {
                    return false;
                }
            } else {
                *err = "expected encrypted SK or SKF response";
                return false;
            }
            if (!ParsePayloadChain(inner_first, inner_plain, out_payloads, err)) {
                return false;
            }
            if (out_hdr) *out_hdr = hdr;
            return true;
        },
        out_error);
}

const IkePayload* FindPayload(std::span<const IkePayload> list, uint8_t type) {
    for (const auto& p : list) {
        if (p.type == type) return &p;
    }
    return nullptr;
}

}  // namespace

IkeInitiator::IkeInitiator(IkeConfig cfg) : cfg_(std::move(cfg)) {}

bool IkeInitiator::Connect(IkeDatagramTransport& transport,
                           TunnelNegotiationResult* out_result,
                           std::string* out_error) {
    if (!out_result) return false;
    if (cfg_.identity.empty() || !cfg_.umts_auth_cb) {
        if (out_error) *out_error = "IKE identity or UMTS auth callback missing";
        return false;
    }

    TunnelNegotiationResult res{};
    if (!uims::crypto::RandomBytes(res.ike_spi_i)) {
        if (out_error) *out_error = "RNG failed for IKE SPI";
        return false;
    }
    const std::vector<uint8_t> ni = uims::crypto::RandomVector(32);
    if (ni.size() != 32) {
        if (out_error) *out_error = "RNG failed for Ni";
        return false;
    }

    uint16_t dh_group = cfg_.use_legacy_dh_first
                            ? static_cast<uint16_t>(DhGroup::kModp1024)
                            : static_cast<uint16_t>(DhGroup::kModp2048);
    std::vector<uint8_t> cookie;
    std::unique_ptr<DhKeyPair> dh_pair;

    std::vector<uint8_t> init_req_raw;
    std::vector<uint8_t> init_resp_raw;
    std::vector<IkePayload> init_resp_payloads;
    IkeHeader init_resp_hdr{};

    // 1. IKE_SA_INIT with COOKIE + INVALID_KE_PAYLOAD retries
    bool sa_init_done = false;
    for (int retry = 0; retry < 5 && !sa_init_done; ++retry) {
        if (!dh_pair || dh_pair->group() != dh_group) {
            dh_pair = DhKeyPair::Generate(static_cast<DhGroup>(dh_group), out_error);
            if (!dh_pair) return false;
        }

        const auto proposals = BuildDefaultIkeSaProposals(dh_group == 2);
        std::vector<uint8_t> sa_body;
        if (!MarshalSaPayload(proposals, &sa_body, out_error)) {
            return false;
        }

        std::vector<IkePayload> payloads;
        if (!cookie.empty()) {
            payloads.push_back(BuildNotifyPayload(kNotifyCookie, 0, {}, cookie));
        }
        payloads.push_back(IkePayload{kPayloadSA, false, std::move(sa_body)});
        payloads.push_back(BuildKePayload(dh_group, dh_pair->public_key()));
        payloads.push_back(IkePayload{kPayloadNonce, false, ni});

        const std::array<uint8_t, 8> zero_spi_r{};
        payloads.push_back(BuildNotifyPayload(
            kNotifyNatDetectionSourceIp, 0, {},
            ComputeNatDetectionHash(res.ike_spi_i, zero_spi_r,
                                    IpBytesForNat(cfg_.local_ip), cfg_.local_port)));
        payloads.push_back(BuildNotifyPayload(
            kNotifyNatDetectionDestIp, 0, {},
            ComputeNatDetectionHash(res.ike_spi_i, zero_spi_r,
                                    IpBytesForNat(cfg_.remote_ip), cfg_.remote_port)));
        payloads.push_back(BuildNotifyPayload(kNotifyIkev2FragSupported));

        uint8_t first_p = kPayloadNone;
        std::vector<uint8_t> body_bytes;
        if (!MarshalPayloadChain(payloads, &first_p, &body_bytes, out_error)) {
            return false;
        }
        IkeHeader req_hdr{};
        req_hdr.initiator_spi = res.ike_spi_i;
        req_hdr.next_payload = first_p;
        req_hdr.exchange = kExchangeIkeSaInit;
        req_hdr.flags = kFlagInitiator;
        req_hdr.message_id = 0;
        init_req_raw = MarshalPacket(req_hdr, body_bytes);

        bool got_valid = false;
        bool need_retry = false;
        const bool ok = SendAndRecvPacket(
            transport, init_req_raw, cfg_.nat_t_encap,
            cfg_.retransmit_timeout_ms, cfg_.max_retransmits, cfg_.should_abort,
            [&](std::span<const uint8_t> pkt, std::string* err) -> bool {
                IkeHeader rhdr{};
                std::span<const uint8_t> rbody;
                if (!ParsePacket(pkt, &rhdr, &rbody, err)) {
                    return false;
                }
                if (rhdr.exchange != kExchangeIkeSaInit || rhdr.message_id != 0 ||
                    (rhdr.flags & kFlagResponse) == 0) {
                    err->clear();
                    return false;
                }
                std::vector<IkePayload> rpayloads;
                if (!ParsePayloadChain(rhdr.next_payload, rbody, &rpayloads, err)) {
                    return false;
                }
                for (const auto& p : rpayloads) {
                    if (p.type != kPayloadNotify) continue;
                    IkeNotify n{};
                    if (!ParseNotifyPayload(p.body, &n, err)) return false;
                    if (n.notify_type == kNotifyCookie && !n.data.empty()) {
                        cookie = n.data;
                        need_retry = true;
                        return true;
                    }
                    if (n.notify_type == kNotifyInvalidKePayload && n.data.size() >= 2) {
                        const uint16_t preferred = ReadBe16(n.data.data());
                        if (!IsSupportedDhGroup(preferred)) {
                            *err = "responder requested unsupported DH group " + std::to_string(preferred);
                            return false;
                        }
                        dh_group = preferred;
                        need_retry = true;
                        return true;
                    }
                    if (n.notify_type == kNotifyNoProposalChosen) {
                        *err = "responder returned NO_PROPOSAL_CHOSEN during IKE_SA_INIT";
                        return false;
                    }
                }
                init_resp_hdr = rhdr;
                init_resp_raw.assign(pkt.begin(), pkt.end());
                init_resp_payloads = std::move(rpayloads);
                got_valid = true;
                return true;
            },
            out_error);
        if (!ok) return false;
        if (got_valid) sa_init_done = true;
        if (!got_valid && !need_retry) break;
    }

    if (!sa_init_done) {
        if (out_error && out_error->empty()) *out_error = "IKE_SA_INIT failed";
        return false;
    }
    res.ike_spi_r = init_resp_hdr.responder_spi;

    const auto* sa_r = FindPayload(init_resp_payloads, kPayloadSA);
    const auto* ke_r = FindPayload(init_resp_payloads, kPayloadKE);
    const auto* nr_p = FindPayload(init_resp_payloads, kPayloadNonce);
    if (!sa_r || !ke_r || !nr_p) {
        if (out_error) *out_error = "IKE_SA_INIT response missing SA, KE, or Nr";
        return false;
    }

    std::vector<IkeProposal> peer_ike_props;
    if (!ParseSaPayload(sa_r->body, &peer_ike_props, out_error) ||
        !SelectIkeSuite(peer_ike_props, &res.ike_suite, out_error)) {
        return false;
    }

    uint16_t peer_dh_group = 0;
    std::span<const uint8_t> peer_pub;
    if (!ParseKePayload(ke_r->body, &peer_dh_group, &peer_pub, out_error) ||
        peer_dh_group != dh_pair->group()) {
        if (out_error && out_error->empty()) *out_error = "responder KE group mismatch";
        return false;
    }

    std::vector<uint8_t> shared_secret;
    if (!dh_pair->ComputeSharedSecret(peer_pub, &shared_secret, out_error)) {
        return false;
    }

    const std::vector<uint8_t>& nr = nr_p->body;
    if (!DeriveIkeKeys(res.ike_suite, shared_secret, ni, nr,
                       res.ike_spi_i, res.ike_spi_r, &res.ike_keys, out_error)) {
        return false;
    }

    for (const auto& p : init_resp_payloads) {
        if (p.type != kPayloadNotify) continue;
        IkeNotify n{};
        if (!ParseNotifyPayload(p.body, &n, out_error)) return false;
        if (n.notify_type == kNotifyIkev2FragSupported) {
            res.peer_supports_frag = true;
        } else if (n.notify_type == kNotifyNatDetectionSourceIp) {
            const auto expected = ComputeNatDetectionHash(
                res.ike_spi_i, res.ike_spi_r, IpBytesForNat(cfg_.remote_ip), cfg_.remote_port);
            if (n.data != expected) res.nat_detected = true;
        } else if (n.notify_type == kNotifyNatDetectionDestIp) {
            const auto expected = ComputeNatDetectionHash(
                res.ike_spi_i, res.ike_spi_r, IpBytesForNat(cfg_.local_ip), cfg_.local_port);
            if (n.data != expected) res.nat_detected = true;
        }
    }

    // 2. IKE_AUTH #1 (no AUTH payload -> triggers EAP-AKA)
    uint32_t inbound_spi = 0;
    while (inbound_spi == 0) {
        auto spi_bytes = uims::crypto::RandomVector(4);
        if (spi_bytes.size() != 4) {
            if (out_error) *out_error = "RNG failed for inbound ESP SPI";
            return false;
        }
        inbound_spi = (static_cast<uint32_t>(spi_bytes[0]) << 24) |
                      (static_cast<uint32_t>(spi_bytes[1]) << 16) |
                      (static_cast<uint32_t>(spi_bytes[2]) << 8) |
                      static_cast<uint32_t>(spi_bytes[3]);
    }

    const IkePayload idi_payload = BuildIdPayload(kPayloadIDi, kIdRfc822Addr, cfg_.identity);
    std::vector<uint8_t> esp_sa_body;
    if (!MarshalSaPayload(BuildDefaultEspSaProposals(inbound_spi), &esp_sa_body, out_error)) {
        return false;
    }

    std::vector<IkePayload> auth1_payloads;
    auth1_payloads.push_back(idi_payload);
    if (!cfg_.remote_id.empty()) {
        auth1_payloads.push_back(BuildIdPayload(kPayloadIDr, kIdFqdn, cfg_.remote_id));
    }
    auth1_payloads.push_back(BuildCfgRequestPayload());
    auth1_payloads.push_back(IkePayload{kPayloadSA, false, std::move(esp_sa_body)});
    auth1_payloads.push_back(BuildTrafficSelectorAll(kPayloadTSi));
    auth1_payloads.push_back(BuildTrafficSelectorAll(kPayloadTSr));
    auth1_payloads.push_back(BuildNotifyPayload(kNotifyInitialContact));
    auth1_payloads.push_back(BuildNotifyPayload(kNotifyEapOnlyAuthentication));
    auth1_payloads.push_back(BuildNotifyPayload(kNotifyMobikeSupported));

    uint32_t msg_id = 1;
    auto build_auth_sk = [&](uint32_t id, std::span<const IkePayload> plist,
                             std::vector<uint8_t>* out_pkt) -> bool {
        uint8_t inner_first = kPayloadNone;
        std::vector<uint8_t> inner_bytes;
        if (!MarshalPayloadChain(plist, &inner_first, &inner_bytes, out_error)) {
            return false;
        }
        IkeHeader h{};
        h.initiator_spi = res.ike_spi_i;
        h.responder_spi = res.ike_spi_r;
        h.exchange = kExchangeIkeAuth;
        h.flags = kFlagInitiator;
        h.message_id = id;
        return ProtectSkPacket(res.ike_suite, res.ike_keys, true, h,
                               inner_first, inner_bytes, out_pkt, out_error);
    };

    std::vector<uint8_t> tx_pkt;
    if (!build_auth_sk(msg_id, auth1_payloads, &tx_pkt)) return false;

    std::vector<IkePayload> rpayloads;
    IkeHeader rhdr{};
    if (!ReceiveProtectedPayloads(transport, tx_pkt, res.ike_suite, res.ike_keys, cfg_.nat_t_encap,
                                  msg_id, cfg_.retransmit_timeout_ms, cfg_.max_retransmits,
                                  cfg_.should_abort, &rhdr, &rpayloads, out_error)) {
        return false;
    }

    std::vector<uint8_t> idr_body;
    bool device_id_requested = false;
    bool sent_device_id = false;
    EapAkaPeer eap_peer(cfg_.identity, cfg_.aka_prime, cfg_.umts_auth_cb);
    std::vector<uint8_t> eap_msk;

    auto inspect_common_notifies = [&](std::span<const IkePayload> plist) -> bool {
        for (const auto& p : plist) {
            if (p.type == kPayloadIDr) {
                idr_body = p.body;
            } else if (p.type == kPayloadNotify) {
                IkeNotify n{};
                if (!ParseNotifyPayload(p.body, &n, out_error)) return false;
                if (n.notify_type == kNotifyAuthenticationFailed) {
                    if (out_error) *out_error = "ePDG returned AUTHENTICATION_FAILED";
                    return false;
                }
                if (n.notify_type == kNotifyNoProposalChosen) {
                    if (out_error) *out_error = "ePDG returned NO_PROPOSAL_CHOSEN";
                    return false;
                }
                if (n.notify_type == kNotifyDeviceIdentity) {
                    device_id_requested = true;
                }
            }
        }
        return true;
    };

    if (!inspect_common_notifies(rpayloads)) return false;

    // Optional server certificate verification if CERT+AUTH included in IKE_AUTH #1
    if (cfg_.verify_server_cert) {
        const auto* cert_p = FindPayload(rpayloads, kPayloadCERT);
        const auto* auth_p = FindPayload(rpayloads, kPayloadAUTH);
        if (!cert_p || !auth_p || idr_body.empty()) {
            if (out_error) *out_error = "verify_server_cert enabled but responder omitted CERT/AUTH";
            return false;
        }
        if (!VerifyResponderCertAuth(res.ike_suite, init_resp_raw, ni, res.ike_keys.sk_pr,
                                     idr_body, cert_p->body, auth_p->body, out_error)) {
            return false;
        }
    }

    // 3. EAP-AKA / AKA' rounds
    for (int eap_round = 0; eap_round < 10; ++eap_round) {
        const auto* eap_p = FindPayload(rpayloads, kPayloadEAP);
        if (!eap_p || eap_p->body.size() < 4) {
            if (out_error) *out_error = "IKE_AUTH response missing valid EAP payload";
            return false;
        }
        const uint8_t eap_code = eap_p->body[0];
        if (eap_code == 3) {  // EAP-Success
            break;
        }
        if (eap_code == 4) {  // EAP-Failure
            if (out_error) *out_error = "ePDG sent EAP-Failure";
            return false;
        }
        if (eap_code != 1) {
            if (out_error) *out_error = "unexpected EAP code " + std::to_string(eap_code);
            return false;
        }

        const auto step = eap_peer.ProcessRequest(eap_p->body);
        if (!step.ok || step.response.empty()) {
            if (out_error) *out_error = step.error.empty() ? "EAP-AKA step failed" : step.error;
            return false;
        }
        if (step.key_available && !step.msk.empty()) {
            eap_msk = step.msk;
        }

        std::vector<IkePayload> next_payloads;
        next_payloads.push_back(IkePayload{kPayloadEAP, false, step.response});
        if (device_id_requested && !sent_device_id && !cfg_.imei.empty()) {
            IkePayload dev_id;
            if (!BuildDeviceIdentityNotify(cfg_.imei, &dev_id, out_error)) {
                return false;
            }
            next_payloads.push_back(std::move(dev_id));
            sent_device_id = true;
        }

        ++msg_id;
        if (!build_auth_sk(msg_id, next_payloads, &tx_pkt)) return false;
        if (!ReceiveProtectedPayloads(transport, tx_pkt, res.ike_suite, res.ike_keys,
                                      cfg_.nat_t_encap, msg_id,
                                      cfg_.retransmit_timeout_ms, cfg_.max_retransmits,
                                      cfg_.should_abort, &rhdr, &rpayloads, out_error)) {
            return false;
        }
        if (!inspect_common_notifies(rpayloads)) return false;
    }

    if (eap_msk.size() < 32) {
        if (out_error) *out_error = "EAP-AKA completed without deriving MSK";
        return false;
    }

    // 4. Final IKE_AUTH carrying MSK-derived AUTH
    IkePayload init_auth;
    if (!ComputeInitiatorEapAuth(res.ike_suite, eap_msk, init_req_raw, nr,
                                 res.ike_keys.sk_pi, idi_payload.body, &init_auth, out_error)) {
        return false;
    }
    ++msg_id;
    const std::array<IkePayload, 1> final_req_list = {init_auth};
    if (!build_auth_sk(msg_id, final_req_list, &tx_pkt)) return false;
    if (!ReceiveProtectedPayloads(transport, tx_pkt, res.ike_suite, res.ike_keys,
                                  cfg_.nat_t_encap, msg_id,
                                  cfg_.retransmit_timeout_ms, cfg_.max_retransmits,
                                  cfg_.should_abort, &rhdr, &rpayloads, out_error)) {
        return false;
    }
    if (!inspect_common_notifies(rpayloads)) return false;

    const auto* resp_auth = FindPayload(rpayloads, kPayloadAUTH);
    const auto* resp_sa = FindPayload(rpayloads, kPayloadSA);
    const auto* resp_cp = FindPayload(rpayloads, kPayloadCP);
    if (!resp_auth || !resp_sa) {
        if (out_error) *out_error = "final IKE_AUTH response missing AUTH or SA";
        return false;
    }
    if (idr_body.empty()) {
        if (out_error) *out_error = "missing responder IDr for final AUTH verification";
        return false;
    }
    if (!VerifyResponderEapAuth(res.ike_suite, eap_msk, init_resp_raw, ni,
                                res.ike_keys.sk_pr, idr_body, resp_auth->body, out_error)) {
        return false;
    }

    std::vector<IkeProposal> child_props;
    uint32_t outbound_spi = 0;
    if (!ParseSaPayload(resp_sa->body, &child_props, out_error) ||
        !SelectEspSuite(child_props, &res.esp_suite, &outbound_spi, out_error)) {
        return false;
    }

    ChildKeys ckeys{};
    if (!DeriveChildKeys(res.ike_suite, res.ike_keys.sk_d, ni, nr,
                         res.esp_suite, &ckeys, out_error)) {
        return false;
    }

    res.esp_out = EspSaParams{
        outbound_spi, res.esp_suite.encr_id, std::move(ckeys.enc_i),
        res.esp_suite.integ_id, std::move(ckeys.auth_i),
    };
    res.esp_in = EspSaParams{
        inbound_spi, res.esp_suite.encr_id, std::move(ckeys.enc_r),
        res.esp_suite.integ_id, std::move(ckeys.auth_r),
    };

    if (resp_cp) {
        CfgConfigAttributes cfg_attrs{};
        if (!ParseCfgReplyPayload(resp_cp->body, &cfg_attrs, out_error)) {
            return false;
        }
        res.inner_ipv4 = std::move(cfg_attrs.internal_ipv4);
        res.inner_ipv4_netmask = std::move(cfg_attrs.internal_ipv4_netmask);
        res.inner_ipv6 = std::move(cfg_attrs.internal_ipv6);
        res.inner_ipv6_prefix = cfg_attrs.internal_ipv6_prefix;
        res.dns_ipv4 = std::move(cfg_attrs.dns_ipv4);
        res.dns_ipv6 = std::move(cfg_attrs.dns_ipv6);
        res.pcscf_ipv4 = std::move(cfg_attrs.pcscf_ipv4);
        res.pcscf_ipv6 = std::move(cfg_attrs.pcscf_ipv6);
    }

    res.next_message_id = msg_id + 1U;
    *out_result = std::move(res);
    return true;
}

bool IkeInitiator::BuildDpdRequest(const TunnelNegotiationResult& session,
                                   uint32_t msg_id,
                                   std::vector<uint8_t>* out_datagram,
                                   std::string* out_error) {
    IkeHeader hdr{};
    hdr.initiator_spi = session.ike_spi_i;
    hdr.responder_spi = session.ike_spi_r;
    hdr.exchange = kExchangeInformational;
    hdr.flags = kFlagInitiator;
    hdr.message_id = msg_id;

    std::vector<uint8_t> pkt;
    if (!ProtectSkPacket(session.ike_suite, session.ike_keys, true, hdr,
                         kPayloadNone, {}, &pkt, out_error)) {
        return false;
    }
    *out_datagram = PrependNonEspMarker(pkt);
    return true;
}

bool IkeInitiator::BuildDeleteIkeRequest(const TunnelNegotiationResult& session,
                                         uint32_t msg_id,
                                         std::vector<uint8_t>* out_datagram,
                                         std::string* out_error) {
    const std::array<IkePayload, 1> del = {BuildDeleteIkePayload()};
    uint8_t first = kPayloadNone;
    std::vector<uint8_t> inner;
    if (!MarshalPayloadChain(del, &first, &inner, out_error)) {
        return false;
    }
    IkeHeader hdr{};
    hdr.initiator_spi = session.ike_spi_i;
    hdr.responder_spi = session.ike_spi_r;
    hdr.exchange = kExchangeInformational;
    hdr.flags = kFlagInitiator;
    hdr.message_id = msg_id;

    std::vector<uint8_t> pkt;
    if (!ProtectSkPacket(session.ike_suite, session.ike_keys, true, hdr,
                         first, inner, &pkt, out_error)) {
        return false;
    }
    *out_datagram = PrependNonEspMarker(pkt);
    return true;
}

bool IkeInitiator::HandleInformational(const TunnelNegotiationResult& session,
                                       std::span<const uint8_t> datagram,
                                       std::vector<uint8_t>* out_reply_datagram,
                                       bool* out_is_delete,
                                       std::string* out_error) {
    if (out_reply_datagram) out_reply_datagram->clear();
    if (out_is_delete) *out_is_delete = false;

    const auto raw = StripNonEspMarker(datagram);
    IkeHeader hdr{};
    uint8_t inner_first = kPayloadNone;
    std::vector<uint8_t> inner_plain;
    if (!UnprotectSkPacket(session.ike_suite, session.ike_keys, false, raw,
                           &hdr, &inner_first, &inner_plain, out_error)) {
        return false;
    }
    if (hdr.exchange == kExchangeCreateChildSa) {
        if (out_is_delete) *out_is_delete = true;
        if ((hdr.flags & kFlagResponse) == 0 && out_reply_datagram) {
            const std::array<IkePayload, 1> notif = {BuildNotifyPayload(kNotifyTemporaryFailure)};
            uint8_t first = kPayloadNone;
            std::vector<uint8_t> inner;
            if (!MarshalPayloadChain(notif, &first, &inner, out_error)) {
                return false;
            }
            IkeHeader rep{};
            rep.initiator_spi = session.ike_spi_i;
            rep.responder_spi = session.ike_spi_r;
            rep.exchange = kExchangeCreateChildSa;
            rep.flags = kFlagInitiator | kFlagResponse;
            rep.message_id = hdr.message_id;

            std::vector<uint8_t> rep_pkt;
            if (!ProtectSkPacket(session.ike_suite, session.ike_keys, true, rep,
                                 first, inner, &rep_pkt, out_error)) {
                return false;
            }
            *out_reply_datagram = PrependNonEspMarker(rep_pkt);
        }
        return true;
    }
    if (hdr.exchange != kExchangeInformational) {
        if (out_error) *out_error = "not an INFORMATIONAL packet";
        return false;
    }
    std::vector<IkePayload> plist;
    if (!ParsePayloadChain(inner_first, inner_plain, &plist, out_error)) {
        return false;
    }
    for (const auto& p : plist) {
        if (p.type == kPayloadDelete && !p.body.empty() && p.body[0] == kProtoIke) {
            if (out_is_delete) *out_is_delete = true;
        }
    }

    if ((hdr.flags & kFlagResponse) == 0 && out_reply_datagram) {
        IkeHeader rep{};
        rep.initiator_spi = session.ike_spi_i;
        rep.responder_spi = session.ike_spi_r;
        rep.exchange = kExchangeInformational;
        rep.flags = kFlagInitiator | kFlagResponse;
        rep.message_id = hdr.message_id;

        std::vector<uint8_t> rep_pkt;
        if (!ProtectSkPacket(session.ike_suite, session.ike_keys, true, rep,
                             kPayloadNone, {}, &rep_pkt, out_error)) {
            return false;
        }
        *out_reply_datagram = PrependNonEspMarker(rep_pkt);
    }
    return true;
}

DpdKeepaliveTracker::DpdKeepaliveTracker(int64_t now_ms, DpdKeepaliveConfig cfg)
    : cfg_(cfg),
      last_rx_ms_(now_ms),
      last_tx_ms_(now_ms),
      last_dpd_tx_ms_(now_ms) {}

void DpdKeepaliveTracker::OnValidPeerPacket(int64_t now_ms) {
    last_rx_ms_ = now_ms;
    dpd_in_flight_ = false;
    missed_dpd_count_ = 0;
    dpd_packet_.clear();
}

void DpdKeepaliveTracker::OnOutboundPacket(int64_t now_ms) {
    last_tx_ms_ = now_ms;
}

KeepaliveAction DpdKeepaliveTracker::Tick(int64_t now_ms,
                                          TunnelNegotiationResult* session,
                                          std::vector<uint8_t>* out_packet,
                                          std::string* out_error) {
    if (out_packet) {
        out_packet->clear();
    }
    if (now_ms - last_rx_ms_ >= cfg_.dpd_interval_ms) {
        if (!dpd_in_flight_) {
            if (!session) {
                return KeepaliveAction::kNone;
            }
            const uint32_t mid = session->next_message_id;
            std::vector<uint8_t> pkt;
            if (!IkeInitiator::BuildDpdRequest(*session, mid, &pkt, out_error)) {
                return KeepaliveAction::kNone;
            }
            session->next_message_id = mid + 1U;
            dpd_packet_ = std::move(pkt);
            dpd_in_flight_ = true;
            missed_dpd_count_ = 0;
            last_dpd_tx_ms_ = now_ms;
            last_tx_ms_ = now_ms;
            if (out_packet) {
                *out_packet = dpd_packet_;
            }
            return KeepaliveAction::kSendDpd;
        }
        if (now_ms - last_dpd_tx_ms_ >= cfg_.dpd_retry_interval_ms) {
            ++missed_dpd_count_;
            if (missed_dpd_count_ >= cfg_.max_missed_dpd) {
                return KeepaliveAction::kDpdTimeout;
            }
            last_dpd_tx_ms_ = now_ms;
            last_tx_ms_ = now_ms;
            if (out_packet) {
                *out_packet = dpd_packet_;
            }
            return KeepaliveAction::kSendDpd;
        }
        return KeepaliveAction::kNone;
    }
    if (now_ms - last_tx_ms_ >= cfg_.nat_keepalive_interval_ms &&
        now_ms - last_rx_ms_ >= cfg_.nat_keepalive_interval_ms) {
        last_tx_ms_ = now_ms;
        if (out_packet) {
            *out_packet = {0xFF};
        }
        return KeepaliveAction::kSendNatKeepalive;
    }
    return KeepaliveAction::kNone;
}

}  // namespace uims::ike
