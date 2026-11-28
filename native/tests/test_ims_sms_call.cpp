// SPDX-License-Identifier: Apache-2.0
#include "uims/crypto.h"
#include "uims/ike/esp.h"
#include "uims/ims/call_session.h"
#include "uims/ims/ims_client.h"
#include "uims/ims/rtp_media.h"
#include "uims/ims/security.h"
#include "uims/ims/sms_session.h"
#include "uims/ims/transport_esp.h"
#include "uims/net/transport.h"
#include "uims/netstack.h"
#include "test_util.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

const std::array<uint8_t, 16> kCk = {
    0xb4, 0x0b, 0xa9, 0xa3, 0xc5, 0x8b, 0x2a, 0x05,
    0xbb, 0xf0, 0xd9, 0x87, 0xb2, 0x1b, 0xf8, 0xcb};
const std::array<uint8_t, 16> kIk = {
    0xf7, 0x69, 0xbc, 0xd7, 0x51, 0x04, 0x46, 0x04,
    0x12, 0x76, 0x72, 0x71, 0x1c, 0x6d, 0x34, 0x41};
const std::vector<uint8_t> kRes = {0xa5, 0x42, 0x11, 0xd5, 0xe3, 0xba, 0x50, 0xbf};

bool TryExtractSip(std::string& buf, std::string* out) {
    const size_t sep = buf.find("\r\n\r\n");
    if (sep == std::string::npos) return false;
    size_t clen = 0;
    const size_t pos = buf.find("Content-Length:");
    if (pos != std::string::npos && pos < sep) {
        clen = static_cast<size_t>(std::stoul(buf.substr(pos + 15U, sep - (pos + 15U))));
    }
    if (buf.size() < sep + 4U + clen) return false;
    out->assign(buf, 0, sep + 4U + clen);
    buf.erase(0, sep + 4U + clen);
    return true;
}

class MockSmsCallPcscf {
public:
    MockSmsCallPcscf() {
        std::vector<uint8_t> k_ei(32, 0x3a), k_ai(32, 0x4b);
        std::vector<uint8_t> k_er(32, 0x5c), k_ar(32, 0x6d);
        neg_.inner_ipv4 = "10.200.0.2";
        neg_.inner_ipv4_netmask = "255.255.255.255";
        neg_.esp_out = uims::ike::EspSaParams{
            0x22220001U, uims::ike::kEncrAesCbc, k_ei, uims::ike::kIntegHmacSha2_256_128, k_ai};
        neg_.esp_in = uims::ike::EspSaParams{
            0x11110001U, uims::ike::kEncrAesCbc, k_er, uims::ike::kIntegHmacSha2_256_128, k_ar};
        peer_tun_in_ = std::make_unique<uims::ike::EspTunnelSa>(neg_.esp_out);
        peer_tun_out_ = std::make_unique<uims::ike::EspTunnelSa>(neg_.esp_in);
    }

    bool Setup(uims::LwipNetstack* ue_stack,
               uims::ims::TransportEspTable* ue_transport,
               uims::net::TunnelSession* ue_tunnel) {
        ue_stack_ = ue_stack;
        ue_tunnel_ = ue_tunnel;
        if (!ue_tunnel->Start(
                neg_, ue_stack,
                [this](std::span<const uint8_t> dgram) {
                    u2p_outer_.emplace_back(dgram.begin(), dgram.end());
                    return true;
                },
                nullptr, nullptr)) {
            return false;
        }
        ue_tunnel->SetTransportEsp(ue_transport);

        if (!pcscf_stack_.Configure(
                "10.200.0.10", "255.255.255.255", "10.200.0.10", "", 1360,
                [this](std::span<const uint8_t> inner_ip) {
                    std::vector<uint8_t> sealed, outer;
                    if (!peer_transport_.SealOutboundIp(inner_ip, &sealed)) return;
                    if (peer_tun_out_->Encapsulate(sealed, &outer)) {
                        p2u_outer_.push_back(std::move(outer));
                    }
                })) {
            return false;
        }

        // Open peer RTP media socket on P-CSCF stack (unprotected media plane, inside tunnel ESP)
        peer_media_sock_ = pcscf_stack_.BindUdp(
            0, [this](std::string_view src_ip, uint16_t src_port, std::span<const uint8_t> data) {
                ++rtp_packets_received;
                // Echo back every audio packet (not DTMF) so ReadCallPcm receives downlink audio
                const auto view = uims::ims::DecodeRtpPacket(data);
                if (view.ok && view.pt != 100) {
                    pcscf_stack_.SendUdp(peer_media_sock_, src_ip, src_port, data);
                } else if (view.ok && view.pt == 100) {
                    ++dtmf_packets_received;
                }
            });
        peer_media_port_ = pcscf_stack_.GetUdpLocalPort(peer_media_sock_);

        l_unprot_ = pcscf_stack_.ListenTcp(
            5060,
            [this](int, int cid, std::string_view, uint16_t) { bufs_.emplace_back(cid, ""); },
            [this](int cid, std::span<const uint8_t> d) { OnTcp(cid, d, false); },
            nullptr);
        l_prot_ = pcscf_stack_.ListenTcp(
            42002,
            [this](int, int cid, std::string_view, uint16_t) { bufs_.emplace_back(cid, ""); },
            [this](int cid, std::span<const uint8_t> d) { OnTcp(cid, d, true); },
            nullptr);
        return l_unprot_ > 0 && l_prot_ > 0 && peer_media_port_ > 0;
    }

    void Pump(int rounds = 16) {
        for (int i = 0; i < rounds && (!u2p_outer_.empty() || !p2u_outer_.empty()); ++i) {
            auto up = std::move(u2p_outer_);
            u2p_outer_.clear();
            for (const auto& pkt : up) {
                std::vector<uint8_t> inner, unwrapped;
                UIMS_CHECK(peer_tun_in_->Decapsulate(pkt, &inner));
                if (peer_transport_.OpenInboundIp(inner, &unwrapped)) {
                    pcscf_stack_.InjectRxPacket(unwrapped);
                }
            }
            auto dn = std::move(p2u_outer_);
            p2u_outer_.clear();
            for (const auto& pkt : dn) {
                UIMS_CHECK(ue_tunnel_->OnOuterDatagram(pkt));
            }
        }
        pcscf_stack_.PollTimers();
        if (ue_stack_) ue_stack_->PollTimers();
    }

    int EnsureMtClientConn(uint16_t ue_srv_port) {
        if (mt_cid_ > 0 && mt_connected_) return mt_cid_;
        mt_connected_ = false;
        mt_rx_.clear();
        mt_cid_ = pcscf_stack_.ConnectTcp(
            42001, "10.200.0.2", ue_srv_port,
            [this](int, bool ok) { mt_connected_ = ok; },
            [this](int, std::span<const uint8_t> d) {
                mt_rx_.append(reinterpret_cast<const char*>(d.data()), d.size());
            },
            [this](int) {
                mt_connected_ = false;
                mt_cid_ = -1;
            });
        if (mt_cid_ <= 0) return -1;
        for (int i = 0; i < 10 && !mt_connected_; ++i) Pump();
        return mt_connected_ ? mt_cid_ : -1;
    }

    bool DeliverMtTpdu(uint16_t ue_srv_port, std::span<const uint8_t> tpdu, uint8_t rp_ref) {
        std::vector<uint8_t> rp_data = {
            0x01, rp_ref,
            0x07, 0x91, 0x51, 0x55, 0x10, 0x00, 0x10, 0xf0,
            0x00,
            static_cast<uint8_t>(tpdu.size()),
        };
        rp_data.insert(rp_data.end(), tpdu.begin(), tpdu.end());
        std::string sip =
            "MESSAGE sip:310240000000001@10.200.0.2:" + std::to_string(ue_srv_port) +
            ";transport=tcp SIP/2.0\r\n"
            "Via: SIP/2.0/TCP 10.200.0.10:42001;branch=z9hG4bKmtsms" + std::to_string(rp_ref) + "\r\n"
            "From: <sip:+15550100999@ims.mnc240.mcc310.3gppnetwork.org>;tag=mtfrom1\r\n"
            "To: <sip:310240000000001@ims.mnc240.mcc310.3gppnetwork.org>\r\n"
            "Call-ID: mt-sms-call-" + std::to_string(rp_ref) + "@10.200.0.10\r\n"
            "CSeq: 1 MESSAGE\r\n"
            "Content-Type: application/vnd.3gpp.sms\r\n"
            "Content-Length: " + std::to_string(rp_data.size()) + "\r\n\r\n";
        sip.append(reinterpret_cast<const char*>(rp_data.data()), rp_data.size());

        const int cid = EnsureMtClientConn(ue_srv_port);
        if (cid <= 0) return false;
        UIMS_CHECK(pcscf_stack_.SendTcp(
            cid, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(sip.data()), sip.size())));
        std::string rep;
        for (int i = 0; i < 10 && !TryExtractSip(mt_rx_, &rep); ++i) Pump();
        return rep.find("SIP/2.0 200 OK") != std::string::npos;
    }

    bool DeliverMtSmsAndAwaitRpAck(uint16_t ue_srv_port) {
        // MT RP-DATA (0x01, ref=0x2a, orig_addr len=7 "+15550100001", dst_len=0, tpdu)
        const std::vector<uint8_t> tpdu = {
            0x04, 0x0b, 0x91, 0x51, 0x55, 0x10, 0x00, 0x99, 0xf9,
            0x00, 0x00, 0x62, 0x11, 0x72, 0x10, 0x00, 0x00, 0x00, 0x02, 0xc8, 0x34
        };
        return DeliverMtTpdu(ue_srv_port, tpdu, 0x2a);
    }

    bool SendMtPrack(uint16_t ue_srv_port, std::string* out_reply) {
        const std::string req =
            "PRACK sip:310240000000001@10.200.0.2:" + std::to_string(ue_srv_port) +
            ";transport=tcp SIP/2.0\r\n"
            "Via: SIP/2.0/TCP 10.200.0.10:42001;branch=z9hG4bKmtprack1\r\n"
            "From: <sip:+15550100777@ims.mnc240.mcc310.3gppnetwork.org>;tag=mtcalltag\r\n"
            "To: <sip:+15550100123@ims.mnc240.mcc310.3gppnetwork.org>;tag=uastag1\r\n"
            "Call-ID: mt-invite-1@10.200.0.10\r\n"
            "CSeq: 2 PRACK\r\n"
            "RAck: 1 1 INVITE\r\n"
            "Content-Length: 0\r\n\r\n";
        const int cid = EnsureMtClientConn(ue_srv_port);
        if (cid <= 0) return false;
        UIMS_CHECK(pcscf_stack_.SendTcp(
            cid, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(req.data()), req.size())));
        std::string rep;
        for (int i = 0; i < 10 && !TryExtractSip(mt_rx_, &rep); ++i) Pump();
        if (out_reply) *out_reply = rep;
        return rep.find("SIP/2.0 200 OK") != std::string::npos;
    }

    int SendMtInvite(uint16_t ue_srv_port, std::string* out_final_reply) {
        const std::string sdp =
            "v=0\r\n"
            "o=- 77 77 IN IP4 10.200.0.10\r\n"
            "s=P-CSCF\r\n"
            "c=IN IP4 10.200.0.10\r\n"
            "t=0 0\r\n"
            "m=audio " + std::to_string(peer_media_port_) + " RTP/AVP 8 100\r\n"
            "a=rtpmap:8 PCMA/8000\r\n"
            "a=rtpmap:100 telephone-event/8000\r\n";
        const std::string inv =
            "INVITE sip:310240000000001@10.200.0.2:" + std::to_string(ue_srv_port) +
            ";transport=tcp SIP/2.0\r\n"
            "Via: SIP/2.0/TCP 10.200.0.10:42001;branch=z9hG4bKmtinv1\r\n"
            "From: <sip:+15550100777@ims.mnc240.mcc310.3gppnetwork.org>;tag=mtcalltag\r\n"
            "To: <sip:+15550100123@ims.mnc240.mcc310.3gppnetwork.org>\r\n"
            "Call-ID: mt-invite-1@10.200.0.10\r\n"
            "CSeq: 1 INVITE\r\n"
            "Contact: <sip:+15550100777@10.200.0.10:42002;transport=tcp>\r\n"
            "Content-Type: application/sdp\r\n"
            "Content-Length: " + std::to_string(sdp.size()) + "\r\n\r\n" + sdp;

        const int cid = EnsureMtClientConn(ue_srv_port);
        if (cid <= 0) return -1;
        UIMS_CHECK(pcscf_stack_.SendTcp(
            cid, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(inv.data()), inv.size())));
        std::string rep;
        for (int i = 0; i < 10 && !TryExtractSip(mt_rx_, &rep); ++i) Pump();
        if (out_final_reply) *out_final_reply = rep;
        return 0;
    }

    int mo_sms_count = 0;
    int rp_ack_seen = 0;
    std::string last_mo_request_uri;
    std::string last_rp_ack_request_uri;
    int bye_seen = 0;
    int prack_seen = 0;
    bool enable_100rel = false;
    std::string last_prack_rack;
    int rtp_packets_received = 0;
    int dtmf_packets_received = 0;
    std::vector<uint8_t> last_mo_tpdu;

private:
    void OnTcp(int cid, std::span<const uint8_t> data, bool prot) {
        auto it = std::find_if(bufs_.begin(), bufs_.end(),
                               [cid](const auto& kv) { return kv.first == cid; });
        if (it == bufs_.end()) return;
        it->second.append(reinterpret_cast<const char*>(data.data()), data.size());

        std::string raw;
        while (TryExtractSip(it->second, &raw)) {
            const auto msg = uims::ims::DecodeSipMessageFull(raw);
            if (!msg.ok || !msg.is_request) continue;

            if (msg.method == "REGISTER") {
                if (!prot && !sa_installed_) InstallPeerSa(msg.GetHeader("Security-Client"));
                const std::string auth = msg.GetHeader("Authorization");
                std::string rep;
                if (auth.find("response=\"\"") != std::string::npos) {
                    const std::string nonce = uims::ims::EncodeBase64(std::vector<uint8_t>(32, 0x20));
                    rep = Reply(msg, 401, "Unauthorized",
                                "WWW-Authenticate: Digest realm=\"ims.mnc240.mcc310.3gppnetwork.org\", "
                                "nonce=\"" + nonce + "\", algorithm=AKAv1-MD5, qop=\"auth\"\r\n"
                                "Security-Server: ipsec-3gpp;q=0.900;alg=hmac-sha-1-96;prot=esp;mod=trans;"
                                "ealg=aes-cbc;spi-c=1426063361;spi-s=1426063362;port-c=42001;port-s=42002\r\n");
                } else {
                    rep = Reply(msg, 200, "OK",
                                "P-Associated-URI: <tel:+15550100123>\r\n"
                                "Service-Route: <sip:orig@10.200.0.10:42002;transport=tcp;lr>\r\n"
                                "Expires: 3600\r\n");
                }
                pcscf_stack_.SendTcp(
                    cid, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rep.data()), rep.size()));
            } else if (msg.method == "MESSAGE") {
                uims::ims::ParsedRpdu rpdu{};
                const auto body_span = std::span<const uint8_t>(
                    reinterpret_cast<const uint8_t*>(msg.body.data()), msg.body.size());
                UIMS_CHECK(uims::ims::ParseRpdu(body_span, &rpdu));
                if (rpdu.msg_type == 0U) {
                    ++mo_sms_count;
                    last_mo_request_uri = msg.request_uri;
                    last_mo_tpdu = rpdu.tpdu;
                    const std::string rep = Reply(msg, 202, "Accepted", "");
                    pcscf_stack_.SendTcp(
                        cid, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rep.data()), rep.size()));
                } else if (rpdu.msg_type == 2U) {
                    ++rp_ack_seen;
                    last_rp_ack_request_uri = msg.request_uri;
                    const std::string rep = Reply(msg, 200, "OK", "");
                    pcscf_stack_.SendTcp(
                        cid, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rep.data()), rep.size()));
                }
            } else if (msg.method == "INVITE") {
                if (enable_100rel) {
                    pending_invite_cid_ = cid;
                    pending_invite_msg_ = msg;
                    const std::string r183 = Reply(
                        msg, 183, "Session Progress",
                        "Require: 100rel\r\n"
                        "RSeq: 42\r\n"
                        "Contact: <sip:+15550100888@10.200.0.10:42002;transport=tcp>\r\n");
                    pcscf_stack_.SendTcp(
                        cid, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(r183.data()), r183.size()));
                    continue;
                }
                const std::string r180 = Reply(msg, 180, "Ringing", "");
                pcscf_stack_.SendTcp(
                    cid, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(r180.data()), r180.size()));
                const std::string sdp =
                    "v=0\r\n"
                    "o=- 88 88 IN IP4 10.200.0.10\r\n"
                    "s=P-CSCF\r\n"
                    "c=IN IP4 10.200.0.10\r\n"
                    "t=0 0\r\n"
                    "m=audio " + std::to_string(peer_media_port_) + " RTP/AVP 8 100\r\n"
                    "a=rtpmap:8 PCMA/8000\r\n"
                    "a=rtpmap:100 telephone-event/8000\r\n";
                const std::string r200 = Reply(
                    msg, 200, "OK",
                    "Contact: <sip:+15550100888@10.200.0.10:42002;transport=tcp>\r\n"
                    "Content-Type: application/sdp\r\n",
                    sdp);
                pcscf_stack_.SendTcp(
                    cid, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(r200.data()), r200.size()));
            } else if (msg.method == "PRACK") {
                ++prack_seen;
                last_prack_rack = msg.GetHeader("RAck");
                if (pending_invite_cid_ > 0) {
                    const std::string sdp =
                        "v=0\r\n"
                        "o=- 88 88 IN IP4 10.200.0.10\r\n"
                        "s=P-CSCF\r\n"
                        "c=IN IP4 10.200.0.10\r\n"
                        "t=0 0\r\n"
                        "m=audio " + std::to_string(peer_media_port_) + " RTP/AVP 8 100\r\n"
                        "a=rtpmap:8 PCMA/8000\r\n"
                        "a=rtpmap:100 telephone-event/8000\r\n";
                    const std::string r200 = Reply(
                        pending_invite_msg_, 200, "OK",
                        "Contact: <sip:+15550100888@10.200.0.10:42002;transport=tcp>\r\n"
                        "Content-Type: application/sdp\r\n",
                        sdp);
                    pcscf_stack_.SendTcp(
                        pending_invite_cid_,
                        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(r200.data()), r200.size()));
                    pending_invite_cid_ = -1;
                }
            } else if (msg.method == "BYE") {
                ++bye_seen;
                const std::string rep = Reply(msg, 200, "OK", "");
                pcscf_stack_.SendTcp(
                    cid, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rep.data()), rep.size()));
            }
        }
    }

    void InstallPeerSa(std::string_view sec_cli) {
        auto u32 = [&](std::string_view k) -> uint32_t {
            const size_t p = sec_cli.find(k);
            UIMS_CHECK(p != std::string_view::npos);
            size_t s = p + k.size();
            size_t e = sec_cli.find_first_of(";,", s);
            return static_cast<uint32_t>(std::stoul(std::string(sec_cli.substr(s, e - s))));
        };
        std::vector<uint8_t> ek, ik;
        UIMS_CHECK(uims::ims::ExpandIpsecKeys(kCk, kIk, "aes-cbc", "hmac-sha-1-96", &ek, &ik));
        UIMS_CHECK(peer_transport_.Install(uims::ims::TransportEspConfig{
            "10.200.0.10", "10.200.0.2", "aes-cbc", "hmac-sha-1-96",
            1426063361U, 1426063362U, u32("spi-c="), u32("spi-s="),
            42001U, 42002U, static_cast<uint16_t>(u32("port-c=")),
            static_cast<uint16_t>(u32("port-s=")), ek, ik}));
        sa_installed_ = true;
    }

    std::string Reply(const uims::ims::ParsedSipMessage& req,
                      int scode,
                      const char* reason,
                      std::string_view extra,
                      std::string_view body = "") const {
        std::string r = "SIP/2.0 " + std::to_string(scode) + " " + reason + "\r\n";
        r += "Via: " + req.via_raw + "\r\n";
        r += "From: " + req.from_raw + "\r\n";
        r += "To: " + req.to_raw + (req.to_tag.empty() ? ";tag=pcscf1\r\n" : "\r\n");
        r += "Call-ID: " + req.call_id + "\r\n";
        r += "CSeq: " + std::to_string(req.cseq_num) + " " + req.cseq_method + "\r\n";
        r.append(extra);
        r += "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n";
        r.append(body);
        return r;
    }

    uims::ike::TunnelNegotiationResult neg_{};
    uims::ims::TransportEspTable peer_transport_;
    std::unique_ptr<uims::ike::EspTunnelSa> peer_tun_in_;
    std::unique_ptr<uims::ike::EspTunnelSa> peer_tun_out_;
    uims::LwipNetstack pcscf_stack_;
    uims::LwipNetstack* ue_stack_ = nullptr;
    uims::net::TunnelSession* ue_tunnel_ = nullptr;
    std::vector<std::vector<uint8_t>> u2p_outer_, p2u_outer_;
    int peer_media_sock_ = -1;
    uint16_t peer_media_port_ = 0;
    int l_unprot_ = -1, l_prot_ = -1;
    int mt_cid_ = -1;
    bool mt_connected_ = false;
    std::string mt_rx_;
    bool sa_installed_ = false;
    int pending_invite_cid_ = -1;
    uims::ims::ParsedSipMessage pending_invite_msg_{};
    std::vector<std::pair<int, std::string>> bufs_;
};

}  // namespace

int main() {
    // 1. TS 24.011 RPDU + BCD + G.711 unit tests
    {
        std::vector<uint8_t> bcd;
        UIMS_CHECK(uims::ims::EncodeBcdAddress("+15550100999", &bcd));
        UIMS_CHECK(uims::ims::DecodeBcdAddress(bcd) == "+15550100999");

        const std::vector<uint8_t> fake_tpdu = {0x01, 0x05, 0x0b, 0x91, 0x51, 0x55, 0x10, 0x00, 0x21, 0xf3, 0x00, 0x00, 0x01, 0x41};
        std::vector<uint8_t> rpdu;
        UIMS_CHECK(uims::ims::BuildRpDataMo(7, "+15550100001", fake_tpdu, &rpdu));
        uims::ims::ParsedRpdu parsed{};
        UIMS_CHECK(uims::ims::ParseRpdu(rpdu, &parsed));
        UIMS_CHECK(parsed.msg_type == 0 && parsed.rp_ref == 7);
        UIMS_CHECK(parsed.tpdu == fake_tpdu);

        for (int16_t s : {0, 1000, -1000, 12000, -12000}) {
            const int16_t a_dec = uims::ims::ALawToLinear(uims::ims::LinearToALaw(s));
            const int16_t u_dec = uims::ims::MuLawToLinear(uims::ims::LinearToMuLaw(s));
            UIMS_CHECK(std::abs(a_dec - s) < 400);
            UIMS_CHECK(std::abs(u_dec - s) < 400);
        }
    }

    // 2. Full Double-ESP E2E: MO SMS (including synthetic +86 TPDU without policy block),
    //    MT SMS -> RP-ACK, MO Dial -> RTP PCM loopback -> DTMF -> Hangup, MT Invite -> Answer -> Hangup
    {
        uims::LwipNetstack ue_stack;
        uims::ims::TransportEspTable ue_transport;
        uims::net::TunnelSession ue_tunnel;
        MockSmsCallPcscf pcscf;
        UIMS_CHECK(pcscf.Setup(&ue_stack, &ue_transport, &ue_tunnel));

        uims::ims::ImsClientConfig cfg;
        cfg.local_ip = "10.200.0.2";
        cfg.pcscf_ip = "10.200.0.10";
        cfg.use_tcp = true;
        cfg.imsi = "310240000000001";
        cfg.home_domain = "ims.mnc240.mcc310.3gppnetwork.org";
        cfg.fixed_ue_client_port = 32001;
        cfg.fixed_ue_server_port = 32002;
        cfg.umts_auth_cb = [](std::span<const uint8_t>, std::span<const uint8_t>) {
            uims::AkaAuthResult r;
            r.status = uims::AkaAuthResult::Status::kOk;
            r.res = kRes;
            r.ck.assign(kCk.begin(), kCk.end());
            r.ik.assign(kIk.begin(), kIk.end());
            return r;
        };
        bool block_pump = false;
        int pump_during_block = 0;
        cfg.pump_io = [&](int) {
            if (block_pump) ++pump_during_block;
            pcscf.Pump();
        };

        uims::ims::ImsClient client(cfg, &ue_stack, &ue_transport);
        uims::ims::SmsSession sms(&client);
        uims::ims::CallManager calls(&client);

        std::vector<uims::ims::SmsReceivedEvent> received_sms;
        sms.SetCallbacks(
            [&](const uims::ims::SmsReceivedEvent& ev) { received_sms.push_back(ev); },
            nullptr);

        std::vector<uims::ims::CallInfo> incoming_calls;
        calls.SetCallbacks(
            [&](const uims::ims::CallInfo& c) { incoming_calls.push_back(c); },
            nullptr);

        client.SetIncomingRequestHandler([&](const uims::ims::ParsedSipMessage& req) {
            if (req.method == "MESSAGE") return sms.HandleIncomingMessage(req);
            return calls.HandleIncomingRequest(req);
        });

        uims::ims::ImsRegisterResult reg{};
        std::string err;
        UIMS_CHECK(client.Register(&reg, &err));
        UIMS_CHECK(reg.registered && reg.ipsec_active);

        // MO SMS to synthetic +86 destination must pass unrestricted!
        const std::vector<uint8_t> mo_tpdu_cn = {
            0x01, 0x00, 0x0d, 0x91, 0x68, 0x51, 0x05, 0x01, 0x10, 0x32, 0xf4, 0x00, 0x00, 0x01, 0x41};
        uims::ims::RawSmsResult sms_res{};
        UIMS_CHECK(sms.SendRawSms(mo_tpdu_cn, "+15550100001", 1, false, &sms_res, &err));
        UIMS_CHECK(sms_res.accepted && sms_res.sip_code == 202);
        UIMS_CHECK(pcscf.mo_sms_count == 1);
        UIMS_CHECK(pcscf.last_mo_request_uri == "tel:+15550100001");
        UIMS_CHECK(pcscf.last_mo_tpdu.size() == mo_tpdu_cn.size());

        // MT SMS delivery -> 200 OK -> flush RP-ACK
        UIMS_CHECK(pcscf.DeliverMtSmsAndAwaitRpAck(32002));
        sms.FlushPendingReports();
        pcscf.Pump();
        UIMS_CHECK(received_sms.size() == 1);
        UIMS_CHECK(received_sms[0].rp_ref == 0x2a);
        UIMS_CHECK(pcscf.rp_ack_seen == 1);
        UIMS_CHECK(pcscf.last_rp_ack_request_uri ==
                  "sip:+15550100999@ims.mnc240.mcc310.3gppnetwork.org");

        // UCS-2 (UTF-16BE "Hi中") MT SMS preview decoding
        const std::vector<uint8_t> ucs2_tpdu = {
            0x04, 0x0b, 0x91, 0x51, 0x55, 0x10, 0x00, 0x99, 0xf9,
            0x00, 0x08,
            0x62, 0x11, 0x72, 0x10, 0x00, 0x00, 0x00,
            0x06,
            0x00, 0x48, 0x00, 0x69, 0x4e, 0x2d
        };
        UIMS_CHECK(pcscf.DeliverMtTpdu(32002, ucs2_tpdu, 0x2b));
        sms.FlushPendingReports();
        pcscf.Pump();
        UIMS_CHECK(received_sms.size() == 2);
        UIMS_CHECK(received_sms[1].text == "Hi\xE4\xB8\xAD");

        // UDH-prefixed GSM-7 ("@ABCDEFGHIJKLMNOPQRSTUVWXYZ" -> skip 7-septet UDH, payload "OK")
        // UDH = 05 00 03 AA 02 01 (6 bytes -> 7 septets = 49 bits -> 1st payload septet at bit 49 = byte 6 bit 1)
        // 'O'=0x4F (1001111), 'K'=0x4B (1001011) placed starting at bit 49 (7th septet, udl=9):
        // byte 6 = 0x4F << 1 = 0x9E; byte 7 = (0x4F >> 7) | (0x4B << 0) = 0x4B? Wait: bit 49..55 is in byte 6 (7 bits)!
        // Let's pack 7 dummy 0s (septets 0..6, UDH 6 bytes) + 'O' (7th septet: bits 49..55 -> 7 bits in byte 6 bits 1..7) + 'K' (8th septet: bits 56..62 -> byte 7 bits 0..6)!
        const std::vector<uint8_t> udh_gsm7_tpdu = {
            0x44, 0x0b, 0x91, 0x51, 0x55, 0x10, 0x00, 0x99, 0xf9,
            0x00, 0x00,
            0x62, 0x11, 0x72, 0x10, 0x00, 0x00, 0x00,
            0x09,
            0x05, 0x00, 0x03, 0xaa, 0x02, 0x01,
            static_cast<uint8_t>(0x4F << 1), 0x4B
        };
        UIMS_CHECK(pcscf.DeliverMtTpdu(32002, udh_gsm7_tpdu, 0x2c));
        sms.FlushPendingReports();
        pcscf.Pump();
        UIMS_CHECK(received_sms.size() == 3);
        UIMS_CHECK(received_sms[2].text == "OK");

        // MO Voice Dial with 183 Session Progress + 100rel PRACK -> 200 OK -> ACK
        pcscf.enable_100rel = true;
        uims::ims::CallInfo call{};
        UIMS_CHECK(calls.DialCall("+15550100888", &call, &err));
        UIMS_CHECK(pcscf.prack_seen == 1);
        UIMS_CHECK(pcscf.last_prack_rack.rfind("42 ", 0) == 0);
        UIMS_CHECK(pcscf.last_prack_rack.find(" INVITE") != std::string::npos);
        UIMS_CHECK(call.state == "active" && call.media_ready && call.codec == "PCMA");
        pcscf.enable_100rel = false;

        const auto media = calls.OpenCallMedia(call.id);
        UIMS_CHECK(media.ok && media.handle > 0);
        std::vector<uint8_t> rx_empty(320);
        // Verify allow_pump=false does NOT invoke pump_io while waiting on empty downlink queue.
        block_pump = true;
        UIMS_CHECK(calls.ReadCallPcm(media.handle, rx_empty, 20, false) == 0);
        block_pump = false;
        UIMS_CHECK(pump_during_block == 0);
        std::vector<uint8_t> tx_pcm(320);
        for (size_t i = 0; i < 160; ++i) {
            const int16_t s = static_cast<int16_t>((i % 20) * 800 - 8000);
            tx_pcm[i * 2U] = static_cast<uint8_t>(s & 0xff);
            tx_pcm[i * 2U + 1U] = static_cast<uint8_t>((s >> 8) & 0xff);
        }
        UIMS_CHECK(calls.WriteCallPcm(media.handle, tx_pcm) == 320);
        pcscf.Pump();

        std::vector<uint8_t> rx_pcm(320);
        UIMS_CHECK(calls.ReadCallPcm(media.handle, rx_pcm, 200) == 320);
        UIMS_CHECK(pcscf.rtp_packets_received >= 1);

        UIMS_CHECK(calls.SendDtmf(call.id, '5', &err));
        pcscf.Pump();
        UIMS_CHECK(pcscf.dtmf_packets_received == 7);

        calls.CloseCallMedia(media.handle);
        UIMS_CHECK(calls.HangupCall(call.id, &err));
        pcscf.Pump();
        UIMS_CHECK(pcscf.bye_seen >= 1);

        // MT Invite -> 180 Ringing -> AnswerCall -> 200 OK -> HangupCall
        std::string inv_reply;
        UIMS_CHECK(pcscf.SendMtInvite(32002, &inv_reply) == 0);
        UIMS_CHECK(inv_reply.find("180 Ringing") != std::string::npos);
        std::string mt_prack_reply;
        UIMS_CHECK(pcscf.SendMtPrack(32002, &mt_prack_reply));
        UIMS_CHECK(incoming_calls.size() == 1);
        uims::ims::CallInfo mt_ans{};
        UIMS_CHECK(calls.AnswerCall(incoming_calls[0].id, &mt_ans, &err));
        UIMS_CHECK(mt_ans.state == "active" && mt_ans.media_ready);
        UIMS_CHECK(calls.HangupCall(mt_ans.id, &err));

        UIMS_CHECK(client.Unregister(&err));
    }

    std::cout << "test_ims_sms_call PASSED\n";
    return 0;
}
