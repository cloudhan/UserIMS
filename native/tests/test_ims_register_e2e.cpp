// SPDX-License-Identifier: Apache-2.0
#include "uims/crypto.h"
#include "uims/ike/esp.h"
#include "uims/ike/wire.h"
#include "uims/ims/ims_client.h"
#include "uims/ims/security.h"
#include "uims/ims/transport_esp.h"
#include "uims/libre_bridge.h"
#include "uims/net/transport.h"
#include "uims/netstack.h"
#include "test_util.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

// Deterministic mock AKA credentials (synthetic RFC-style values only)
const std::array<uint8_t, 16> kTestCk = {
    0xb4, 0x0b, 0xa9, 0xa3, 0xc5, 0x8b, 0x2a, 0x05,
    0xbb, 0xf0, 0xd9, 0x87, 0xb2, 0x1b, 0xf8, 0xcb};
const std::array<uint8_t, 16> kTestIk = {
    0xf7, 0x69, 0xbc, 0xd7, 0x51, 0x04, 0x46, 0x04,
    0x12, 0x76, 0x72, 0x71, 0x1c, 0x6d, 0x34, 0x41};
const std::vector<uint8_t> kTestRes = {
    0xa5, 0x42, 0x11, 0xd5, 0xe3, 0xba, 0x50, 0xbf};
const std::array<uint8_t, 14> kTestAuts = {
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11,
    0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};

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

class MockDoubleEspPcscf {
public:
    MockDoubleEspPcscf(std::string ue_ip,
                       std::string pcscf_ip,
                       std::string realm,
                       std::string ealg,
                       std::string alg,
                       bool require_auts,
                       bool return_423_once,
                       bool omit_sec_server)
        : ue_ip_(std::move(ue_ip)),
          pcscf_ip_(std::move(pcscf_ip)),
          realm_(std::move(realm)),
          ealg_(std::move(ealg)),
          alg_(std::move(alg)),
          require_auts_(require_auts),
          return_423_once_(return_423_once),
          omit_sec_server_(omit_sec_server) {}

    bool Setup(uims::LwipNetstack* ue_stack,
               uims::ims::TransportEspTable* ue_transport,
               uims::net::TunnelSession* ue_tunnel,
               bool use_tcp) {
        use_tcp_ = use_tcp;

        // Shared outer Tunnel-Mode ESP keys (AES-CBC-256 + HMAC-SHA256-128)
        std::vector<uint8_t> k_ei(32, 0x3a), k_ai(32, 0x4b);
        std::vector<uint8_t> k_er(32, 0x5c), k_ar(32, 0x6d);

        uims::ike::TunnelNegotiationResult neg{};
        neg.inner_ipv4 = ue_ip_;
        neg.inner_ipv4_netmask = "255.255.255.255";
        neg.esp_out = uims::ike::EspSaParams{
            0x22220001U, uims::ike::kEncrAesCbc, k_ei, uims::ike::kIntegHmacSha2_256_128, k_ai};
        neg.esp_in = uims::ike::EspSaParams{
            0x11110001U, uims::ike::kEncrAesCbc, k_er, uims::ike::kIntegHmacSha2_256_128, k_ar};

        peer_tun_in_ = std::make_unique<uims::ike::EspTunnelSa>(neg.esp_out);
        peer_tun_out_ = std::make_unique<uims::ike::EspTunnelSa>(neg.esp_in);

        if (!ue_tunnel->Start(
                neg, ue_stack,
                [this](std::span<const uint8_t> outer_dgram) {
                    u2p_outer_.emplace_back(outer_dgram.begin(), outer_dgram.end());
                    return true;
                },
                nullptr, nullptr)) {
            return false;
        }
        ue_tunnel->SetTransportEsp(ue_transport);
        ue_tunnel_ = ue_tunnel;

        if (!pcscf_stack_.Configure(
                pcscf_ip_, "255.255.255.255", pcscf_ip_, "", 1360,
                [this](std::span<const uint8_t> inner_ip) {
                    std::vector<uint8_t> sealed_inner;
                    if (!peer_transport_.SealOutboundIp(inner_ip, &sealed_inner)) {
                        return;
                    }
                    std::vector<uint8_t> outer_esp;
                    if (peer_tun_out_->Encapsulate(sealed_inner, &outer_esp)) {
                        p2u_outer_.push_back(std::move(outer_esp));
                    }
                })) {
            return false;
        }

        if (use_tcp_) {
            l_unprot_ = pcscf_stack_.ListenTcp(
                5060,
                [this](int, int cid, std::string_view, uint16_t) { tcp_bufs_.emplace_back(cid, ""); },
                [this](int cid, std::span<const uint8_t> data) { OnTcpData(cid, data, false); },
                nullptr);
            l_prot_ = pcscf_stack_.ListenTcp(
                pcscf_srv_port_,
                [this](int, int cid, std::string_view, uint16_t) { tcp_bufs_.emplace_back(cid, ""); },
                [this](int cid, std::span<const uint8_t> data) { OnTcpData(cid, data, true); },
                nullptr);
            if (l_unprot_ <= 0 || l_prot_ <= 0) return false;
        } else {
            u_unprot_ = pcscf_stack_.BindUdp(
                5060, [this](std::string_view sip, uint16_t sp, std::span<const uint8_t> data) {
                    OnUdpData(u_unprot_, sip, sp, data, false);
                });
            u_prot_ = pcscf_stack_.BindUdp(
                pcscf_srv_port_,
                [this](std::string_view sip, uint16_t sp, std::span<const uint8_t> data) {
                    OnUdpData(u_prot_, sip, sp, data, true);
                });
            if (u_unprot_ <= 0 || u_prot_ <= 0) return false;
        }
        return true;
    }

    void Pump(int rounds = 16) {
        for (int i = 0; i < rounds && (!u2p_outer_.empty() || !p2u_outer_.empty()); ++i) {
            auto to_p = std::move(u2p_outer_);
            u2p_outer_.clear();
            for (const auto& pkt : to_p) {
                std::vector<uint8_t> inner_ip, unwrapped_ip;
                UIMS_CHECK(peer_tun_in_->Decapsulate(pkt, &inner_ip));
                if (peer_transport_.OpenInboundIp(inner_ip, &unwrapped_ip)) {
                    pcscf_stack_.InjectRxPacket(unwrapped_ip);
                }
            }
            auto to_u = std::move(p2u_outer_);
            p2u_outer_.clear();
            for (const auto& pkt : to_u) {
                UIMS_CHECK(ue_tunnel_->OnOuterDatagram(pkt));
            }
        }
        pcscf_stack_.PollTimers();
        ue_stack_ptr_poll();
    }

    void SetUeStack(uims::LwipNetstack* s) { ue_stack_ = s; }

    bool SendIncomingRequest(std::string_view method,
                             uint16_t target_ue_port,
                             std::string_view body,
                             std::string* out_reply) {
        const std::string raw =
            std::string(method) + " sip:310240000000001@" + ue_ip_ + ":" +
            std::to_string(target_ue_port) + ";transport=" + (use_tcp_ ? "tcp" : "udp") +
            " SIP/2.0\r\n"
            "Via: SIP/2.0/" + (use_tcp_ ? "TCP" : "UDP") + " " + pcscf_ip_ + ":" +
            std::to_string(pcscf_cli_port_) + ";branch=z9hG4bKmt99\r\n"
            "From: <sip:+15550100999@" + realm_ + ">;tag=mt1\r\n"
            "To: <sip:+15550100123@" + realm_ + ">\r\n"
            "Call-ID: mt-call-1@" + pcscf_ip_ + "\r\n"
            "CSeq: 1 " + std::string(method) + "\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
            std::string(body);

        if (!use_tcp_) {
            std::string rx;
            const int usock = pcscf_stack_.BindUdp(
                pcscf_cli_port_, [&](std::string_view, uint16_t, std::span<const uint8_t> d) {
                    rx.assign(reinterpret_cast<const char*>(d.data()), d.size());
                });
            if (usock <= 0) return false;
            UIMS_CHECK(pcscf_stack_.SendUdp(
                usock, ue_ip_, target_ue_port,
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(raw.data()), raw.size())));
            for (int i = 0; i < 10 && rx.empty(); ++i) Pump();
            pcscf_stack_.CloseUdp(usock);
            *out_reply = rx;
            return !rx.empty();
        }

        bool connected = false;
        std::string rx;
        const int cid = pcscf_stack_.ConnectTcp(
            pcscf_cli_port_, ue_ip_, target_ue_port,
            [&](int, bool ok) { connected = ok; },
            [&](int, std::span<const uint8_t> d) {
                rx.append(reinterpret_cast<const char*>(d.data()), d.size());
            },
            nullptr);
        if (cid <= 0) return false;
        for (int i = 0; i < 10 && !connected; ++i) Pump();
        if (!connected) {
            pcscf_stack_.CloseTcp(cid);
            return false;
        }
        UIMS_CHECK(pcscf_stack_.SendTcp(
            cid, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(raw.data()), raw.size())));
        std::string msg;
        for (int i = 0; i < 10 && !TryExtractSip(rx, &msg); ++i) Pump();
        pcscf_stack_.CloseTcp(cid);
        *out_reply = msg;
        return !msg.empty();
    }

    int register_count = 0;
    int auts_seen_count = 0;
    bool sa_installed = false;

private:
    void ue_stack_ptr_poll() {
        if (ue_stack_) ue_stack_->PollTimers();
    }

    std::string HandleRegister(std::string_view raw_req, bool arrived_protected) {
        const auto msg = uims::ims::DecodeSipMessageFull(raw_req);
        UIMS_CHECK(msg.ok && msg.is_request && msg.method == "REGISTER");
        ++register_count;

        const std::string auth = msg.GetHeader("Authorization");
        const std::string exp = msg.GetHeader("Expires");
        const std::string sec_cli = msg.GetHeader("Security-Client");

        if (exp == "0") {
            UIMS_CHECK(arrived_protected);
            UIMS_CHECK(!msg.GetHeader("Security-Verify").empty());
            return BuildReply(msg, 200, "OK", "Expires: 0\r\n");
        }

        // First REGISTER (empty response="") -> return 401
        if (auth.find("response=\"\"") != std::string::npos || auth.empty()) {
            const std::string challenge_b64 = BuildChallengeNonce(require_auts_ ? 0x10 : 0x20);
            std::string extra =
                "WWW-Authenticate: Digest realm=\"" + realm_ + "\", nonce=\"" + challenge_b64 +
                "\", algorithm=AKAv1-MD5, qop=\"auth\", opaque=\"opq\"\r\n";
            if (!omit_sec_server_) {
                extra += "Security-Server: " + BuildSecurityServerHeader() + "\r\n";
            }
            return BuildReply(msg, 401, "Unauthorized", extra);
        }

        // AUTS resynchronization handling
        if (auth.find("auts=\"") != std::string::npos) {
            ++auts_seen_count;
            UIMS_CHECK(!arrived_protected);
            const std::string challenge_b64 = BuildChallengeNonce(0x20);
            std::string extra =
                "WWW-Authenticate: Digest realm=\"" + realm_ + "\", nonce=\"" + challenge_b64 +
                "\", algorithm=AKAv1-MD5, qop=\"auth\", opaque=\"opq\"\r\n";
            if (!omit_sec_server_) {
                UIMS_CHECK(!sa_installed);
                InstallPeerSaFromSecClient(sec_cli);
                extra += "Security-Server: " + BuildSecurityServerHeader() + "\r\n";
            }
            return BuildReply(msg, 401, "Unauthorized", extra);
        }

        // First time non-AUTS challenge returned without AUTS: install SA before responding 401?
        // Actually in our flow above we already sent Security-Server on 401 #1 when !require_auts_;
        // let's make sure peer SA is installed as soon as we see UE's Security-Client if not yet!
        if (!arrived_protected && !omit_sec_server_) {
            // Protected request expected!
            UIMS_CHECK(false);
        }
        if (arrived_protected) {
            UIMS_CHECK(!msg.GetHeader("Security-Verify").empty());
            if (return_423_once_) {
                return_423_once_ = false;
                return BuildReply(msg, 423, "Interval Too Brief", "Min-Expires: 7200\r\n");
            }
            return BuildReply(
                msg, 200, "OK",
                "P-Associated-URI: <sip:+15550100123@" + realm_ + ">, <tel:+15550100123>\r\n"
                "Service-Route: <sip:orig@scscf." + realm_ + ";lr>\r\n"
                "Expires: " + exp + "\r\n");
        }
        return BuildReply(msg, 403, "Forbidden", "");
    }

    std::string BuildChallengeNonce(uint8_t marker) {
        std::vector<uint8_t> raw(32, marker);
        return uims::ims::EncodeBase64(raw);
    }

    std::string BuildSecurityServerHeader() const {
        char buf[256]{};
        std::snprintf(buf, sizeof(buf),
                      "ipsec-3gpp;q=0.900;alg=%s;prot=esp;mod=trans;ealg=%s;"
                      "spi-c=%010u;spi-s=%010u;port-c=%u;port-s=%u",
                      alg_.c_str(), ealg_.c_str(),
                      pcscf_cli_spi_, pcscf_srv_spi_,
                      pcscf_cli_port_, pcscf_srv_port_);
        return buf;
    }

    void InstallPeerSaFromSecClient(std::string_view sec_cli) {
        if (sa_installed) return;
        // Parse UE's advertised spi-c, spi-s, port-c, port-s from Security-Client
        auto extract_u32 = [&](std::string_view key) -> uint32_t {
            const size_t p = sec_cli.find(key);
            UIMS_CHECK(p != std::string_view::npos);
            size_t s = p + key.size();
            size_t e = sec_cli.find_first_of(";,", s);
            return static_cast<uint32_t>(std::stoul(std::string(sec_cli.substr(s, e - s))));
        };
        const uint32_t ue_c_spi = extract_u32("spi-c=");
        const uint32_t ue_s_spi = extract_u32("spi-s=");
        const uint16_t ue_c_port = static_cast<uint16_t>(extract_u32("port-c="));
        const uint16_t ue_s_port = static_cast<uint16_t>(extract_u32("port-s="));

        std::vector<uint8_t> enc_k, int_k;
        std::string err;
        UIMS_CHECK(uims::ims::ExpandIpsecKeys(kTestCk, kTestIk, ealg_, alg_, &enc_k, &int_k, &err));

        uims::ims::TransportEspConfig peer_cfg{
            pcscf_ip_, ue_ip_, ealg_, alg_,
            pcscf_cli_spi_, pcscf_srv_spi_, ue_c_spi, ue_s_spi,
            pcscf_cli_port_, pcscf_srv_port_, ue_c_port, ue_s_port,
            enc_k, int_k};
        UIMS_CHECK(peer_transport_.Install(peer_cfg, nullptr, &err));
        sa_installed = true;
    }

    std::string BuildReply(const uims::ims::ParsedSipMessage& req,
                           int scode,
                           const char* reason,
                           std::string_view extra_headers) const {
        std::string r = "SIP/2.0 " + std::to_string(scode) + " " + reason + "\r\n";
        r += "Via: " + req.via_raw + "\r\n";
        r += "From: " + req.from_raw + "\r\n";
        r += "To: " + req.to_raw + ";tag=pcscf1\r\n";
        r += "Call-ID: " + req.call_id + "\r\n";
        r += "CSeq: " + std::to_string(req.cseq_num) + " " + req.cseq_method + "\r\n";
        r.append(extra_headers);
        r += "Content-Length: 0\r\n\r\n";
        return r;
    }

    void OnTcpData(int cid, std::span<const uint8_t> data, bool arrived_protected) {
        auto it = std::find_if(tcp_bufs_.begin(), tcp_bufs_.end(),
                               [cid](const auto& kv) { return kv.first == cid; });
        if (it == tcp_bufs_.end()) return;
        it->second.append(reinterpret_cast<const char*>(data.data()), data.size());

        std::string raw_req;
        while (TryExtractSip(it->second, &raw_req)) {
            if (!arrived_protected && !require_auts_ && !omit_sec_server_) {
                const auto msg = uims::ims::DecodeSipMessageFull(raw_req);
                InstallPeerSaFromSecClient(msg.GetHeader("Security-Client"));
            }
            const std::string reply = HandleRegister(raw_req, arrived_protected);
            pcscf_stack_.SendTcp(
                cid, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(reply.data()),
                                              reply.size()));
        }
    }

    void OnUdpData(int sock_id,
                   std::string_view src_ip,
                   uint16_t src_port,
                   std::span<const uint8_t> data,
                   bool arrived_protected) {
        const std::string raw_req(reinterpret_cast<const char*>(data.data()), data.size());
        if (!arrived_protected && !require_auts_ && !omit_sec_server_) {
            const auto msg = uims::ims::DecodeSipMessageFull(raw_req);
            InstallPeerSaFromSecClient(msg.GetHeader("Security-Client"));
        }
        const std::string reply = HandleRegister(raw_req, arrived_protected);
        pcscf_stack_.SendUdp(
            sock_id, src_ip, src_port,
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(reply.data()),
                                     reply.size()));
    }

    std::string ue_ip_, pcscf_ip_, realm_, ealg_, alg_;
    bool require_auts_ = false;
    bool return_423_once_ = false;
    bool omit_sec_server_ = false;
    bool use_tcp_ = true;

    uint32_t pcscf_cli_spi_ = 0x55000001U;
    uint32_t pcscf_srv_spi_ = 0x55000002U;
    uint16_t pcscf_cli_port_ = 42001U;
    uint16_t pcscf_srv_port_ = 42002U;

    uims::LwipNetstack* ue_stack_ = nullptr;
    uims::ims::TransportEspTable peer_transport_;
    std::unique_ptr<uims::ike::EspTunnelSa> peer_tun_in_;
    std::unique_ptr<uims::ike::EspTunnelSa> peer_tun_out_;
    uims::net::TunnelSession* ue_tunnel_ = nullptr;
    std::vector<std::vector<uint8_t>> u2p_outer_;
    std::vector<std::vector<uint8_t>> p2u_outer_;
    uims::LwipNetstack pcscf_stack_;
    int l_unprot_ = -1, l_prot_ = -1;
    int u_unprot_ = -1, u_prot_ = -1;
    std::vector<std::pair<int, std::string>> tcp_bufs_;
};

uims::AkaAuthResult MockUmtsAuth(std::span<const uint8_t>, std::span<const uint8_t> autn16) {
    uims::AkaAuthResult res;
    if (autn16[0] == 0x10) {
        res.status = uims::AkaAuthResult::Status::kSyncFailure;
        res.auts.assign(kTestAuts.begin(), kTestAuts.end());
        return res;
    }
    res.status = uims::AkaAuthResult::Status::kOk;
    res.res = kTestRes;
    res.ck.assign(kTestCk.begin(), kTestCk.end());
    res.ik.assign(kTestIk.begin(), kTestIk.end());
    return res;
}

}  // namespace

int main() {
    // 1. Full Double-ESP E2E (TCP + AES-CBC + HMAC-SHA-1-96 + AUTS resync + 423 Min-Expires + Refresh + MT request + Unregister)
    {
        uims::LwipNetstack ue_stack;
        uims::ims::TransportEspTable ue_transport;
        uims::net::TunnelSession ue_tunnel;
        MockDoubleEspPcscf pcscf(
            "10.200.0.2", "10.200.0.10", "ims.mnc240.mcc310.3gppnetwork.org",
            "aes-cbc", "hmac-sha-1-96", true, true, false);
        pcscf.SetUeStack(&ue_stack);
        UIMS_CHECK(pcscf.Setup(&ue_stack, &ue_transport, &ue_tunnel, true));

        uims::ims::ImsClientConfig cfg;
        cfg.local_ip = "10.200.0.2";
        cfg.pcscf_ip = "10.200.0.10";
        cfg.use_tcp = true;
        cfg.imsi = "310240000000001";
        cfg.home_domain = "ims.mnc240.mcc310.3gppnetwork.org";
        cfg.imei_urn = "urn:gsma:imei:35000000-000001-0";
        cfg.expires_sec = 600;
        cfg.fixed_ue_client_port = 32001;
        cfg.fixed_ue_server_port = 32002;
        cfg.umts_auth_cb = &MockUmtsAuth;
        cfg.pump_io = [&](int) { pcscf.Pump(); };

        uims::ims::ImsClient client(cfg, &ue_stack, &ue_transport);
        std::string mt_received_body;
        client.SetIncomingRequestHandler([&](const uims::ims::ParsedSipMessage& req) {
            mt_received_body = req.body;
            return uims::ims::SipResponseData{200, "OK", {}, "text/plain", "ACKED"};
        });

        uims::ims::ImsRegisterResult reg{};
        std::string err;
        UIMS_CHECK(client.Register(&reg, &err));
        UIMS_CHECK(reg.registered);
        UIMS_CHECK(reg.ipsec_active);
        UIMS_CHECK(reg.granted_expires == 7200U);  // 423 bumped 600 -> 7200
        UIMS_CHECK(reg.msisdn == "+15550100123");
        UIMS_CHECK(reg.service_routes.size() == 1);
        UIMS_CHECK(reg.selected_enc_alg == "aes-cbc");
        UIMS_CHECK(reg.selected_int_alg == "hmac-sha-1-96");
        UIMS_CHECK(pcscf.auts_seen_count == 1);
        UIMS_CHECK(ue_transport.HasActiveSAs());

        // Refresh REGISTER over the installed Double-ESP connection
        uims::ims::ImsRegisterResult ref{};
        UIMS_CHECK(client.RefreshRegister(&ref, &err));
        UIMS_CHECK(ref.registered && ref.granted_expires == 7200U);

        // Server -> UE protected MESSAGE arriving on ue_server_port (32002)
        std::string mt_reply;
        UIMS_CHECK(pcscf.SendIncomingRequest("MESSAGE", 32002, "MT-SMS-TPDU", &mt_reply));
        UIMS_CHECK(mt_received_body == "MT-SMS-TPDU");
        UIMS_CHECK(mt_reply.find("SIP/2.0 200 OK") != std::string::npos);
        UIMS_CHECK(mt_reply.find("ACKED") != std::string::npos);

        // Unregister clears Transport-Mode ESP SAs
        UIMS_CHECK(client.Unregister(&err));
        UIMS_CHECK(!client.is_registered());
        UIMS_CHECK(!ue_transport.HasActiveSAs());
    }

    // 2. Double-ESP TCP with 3DES-CBC + HMAC-MD5-96
    {
        uims::LwipNetstack ue_stack;
        uims::ims::TransportEspTable ue_transport;
        uims::net::TunnelSession ue_tunnel;
        MockDoubleEspPcscf pcscf(
            "10.200.0.2", "10.200.0.10", "ims.mnc240.mcc310.3gppnetwork.org",
            "des-ede3-cbc", "hmac-md5-96", false, false, false);
        pcscf.SetUeStack(&ue_stack);
        UIMS_CHECK(pcscf.Setup(&ue_stack, &ue_transport, &ue_tunnel, true));

        uims::ims::ImsClientConfig cfg;
        cfg.local_ip = "10.200.0.2";
        cfg.pcscf_ip = "10.200.0.10";
        cfg.use_tcp = true;
        cfg.imsi = "310240000000001";
        cfg.home_domain = "ims.mnc240.mcc310.3gppnetwork.org";
        cfg.umts_auth_cb = &MockUmtsAuth;
        cfg.pump_io = [&](int) { pcscf.Pump(); };

        uims::ims::ImsClient client(cfg, &ue_stack, &ue_transport);
        uims::ims::ImsRegisterResult reg{};
        std::string err;
        UIMS_CHECK(client.Register(&reg, &err));
        UIMS_CHECK(reg.registered && reg.ipsec_active);
        UIMS_CHECK(reg.selected_enc_alg == "des-ede3-cbc");
        UIMS_CHECK(reg.selected_int_alg == "hmac-md5-96");
        UIMS_CHECK(client.Unregister(&err));
    }

    // 3. Double-ESP UDP with null + hmac-sha-1-96 and incoming OPTIONS on ue_server_port
    {
        uims::LwipNetstack ue_stack;
        uims::ims::TransportEspTable ue_transport;
        uims::net::TunnelSession ue_tunnel;
        MockDoubleEspPcscf pcscf(
            "10.200.0.2", "10.200.0.10", "ims.mnc240.mcc310.3gppnetwork.org",
            "null", "hmac-sha-1-96", false, false, false);
        pcscf.SetUeStack(&ue_stack);
        UIMS_CHECK(pcscf.Setup(&ue_stack, &ue_transport, &ue_tunnel, false));

        uims::ims::ImsClientConfig cfg;
        cfg.local_ip = "10.200.0.2";
        cfg.pcscf_ip = "10.200.0.10";
        cfg.use_tcp = false;
        cfg.imsi = "310240000000001";
        cfg.home_domain = "ims.mnc240.mcc310.3gppnetwork.org";
        cfg.fixed_ue_client_port = 33001;
        cfg.fixed_ue_server_port = 33002;
        cfg.umts_auth_cb = &MockUmtsAuth;
        cfg.pump_io = [&](int) { pcscf.Pump(); };

        uims::ims::ImsClient client(cfg, &ue_stack, &ue_transport);
        client.SetIncomingRequestHandler([](const uims::ims::ParsedSipMessage&) {
            return uims::ims::SipResponseData{200, "OK", {}, "", ""};
        });

        uims::ims::ImsRegisterResult reg{};
        std::string err;
        UIMS_CHECK(client.Register(&reg, &err));
        UIMS_CHECK(reg.registered && reg.ipsec_active);

        std::string opt_reply;
        UIMS_CHECK(pcscf.SendIncomingRequest("OPTIONS", 33002, "", &opt_reply));
        UIMS_CHECK(opt_reply.find("SIP/2.0 200 OK") != std::string::npos);
        UIMS_CHECK(client.Unregister(&err));
    }

    // 4. SecurityMode::kRequired fails closed when P-CSCF omits Security-Server
    {
        uims::LwipNetstack ue_stack;
        uims::ims::TransportEspTable ue_transport;
        uims::net::TunnelSession ue_tunnel;
        MockDoubleEspPcscf pcscf(
            "10.200.0.2", "10.200.0.10", "ims.mnc240.mcc310.3gppnetwork.org",
            "aes-cbc", "hmac-sha-1-96", false, false, true);
        pcscf.SetUeStack(&ue_stack);
        UIMS_CHECK(pcscf.Setup(&ue_stack, &ue_transport, &ue_tunnel, true));

        uims::ims::ImsClientConfig cfg;
        cfg.local_ip = "10.200.0.2";
        cfg.pcscf_ip = "10.200.0.10";
        cfg.imsi = "310240000000001";
        cfg.home_domain = "ims.mnc240.mcc310.3gppnetwork.org";
        cfg.security_mode = uims::ims::SecurityMode::kRequired;
        cfg.umts_auth_cb = &MockUmtsAuth;
        cfg.pump_io = [&](int) { pcscf.Pump(); };

        uims::ims::ImsClient client(cfg, &ue_stack, &ue_transport);
        uims::ims::ImsRegisterResult reg{};
        std::string err;
        UIMS_CHECK(!client.Register(&reg, &err));
        UIMS_CHECK(!client.is_registered());
    }

    std::cout << "test_ims_register_e2e PASSED\n";
    return 0;
}
