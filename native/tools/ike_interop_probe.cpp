// SPDX-License-Identifier: Apache-2.0
#include "uims/ike/initiator.h"
#include "uims/net/transport.h"
#include "uims/netstack.h"

#include <mbedtls/aes.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> ParseHex(std::string_view hex) {
    std::vector<uint8_t> out;
    if (hex.size() % 2 != 0) return {};
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

bool AesEcb128(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    const int rc1 = mbedtls_aes_setkey_enc(&ctx, key, 128);
    const int rc2 = (rc1 == 0) ? mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, in, out) : -1;
    mbedtls_aes_free(&ctx);
    return rc1 == 0 && rc2 == 0;
}

void RotBytes(const uint8_t in[16], size_t byte_shift, uint8_t out[16]) {
    for (size_t i = 0; i < 16; ++i) {
        out[i] = in[(i + byte_shift) % 16];
    }
}

void Xor16(const uint8_t a[16], const uint8_t b[16], uint8_t out[16]) {
    for (size_t i = 0; i < 16; ++i) {
        out[i] = static_cast<uint8_t>(a[i] ^ b[i]);
    }
}

// 3GPP TS 35.206 Milenage authentication
uims::AkaAuthResult MilenageUmtsAuth(const std::array<uint8_t, 16>& k,
                                    const std::array<uint8_t, 16>& opc,
                                    std::span<const uint8_t> rand16,
                                    std::span<const uint8_t> autn16) {
    uims::AkaAuthResult res;
    if (rand16.size() != 16 || autn16.size() != 16) return res;

    uint8_t rx_op[16], temp[16];
    Xor16(rand16.data(), opc.data(), rx_op);
    if (!AesEcb128(k.data(), rx_op, temp)) return res;

    uint8_t temp_xor_opc[16];
    Xor16(temp, opc.data(), temp_xor_opc);

    // f2 & f5 (OUT2: AK at 0..5, RES at 8..15; r2=0, c2=0x01)
    uint8_t in2[16], enc2[16], out2[16];
    std::memcpy(in2, temp_xor_opc, 16);
    in2[15] ^= 0x01;
    if (!AesEcb128(k.data(), in2, enc2)) return res;
    Xor16(enc2, opc.data(), out2);

    uint8_t sqn[6];
    for (size_t i = 0; i < 6; ++i) {
        sqn[i] = static_cast<uint8_t>(autn16[i] ^ out2[i]);
    }
    const uint8_t* amf = autn16.data() + 6;
    const uint8_t* rx_mac_a = autn16.data() + 8;

    // f1 (OUT1: MAC-A at 0..7; r1=64 -> 8 bytes, c1=0)
    uint8_t in1[16], in1_opc[16], rot1[16], x1[16], enc1[16], out1[16];
    std::memcpy(in1, sqn, 6);
    std::memcpy(in1 + 6, amf, 2);
    std::memcpy(in1 + 8, sqn, 6);
    std::memcpy(in1 + 14, amf, 2);
    Xor16(in1, opc.data(), in1_opc);
    RotBytes(in1_opc, 8, rot1);
    Xor16(temp, rot1, x1);
    if (!AesEcb128(k.data(), x1, enc1)) return res;
    Xor16(enc1, opc.data(), out1);

    if (std::memcmp(out1, rx_mac_a, 8) != 0) {
        std::fprintf(stderr, "[probe] Milenage MAC-A verification failed\n");
        return res;
    }

    // f3 (CK: r3=32 -> 4 bytes, c3=0x02)
    uint8_t rot3[16], enc3[16], out3[16];
    RotBytes(temp_xor_opc, 4, rot3);
    rot3[15] ^= 0x02;
    if (!AesEcb128(k.data(), rot3, enc3)) return res;
    Xor16(enc3, opc.data(), out3);

    // f4 (IK: r4=64 -> 8 bytes, c4=0x04)
    uint8_t rot4[16], enc4[16], out4[16];
    RotBytes(temp_xor_opc, 8, rot4);
    rot4[15] ^= 0x04;
    if (!AesEcb128(k.data(), rot4, enc4)) return res;
    Xor16(enc4, opc.data(), out4);

    res.status = uims::AkaAuthResult::Status::kOk;
    res.res.assign(out2 + 8, out2 + 16);
    res.ck.assign(out3, out3 + 16);
    res.ik.assign(out4, out4 + 16);
    return res;
}

bool SelfTestMilenage() {
    // 3GPP TS 35.208 Test Set 1
    const auto k = ParseHex("465b5ce8b199b49faa5f0a2ee238a6bc");
    const auto op = ParseHex("cdc202d5123e20f62b6d676ac72cb318");
    const auto rand = ParseHex("23553cbe9637a89d218ae64dae47bf35");
    const auto sqn = ParseHex("ff9bb4d0b607");
    const auto amf = ParseHex("b9b9");
    const auto expected_mac = ParseHex("4a9ffac354dfafb3");
    const auto expected_res = ParseHex("a54211d5e3ba50bf");
    const auto expected_ck = ParseHex("b40ba9a3c58b2a05bbf0d987b21bf8cb");
    const auto expected_ik = ParseHex("f769bcd751044604127672711c6d3441");
    const auto expected_ak = ParseHex("aa689c648370");

    std::array<uint8_t, 16> ka{}, opa{}, opca{};
    std::copy_n(k.data(), 16, ka.data());
    std::copy_n(op.data(), 16, opa.data());
    uint8_t enc_op[16]{};
    if (!AesEcb128(ka.data(), opa.data(), enc_op)) return false;
    Xor16(enc_op, opa.data(), opca.data());

    std::vector<uint8_t> autn(16);
    for (size_t i = 0; i < 6; ++i) autn[i] = static_cast<uint8_t>(sqn[i] ^ expected_ak[i]);
    std::copy_n(amf.data(), 2, autn.data() + 6);
    std::copy_n(expected_mac.data(), 8, autn.data() + 8);

    const auto out = MilenageUmtsAuth(ka, opca, rand, autn);
    return out.status == uims::AkaAuthResult::Status::kOk &&
           out.res == expected_res && out.ck == expected_ck && out.ik == expected_ik;
}

}  // namespace

int main(int argc, char** argv) {
    if (!SelfTestMilenage()) {
        std::fprintf(stderr, "[probe] Milenage self-test failed!\n");
        return 2;
    }

    std::string remote_ip = "127.0.0.1";
    uint16_t remote_port = 4500;
    std::string identity = "031024000000001@nai.epc.mnc240.mcc310.3gppnetwork.org";
    std::string remote_id = "ims";
    std::string k_hex = "465b5ce8b199b49faa5f0a2ee238a6bc";
    std::string opc_hex = "cd63cb71954a9f4e48a5994e37a02baf";
    std::string echo_ip;
    uint16_t echo_port = 5060;
    bool legacy_dh = false;

    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string_view arg(argv[i]);
        const std::string val(argv[i + 1]);
        if (arg == "--remote-ip") remote_ip = val;
        else if (arg == "--remote-port") remote_port = static_cast<uint16_t>(std::stoi(val));
        else if (arg == "--identity") identity = val;
        else if (arg == "--remote-id") remote_id = val;
        else if (arg == "--k-hex") k_hex = val;
        else if (arg == "--opc-hex") opc_hex = val;
        else if (arg == "--echo-ip") echo_ip = val;
        else if (arg == "--echo-port") echo_port = static_cast<uint16_t>(std::stoi(val));
        else if (arg == "--legacy-dh") legacy_dh = (val == "1" || val == "true");
    }

    const auto k_vec = ParseHex(k_hex);
    const auto opc_vec = ParseHex(opc_hex);
    if (k_vec.size() != 16 || opc_vec.size() != 16) {
        std::fprintf(stderr, "[probe] invalid K/OPc hex\n");
        return 2;
    }
    std::array<uint8_t, 16> ka{}, opca{};
    std::copy_n(k_vec.data(), 16, ka.data());
    std::copy_n(opc_vec.data(), 16, opca.data());

    uims::net::DirectUdpTransport udp;
    std::string err;
    if (!udp.Open(remote_ip, remote_port, &err)) {
        std::fprintf(stderr, "[probe] UDP open failed: %s\n", err.c_str());
        return 1;
    }

    uims::ike::IkeConfig cfg;
    cfg.identity = identity;
    cfg.remote_id = remote_id;
    cfg.local_ip = udp.local_ip();
    cfg.local_port = udp.local_port();
    cfg.remote_ip = remote_ip;
    cfg.remote_port = remote_port;
    cfg.use_legacy_dh_first = legacy_dh;
    cfg.retransmit_timeout_ms = 2000;
    cfg.max_retransmits = 2;
    cfg.umts_auth_cb = [&](std::span<const uint8_t> r, std::span<const uint8_t> a) {
        return MilenageUmtsAuth(ka, opca, r, a);
    };

    uims::ike::IkeInitiator initiator(cfg);
    uims::ike::TunnelNegotiationResult res{};
    if (!initiator.Connect(udp, &res, &err)) {
        std::fprintf(stderr, "[probe] IKE Connect failed: %s\n", err.c_str());
        return 1;
    }

    std::printf(
        "[probe] IKE CONNECTED: encr=%u(%u) prf=%u integ=%u dh=%u "
        "esp_encr=%u(%u) esp_integ=%u inner_v4=%s pcscf_count=%zu\n",
        res.ike_suite.encr_id, res.ike_suite.encr_key_bits,
        res.ike_suite.prf_id, res.ike_suite.integ_id, res.ike_suite.dh_group,
        res.esp_suite.encr_id, res.esp_suite.encr_key_bits, res.esp_suite.integ_id,
        res.inner_ipv4.c_str(), res.pcscf_ipv4.size());

    if (!echo_ip.empty()) {
        uims::LwipNetstack netstack;
        uims::net::TunnelSession session;
        if (!session.Start(
                res, &netstack,
                [&](std::span<const uint8_t> esp_pkt) {
                    std::string send_err;
                    return udp.Send(esp_pkt, &send_err);
                },
                nullptr, &err)) {
            std::fprintf(stderr, "[probe] TunnelSession start failed: %s\n", err.c_str());
            return 1;
        }

        bool got_echo = false;
        std::string echo_reply;
        const int sock = netstack.BindUdp(15060, [&](std::string_view, uint16_t,
                                                     std::span<const uint8_t> payload) {
            echo_reply.assign(reinterpret_cast<const char*>(payload.data()), payload.size());
            got_echo = (echo_reply == "UIMS-STRONGSWAN-PING");
        });
        if (sock <= 0) {
            std::fprintf(stderr, "[probe] BindUdp failed\n");
            return 1;
        }

        const std::string ping = "UIMS-STRONGSWAN-PING";
        if (!netstack.SendUdp(
                sock, echo_ip, echo_port,
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ping.data()), ping.size()))) {
            std::fprintf(stderr, "[probe] SendUdp failed\n");
            return 1;
        }

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!got_echo && std::chrono::steady_clock::now() < deadline) {
            std::vector<uint8_t> dgram;
            std::string recv_err;
            if (udp.Recv(&dgram, 200, &recv_err)) {
                session.OnOuterDatagram(dgram, &recv_err);
            }
            netstack.PollTimers();
        }
        netstack.CloseUdp(sock);
        session.Stop();

        if (!got_echo) {
            std::fprintf(stderr, "[probe] Tunnel ESP UDP echo timed out\n");
            return 1;
        }
        std::printf("[probe] ESP TUNNEL ECHO OK: %s\n", echo_reply.c_str());
    }

    // Send DPD & DELETE IKE SA
    std::vector<uint8_t> dpd_pkt, del_pkt;
    if (!uims::ike::IkeInitiator::BuildDpdRequest(res, res.next_message_id, &dpd_pkt, &err) ||
        !udp.Send(dpd_pkt, &err)) {
        std::fprintf(stderr, "[probe] DPD send failed: %s\n", err.c_str());
        return 1;
    }
    std::vector<uint8_t> dpd_rep;
    bool is_del = false;
    if (!udp.Recv(&dpd_rep, 2000, &err) ||
        !uims::ike::IkeInitiator::HandleInformational(res, dpd_rep, nullptr, &is_del, &err)) {
        std::fprintf(stderr, "[probe] DPD reply failed: %s\n", err.c_str());
        return 1;
    }

    if (!uims::ike::IkeInitiator::BuildDeleteIkeRequest(res, res.next_message_id + 1U, &del_pkt, &err) ||
        !udp.Send(del_pkt, &err)) {
        std::fprintf(stderr, "[probe] DELETE send failed: %s\n", err.c_str());
        return 1;
    }
    std::vector<uint8_t> del_rep;
    if (!udp.Recv(&del_rep, 2000, &err) ||
        !uims::ike::IkeInitiator::HandleInformational(res, del_rep, nullptr, &is_del, &err)) {
        std::fprintf(stderr, "[probe] DELETE ack failed: %s\n", err.c_str());
        return 1;
    }
    std::printf("[probe] DPD + DELETE OK\n");
    return 0;
}
