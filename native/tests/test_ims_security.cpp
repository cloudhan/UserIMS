// SPDX-License-Identifier: Apache-2.0
#include "uims/crypto.h"
#include "uims/ims/security.h"
#include "uims/ims/transport_esp.h"
#include "test_util.h"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> BuildIpv4TcpPacket(const char* src_ip,
                                        uint16_t src_port,
                                        const char* dst_ip,
                                        uint16_t dst_port,
                                        std::string_view payload) {
    const size_t tcp_len = 20U + payload.size();
    const size_t total = 20U + tcp_len;
    std::vector<uint8_t> pkt(total, 0);
    pkt[0] = 0x45;
    pkt[2] = static_cast<uint8_t>(total >> 8);
    pkt[3] = static_cast<uint8_t>(total & 0xff);
    pkt[8] = 64;
    pkt[9] = 6;  // TCP
    struct in_addr sa{}, da{};
    UIMS_CHECK(inet_pton(AF_INET, src_ip, &sa) == 1);
    UIMS_CHECK(inet_pton(AF_INET, dst_ip, &da) == 1);
    std::memcpy(&pkt[12], &sa.s_addr, 4);
    std::memcpy(&pkt[16], &da.s_addr, 4);

    pkt[20] = static_cast<uint8_t>(src_port >> 8);
    pkt[21] = static_cast<uint8_t>(src_port & 0xff);
    pkt[22] = static_cast<uint8_t>(dst_port >> 8);
    pkt[23] = static_cast<uint8_t>(dst_port & 0xff);
    pkt[32] = 0x50;  // data offset = 5
    if (!payload.empty()) {
        std::memcpy(&pkt[40], payload.data(), payload.size());
    }
    uint32_t sum = 0;
    for (size_t i = 0; i < 20U; i += 2) {
        sum += (static_cast<uint32_t>(pkt[i]) << 8) | pkt[i + 1];
    }
    while ((sum >> 16) != 0) sum = (sum & 0xffffU) + (sum >> 16);
    const uint16_t csum = static_cast<uint16_t>(~sum & 0xffffU);
    pkt[10] = static_cast<uint8_t>(csum >> 8);
    pkt[11] = static_cast<uint8_t>(csum & 0xff);
    return pkt;
}

std::vector<uint8_t> BuildIpv6UdpPacket(const char* src_ip,
                                        uint16_t src_port,
                                        const char* dst_ip,
                                        uint16_t dst_port,
                                        std::string_view payload) {
    const size_t udp_len = 8U + payload.size();
    const size_t total = 40U + udp_len;
    std::vector<uint8_t> pkt(total, 0);
    pkt[0] = 0x60;
    pkt[4] = static_cast<uint8_t>(udp_len >> 8);
    pkt[5] = static_cast<uint8_t>(udp_len & 0xff);
    pkt[6] = 17;  // UDP
    pkt[7] = 64;
    struct in6_addr sa{}, da{};
    UIMS_CHECK(inet_pton(AF_INET6, src_ip, &sa) == 1);
    UIMS_CHECK(inet_pton(AF_INET6, dst_ip, &da) == 1);
    std::memcpy(&pkt[8], &sa, 16);
    std::memcpy(&pkt[24], &da, 16);

    pkt[40] = static_cast<uint8_t>(src_port >> 8);
    pkt[41] = static_cast<uint8_t>(src_port & 0xff);
    pkt[42] = static_cast<uint8_t>(dst_port >> 8);
    pkt[43] = static_cast<uint8_t>(dst_port & 0xff);
    pkt[44] = static_cast<uint8_t>(udp_len >> 8);
    pkt[45] = static_cast<uint8_t>(udp_len & 0xff);
    if (!payload.empty()) {
        std::memcpy(&pkt[48], payload.data(), payload.size());
    }
    return pkt;
}

int PopCount8(uint8_t b) {
    int c = 0;
    for (int i = 0; i < 8; ++i) c += ((b >> i) & 1);
    return c;
}

}  // namespace

int main() {
    // 1. SecurityProposal & Security-Server negotiation
    {
        uims::ims::SecurityProposal prop{};
        std::string err;
        UIMS_CHECK(!uims::ims::SecurityProposal::Generate(5060, 32002, &prop, &err));
        UIMS_CHECK(!uims::ims::SecurityProposal::Generate(32001, 32001, &prop, &err));
        UIMS_CHECK(uims::ims::SecurityProposal::Generate(32001, 32002, &prop, &err));
        UIMS_CHECK(prop.spi_c >= 256U && prop.spi_s >= 256U && prop.spi_c != prop.spi_s);

        const std::string sec_cli = prop.FormatSecurityClient();
        UIMS_CHECK(sec_cli.find("ipsec-3gpp;q=1.000;alg=hmac-md5-96;prot=esp;mod=trans;ealg=null") !=
                  std::string::npos);
        UIMS_CHECK(sec_cli.find("ealg=aes-cbc") != std::string::npos);
        UIMS_CHECK(sec_cli.find("port-c=32001;port-s=32002") != std::string::npos);

        const std::vector<std::string> srv_hdrs = {
            "ipsec-3gpp;q=0.500;alg=hmac-md5-96;prot=esp;mod=trans;ealg=des-ede3-cbc;"
            "spi-c=1000000101;spi-s=1000000102;port-c=41001;port-s=41002, "
            "ipsec-3gpp;q=0.900;alg=hmac-sha-1-96;prot=esp;mod=trans;ealg=aes-cbc;"
            "spi-c=1000000201;spi-s=1000000202;port-c=42001;port-s=42002"};
        uims::ims::SecurityAgreement ag{};
        UIMS_CHECK(uims::ims::ParseSecurityServer(srv_hdrs, prop, &ag, &err));
        UIMS_CHECK(ag.selected.alg == "hmac-sha-1-96");
        UIMS_CHECK(ag.selected.ealg == "aes-cbc");
        UIMS_CHECK(ag.selected.spi_c == 1000000201U);
        UIMS_CHECK(ag.selected.spi_s == 1000000202U);
        UIMS_CHECK(ag.selected.port_c == 42001U);
        UIMS_CHECK(ag.selected.port_s == 42002U);
        UIMS_CHECK(ag.verify_value == srv_hdrs[0]);

        // Reject SPI collision with UE proposal
        const std::vector<std::string> bad_spi = {
            "ipsec-3gpp;q=0.900;alg=hmac-sha-1-96;prot=esp;mod=trans;ealg=aes-cbc;spi-c=" +
            std::to_string(prop.spi_c) + ";spi-s=1000000202;port-c=42001;port-s=42002"};
        UIMS_CHECK(!uims::ims::ParseSecurityServer(bad_spi, prop, &ag, &err));
    }

    // 2. ExpandIpsecKeys (null, aes-cbc, des-ede3-cbc parity, hmac-md5-96, hmac-sha-1-96)
    {
        const std::array<uint8_t, 16> ck = {
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
        const std::array<uint8_t, 16> ik = {
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
            0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f};
        std::vector<uint8_t> enc, integ;
        std::string err;

        UIMS_CHECK(uims::ims::ExpandIpsecKeys(ck, ik, "null", "hmac-md5-96", &enc, &integ, &err));
        UIMS_CHECK(enc.empty());
        UIMS_CHECK(integ.size() == 16U);

        UIMS_CHECK(uims::ims::ExpandIpsecKeys(ck, ik, "des-ede3-cbc", "hmac-sha-1-96", &enc, &integ, &err));
        UIMS_CHECK(enc.size() == 24U);
        UIMS_CHECK(integ.size() == 20U);
        UIMS_CHECK(integ[16] == 0 && integ[19] == 0);
        for (uint8_t b : enc) {
            UIMS_CHECK((PopCount8(b) % 2) == 1);
        }
    }

    // 3. Digest-AKAv1-MD5 & AUTS formatting
    {
        std::vector<uint8_t> nonce_bytes(40);
        for (size_t i = 0; i < 16; ++i) nonce_bytes[i] = static_cast<uint8_t>(0x10 + i);
        for (size_t i = 0; i < 16; ++i) nonce_bytes[16 + i] = static_cast<uint8_t>(0x20 + i);
        for (size_t i = 0; i < 8; ++i) nonce_bytes[32 + i] = static_cast<uint8_t>(0x30 + i);
        const std::string nonce_b64 = uims::ims::EncodeBase64(nonce_bytes);

        const std::string www =
            "Digest realm=\"ims.mnc240.mcc310.3gppnetwork.org\", "
            "nonce=\"" + nonce_b64 + "\", "
            "algorithm=AKAv1-MD5, qop=\"auth,auth-int\", opaque=\"opq1\"";

        uims::ims::DigestChallenge ch{};
        std::string err;
        UIMS_CHECK(uims::ims::ParseDigestChallenge(www, &ch, &err));
        UIMS_CHECK(ch.realm == "ims.mnc240.mcc310.3gppnetwork.org");
        UIMS_CHECK(ch.qop == "auth");
        UIMS_CHECK(ch.opaque == "opq1");

        std::vector<uint8_t> rand16, autn16;
        UIMS_CHECK(uims::ims::DecodeAkaNonce(ch.nonce, &rand16, &autn16, &err));
        UIMS_CHECK(rand16.size() == 16 && rand16[0] == 0x10);
        UIMS_CHECK(autn16.size() == 16 && autn16[0] == 0x20);

        uims::ims::DigestCredentials creds;
        creds.username = "310240000000001@ims.mnc240.mcc310.3gppnetwork.org";
        creds.aka_res = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
        creds.uri = "sip:ims.mnc240.mcc310.3gppnetwork.org";
        creds.method = "REGISTER";
        creds.cnonce = "0a1b2c3d4e5f6071";
        creds.nc = 1;

        std::string auth_hdr;
        UIMS_CHECK(uims::ims::BuildDigestAuthorization(ch, creds, &auth_hdr, &err));
        UIMS_CHECK(auth_hdr.find("algorithm=AKAv1-MD5") != std::string::npos);
        UIMS_CHECK(auth_hdr.find("qop=auth, nc=00000001, cnonce=\"0a1b2c3d4e5f6071\"") != std::string::npos);
        UIMS_CHECK(auth_hdr.find("opaque=\"opq1\"") != std::string::npos);

        // AUTS form
        uims::ims::DigestCredentials sync_creds = creds;
        sync_creds.aka_res.clear();
        sync_creds.auts_b64 = uims::ims::EncodeBase64(std::array<uint8_t, 14>{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14});
        std::string sync_hdr;
        UIMS_CHECK(uims::ims::BuildDigestAuthorization(ch, sync_creds, &sync_hdr, &err));
        UIMS_CHECK(sync_hdr.find("auts=\"") != std::string::npos);
    }

    // 4. TransportEspTable IPv4 & IPv6 + Replay + Fail-Closed Plaintext Drop across all 3 ciphers
    for (const char* ealg_cstr : {"aes-cbc", "des-ede3-cbc", "null"}) {
        const std::string ealg(ealg_cstr);
        const std::string alg = (ealg == "des-ede3-cbc") ? "hmac-md5-96" : "hmac-sha-1-96";
        const std::array<uint8_t, 16> ck = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        const std::array<uint8_t, 16> ik = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
        std::vector<uint8_t> enc_k, int_k;
        std::string err;
        UIMS_CHECK(uims::ims::ExpandIpsecKeys(ck, ik, ealg, alg, &enc_k, &int_k, &err));

        // IPv4 symmetric pair
        uims::ims::TransportEspTable ue_tbl, srv_tbl;
        uims::ims::TransportEspConfig ue_cfg{
            "10.200.0.2", "10.200.0.10", ealg, alg,
            1001, 1002, 2001, 2002,
            32001, 32002, 42001, 42002,
            enc_k, int_k};
        uims::ims::TransportEspConfig srv_cfg{
            "10.200.0.10", "10.200.0.2", ealg, alg,
            2001, 2002, 1001, 1002,
            42001, 42002, 32001, 32002,
            enc_k, int_k};
        uint64_t g1 = 0, g2 = 0;
        UIMS_CHECK(ue_tbl.Install(ue_cfg, &g1, &err));
        UIMS_CHECK(srv_tbl.Install(srv_cfg, &g2, &err));

        const auto plain_req = BuildIpv4TcpPacket("10.200.0.2", 32001, "10.200.0.10", 42002, "REGISTER");
        std::vector<uint8_t> esp_pkt, dec_pkt, tmp;
        UIMS_CHECK(ue_tbl.SealOutboundIp(plain_req, &esp_pkt));
        UIMS_CHECK(esp_pkt[9] == 50);
        UIMS_CHECK(srv_tbl.OpenInboundIp(esp_pkt, &dec_pkt));
        UIMS_CHECK(dec_pkt == plain_req);

        // Replay must fail
        UIMS_CHECK(!srv_tbl.OpenInboundIp(esp_pkt, &tmp));
        // Fail-closed plaintext drop on protected inbound flow
        UIMS_CHECK(!srv_tbl.OpenInboundIp(plain_req, &tmp));

        // Unmatched flow passes through untouched
        const auto dns_pkt = BuildIpv4TcpPacket("10.200.0.2", 33333, "10.200.0.10", 5353, "DNS");
        UIMS_CHECK(ue_tbl.SealOutboundIp(dns_pkt, &tmp));
        UIMS_CHECK(tmp == dns_pkt);

        // Tampered ESP must fail
        std::vector<uint8_t> esp_rep;
        const auto plain_rep = BuildIpv4TcpPacket("10.200.0.10", 42002, "10.200.0.2", 32001, "200 OK");
        UIMS_CHECK(srv_tbl.SealOutboundIp(plain_rep, &esp_rep));
        esp_rep.back() ^= 0xff;
        UIMS_CHECK(!ue_tbl.OpenInboundIp(esp_rep, &tmp));

        ue_tbl.RemoveGroup(g1);
        UIMS_CHECK(!ue_tbl.HasActiveSAs());
    }

    // 5. IPv6 TransportEspTable roundtrip
    {
        const std::array<uint8_t, 16> ck = {1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8};
        const std::array<uint8_t, 16> ik = {8, 8, 7, 7, 6, 6, 5, 5, 4, 4, 3, 3, 2, 2, 1, 1};
        std::vector<uint8_t> enc_k, int_k;
        std::string err;
        UIMS_CHECK(uims::ims::ExpandIpsecKeys(ck, ik, "aes-cbc", "hmac-sha-1-96", &enc_k, &int_k, &err));

        uims::ims::TransportEspTable ue_tbl, srv_tbl;
        UIMS_CHECK(ue_tbl.Install(uims::ims::TransportEspConfig{
            "fd00::2", "fd00::10", "aes-cbc", "hmac-sha-1-96",
            3001, 3002, 4001, 4002,
            31001, 31002, 41001, 41002,
            enc_k, int_k}, nullptr, &err));
        UIMS_CHECK(srv_tbl.Install(uims::ims::TransportEspConfig{
            "fd00::10", "fd00::2", "aes-cbc", "hmac-sha-1-96",
            4001, 4002, 3001, 3002,
            41001, 41002, 31001, 31002,
            enc_k, int_k}, nullptr, &err));

        const auto v6_plain = BuildIpv6UdpPacket("fd00::10", 41001, "fd00::2", 31002, "NOTIFY");
        std::vector<uint8_t> v6_esp, v6_dec;
        UIMS_CHECK(srv_tbl.SealOutboundIp(v6_plain, &v6_esp));
        UIMS_CHECK(v6_esp[6] == 50);
        UIMS_CHECK(ue_tbl.OpenInboundIp(v6_esp, &v6_dec));
        UIMS_CHECK(v6_dec == v6_plain);
    }

    std::cout << "test_ims_security PASSED\n";
    return 0;
}
