// SPDX-License-Identifier: Apache-2.0
#include "uims/netstack.h"
#include "test_util.h"

#include <arpa/inet.h>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

uint16_t InternetChecksum(const uint8_t* data, size_t len, uint32_t initial_sum = 0) {
    uint32_t sum = initial_sum;
    while (len > 1) {
        sum += (static_cast<uint32_t>(data[0]) << 8) | static_cast<uint32_t>(data[1]);
        data += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += static_cast<uint32_t>(data[0]) << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xffffU);
}

std::vector<uint8_t> BuildIpv4Udp(const char* src_ip,
                                  uint16_t src_port,
                                  const char* dst_ip,
                                  uint16_t dst_port,
                                  std::string_view payload) {
    const size_t udp_len = 8U + payload.size();
    const size_t total_len = 20U + udp_len;
    std::vector<uint8_t> pkt(total_len, 0);

    pkt[0] = 0x45;
    pkt[2] = static_cast<uint8_t>((total_len >> 8) & 0xff);
    pkt[3] = static_cast<uint8_t>(total_len & 0xff);
    pkt[8] = 64;
    pkt[9] = 17;  // UDP

    struct in_addr saddr{}, daddr{};
    UIMS_CHECK(inet_pton(AF_INET, src_ip, &saddr) == 1);
    UIMS_CHECK(inet_pton(AF_INET, dst_ip, &daddr) == 1);
    std::memcpy(&pkt[12], &saddr.s_addr, 4);
    std::memcpy(&pkt[16], &daddr.s_addr, 4);

    const uint16_t ip_sum = InternetChecksum(pkt.data(), 20U);
    pkt[10] = static_cast<uint8_t>(ip_sum >> 8);
    pkt[11] = static_cast<uint8_t>(ip_sum & 0xff);

    pkt[20] = static_cast<uint8_t>(src_port >> 8);
    pkt[21] = static_cast<uint8_t>(src_port & 0xff);
    pkt[22] = static_cast<uint8_t>(dst_port >> 8);
    pkt[23] = static_cast<uint8_t>(dst_port & 0xff);
    pkt[24] = static_cast<uint8_t>(udp_len >> 8);
    pkt[25] = static_cast<uint8_t>(udp_len & 0xff);
    std::memcpy(&pkt[28], payload.data(), payload.size());

    // IPv4 pseudo-header checksum
    std::vector<uint8_t> pseudo(12U + udp_len, 0);
    std::memcpy(&pseudo[0], &pkt[12], 8);
    pseudo[9] = 17;
    pseudo[10] = pkt[24];
    pseudo[11] = pkt[25];
    std::memcpy(&pseudo[12], &pkt[20], udp_len);
    const uint16_t udp_sum = InternetChecksum(pseudo.data(), pseudo.size());
    pkt[26] = static_cast<uint8_t>(udp_sum >> 8);
    pkt[27] = static_cast<uint8_t>(udp_sum & 0xff);
    return pkt;
}

std::vector<uint8_t> BuildIpv6Udp(const char* src_ip,
                                  uint16_t src_port,
                                  const char* dst_ip,
                                  uint16_t dst_port,
                                  std::string_view payload) {
    const size_t udp_len = 8U + payload.size();
    const size_t total_len = 40U + udp_len;
    std::vector<uint8_t> pkt(total_len, 0);

    pkt[0] = 0x60;
    pkt[4] = static_cast<uint8_t>(udp_len >> 8);
    pkt[5] = static_cast<uint8_t>(udp_len & 0xff);
    pkt[6] = 17;  // UDP
    pkt[7] = 64;

    struct in6_addr s6{}, d6{};
    UIMS_CHECK(inet_pton(AF_INET6, src_ip, &s6) == 1);
    UIMS_CHECK(inet_pton(AF_INET6, dst_ip, &d6) == 1);
    std::memcpy(&pkt[8], &s6, 16);
    std::memcpy(&pkt[24], &d6, 16);

    pkt[40] = static_cast<uint8_t>(src_port >> 8);
    pkt[41] = static_cast<uint8_t>(src_port & 0xff);
    pkt[42] = static_cast<uint8_t>(dst_port >> 8);
    pkt[43] = static_cast<uint8_t>(dst_port & 0xff);
    pkt[44] = static_cast<uint8_t>(udp_len >> 8);
    pkt[45] = static_cast<uint8_t>(udp_len & 0xff);
    std::memcpy(&pkt[48], payload.data(), payload.size());

    std::vector<uint8_t> pseudo(40U + udp_len, 0);
    std::memcpy(&pseudo[0], &pkt[8], 32);
    pseudo[34] = pkt[44];
    pseudo[35] = pkt[45];
    pseudo[39] = 17;
    std::memcpy(&pseudo[40], &pkt[40], udp_len);
    uint16_t udp_sum = InternetChecksum(pseudo.data(), pseudo.size());
    if (udp_sum == 0) udp_sum = 0xffff;
    pkt[46] = static_cast<uint8_t>(udp_sum >> 8);
    pkt[47] = static_cast<uint8_t>(udp_sum & 0xff);
    return pkt;
}

}  // namespace

int main() {
    uims::LwipNetstack stack;
    std::vector<std::vector<uint8_t>> tx_packets;

    UIMS_CHECK(stack.Configure("10.200.0.2",
                           "255.255.255.0",
                           "10.200.0.1",
                           "fd00::2",
                           1360,
                           [&](std::span<const uint8_t> pkt) {
                               tx_packets.emplace_back(pkt.begin(), pkt.end());
                           }));

    std::vector<std::string> rx_messages;
    const int sock = stack.BindUdp(5060, [&](std::string_view src_ip,
                                             uint16_t src_port,
                                             std::span<const uint8_t> payload) {
        (void)src_ip;
        (void)src_port;
        rx_messages.emplace_back(reinterpret_cast<const char*>(payload.data()), payload.size());
    });
    UIMS_CHECK(sock > 0);

    // IPv4 inject -> callback -> SendUdp -> IPv4 TX packet
    const auto v4_in = BuildIpv4Udp("198.51.100.10", 5060, "10.200.0.2", 5060, "PING-V4");
    stack.InjectRxPacket(v4_in);
    UIMS_CHECK(rx_messages.size() == 1);
    UIMS_CHECK(rx_messages[0] == "PING-V4");

    const std::string pong_v4 = "PONG-V4";
    UIMS_CHECK(stack.SendUdp(sock,
                         "198.51.100.10",
                         5060,
                         std::span<const uint8_t>(
                             reinterpret_cast<const uint8_t*>(pong_v4.data()), pong_v4.size())));
    UIMS_CHECK(tx_packets.size() == 1);
    UIMS_CHECK((tx_packets[0][0] >> 4) == 4);
    UIMS_CHECK(tx_packets[0][9] == 17);
    UIMS_CHECK(std::string(tx_packets[0].begin() + 28, tx_packets[0].end()) == "PONG-V4");

    // IPv6 inject -> callback -> SendUdp -> IPv6 TX packet
    const auto v6_in = BuildIpv6Udp("2001:db8::1", 5060, "fd00::2", 5060, "PING-V6");
    stack.InjectRxPacket(v6_in);
    UIMS_CHECK(rx_messages.size() == 2);
    UIMS_CHECK(rx_messages[1] == "PING-V6");

    const std::string pong_v6 = "PONG-V6";
    UIMS_CHECK(stack.SendUdp(sock,
                         "2001:db8::1",
                         5060,
                         std::span<const uint8_t>(
                             reinterpret_cast<const uint8_t*>(pong_v6.data()), pong_v6.size())));
    UIMS_CHECK(tx_packets.size() == 2);
    UIMS_CHECK((tx_packets[1][0] >> 4) == 6);
    UIMS_CHECK(tx_packets[1][6] == 17);
    UIMS_CHECK(std::string(tx_packets[1].begin() + 48, tx_packets[1].end()) == "PONG-V6");

    stack.PollTimers();
    stack.CloseUdp(sock);

    // Dual-instance raw lwIP TCP client <-> server loopback
    {
        std::vector<std::vector<uint8_t>> c2s, s2c;
        uims::LwipNetstack cli_stack, srv_stack;
        UIMS_CHECK(cli_stack.Configure("10.200.0.2", "255.255.255.255", "10.200.0.2", "", 1360,
                                      [&](std::span<const uint8_t> pkt) {
                                          c2s.emplace_back(pkt.begin(), pkt.end());
                                      }));
        UIMS_CHECK(srv_stack.Configure("10.200.0.10", "255.255.255.255", "10.200.0.10", "", 1360,
                                      [&](std::span<const uint8_t> pkt) {
                                          s2c.emplace_back(pkt.begin(), pkt.end());
                                      }));

        int accepted_id = -1;
        std::string srv_rx, cli_rx;
        bool cli_connected = false;
        const int lid = srv_stack.ListenTcp(
            5060,
            [&](int, int new_id, std::string_view, uint16_t) { accepted_id = new_id; },
            [&](int cid, std::span<const uint8_t> data) {
                srv_rx.append(reinterpret_cast<const char*>(data.data()), data.size());
                const std::string rep = "SIP/2.0 200 OK\r\n";
                srv_stack.SendTcp(cid, std::span<const uint8_t>(
                                           reinterpret_cast<const uint8_t*>(rep.data()), rep.size()));
            },
            nullptr);
        UIMS_CHECK(lid > 0);
        UIMS_CHECK(srv_stack.GetTcpLocalPort(lid) == 5060);

        const int cid = cli_stack.ConnectTcp(
            32001, "10.200.0.10", 5060,
            [&](int, bool ok) { cli_connected = ok; },
            [&](int, std::span<const uint8_t> data) {
                cli_rx.append(reinterpret_cast<const char*>(data.data()), data.size());
            },
            nullptr);
        UIMS_CHECK(cid > 0);
        UIMS_CHECK(cli_stack.GetTcpLocalPort(cid) == 32001);

        auto pump = [&]() {
            for (int r = 0; r < 10 && (!c2s.empty() || !s2c.empty()); ++r) {
                auto a = std::move(c2s);
                c2s.clear();
                for (const auto& p : a) srv_stack.InjectRxPacket(p);
                auto b = std::move(s2c);
                s2c.clear();
                for (const auto& p : b) cli_stack.InjectRxPacket(p);
            }
        };

        pump();
        UIMS_CHECK(cli_connected);
        UIMS_CHECK(accepted_id > 0);

        const std::string req = "REGISTER sip:ims.example.net SIP/2.0\r\n";
        UIMS_CHECK(cli_stack.SendTcp(cid, std::span<const uint8_t>(
                                             reinterpret_cast<const uint8_t*>(req.data()), req.size())));
        pump();
        UIMS_CHECK(srv_rx == req);
        UIMS_CHECK(cli_rx == "SIP/2.0 200 OK\r\n");

        cli_stack.CloseTcp(cid);
        srv_stack.CloseTcp(accepted_id);
        srv_stack.CloseTcp(lid);
    }

    std::cout << "test_lwip_netstack PASSED\n";
    return 0;
}
