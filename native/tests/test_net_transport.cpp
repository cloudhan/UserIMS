// SPDX-License-Identifier: Apache-2.0
#include "uims/net/transport.h"
#include "test_util.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

bool SendExact(int fd, const uint8_t* p, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        const ssize_t w = ::send(fd, p + sent, n - sent, 0);
        if (w <= 0) return false;
        sent += static_cast<size_t>(w);
    }
    return true;
}

bool RecvExact(int fd, uint8_t* p, size_t n) {
    size_t got = 0;
    while (got < n) {
        const ssize_t r = ::recv(fd, p + got, n - got, 0);
        if (r <= 0) return false;
        got += static_cast<size_t>(r);
    }
    return true;
}

}  // namespace

int main() {
    // 1. Fake-IP / loopback rejection
    UIMS_CHECK(!uims::net::IsValidPublicEpdgIp("198.18.0.1"));
    UIMS_CHECK(!uims::net::IsValidPublicEpdgIp("198.19.255.254"));
    UIMS_CHECK(!uims::net::IsValidPublicEpdgIp("127.0.0.1"));
    UIMS_CHECK(!uims::net::IsValidPublicEpdgIp("0.0.0.0"));
    UIMS_CHECK(!uims::net::IsValidPublicEpdgIp("::1"));
    UIMS_CHECK(uims::net::IsValidPublicEpdgIp("203.0.113.5"));
    UIMS_CHECK(uims::net::IsValidPublicEpdgIp("2001:db8::1"));

    // 2. Alternate 3GPP MNC hostname formatting
    UIMS_CHECK(uims::net::Alternate3gppHostname("epdg.epc.mnc015.mcc310.pub.3gppnetwork.org.") ==
              "epdg.epc.mnc15.mcc310.pub.3gppnetwork.org");
    UIMS_CHECK(uims::net::Alternate3gppHostname("epdg.epc.mnc15.mcc310.pub.3gppnetwork.org") ==
              "epdg.epc.mnc015.mcc310.pub.3gppnetwork.org");

    // 3. DoH JSON parsing filters Fake-IP and deduplicates
    {
        const std::string json = R"({
            "Status": 0,
            "Answer": [
                {"type": 1, "data": "198.18.0.5"},
                {"type": 1, "data": "203.0.113.10"},
                {"type": 1, "data": "203.0.113.10"},
                {"type": 28, "data": "2001:db8::20"}
            ]
        })";
        std::string err;
        const auto ips = uims::net::ParseDohJsonResponse(json, &err);
        UIMS_CHECK(ips.size() == 2);
        UIMS_CHECK(ips[0] == "203.0.113.10");
        UIMS_CHECK(ips[1] == "2001:db8::20");
    }

    // 4. SOCKS5 UDP header encode/decode (IPv4 & IPv6)
    {
        std::vector<uint8_t> hdr;
        std::string err;
        UIMS_CHECK(uims::net::EncodeSocks5UdpHeader("203.0.113.10", 4500, &hdr, &err));
        UIMS_CHECK(hdr.size() == 10);
        hdr.push_back(0xaa);
        hdr.push_back(0xbb);
        std::string ip;
        uint16_t port = 0;
        std::span<const uint8_t> payload;
        UIMS_CHECK(uims::net::DecodeSocks5UdpHeader(hdr, &ip, &port, &payload, &err));
        UIMS_CHECK(ip == "203.0.113.10" && port == 4500);
        UIMS_CHECK(payload.size() == 2 && payload[0] == 0xaa && payload[1] == 0xbb);

        UIMS_CHECK(uims::net::EncodeSocks5UdpHeader("2001:db8::1", 4500, &hdr, &err));
        UIMS_CHECK(hdr.size() == 22);
        hdr.push_back(0xcc);
        UIMS_CHECK(uims::net::DecodeSocks5UdpHeader(hdr, &ip, &port, &payload, &err));
        UIMS_CHECK(ip == "2001:db8::1" && port == 4500);
        UIMS_CHECK(payload.size() == 1 && payload[0] == 0xcc);
    }

    // 5. Loopback Mock SOCKS5 UDP relay live roundtrip
    {
        const int tcp_srv = ::socket(AF_INET, SOCK_STREAM, 0);
        const int udp_srv = ::socket(AF_INET, SOCK_DGRAM, 0);
        UIMS_CHECK(tcp_srv >= 0 && udp_srv >= 0);

        struct sockaddr_in tcp_addr{};
        tcp_addr.sin_family = AF_INET;
        tcp_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        UIMS_CHECK(::bind(tcp_srv, reinterpret_cast<struct sockaddr*>(&tcp_addr), sizeof(tcp_addr)) == 0);
        UIMS_CHECK(::listen(tcp_srv, 1) == 0);
        socklen_t tlen = sizeof(tcp_addr);
        UIMS_CHECK(::getsockname(tcp_srv, reinterpret_cast<struct sockaddr*>(&tcp_addr), &tlen) == 0);
        const uint16_t tcp_port = ntohs(tcp_addr.sin_port);

        struct sockaddr_in udp_addr{};
        udp_addr.sin_family = AF_INET;
        udp_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        UIMS_CHECK(::bind(udp_srv, reinterpret_cast<struct sockaddr*>(&udp_addr), sizeof(udp_addr)) == 0);
        socklen_t ulen = sizeof(udp_addr);
        UIMS_CHECK(::getsockname(udp_srv, reinterpret_cast<struct sockaddr*>(&udp_addr), &ulen) == 0);
        const uint16_t udp_port = ntohs(udp_addr.sin_port);

        std::thread srv_thread([&]() {
            const int cli = ::accept(tcp_srv, nullptr, nullptr);
            UIMS_CHECK(cli >= 0);
            uint8_t greet[4]{};
            UIMS_CHECK(RecvExact(cli, greet, 3));
            const uint8_t gok[2] = {0x05, 0x00};
            UIMS_CHECK(SendExact(cli, gok, 2));

            uint8_t req[10]{};
            UIMS_CHECK(RecvExact(cli, req, 10));
            UIMS_CHECK(req[1] == 0x03);
            const uint8_t rep[10] = {
                0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1,
                static_cast<uint8_t>(udp_port >> 8), static_cast<uint8_t>(udp_port & 0xff)};
            UIMS_CHECK(SendExact(cli, rep, 10));

            uint8_t ubuf[1024]{};
            struct sockaddr_in src{};
            socklen_t slen = sizeof(src);
            const ssize_t n = ::recvfrom(udp_srv, ubuf, sizeof(ubuf), 0,
                                         reinterpret_cast<struct sockaddr*>(&src), &slen);
            UIMS_CHECK(n > 10);
            // Echo back the exact framed SOCKS5 UDP packet
            UIMS_CHECK(::sendto(udp_srv, ubuf, static_cast<size_t>(n), 0,
                               reinterpret_cast<struct sockaddr*>(&src), slen) == n);
            ::close(cli);
        });

        uims::net::Socks5UdpTransport socks5;
        std::string err;
        UIMS_CHECK(socks5.Open("127.0.0.1", tcp_port, "203.0.113.10", 4500, "", "", &err));
        const std::vector<uint8_t> msg = {0xde, 0xad, 0xbe, 0xef};
        UIMS_CHECK(socks5.Send(msg, &err));
        std::vector<uint8_t> echoed;
        UIMS_CHECK(socks5.Recv(&echoed, 2000, &err));
        UIMS_CHECK(echoed == msg);
        socks5.Close();

        srv_thread.join();
        ::close(udp_srv);
        ::close(tcp_srv);
    }

    std::cout << "test_net_transport PASSED\n";
    return 0;
}
