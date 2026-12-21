// SPDX-License-Identifier: Apache-2.0
#include "uims/net/transport.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>

namespace uims::net {

namespace {

bool IsAborted(const AbortCheck& should_abort) {
    return should_abort && should_abort();
}

int RemainingMs(std::chrono::steady_clock::time_point deadline) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return 0;
    return static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
}

bool ConnectNonBlocking(int fd,
                        const struct sockaddr* addr,
                        socklen_t addrlen,
                        std::chrono::steady_clock::time_point deadline,
                        const AbortCheck& should_abort) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        return false;
    }
    const int rc = ::connect(fd, addr, addrlen);
    if (rc == 0) {
        return true;
    }
    if (errno != EINPROGRESS) {
        return false;
    }
    for (;;) {
        if (IsAborted(should_abort)) return false;
        const int rem = RemainingMs(deadline);
        if (rem <= 0) return false;
        struct pollfd pfd{fd, POLLOUT, 0};
        const int prc = ::poll(&pfd, 1, std::min(rem, 50));
        if (prc == 0) continue;
        if (prc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        return ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0;
    }
}

bool SendExact(int fd,
               const uint8_t* data,
               size_t len,
               std::chrono::steady_clock::time_point deadline,
               const AbortCheck& should_abort) {
    size_t sent = 0;
    while (sent < len) {
        if (IsAborted(should_abort)) return false;
        const int rem = RemainingMs(deadline);
        if (rem <= 0) return false;
        const ssize_t n = ::send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd{fd, POLLOUT, 0};
            const int prc = ::poll(&pfd, 1, std::min(rem, 50));
            if (prc < 0 && errno != EINTR) return false;
            continue;
        }
        return false;
    }
    return true;
}

bool RecvExact(int fd,
               uint8_t* data,
               size_t len,
               std::chrono::steady_clock::time_point deadline,
               const AbortCheck& should_abort) {
    size_t got = 0;
    while (got < len) {
        if (IsAborted(should_abort)) return false;
        const int rem = RemainingMs(deadline);
        if (rem <= 0) return false;
        struct pollfd pfd{fd, POLLIN, 0};
        const int prc = ::poll(&pfd, 1, std::min(rem, 50));
        if (prc == 0) continue;
        if (prc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        const ssize_t n = ::recv(fd, data + got, len - got, 0);
        if (n > 0) {
            got += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        return false;
    }
    return true;
}

bool FillSockAddr(std::string_view ip, uint16_t port, struct sockaddr_storage* ss, socklen_t* slen) {
    std::memset(ss, 0, sizeof(*ss));
    std::string ip_str(ip);
    struct in_addr v4{};
    if (inet_pton(AF_INET, ip_str.c_str(), &v4) == 1) {
        auto* sin = reinterpret_cast<struct sockaddr_in*>(ss);
        sin->sin_family = AF_INET;
        sin->sin_addr = v4;
        sin->sin_port = htons(port);
        *slen = sizeof(*sin);
        return true;
    }
    struct in6_addr v6{};
    if (inet_pton(AF_INET6, ip_str.c_str(), &v6) == 1) {
        auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = v6;
        sin6->sin6_port = htons(port);
        *slen = sizeof(*sin6);
        return true;
    }
    return false;
}

}  // namespace

DirectUdpTransport::~DirectUdpTransport() {
    Close();
}

bool DirectUdpTransport::Open(std::string_view remote_ip, uint16_t remote_port, std::string* out_error) {
    Close();
    struct sockaddr_storage ss{};
    socklen_t slen = 0;
    if (!FillSockAddr(remote_ip, remote_port, &ss, &slen)) {
        if (out_error) *out_error = "invalid remote UDP IP address";
        return false;
    }
    const int fd = ::socket(ss.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        if (out_error) *out_error = "UDP socket() failed";
        return false;
    }
    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&ss), slen) != 0) {
        ::close(fd);
        if (out_error) *out_error = "UDP connect() failed";
        return false;
    }

    struct sockaddr_storage local_ss{};
    socklen_t local_len = sizeof(local_ss);
    if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&local_ss), &local_len) == 0) {
        char buf[INET6_ADDRSTRLEN]{};
        if (local_ss.ss_family == AF_INET) {
            auto* sin = reinterpret_cast<struct sockaddr_in*>(&local_ss);
            inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
            local_ip_ = buf;
            local_port_ = ntohs(sin->sin_port);
        } else if (local_ss.ss_family == AF_INET6) {
            auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(&local_ss);
            inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf));
            local_ip_ = buf;
            local_port_ = ntohs(sin6->sin6_port);
        }
    }

    fd_ = fd;
    return true;
}

void DirectUdpTransport::Close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool DirectUdpTransport::Send(std::span<const uint8_t> datagram, std::string* out_error) {
    if (fd_ < 0) {
        if (out_error) *out_error = "UDP socket closed";
        return false;
    }
    const ssize_t n = ::send(fd_, datagram.data(), datagram.size(), MSG_NOSIGNAL);
    if (n < 0 || static_cast<size_t>(n) != datagram.size()) {
        if (out_error) *out_error = "UDP send failed";
        return false;
    }
    return true;
}

bool DirectUdpTransport::Recv(std::vector<uint8_t>* out_datagram, int timeout_ms, std::string* out_error) {
    if (fd_ < 0 || !out_datagram) {
        if (out_error) *out_error = "UDP socket closed";
        return false;
    }
    struct pollfd pfd{fd_, POLLIN, 0};
    const int prc = ::poll(&pfd, 1, timeout_ms);
    if (prc == 0) {
        if (out_error) *out_error = "UDP recv timed out";
        return false;
    }
    if (prc < 0) {
        if (out_error) *out_error = "UDP poll failed";
        return false;
    }
    out_datagram->resize(4096);
    const ssize_t n = ::recv(fd_, out_datagram->data(), out_datagram->size(), 0);
    if (n < 0) {
        out_datagram->clear();
        if (out_error) *out_error = "UDP recv failed";
        return false;
    }
    out_datagram->resize(static_cast<size_t>(n));
    return true;
}

bool EncodeSocks5UdpHeader(std::string_view dst_ip,
                           uint16_t dst_port,
                           std::vector<uint8_t>* out_hdr,
                           std::string* out_error) {
    if (!out_hdr) return false;
    out_hdr->clear();
    std::string ip_str(dst_ip);
    struct in_addr v4{};
    if (inet_pton(AF_INET, ip_str.c_str(), &v4) == 1) {
        out_hdr->reserve(10);
        out_hdr->push_back(0x00);
        out_hdr->push_back(0x00);
        out_hdr->push_back(0x00);  // FRAG=0
        out_hdr->push_back(0x01);  // IPv4
        const auto* b = reinterpret_cast<const uint8_t*>(&v4.s_addr);
        out_hdr->insert(out_hdr->end(), b, b + 4);
        out_hdr->push_back(static_cast<uint8_t>(dst_port >> 8));
        out_hdr->push_back(static_cast<uint8_t>(dst_port & 0xff));
        return true;
    }
    struct in6_addr v6{};
    if (inet_pton(AF_INET6, ip_str.c_str(), &v6) == 1) {
        out_hdr->reserve(22);
        out_hdr->push_back(0x00);
        out_hdr->push_back(0x00);
        out_hdr->push_back(0x00);
        out_hdr->push_back(0x04);  // IPv6
        out_hdr->insert(out_hdr->end(), v6.s6_addr, v6.s6_addr + 16);
        out_hdr->push_back(static_cast<uint8_t>(dst_port >> 8));
        out_hdr->push_back(static_cast<uint8_t>(dst_port & 0xff));
        return true;
    }
    if (out_error) *out_error = "invalid SOCKS5 UDP target IP";
    return false;
}

bool DecodeSocks5UdpHeader(std::span<const uint8_t> packet,
                           std::string* out_src_ip,
                           uint16_t* out_src_port,
                           std::span<const uint8_t>* out_payload,
                           std::string* out_error) {
    if (packet.size() < 4) {
        if (out_error) *out_error = "SOCKS5 UDP packet truncated";
        return false;
    }
    const uint8_t frag = packet[2];
    if (frag != 0) {
        if (out_error) *out_error = "fragmented SOCKS5 UDP not supported";
        return false;
    }
    const uint8_t atyp = packet[3];
    size_t hdr_len = 0;
    char ip_buf[INET6_ADDRSTRLEN]{};
    if (atyp == 0x01) {
        if (packet.size() < 10) {
            if (out_error) *out_error = "truncated SOCKS5 IPv4 UDP packet";
            return false;
        }
        inet_ntop(AF_INET, packet.data() + 4, ip_buf, sizeof(ip_buf));
        if (out_src_port) {
            *out_src_port = static_cast<uint16_t>((static_cast<uint16_t>(packet[8]) << 8) | packet[9]);
        }
        hdr_len = 10;
    } else if (atyp == 0x04) {
        if (packet.size() < 22) {
            if (out_error) *out_error = "truncated SOCKS5 IPv6 UDP packet";
            return false;
        }
        inet_ntop(AF_INET6, packet.data() + 4, ip_buf, sizeof(ip_buf));
        if (out_src_port) {
            *out_src_port = static_cast<uint16_t>((static_cast<uint16_t>(packet[20]) << 8) | packet[21]);
        }
        hdr_len = 22;
    } else if (atyp == 0x03) {
        if (packet.size() < 5) return false;
        const size_t dlen = packet[4];
        if (packet.size() < 5 + dlen + 2) return false;
        if (out_src_ip) {
            out_src_ip->assign(reinterpret_cast<const char*>(packet.data() + 5), dlen);
        }
        if (out_src_port) {
            *out_src_port = static_cast<uint16_t>(
                (static_cast<uint16_t>(packet[5 + dlen]) << 8) | packet[6 + dlen]);
        }
        if (out_payload) *out_payload = packet.subspan(7 + dlen);
        return true;
    } else {
        if (out_error) *out_error = "unsupported SOCKS5 ATYP";
        return false;
    }

    if (out_src_ip && atyp != 0x03) *out_src_ip = ip_buf;
    if (out_payload) *out_payload = packet.subspan(hdr_len);
    return true;
}

Socks5UdpTransport::~Socks5UdpTransport() {
    Close();
}

bool Socks5UdpTransport::Open(std::string_view proxy_host,
                              uint16_t proxy_port,
                              std::string_view target_ip,
                              uint16_t target_port,
                              std::string_view username,
                              std::string_view password,
                              std::string* out_error,
                              int timeout_ms,
                              AbortCheck should_abort) {
    Close();

    if (IsAborted(should_abort)) {
        if (out_error) *out_error = "SOCKS5 open aborted";
        return false;
    }

    const int eff_timeout_ms = timeout_ms > 0 ? timeout_ms : 5000;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(eff_timeout_ms);

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    std::string host_str(proxy_host);
    std::string port_str = std::to_string(proxy_port);
    if (getaddrinfo(host_str.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        if (out_error) *out_error = "SOCKS5 proxy lookup failed";
        return false;
    }

    int tcp_fd = -1;
    std::string proxy_peer_ip;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        if (IsAborted(should_abort)) break;
        tcp_fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (tcp_fd < 0) continue;
        if (ConnectNonBlocking(tcp_fd, p->ai_addr, p->ai_addrlen, deadline, should_abort)) {
            char buf[INET6_ADDRSTRLEN]{};
            if (p->ai_family == AF_INET) {
                inet_ntop(AF_INET, &reinterpret_cast<struct sockaddr_in*>(p->ai_addr)->sin_addr,
                          buf, sizeof(buf));
            } else if (p->ai_family == AF_INET6) {
                inet_ntop(AF_INET6, &reinterpret_cast<struct sockaddr_in6*>(p->ai_addr)->sin6_addr,
                          buf, sizeof(buf));
            }
            proxy_peer_ip = buf;
            break;
        }
        ::close(tcp_fd);
        tcp_fd = -1;
    }
    freeaddrinfo(res);

    if (tcp_fd < 0) {
        if (out_error) {
            *out_error = IsAborted(should_abort) ? "SOCKS5 TCP connect aborted"
                                                 : "SOCKS5 TCP connect failed";
        }
        return false;
    }

    const bool has_auth = !username.empty() || !password.empty();
    std::vector<uint8_t> greet = has_auth ? std::vector<uint8_t>{0x05, 0x02, 0x00, 0x02}
                                          : std::vector<uint8_t>{0x05, 0x01, 0x00};
    uint8_t gresp[2]{};
    if (!SendExact(tcp_fd, greet.data(), greet.size(), deadline, should_abort) ||
        !RecvExact(tcp_fd, gresp, 2, deadline, should_abort) ||
        gresp[0] != 0x05 || gresp[1] == 0xff) {
        ::close(tcp_fd);
        if (out_error) {
            *out_error = IsAborted(should_abort) ? "SOCKS5 greeting aborted"
                                                 : "SOCKS5 greeting rejected";
        }
        return false;
    }

    if (gresp[1] == 0x02) {
        if (!has_auth || username.size() > 255 || password.size() > 255) {
            ::close(tcp_fd);
            if (out_error) *out_error = "SOCKS5 server requires username/password";
            return false;
        }
        std::vector<uint8_t> auth;
        auth.push_back(0x01);
        auth.push_back(static_cast<uint8_t>(username.size()));
        auth.insert(auth.end(), username.begin(), username.end());
        auth.push_back(static_cast<uint8_t>(password.size()));
        auth.insert(auth.end(), password.begin(), password.end());
        uint8_t aresp[2]{};
        if (!SendExact(tcp_fd, auth.data(), auth.size(), deadline, should_abort) ||
            !RecvExact(tcp_fd, aresp, 2, deadline, should_abort) ||
            aresp[1] != 0x00) {
            ::close(tcp_fd);
            if (out_error) *out_error = "SOCKS5 username/password authentication failed";
            return false;
        }
    }

    // UDP ASSOCIATE: 05 03 00 01 0.0.0.0 0
    const uint8_t req[10] = {0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    uint8_t rep_hdr[4]{};
    if (!SendExact(tcp_fd, req, sizeof(req), deadline, should_abort) ||
        !RecvExact(tcp_fd, rep_hdr, 4, deadline, should_abort) ||
        rep_hdr[0] != 0x05 || rep_hdr[1] != 0x00) {
        ::close(tcp_fd);
        if (out_error) *out_error = "SOCKS5 UDP ASSOCIATE failed";
        return false;
    }

    std::string relay_ip;
    uint16_t relay_port = 0;
    if (rep_hdr[3] == 0x01) {
        uint8_t buf[6]{};
        if (!RecvExact(tcp_fd, buf, 6, deadline, should_abort)) {
            ::close(tcp_fd);
            if (out_error) *out_error = "SOCKS5 UDP ASSOCIATE reply timed out";
            return false;
        }
        char ipb[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, buf, ipb, sizeof(ipb));
        relay_ip = ipb;
        relay_port = static_cast<uint16_t>((static_cast<uint16_t>(buf[4]) << 8) | buf[5]);
        if (relay_ip == "0.0.0.0") relay_ip = proxy_peer_ip;
    } else if (rep_hdr[3] == 0x04) {
        uint8_t buf[18]{};
        if (!RecvExact(tcp_fd, buf, 18, deadline, should_abort)) {
            ::close(tcp_fd);
            if (out_error) *out_error = "SOCKS5 UDP ASSOCIATE reply timed out";
            return false;
        }
        char ipb[INET6_ADDRSTRLEN]{};
        inet_ntop(AF_INET6, buf, ipb, sizeof(ipb));
        relay_ip = ipb;
        relay_port = static_cast<uint16_t>((static_cast<uint16_t>(buf[16]) << 8) | buf[17]);
        if (relay_ip == "::") relay_ip = proxy_peer_ip;
    } else {
        ::close(tcp_fd);
        if (out_error) *out_error = "unsupported SOCKS5 UDP ASSOCIATE address type";
        return false;
    }

    struct sockaddr_storage rss{};
    socklen_t rlen = 0;
    if (!FillSockAddr(relay_ip, relay_port, &rss, &rlen)) {
        ::close(tcp_fd);
        if (out_error) *out_error = "invalid SOCKS5 relay address";
        return false;
    }
    const int udp_fd = ::socket(rss.ss_family, SOCK_DGRAM, 0);
    if (udp_fd < 0 || ::connect(udp_fd, reinterpret_cast<struct sockaddr*>(&rss), rlen) != 0) {
        if (udp_fd >= 0) ::close(udp_fd);
        ::close(tcp_fd);
        if (out_error) *out_error = "SOCKS5 UDP relay socket connect failed";
        return false;
    }

    tcp_fd_ = tcp_fd;
    udp_fd_ = udp_fd;
    target_ip_ = std::string(target_ip);
    target_port_ = target_port;
    return true;
}

void Socks5UdpTransport::Close() {
    if (udp_fd_ >= 0) {
        ::close(udp_fd_);
        udp_fd_ = -1;
    }
    if (tcp_fd_ >= 0) {
        ::close(tcp_fd_);
        tcp_fd_ = -1;
    }
}

bool Socks5UdpTransport::Send(std::span<const uint8_t> datagram, std::string* out_error) {
    if (udp_fd_ < 0) {
        if (out_error) *out_error = "SOCKS5 UDP relay closed";
        return false;
    }
    std::vector<uint8_t> frame;
    if (!EncodeSocks5UdpHeader(target_ip_, target_port_, &frame, out_error)) {
        return false;
    }
    frame.insert(frame.end(), datagram.begin(), datagram.end());
    const ssize_t n = ::send(udp_fd_, frame.data(), frame.size(), MSG_NOSIGNAL);
    if (n < 0 || static_cast<size_t>(n) != frame.size()) {
        if (out_error) *out_error = "SOCKS5 UDP send failed";
        return false;
    }
    return true;
}

bool Socks5UdpTransport::Recv(std::vector<uint8_t>* out_datagram, int timeout_ms, std::string* out_error) {
    if (udp_fd_ < 0 || !out_datagram) {
        if (out_error) *out_error = "SOCKS5 UDP relay closed";
        return false;
    }
    struct pollfd pfd{udp_fd_, POLLIN, 0};
    const int prc = ::poll(&pfd, 1, timeout_ms);
    if (prc == 0) {
        if (out_error) *out_error = "SOCKS5 UDP recv timed out";
        return false;
    }
    if (prc < 0) {
        if (out_error) *out_error = "SOCKS5 UDP poll failed";
        return false;
    }
    std::vector<uint8_t> buf(4096);
    const ssize_t n = ::recv(udp_fd_, buf.data(), buf.size(), 0);
    if (n < 0) {
        if (out_error) *out_error = "SOCKS5 UDP recv failed";
        return false;
    }
    buf.resize(static_cast<size_t>(n));
    std::span<const uint8_t> payload;
    if (!DecodeSocks5UdpHeader(buf, nullptr, nullptr, &payload, out_error)) {
        return false;
    }
    out_datagram->assign(payload.begin(), payload.end());
    return true;
}

}  // namespace uims::net
