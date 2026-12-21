// SPDX-License-Identifier: Apache-2.0
#include "uims/net/transport.h"
#include "uims/crypto.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

namespace uims::net {

namespace {

std::string TrimCopy(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return std::string(sv);
}

std::string ToLowerCopy(std::string_view sv) {
    std::string s(sv);
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string UrlEncode(std::string_view sv) {
    std::ostringstream oss;
    for (unsigned char c : sv) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            oss << static_cast<char>(c);
        } else {
            char buf[4];
            std::snprintf(buf, sizeof(buf), "%%%02X", c);
            oss << buf;
        }
    }
    return oss.str();
}

void AppendUnique(std::vector<std::string>* list, const std::string& ip) {
    if (ip.empty()) return;
    if (std::find(list->begin(), list->end(), ip) == list->end()) {
        list->push_back(ip);
    }
}

std::vector<std::string> LookupSystemHost(std::string_view host) {
    std::vector<std::string> out;
    struct addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo* res = nullptr;
    std::string host_str(host);
    if (getaddrinfo(host_str.c_str(), nullptr, &hints, &res) != 0 || !res) {
        return out;
    }
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        if (p->ai_family != AF_INET || !p->ai_addr) continue;
        auto* sin = reinterpret_cast<struct sockaddr_in*>(p->ai_addr);
        char buf[INET_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) && IsValidPublicEpdgIp(buf)) {
            AppendUnique(&out, buf);
        }
    }
    freeaddrinfo(res);
    return out;
}

bool IsAborted(const AbortCheck& should_abort) {
    return should_abort && should_abort();
}

int RemainingMs(std::chrono::steady_clock::time_point deadline) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return 0;
    return static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
}

struct AbortableBioContext {
    int fd = -1;
    std::chrono::steady_clock::time_point deadline{};
    AbortCheck should_abort;
    bool aborted = false;
};

int ConnectTcpSocketWithTimeout(const std::string& host_or_ip,
                                uint16_t port,
                                std::chrono::steady_clock::time_point deadline,
                                const AbortCheck& should_abort,
                                bool* out_aborted,
                                std::string* out_error) {
    if (out_aborted) *out_aborted = false;
    if (IsAborted(should_abort)) {
        if (out_aborted) *out_aborted = true;
        if (out_error) *out_error = "DoH TCP connect aborted";
        return -1;
    }

    auto try_connect_addr = [&](const struct sockaddr* addr, socklen_t addrlen, int family,
                                int socktype, int proto) -> int {
        const int fd = ::socket(family, socktype, proto);
        if (fd < 0) return -1;
        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
            ::close(fd);
            return -1;
        }
        const int crc = ::connect(fd, addr, addrlen);
        if (crc == 0) {
            return fd;
        }
        if (errno != EINPROGRESS) {
            ::close(fd);
            return -1;
        }
        for (;;) {
            if (IsAborted(should_abort)) {
                if (out_aborted) *out_aborted = true;
                ::close(fd);
                return -1;
            }
            const int rem = RemainingMs(deadline);
            if (rem <= 0) {
                ::close(fd);
                return -1;
            }
            struct pollfd pfd{fd, POLLOUT, 0};
            const int prc = ::poll(&pfd, 1, std::min(rem, 50));
            if (prc == 0) continue;
            if (prc < 0) {
                if (errno == EINTR) continue;
                ::close(fd);
                return -1;
            }
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                return fd;
            }
            ::close(fd);
            return -1;
        }
    };

    // Fast path for numeric IPv4/IPv6 literals (skips system DNS completely).
    struct sockaddr_storage ss{};
    struct in_addr v4{};
    if (inet_pton(AF_INET, host_or_ip.c_str(), &v4) == 1) {
        auto* sin = reinterpret_cast<struct sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_addr = v4;
        sin->sin_port = htons(port);
        const int fd = try_connect_addr(
            reinterpret_cast<const struct sockaddr*>(sin), sizeof(*sin), AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0 && out_error) {
            *out_error = (out_aborted && *out_aborted)
                             ? "DoH TCP connect aborted"
                             : ("DoH TCP connect failed to " + host_or_ip);
        }
        return fd;
    }
    struct in6_addr v6{};
    if (inet_pton(AF_INET6, host_or_ip.c_str(), &v6) == 1) {
        auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = v6;
        sin6->sin6_port = htons(port);
        const int fd = try_connect_addr(
            reinterpret_cast<const struct sockaddr*>(sin6), sizeof(*sin6), AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0 && out_error) {
            *out_error = (out_aborted && *out_aborted)
                             ? "DoH TCP connect aborted"
                             : ("DoH TCP connect failed to " + host_or_ip);
        }
        return fd;
    }

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    const std::string port_str = std::to_string(port);
    if (getaddrinfo(host_or_ip.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        if (out_error) *out_error = "DoH host lookup failed for " + host_or_ip;
        return -1;
    }
    int fd = -1;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        fd = try_connect_addr(p->ai_addr, p->ai_addrlen, p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd >= 0 || (out_aborted && *out_aborted)) break;
    }
    freeaddrinfo(res);
    if (fd < 0 && out_error) {
        *out_error = (out_aborted && *out_aborted)
                         ? "DoH TCP connect aborted"
                         : ("DoH TCP connect failed to " + host_or_ip);
    }
    return fd;
}

int AbortableBioSend(void* ctx, const unsigned char* buf, size_t len) {
    auto* bio = static_cast<AbortableBioContext*>(ctx);
    if (!bio || bio->fd < 0) return MBEDTLS_ERR_NET_INVALID_CONTEXT;
    for (;;) {
        if (IsAborted(bio->should_abort)) {
            bio->aborted = true;
            return MBEDTLS_ERR_NET_SEND_FAILED;
        }
        const int rem = RemainingMs(bio->deadline);
        if (rem <= 0) {
            return MBEDTLS_ERR_NET_SEND_FAILED;
        }
        const ssize_t n = ::send(bio->fd, buf, len, MSG_NOSIGNAL);
        if (n >= 0) {
            return static_cast<int>(n);
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            struct pollfd pfd{bio->fd, POLLOUT, 0};
            const int prc = ::poll(&pfd, 1, std::min(rem, 50));
            if (prc < 0 && errno != EINTR) return MBEDTLS_ERR_NET_SEND_FAILED;
            continue;
        }
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
}

int AbortableBioRecvTimeout(void* ctx, unsigned char* buf, size_t len, uint32_t timeout_ms) {
    auto* bio = static_cast<AbortableBioContext*>(ctx);
    if (!bio || bio->fd < 0) return MBEDTLS_ERR_NET_INVALID_CONTEXT;
    auto eff_deadline = bio->deadline;
    if (timeout_ms > 0) {
        const auto local_dl =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        if (local_dl < eff_deadline) eff_deadline = local_dl;
    }
    for (;;) {
        if (IsAborted(bio->should_abort)) {
            bio->aborted = true;
            return MBEDTLS_ERR_NET_RECV_FAILED;
        }
        const int rem = RemainingMs(eff_deadline);
        if (rem <= 0) {
            return MBEDTLS_ERR_SSL_TIMEOUT;
        }
        struct pollfd pfd{bio->fd, POLLIN, 0};
        const int prc = ::poll(&pfd, 1, std::min(rem, 50));
        if (prc == 0) continue;
        if (prc < 0) {
            if (errno == EINTR) continue;
            return MBEDTLS_ERR_NET_RECV_FAILED;
        }
        const ssize_t n = ::recv(bio->fd, buf, len, 0);
        if (n >= 0) {
            return static_cast<int>(n);
        }
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
}

int AbortableBioRecv(void* ctx, unsigned char* buf, size_t len) {
    return AbortableBioRecvTimeout(ctx, buf, len, 0);
}

}  // namespace

bool IsValidPublicEpdgIp(std::string_view ip) {
    std::string s = TrimCopy(ip);
    while (!s.empty() && s.back() == '.') {
        s.pop_back();
    }
    if (s.empty()) return false;

    struct in_addr v4{};
    if (inet_pton(AF_INET, s.c_str(), &v4) == 1) {
        const uint32_t h = ntohl(v4.s_addr);
        const uint8_t b0 = static_cast<uint8_t>((h >> 24) & 0xff);
        const uint8_t b1 = static_cast<uint8_t>((h >> 16) & 0xff);
        if (h == 0 || b0 == 127) {
            return false;
        }
        // Reject RFC 2544 benchmarking / Fake-IP range (198.18.0.0/15)
        if (b0 == 198 && (b1 & 0xfeU) == 18U) {
            return false;
        }
        return true;
    }

    struct in6_addr v6{};
    if (inet_pton(AF_INET6, s.c_str(), &v6) == 1) {
        const bool is_unspec = std::all_of(v6.s6_addr, v6.s6_addr + 16,
                                           [](uint8_t b) { return b == 0; });
        const bool is_loopback =
            std::all_of(v6.s6_addr, v6.s6_addr + 15, [](uint8_t b) { return b == 0; }) &&
            v6.s6_addr[15] == 1;
        return !is_unspec && !is_loopback;
    }

    return false;
}

std::string Alternate3gppHostname(std::string_view host) {
    std::string normalized = ToLowerCopy(TrimCopy(host));
    while (!normalized.empty() && normalized.back() == '.') {
        normalized.pop_back();
    }
    static constexpr std::string_view kPrefix = "epdg.epc.mnc";
    if (!normalized.starts_with(kPrefix)) {
        return {};
    }
    const std::string_view rest = std::string_view(normalized).substr(kPrefix.size());
    const size_t dot = rest.find('.');
    if (dot == std::string_view::npos || dot == 0) {
        return {};
    }
    const std::string_view mnc = rest.substr(0, dot);
    const std::string_view suffix = rest.substr(dot);
    if (mnc.size() == 3 && mnc.front() == '0') {
        return std::string(kPrefix) + std::string(mnc.substr(1)) + std::string(suffix);
    }
    if (mnc.size() == 2) {
        return std::string(kPrefix) + "0" + std::string(mnc) + std::string(suffix);
    }
    return {};
}

std::vector<std::string> ParseDohJsonResponse(std::string_view json_body, std::string* out_error) {
    std::vector<std::string> out;
    try {
        const auto doc = nlohmann::json::parse(json_body);
        if (!doc.is_object()) {
            if (out_error) *out_error = "DoH JSON is not an object";
            return out;
        }
        const int status = doc.value("Status", -1);
        if (status != 0) {
            if (out_error) *out_error = "DoH returned DNS status " + std::to_string(status);
            return out;
        }
        if (!doc.contains("Answer") || !doc["Answer"].is_array()) {
            if (out_error) *out_error = "DoH JSON missing Answer array";
            return out;
        }
        for (const auto& ans : doc["Answer"]) {
            const int type = ans.value("type", 0);
            if (type != 1 && type != 28) continue;
            if (!ans.contains("data") || !ans["data"].is_string()) continue;
            std::string ip = TrimCopy(ans["data"].get<std::string>());
            while (!ip.empty() && ip.back() == '.') ip.pop_back();
            if (IsValidPublicEpdgIp(ip)) {
                AppendUnique(&out, ip);
            }
        }
        if (out.empty() && out_error) {
            *out_error = "DoH response contained no valid public ePDG IPs";
        }
    } catch (const std::exception& e) {
        if (out_error) *out_error = std::string("DoH JSON parse error: ") + e.what();
    }
    return out;
}

std::vector<std::string> ResolveEpdgViaDoh(std::string_view endpoint_host,
                                           std::string_view endpoint_ip,
                                           std::string_view query_host,
                                           std::string_view ecs_subnet,
                                           int timeout_ms,
                                           std::string* out_error,
                                           AbortCheck should_abort,
                                           uint16_t endpoint_port) {
    if (IsAborted(should_abort)) {
        if (out_error) *out_error = "DoH resolution aborted";
        return {};
    }

    const int effective_timeout_ms = timeout_ms > 0 ? timeout_ms : 4000;
    const auto overall_deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(effective_timeout_ms);
    const auto connect_deadline = std::min(
        overall_deadline,
        std::chrono::steady_clock::now() + std::chrono::milliseconds(std::min(effective_timeout_ms, 2500)));

    std::string connect_host(endpoint_ip.empty() ? endpoint_host : endpoint_ip);
    bool aborted = false;
    const int fd = ConnectTcpSocketWithTimeout(
        connect_host, endpoint_port, connect_deadline, should_abort, &aborted, out_error);
    if (fd < 0) {
        return {};
    }

    AbortableBioContext bio_ctx;
    bio_ctx.fd = fd;
    bio_ctx.deadline = overall_deadline;
    bio_ctx.should_abort = should_abort;

    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);

    auto cleanup = [&]() {
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&conf);
        if (bio_ctx.fd >= 0) {
            ::close(bio_ctx.fd);
            bio_ctx.fd = -1;
        }
    };

    if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        cleanup();
        if (out_error) *out_error = "mbedtls_ssl_config_defaults failed";
        return {};
    }
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);
    mbedtls_ssl_conf_rng(&conf, &uims::crypto::MbedtlsRngCallback, nullptr);
    mbedtls_ssl_conf_read_timeout(&conf, static_cast<uint32_t>(effective_timeout_ms));

    std::string sni(endpoint_host);
    if (mbedtls_ssl_setup(&ssl, &conf) != 0 ||
        mbedtls_ssl_set_hostname(&ssl, sni.c_str()) != 0) {
        cleanup();
        if (out_error) *out_error = "mbedtls_ssl_setup failed";
        return {};
    }
    mbedtls_ssl_set_bio(&ssl, &bio_ctx, AbortableBioSend, AbortableBioRecv, AbortableBioRecvTimeout);

    int rc = 0;
    while ((rc = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            const bool was_aborted = bio_ctx.aborted || IsAborted(should_abort);
            cleanup();
            if (out_error) {
                *out_error = was_aborted ? "DoH TLS handshake aborted" : "DoH TLS handshake failed";
            }
            return {};
        }
    }

    std::string path = "/resolve?name=" + UrlEncode(query_host) + "&type=A";
    const std::string ecs = TrimCopy(ecs_subnet);
    if (!ecs.empty()) {
        path += "&edns_client_subnet=" + UrlEncode(ecs);
    }

    std::string req =
        "GET " + path + " HTTP/1.1\r\n"
        "Host: " + sni + "\r\n"
        "Accept: application/dns-json\r\n"
        "Cache-Control: no-cache\r\n"
        "Connection: close\r\n\r\n";

    size_t sent = 0;
    while (sent < req.size()) {
        const int w = mbedtls_ssl_write(
            &ssl,
            reinterpret_cast<const unsigned char*>(req.data() + sent),
            req.size() - sent);
        if (w <= 0) {
            if (w == MBEDTLS_ERR_SSL_WANT_READ || w == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            const bool was_aborted = bio_ctx.aborted || IsAborted(should_abort);
            cleanup();
            if (out_error) {
                *out_error = was_aborted ? "DoH HTTP request aborted" : "DoH HTTP request write failed";
            }
            return {};
        }
        sent += static_cast<size_t>(w);
    }

    std::string resp;
    unsigned char buf[2048];
    for (;;) {
        const int r = mbedtls_ssl_read(&ssl, buf, sizeof(buf));
        if (r > 0) {
            resp.append(reinterpret_cast<const char*>(buf), static_cast<size_t>(r));
        } else if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;
        } else {
            break;
        }
    }
    const bool was_aborted = bio_ctx.aborted || IsAborted(should_abort);
    cleanup();

    if (was_aborted) {
        if (out_error) *out_error = "DoH HTTP read aborted";
        return {};
    }

    const size_t hdr_end = resp.find("\r\n\r\n");
    if (hdr_end == std::string::npos) {
        if (out_error) *out_error = "malformed HTTP response from DoH server";
        return {};
    }
    const std::string_view headers(resp.data(), hdr_end);
    if (headers.find(" 200 ") == std::string_view::npos) {
        if (out_error) *out_error = "DoH server returned non-200 HTTP status";
        return {};
    }
    return ParseDohJsonResponse(std::string_view(resp).substr(hdr_end + 4U), out_error);
}

std::vector<std::string> ResolveEpdg(std::string_view host,
                                     std::string_view ecs_subnet,
                                     std::string* out_error,
                                     AbortCheck should_abort) {
    std::string normalized = ToLowerCopy(TrimCopy(host));
    while (!normalized.empty() && normalized.back() == '.') normalized.pop_back();
    if (normalized.empty()) {
        if (out_error) *out_error = "empty ePDG hostname";
        return {};
    }
    if (IsAborted(should_abort)) {
        if (out_error) *out_error = "ePDG DNS resolution aborted";
        return {};
    }

    std::vector<std::string> hosts = {normalized};
    if (const std::string alt = Alternate3gppHostname(normalized); !alt.empty() && alt != normalized) {
        hosts.push_back(alt);
    }

    for (const auto& h : hosts) {
        if (IsAborted(should_abort)) {
            if (out_error) *out_error = "ePDG DNS resolution aborted";
            return {};
        }
        auto ips = LookupSystemHost(h);
        if (!ips.empty()) {
            return ips;
        }
    }

    struct DohEndpoint {
        const char* host;
        const char* ip;
    };
    static constexpr DohEndpoint kEndpoints[] = {
        {"dns.google", "8.8.8.8"},
        {"223.5.5.5", "223.5.5.5"},
    };
    std::array<bool, std::size(kEndpoints)> ep_unreachable{};
    for (const auto& h : hosts) {
        for (size_t i = 0; i < std::size(kEndpoints); ++i) {
            if (ep_unreachable[i]) continue;
            if (IsAborted(should_abort)) {
                if (out_error) *out_error = "ePDG DNS resolution aborted";
                return {};
            }
            std::string doh_err;
            auto ips = ResolveEpdgViaDoh(
                kEndpoints[i].host, kEndpoints[i].ip, h, ecs_subnet, 3500, &doh_err, should_abort);
            if (!ips.empty()) {
                return ips;
            }
            if (out_error && !doh_err.empty()) {
                *out_error = doh_err;
            }
            if (IsAborted(should_abort)) {
                return {};
            }
            if (doh_err.find("TCP connect") != std::string::npos ||
                doh_err.find("TLS handshake") != std::string::npos) {
                ep_unreachable[i] = true;
            }
        }
    }

    if (out_error && out_error->empty()) {
        *out_error = "failed to resolve any valid public ePDG IP";
    }
    return {};
}

}  // namespace uims::net
