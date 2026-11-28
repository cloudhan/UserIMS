// SPDX-License-Identifier: Apache-2.0
#include "uims/net/transport.h"
#include "uims/crypto.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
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
                                           std::string* out_error) {
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_net_init(&net);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);

    auto cleanup = [&]() {
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&conf);
        mbedtls_net_free(&net);
    };

    std::string connect_host(endpoint_ip.empty() ? endpoint_host : endpoint_ip);
    if (mbedtls_net_connect(&net, connect_host.c_str(), "443", MBEDTLS_NET_PROTO_TCP) != 0) {
        cleanup();
        if (out_error) *out_error = "DoH TCP connect failed to " + connect_host;
        return {};
    }

    if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        cleanup();
        if (out_error) *out_error = "mbedtls_ssl_config_defaults failed";
        return {};
    }
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);
    mbedtls_ssl_conf_rng(&conf, &uims::crypto::MbedtlsRngCallback, nullptr);
    if (timeout_ms > 0) {
        mbedtls_ssl_conf_read_timeout(&conf, static_cast<uint32_t>(timeout_ms));
    }

    std::string sni(endpoint_host);
    if (mbedtls_ssl_setup(&ssl, &conf) != 0 ||
        mbedtls_ssl_set_hostname(&ssl, sni.c_str()) != 0) {
        cleanup();
        if (out_error) *out_error = "mbedtls_ssl_setup failed";
        return {};
    }
    mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, mbedtls_net_recv, mbedtls_net_recv_timeout);

    int rc = 0;
    while ((rc = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            cleanup();
            if (out_error) *out_error = "DoH TLS handshake failed";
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
            cleanup();
            if (out_error) *out_error = "DoH HTTP request write failed";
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
    cleanup();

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
                                     std::string* out_error) {
    std::string normalized = ToLowerCopy(TrimCopy(host));
    while (!normalized.empty() && normalized.back() == '.') normalized.pop_back();
    if (normalized.empty()) {
        if (out_error) *out_error = "empty ePDG hostname";
        return {};
    }

    std::vector<std::string> hosts = {normalized};
    if (const std::string alt = Alternate3gppHostname(normalized); !alt.empty() && alt != normalized) {
        hosts.push_back(alt);
    }

    for (const auto& h : hosts) {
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
    for (const auto& ep : kEndpoints) {
        for (const auto& h : hosts) {
            auto ips = ResolveEpdgViaDoh(ep.host, ep.ip, h, ecs_subnet, 5000, out_error);
            if (!ips.empty()) {
                return ips;
            }
        }
    }

    if (out_error && out_error->empty()) {
        *out_error = "failed to resolve any valid public ePDG IP";
    }
    return {};
}

}  // namespace uims::net
