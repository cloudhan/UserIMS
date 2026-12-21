// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "uims/ike/esp.h"
#include "uims/ike/initiator.h"
#include "uims/netstack.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace uims::ims {
class TransportEspTable;
}

namespace uims::net {

// ---- ePDG DNS & DoH-ECS ----
using AbortCheck = std::function<bool()>;

bool IsValidPublicEpdgIp(std::string_view ip);
std::string Alternate3gppHostname(std::string_view host);
std::vector<std::string> ParseDohJsonResponse(std::string_view json_body,
                                              std::string* out_error = nullptr);

std::vector<std::string> ResolveEpdgViaDoh(std::string_view endpoint_host,
                                           std::string_view endpoint_ip,
                                           std::string_view query_host,
                                           std::string_view ecs_subnet,
                                           int timeout_ms,
                                           std::string* out_error = nullptr,
                                           AbortCheck should_abort = {},
                                           uint16_t endpoint_port = 443);

std::vector<std::string> ResolveEpdg(std::string_view host,
                                     std::string_view ecs_subnet = "",
                                     std::string* out_error = nullptr,
                                     AbortCheck should_abort = {});

// ---- Direct UDP :4500 Transport ----
class DirectUdpTransport final : public ike::IkeDatagramTransport {
public:
    DirectUdpTransport() = default;
    ~DirectUdpTransport() override;

    bool Open(std::string_view remote_ip, uint16_t remote_port, std::string* out_error);
    void Close();
    std::string local_ip() const { return local_ip_; }
    uint16_t local_port() const { return local_port_; }

    bool Send(std::span<const uint8_t> datagram, std::string* out_error) override;
    bool Recv(std::vector<uint8_t>* out_datagram, int timeout_ms, std::string* out_error) override;

private:
    int fd_ = -1;
    std::string local_ip_ = "0.0.0.0";
    uint16_t local_port_ = 0;
};

// ---- SOCKS5 UDP Relay (RFC 1928) ----
bool EncodeSocks5UdpHeader(std::string_view dst_ip,
                           uint16_t dst_port,
                           std::vector<uint8_t>* out_hdr,
                           std::string* out_error = nullptr);

bool DecodeSocks5UdpHeader(std::span<const uint8_t> packet,
                           std::string* out_src_ip,
                           uint16_t* out_src_port,
                           std::span<const uint8_t>* out_payload,
                           std::string* out_error = nullptr);

class Socks5UdpTransport final : public ike::IkeDatagramTransport {
public:
    Socks5UdpTransport() = default;
    ~Socks5UdpTransport() override;

    bool Open(std::string_view proxy_host,
              uint16_t proxy_port,
              std::string_view target_ip,
              uint16_t target_port,
              std::string_view username = "",
              std::string_view password = "",
              std::string* out_error = nullptr,
              int timeout_ms = 5000,
              AbortCheck should_abort = {});
    void Close();

    bool Send(std::span<const uint8_t> datagram, std::string* out_error) override;
    bool Recv(std::vector<uint8_t>* out_datagram, int timeout_ms, std::string* out_error) override;

private:
    int tcp_fd_ = -1;
    int udp_fd_ = -1;
    std::string target_ip_;
    uint16_t target_port_ = 0;
};

// ---- TunnelSession (IKEv2 NAT-T :4500 + ESP <-> LwipNetstack) ----
class TunnelSession {
public:
    using OuterSendCallback = std::function<bool(std::span<const uint8_t> datagram)>;
    using ControlCallback = std::function<void(std::span<const uint8_t> ike_datagram)>;

    TunnelSession() = default;

    bool Start(const ike::TunnelNegotiationResult& negotiated,
               LwipNetstack* netstack,
               OuterSendCallback outer_send,
               ControlCallback on_ike_control = nullptr,
               std::string* out_error = nullptr);

    // Attaches optional TS 33.203 Transport-Mode ESP table (Double-ESP inner layer).
    // Caller owns |table| and must outlive or detach before stopping.
    void SetTransportEsp(ims::TransportEspTable* table);

    // Demuxes incoming UDP :4500 datagrams (0x00000000 Non-ESP IKE vs ESP).
    bool OnOuterDatagram(std::span<const uint8_t> datagram, std::string* out_error = nullptr);

    void Stop();

private:
    bool active_ = false;
    LwipNetstack* netstack_ = nullptr;
    ims::TransportEspTable* transport_esp_ = nullptr;
    OuterSendCallback outer_send_;
    ControlCallback on_ike_control_;
    std::unique_ptr<ike::EspTunnelSa> esp_out_;
    std::unique_ptr<ike::EspTunnelSa> esp_in_;
};

}  // namespace uims::net
