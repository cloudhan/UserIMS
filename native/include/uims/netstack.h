// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace uims {

// Pure userspace lwIP TCP/IP stack (NO_SYS=1) decoupled from OS sockets.
class LwipNetstack {
public:
    using TxCallback = std::function<void(std::span<const uint8_t> ip_packet)>;
    using UdpRxCallback = std::function<void(std::string_view src_ip,
                                             uint16_t src_port,
                                             std::span<const uint8_t> payload)>;
    using TcpConnectedCallback = std::function<void(int conn_id, bool ok)>;
    using TcpRxCallback = std::function<void(int conn_id, std::span<const uint8_t> data)>;
    using TcpClosedCallback = std::function<void(int conn_id)>;
    using TcpAcceptCallback = std::function<void(int listener_id,
                                                 int new_conn_id,
                                                 std::string_view peer_ip,
                                                 uint16_t peer_port)>;

    LwipNetstack();
    ~LwipNetstack();

    LwipNetstack(const LwipNetstack&) = delete;
    LwipNetstack& operator=(const LwipNetstack&) = delete;

    // Configures interface addresses (empty string leaves that family unconfigured).
    bool Configure(std::string_view ipv4_addr,
                   std::string_view ipv4_netmask,
                   std::string_view ipv4_gw,
                   std::string_view ipv6_addr,
                   uint16_t mtu,
                   TxCallback tx_cb);

    void InjectRxPacket(std::span<const uint8_t> ip_packet);
    void PollTimers();

    // Lightweight UDP helper over lwIP raw udp_pcb for unit verification & signaling.
    int BindUdp(uint16_t local_port, UdpRxCallback rx_cb);
    bool SendUdp(int socket_id,
                 std::string_view dst_ip,
                 uint16_t dst_port,
                 std::span<const uint8_t> payload);
    void CloseUdp(int socket_id);
    uint16_t GetUdpLocalPort(int socket_id) const;

    // Raw lwIP TCP client & server over the configured tunnel netif.
    int ConnectTcp(uint16_t local_port,
                   std::string_view remote_ip,
                   uint16_t remote_port,
                   TcpConnectedCallback on_connected,
                   TcpRxCallback on_rx,
                   TcpClosedCallback on_closed);
    int ListenTcp(uint16_t local_port,
                  TcpAcceptCallback on_accept,
                  TcpRxCallback on_rx,
                  TcpClosedCallback on_closed);
    bool SendTcp(int conn_id, std::span<const uint8_t> data);
    void CloseTcp(int conn_id);
    uint16_t GetTcpLocalPort(int id) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace uims
