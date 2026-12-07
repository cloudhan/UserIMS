// SPDX-License-Identifier: Apache-2.0
#include "uims/net/transport.h"
#include "uims/ike/wire.h"
#include "uims/ims/transport_esp.h"

namespace uims::net {

bool TunnelSession::Start(const ike::TunnelNegotiationResult& negotiated,
                          LwipNetstack* netstack,
                          OuterSendCallback outer_send,
                          ControlCallback on_ike_control,
                          std::string* out_error) {
    Stop();
    if (!netstack || !outer_send) {
        if (out_error) *out_error = "TunnelSession requires non-null netstack and outer_send";
        return false;
    }
    if (negotiated.inner_ipv4.empty() && negotiated.inner_ipv6.empty()) {
        if (out_error) *out_error = "negotiated tunnel has neither IPv4 nor IPv6 address";
        return false;
    }

    auto out_sa = std::make_unique<ike::EspTunnelSa>(negotiated.esp_out);
    auto in_sa = std::make_unique<ike::EspTunnelSa>(negotiated.esp_in);
    if (!out_sa->IsValid(out_error) || !in_sa->IsValid(out_error)) {
        return false;
    }

    netstack_ = netstack;
    outer_send_ = std::move(outer_send);
    on_ike_control_ = std::move(on_ike_control);
    esp_out_ = std::move(out_sa);
    esp_in_ = std::move(in_sa);

    const std::string mask = negotiated.inner_ipv4_netmask.empty()
                                 ? "255.255.255.255"
                                 : negotiated.inner_ipv4_netmask;
    const std::string gw = negotiated.inner_ipv4.empty() ? "" : negotiated.inner_ipv4;

    if (!netstack_->Configure(
            negotiated.inner_ipv4,
            mask,
            gw,
            negotiated.inner_ipv6,
            1280,
            [this](std::span<const uint8_t> inner_ip) {
                if (!active_ || !esp_out_ || !outer_send_) return;
                std::span<const uint8_t> inner_to_tunnel = inner_ip;
                std::vector<uint8_t> transport_esp_pkt;
                if (transport_esp_) {
                    if (!transport_esp_->SealOutboundIp(inner_ip, &transport_esp_pkt)) {
                        return;
                    }
                    inner_to_tunnel = transport_esp_pkt;
                }
                std::vector<uint8_t> esp_pkt;
                if (esp_out_->Encapsulate(inner_to_tunnel, &esp_pkt)) {
                    outer_send_(esp_pkt);
                }
            })) {
        Stop();
        if (out_error) *out_error = "failed to configure lwIP tunnel netif";
        return false;
    }

    active_ = true;
    return true;
}

void TunnelSession::SetTransportEsp(ims::TransportEspTable* table) {
    transport_esp_ = table;
}

bool TunnelSession::OnOuterDatagram(std::span<const uint8_t> datagram, std::string* out_error) {
    if (!active_) {
        if (out_error) *out_error = "TunnelSession not active";
        return false;
    }
    if (datagram.size() == 1 && datagram[0] == 0xFF) {
        return true;
    }
    if (ike::IsNonEspIkePacket(datagram)) {
        if (on_ike_control_) {
            on_ike_control_(datagram);
        }
        return true;
    }
    std::vector<uint8_t> inner_ip;
    if (!esp_in_ || !esp_in_->Decapsulate(datagram, &inner_ip, nullptr, out_error)) {
        return false;
    }
    std::span<const uint8_t> decoded_inner = inner_ip;
    std::vector<uint8_t> unwrapped_ip;
    if (transport_esp_) {
        if (!transport_esp_->OpenInboundIp(inner_ip, &unwrapped_ip)) {
            if (out_error) *out_error = "inner transport ESP rejected packet";
            return false;
        }
        decoded_inner = unwrapped_ip;
    }
    if (netstack_) {
        netstack_->InjectRxPacket(decoded_inner);
    }
    return true;
}

void TunnelSession::Stop() {
    active_ = false;
    transport_esp_ = nullptr;
    esp_out_.reset();
    esp_in_.reset();
    on_ike_control_ = nullptr;
    outer_send_ = nullptr;
    netstack_ = nullptr;
}

}  // namespace uims::net
