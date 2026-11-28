// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <vector>

namespace uims::ims {

// 3GPP TS 33.203 Transport-Mode ESP SA configuration (4 unidirectional SAs).
struct TransportEspConfig {
    std::string local_ip;
    std::string remote_ip;
    std::string encryption_alg;  // "null", "aes-cbc", "des-ede3-cbc"
    std::string integrity_alg;   // "hmac-md5-96", "hmac-sha-1-96"

    uint32_t ue_client_spi = 0;
    uint32_t ue_server_spi = 0;
    uint32_t pcscf_client_spi = 0;
    uint32_t pcscf_server_spi = 0;

    uint16_t ue_client_port = 0;
    uint16_t ue_server_port = 0;
    uint16_t pcscf_client_port = 0;
    uint16_t pcscf_server_port = 0;

    std::vector<uint8_t> enc_key;
    std::vector<uint8_t> int_key;
};

// Pure userspace TS 33.203 Transport-Mode ESP processor over inner IPv4/IPv6 L3 packets.
class TransportEspTable {
public:
    TransportEspTable() = default;
    ~TransportEspTable();

    TransportEspTable(const TransportEspTable&) = delete;
    TransportEspTable& operator=(const TransportEspTable&) = delete;

    bool Install(const TransportEspConfig& cfg,
                 uint64_t* out_group_id = nullptr,
                 std::string* out_error = nullptr);
    void RemoveGroup(uint64_t group_id);
    void CloseAll();
    bool HasActiveSAs() const;

    // Wraps matching outbound L4 flows in Transport-Mode ESP; unmatched flows pass through.
    // Returns false (drop) if a matching flow fails encryption/integrity sealing.
    bool SealOutboundIp(std::span<const uint8_t> ip_packet,
                        std::vector<uint8_t>* out_packet) const;

    // Unwraps inbound ESP matching installed SPIs and verifies replay + ICV + port policy.
    // Fails closed (returns false) for plaintext TCP/UDP matching any installed inbound SA flow.
    bool OpenInboundIp(std::span<const uint8_t> ip_packet,
                       std::vector<uint8_t>* out_packet) const;

private:
    struct OutboundSa;
    struct InboundSa;

    mutable std::mutex mu_;
    uint64_t next_group_id_ = 1;
    std::vector<std::shared_ptr<OutboundSa>> outbound_;
    std::vector<std::shared_ptr<InboundSa>> inbound_;
};

}  // namespace uims::ims
