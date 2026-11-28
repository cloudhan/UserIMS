// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace uims::ike {

struct EspSaParams {
    uint32_t spi = 0;
    uint16_t encr_id = 0;
    std::vector<uint8_t> encr_key;
    uint16_t integ_id = 0;
    std::vector<uint8_t> auth_key;
};

class EspTunnelSa {
public:
    explicit EspTunnelSa(EspSaParams params);

    bool IsValid(std::string* out_error = nullptr) const;
    uint32_t spi() const { return params_.spi; }

    bool Encapsulate(std::span<const uint8_t> inner_ip_packet,
                     std::vector<uint8_t>* out_esp,
                     std::string* out_error = nullptr);

    bool Decapsulate(std::span<const uint8_t> esp_packet,
                     std::vector<uint8_t>* out_inner_ip,
                     uint8_t* out_next_header = nullptr,
                     std::string* out_error = nullptr);

private:
    bool ReplayCheck(uint32_t seq) const;
    void ReplayCommit(uint32_t seq);

    EspSaParams params_;
    uint32_t tx_seq_ = 0;
    uint32_t rx_highest_seq_ = 0;
    uint64_t rx_bitmap_ = 0;
};

}  // namespace uims::ike
