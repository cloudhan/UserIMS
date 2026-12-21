// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "uims/eap_aka.h"
#include "uims/ike/crypto_ike.h"
#include "uims/ike/esp.h"
#include "uims/ike/wire.h"

#include <array>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <vector>

namespace uims::ike {

class IkeDatagramTransport {
public:
    virtual ~IkeDatagramTransport() = default;
    virtual bool Send(std::span<const uint8_t> datagram, std::string* out_error) = 0;
    virtual bool Recv(std::vector<uint8_t>* out_datagram, int timeout_ms, std::string* out_error) = 0;
};

struct IkeConfig {
    std::string identity;           // e.g. 031024000000001@nai.epc.mnc240.mcc310.3gppnetwork.org
    std::string remote_id = "ims";  // IDr
    std::string imei;               // optional 15/16 decimal digits for DEVICE_IDENTITY
    bool aka_prime = false;
    bool use_legacy_dh_first = false;
    UmtsAuthCallback umts_auth_cb;

    std::string local_ip = "0.0.0.0";
    uint16_t local_port = 4500;
    std::string remote_ip;
    uint16_t remote_port = 4500;
    bool nat_t_encap = true;
    bool verify_server_cert = false;

    int retransmit_timeout_ms = 3000;
    int max_retransmits = 3;
    std::function<bool()> should_abort;
};

struct TunnelNegotiationResult {
    std::array<uint8_t, 8> ike_spi_i{};
    std::array<uint8_t, 8> ike_spi_r{};
    IkeSuite ike_suite{};
    IkeKeys ike_keys{};
    EspSuite esp_suite{};
    EspSaParams esp_out{};
    EspSaParams esp_in{};
    uint32_t next_message_id = 0;

    std::string inner_ipv4;
    std::string inner_ipv4_netmask;
    std::string inner_ipv6;
    uint8_t inner_ipv6_prefix = 64;
    std::vector<std::string> dns_ipv4;
    std::vector<std::string> dns_ipv6;
    std::vector<std::string> pcscf_ipv4;
    std::vector<std::string> pcscf_ipv6;

    bool nat_detected = false;
    bool peer_supports_frag = false;
};

class IkeInitiator {
public:
    explicit IkeInitiator(IkeConfig cfg);

    bool Connect(IkeDatagramTransport& transport,
                 TunnelNegotiationResult* out_result,
                 std::string* out_error);

    static bool BuildDpdRequest(const TunnelNegotiationResult& session,
                                uint32_t msg_id,
                                std::vector<uint8_t>* out_datagram,
                                std::string* out_error);

    static bool BuildDeleteIkeRequest(const TunnelNegotiationResult& session,
                                      uint32_t msg_id,
                                      std::vector<uint8_t>* out_datagram,
                                      std::string* out_error);

    static bool HandleInformational(const TunnelNegotiationResult& session,
                                    std::span<const uint8_t> datagram,
                                    std::vector<uint8_t>* out_reply_datagram,
                                    bool* out_is_delete,
                                    std::string* out_error);

private:
    IkeConfig cfg_;
};

struct DpdKeepaliveConfig {
    int64_t nat_keepalive_interval_ms = 20000;
    int64_t dpd_interval_ms = 45000;
    int64_t dpd_retry_interval_ms = 10000;
    int max_missed_dpd = 3;
};

enum class KeepaliveAction {
    kNone,
    kSendNatKeepalive,
    kSendDpd,
    kDpdTimeout,
};

class DpdKeepaliveTracker {
public:
    explicit DpdKeepaliveTracker(int64_t now_ms, DpdKeepaliveConfig cfg = {});

    void OnValidPeerPacket(int64_t now_ms);
    void OnOutboundPacket(int64_t now_ms);

    KeepaliveAction Tick(int64_t now_ms,
                         TunnelNegotiationResult* session,
                         std::vector<uint8_t>* out_packet,
                         std::string* out_error);

    bool dpd_in_flight() const { return dpd_in_flight_; }
    int missed_dpd_count() const { return missed_dpd_count_; }

private:
    DpdKeepaliveConfig cfg_{};
    int64_t last_rx_ms_ = 0;
    int64_t last_tx_ms_ = 0;
    int64_t last_dpd_tx_ms_ = 0;
    bool dpd_in_flight_ = false;
    int missed_dpd_count_ = 0;
    std::vector<uint8_t> dpd_packet_;
};

}  // namespace uims::ike
