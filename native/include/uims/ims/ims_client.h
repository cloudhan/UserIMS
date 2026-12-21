// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "uims/eap_aka.h"
#include "uims/ims/security.h"
#include "uims/ims/transport_esp.h"
#include "uims/libre_bridge.h"
#include "uims/netstack.h"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace uims::ims {

struct ImsClientConfig {
    std::string local_ip;
    std::string pcscf_ip;
    uint16_t pcscf_port = 5060;
    bool use_tcp = true;

    std::string imsi;
    std::string impi;         // IMPI NAI, e.g. 310240000000001@ims.mnc240.mcc310.3gppnetwork.org
    std::string impu;         // Public user identity, e.g. sip:<impi>
    std::string home_domain;  // Registrar domain host
    std::string imei_urn;     // Optional "urn:gsma:imei:..."

    uint32_t expires_sec = 3600;
    SecurityMode security_mode = SecurityMode::kRequired;
    std::vector<std::string> ipsec_encryption_algs;  // Empty = SecurityProposal default
    std::string user_agent = "userims/1";
    std::string p_access_network_info;               // Empty = default IEEE-802.11 PANI
    uint16_t fixed_ue_client_port = 0;  // 0 = random valid port >1024 !=5060/5061
    uint16_t fixed_ue_server_port = 0;

    int tx_timeout_ms = 5000;
    int max_resync_attempts = 2;

    UmtsAuthCallback umts_auth_cb;
    // Drives tunnel ESP & lwIP timers for up to |step_ms| milliseconds.
    std::function<void(int step_ms)> pump_io;
    // Optional cancellation predicate checked during blocking SIP waits.
    std::function<bool()> should_abort;
};

struct ImsRegisterResult {
    bool registered = false;
    uint16_t status_code = 0;
    uint32_t granted_expires = 0;
    std::vector<std::string> associated_uris;
    std::vector<std::string> service_routes;
    std::string msisdn;
    bool ipsec_active = false;
    uint16_t ue_client_port = 0;
    uint16_t ue_server_port = 0;
    uint16_t pcscf_server_port = 0;
    std::string selected_enc_alg;
    std::string selected_int_alg;
};

struct SipResponseData {
    uint16_t status_code = 200;
    std::string reason = "OK";
    std::vector<std::pair<std::string, std::string>> headers;
    std::string content_type;
    std::string body;
};

using IncomingSipRequestHandler =
    std::function<SipResponseData(const ParsedSipMessage& request)>;

class ImsClient {
public:
    ImsClient(ImsClientConfig cfg,
              LwipNetstack* netstack,
              TransportEspTable* transport_esp);
    ~ImsClient();

    ImsClient(const ImsClient&) = delete;
    ImsClient& operator=(const ImsClient&) = delete;

    void SetIncomingRequestHandler(IncomingSipRequestHandler handler);

    bool Register(ImsRegisterResult* out_result, std::string* out_error);
    bool RefreshRegister(ImsRegisterResult* out_result, std::string* out_error);
    bool Unregister(std::string* out_error);

    // Polls netstack timers once and processes incoming server-port SIP requests.
    void Poll();

    // Runtime protected signaling helpers for SMS-over-IP and Voice calls.
    bool SendProtectedRequest(
        std::string_view raw_request,
        ParsedSipMessage* out_response,
        std::string* out_error,
        std::function<void(const ParsedSipMessage&)> on_provisional = nullptr);
    bool SendProtectedOneWay(std::string_view raw_message, std::string* out_error);

    uint32_t NextCSeq() { return next_cseq_++; }
    std::string NewBranch() const;
    std::string preferred_identity() const;
    std::string FormatRouteHeaders() const;
    std::string FormatSecurityHeaders() const;
    std::string FormatContactHeader() const;

    bool is_registered() const { return registered_; }
    bool has_security() const { return has_security_; }
    const ImsClientConfig& config() const { return cfg_; }
    const ImsRegisterResult& last_result() const { return last_result_; }
    LwipNetstack* netstack() const { return netstack_; }
    const std::string& from_tag() const { return from_tag_; }
    uint16_t ue_client_port() const { return ue_client_port_; }
    uint16_t ue_server_port() const { return ue_server_port_; }
    uint16_t pcscf_server_port() const { return pcscf_server_port_; }

private:
    bool SendSipTransactionTcp(uint16_t local_port,
                               uint16_t remote_port,
                               bool reuse_protected_conn,
                               std::string_view raw_request,
                               ParsedSipMessage* out_response,
                               std::string* out_error,
                               std::function<void(const ParsedSipMessage&)> on_provisional = nullptr,
                               int timeout_override_ms = 0,
                               bool honor_abort = true);

    bool SendSipTransactionUdp(uint16_t local_port,
                               uint16_t remote_port,
                               std::string_view raw_request,
                               ParsedSipMessage* out_response,
                               std::string* out_error,
                               std::function<void(const ParsedSipMessage&)> on_provisional = nullptr,
                               int timeout_override_ms = 0,
                               bool honor_abort = true);

    bool SendSipTransaction(uint16_t local_port,
                            uint16_t remote_port,
                            bool reuse_protected_conn,
                            std::string_view raw_request,
                            ParsedSipMessage* out_response,
                            std::string* out_error,
                            std::function<void(const ParsedSipMessage&)> on_provisional = nullptr,
                            int timeout_override_ms = 0,
                            bool honor_abort = true);

    bool ExecuteRegisterFlow(bool is_refresh,
                             bool is_unregister,
                             ImsRegisterResult* out_result,
                             std::string* out_error);

    std::string BuildRegisterMessage(uint32_t cseq,
                                     std::string_view branch,
                                     uint16_t via_port,
                                     uint16_t route_port,
                                     uint16_t contact_port,
                                     uint32_t expires,
                                     std::string_view auth_header,
                                     std::string_view security_client,
                                     std::string_view security_verify) const;

    bool EnsureProtectedEndpoints(uint16_t pcscf_server_port, std::string* out_error);
    void HandleAcceptedData(int conn_id, std::span<const uint8_t> data);
    void HandleProtectedClientUnsolicited();
    void HandleAcceptedUdpRequest(std::string_view src_ip,
                                  uint16_t src_port,
                                  std::span<const uint8_t> data);
    void CleanupSecurityAndSockets();

    ImsClientConfig cfg_;
    LwipNetstack* netstack_ = nullptr;
    TransportEspTable* transport_esp_ = nullptr;
    IncomingSipRequestHandler incoming_handler_;

    bool registered_ = false;
    bool in_client_txn_ = false;
    ImsRegisterResult last_result_{};

    std::string call_id_;
    std::string from_tag_;
    uint32_t next_cseq_ = 1;
    uint32_t requested_expires_ = 3600;

    bool has_security_ = false;
    uint64_t esp_group_id_ = 0;
    std::string security_client_hdr_;
    std::string security_verify_hdr_;
    DigestChallenge last_challenge_{};
    uint32_t auth_nc_ = 1;
    std::vector<uint8_t> cached_res_;
    bool has_cached_challenge_ = false;

    uint16_t ue_client_port_ = 0;
    uint16_t ue_server_port_ = 0;
    uint16_t pcscf_server_port_ = 0;
    int protected_listener_id_ = -1;
    int protected_udp_srv_id_ = -1;
    int protected_client_conn_id_ = -1;
    std::string protected_client_rx_buf_;
    bool protected_client_connected_ = false;
    bool protected_client_closed_ = false;
    std::vector<std::pair<int, std::string>> server_rx_bufs_;
};

std::string FormatSipHostPort(std::string_view host, uint16_t port);
std::string SafeCallIdHost(std::string_view local_ip, std::string_view home_domain);

}  // namespace uims::ims
