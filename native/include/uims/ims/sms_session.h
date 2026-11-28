// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "uims/ims/ims_client.h"

#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace uims::ims {

struct ParsedRpdu {
    uint8_t msg_type = 0;  // 0=MO RP-DATA, 1=MT RP-DATA, 2/3=RP-ACK, 4/5=RP-ERROR, 6=RP-SMMA
    uint8_t rp_ref = 0;
    std::vector<uint8_t> orig_address;
    std::vector<uint8_t> dest_address;
    std::vector<uint8_t> tpdu;
    uint8_t cause = 0;
};

struct RawSmsResult {
    bool accepted = false;
    int message_ref = 0;
    int sip_code = 0;
    std::string error;
};

struct SmsReceivedEvent {
    std::string format = "3gpp";
    std::string pdu_hex;
    std::string from;
    std::string text;
    int rp_ref = 0;
};

struct SmsStatusReportEvent {
    std::string format = "3gpp";
    std::string pdu_hex;
    int message_ref = 0;
    int status_code = 0;
    std::string delivery_status;
};

// 3GPP TS 24.011 / TS 23.040 wire helpers.
bool EncodeBcdAddress(std::string_view number, std::vector<uint8_t>* out);
std::string DecodeBcdAddress(std::span<const uint8_t> bcd);

bool BuildRpDataMo(uint8_t rp_ref,
                   std::string_view smsc,
                   std::span<const uint8_t> tpdu,
                   std::vector<uint8_t>* out_rpdu,
                   std::string* out_error = nullptr);
bool ParseRpdu(std::span<const uint8_t> rpdu,
               ParsedRpdu* out,
               std::string* out_error = nullptr);
std::vector<uint8_t> BuildRpAckMo(uint8_t rp_ref);
std::vector<uint8_t> BuildRpErrorMo(uint8_t rp_ref, uint8_t cause);
std::string BuildAndroidPduHex(std::span<const uint8_t> smsc_octets,
                               std::span<const uint8_t> tpdu);

// Handles 3GPP TS 24.341 SMS-over-IP MO/MT signaling over ImsClient.
class SmsSession {
public:
    using SmsReceivedCallback = std::function<void(const SmsReceivedEvent&)>;
    using SmsStatusCallback = std::function<void(const SmsStatusReportEvent&)>;

    explicit SmsSession(ImsClient* ims_client);

    void SetCallbacks(SmsReceivedCallback on_sms, SmsStatusCallback on_status);

    bool SendRawSms(std::span<const uint8_t> tpdu,
                    std::string_view smsc,
                    int requested_msg_ref,
                    bool is_retry,
                    RawSmsResult* out_result,
                    std::string* out_error = nullptr);

    bool SendSmma(std::string_view smsc, std::string* out_error = nullptr);

    // Processes inbound SIP MESSAGE carrying application/vnd.3gpp.sms.
    SipResponseData HandleIncomingMessage(const ParsedSipMessage& req);

    // Transmits any queued RP-ACK / RP-ERROR uplink MESSAGE after 200 OK.
    void FlushPendingReports();

private:
    std::string BuildSipMessage(std::string_view psi,
                                std::span<const uint8_t> rpdu,
                                std::string_view in_reply_to,
                                bool is_ack_report) const;

    ImsClient* ims_client_ = nullptr;
    uint8_t next_rp_ref_ = 1;
    SmsReceivedCallback on_sms_;
    SmsStatusCallback on_status_;
    std::vector<std::string> pending_reports_;
};

}  // namespace uims::ims
