// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "uims/ims/ims_client.h"
#include "uims/ims/rtp_media.h"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace uims::ims {

struct CallInfo {
    std::string id;
    std::string number;
    std::string called;
    std::string direction;  // "outgoing" | "incoming"
    std::string state;      // "dialing" | "ringing" | "early_media" | "active" | "ended" | "failed"
    int sip_code = 0;
    std::string reason;
    bool media_ready = false;
    std::string codec;
};

struct OpenMediaResult {
    bool ok = false;
    int64_t handle = 0;
    std::string codec;
    std::string error;
};

class CallManager {
public:
    using CallEventCallback = std::function<void(const CallInfo&)>;

    explicit CallManager(ImsClient* ims_client);
    ~CallManager();

    void SetCallbacks(CallEventCallback on_incoming, CallEventCallback on_state);

    bool DialCall(std::string_view number, CallInfo* out_call, std::string* out_error = nullptr);
    bool AnswerCall(std::string_view call_id, CallInfo* out_call, std::string* out_error = nullptr);
    bool HangupCall(std::string_view call_id, std::string* out_error = nullptr);
    bool SendDtmf(std::string_view call_id, char digit, std::string* out_error = nullptr);

    OpenMediaResult OpenCallMedia(std::string_view call_id);
    int ReadCallPcm(int64_t handle, std::span<uint8_t> buf, int timeout_ms = 200, bool allow_pump = false);
    int WriteCallPcm(int64_t handle, std::span<const uint8_t> buf);
    void CloseCallMedia(int64_t handle);
    void CloseAll();

    // Handles inbound SIP INVITE / PRACK / ACK / BYE / CANCEL.
    SipResponseData HandleIncomingRequest(const ParsedSipMessage& req);

    bool GetCall(std::string_view call_id, CallInfo* out_call) const;

private:
    struct CallRecord {
        CallInfo info;
        std::string remote_uri;
        std::string from_hdr;
        std::string to_hdr;
        std::string via_hdr;
        std::string remote_sdp;
        std::string last_prack_rseq;
        uint32_t invite_cseq = 0;
        std::shared_ptr<RtpMediaSession> media;
    };

    std::string BuildInvite(const CallRecord& rec, std::string_view sdp) const;
    std::string BuildPrack(const CallRecord& rec, std::string_view rseq, uint32_t cseq_num) const;
    std::string BuildInDialogRequest(const CallRecord& rec, std::string_view method) const;
    void PublishState(CallEventCallback cb, const CallInfo& info);

    ImsClient* ims_client_ = nullptr;
    CallEventCallback on_incoming_;
    CallEventCallback on_state_;

    mutable std::mutex mu_;
    std::map<std::string, std::shared_ptr<CallRecord>> calls_;
    int64_t next_media_handle_ = 1;
    std::map<int64_t, std::shared_ptr<RtpMediaSession>> media_handles_;
};

}  // namespace uims::ims
