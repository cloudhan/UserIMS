// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace uims::ims {
class CallManager;
}

namespace uims {

class HostBridge {
public:
    virtual ~HostBridge() = default;
    // Synchronous control request (e.g. "/identity", "/aka", "/radio",
    // "/telecom/sim-call-manager"). Request/response are UTF-8 JSON bytes.
    virtual bool Call(std::string_view path,
                      std::span<const uint8_t> req_body,
                      std::vector<uint8_t>* out_resp,
                      std::string* out_error) = 0;
    // Asynchronous event pushed to Android ("state", "sms_received",
    // "sms_status_report", "call_incoming", "call_state").
    virtual void OnEvent(std::string_view event_type,
                         std::span<const uint8_t> payload_utf8) = 0;
};

struct EngineConfig {
    std::string device_id = "android-ims";
    std::string dataplane = "netstack";
    std::string socks5;
    std::string epdg;
    std::string pcscf_override;
    std::string carrier_profiles_json;
    uint16_t ike_port = 4500;
    uint16_t ims_port = 5060;
    bool verbose = false;
};

struct EngineState {
    std::string phase = "idle";
    bool registered = false;
    bool ims_ready = false;
    bool sms_ready = false;
    bool voice_ready = false;
    std::string carrier_profile;
    std::string msisdn;
    std::string imsi;
    std::string iccid;
    std::string epdg;
    std::string tunnel;
    std::string dataplane = "netstack";
    std::string last_error;
    uint64_t sequence = 0;
};

// Native C++ UserIMS engine supervising IKEv2/EAP-AKA, Double-ESP, IMS, SMS, and Voice.
class Engine {
public:
    Engine() = default;
    ~Engine();

    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    // Starts the engine with config JSON and HostBridge. Returns JSON error object on
    // invalid input, or empty string on success (matching NativeEngine.start()).
    std::string Start(std::shared_ptr<HostBridge> bridge, std::string_view config_json);
    void Stop();

    std::string GetStateJson() const;
    void TriggerReconnect();

    std::string SendRawSms(std::string_view req_json);
    void AckSms(int token, int message_ref, int result);

    std::string DialCall(std::string_view number);
    std::string AnswerCall(std::string_view call_id);
    std::string HangupCall(std::string_view call_id);
    std::string SendDtmf(std::string_view call_id, int digit);
    std::string OpenCallMedia(std::string_view call_id);
    int ReadCallPcm(int64_t handle, std::span<uint8_t> buf);
    int WriteCallPcm(int64_t handle, std::span<const uint8_t> buf);
    void CloseCallMedia(int64_t handle);

private:
    struct ActiveSession;

    void RunSupervisor();
    void RunOneSession(bool* out_had_registration, std::string* out_error);
    void DrainCommands(ActiveSession* session);
    void FailAllPendingCommands(std::string_view reason);
    bool PostSessionTask(std::function<void(ActiveSession*)> fn,
                         int timeout_ms,
                         std::string* out_error);

    void UpdateState(const std::function<void(EngineState&)>& mutator, bool emit = true);
    std::string SerializeStateLocked() const;
    void EmitEvent(std::string_view event_type, std::string_view payload_json);
    int AllocateSmsToken();

    void SyncSimCallManager(const std::shared_ptr<HostBridge>& bridge,
                            bool available,
                            bool unregister,
                            std::string_view msisdn);

    mutable std::mutex mu_;
    bool running_ = false;
    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> reconnect_requested_{false};
    std::shared_ptr<HostBridge> bridge_;
    EngineConfig config_{};
    EngineState state_{};
    int next_sms_token_ = 1;
    std::deque<int> pending_sms_tokens_;
    std::mutex cm_mu_;
    bool cm_registered_ = false;
    std::string cm_msisdn_;

    std::mutex sup_mu_;
    std::condition_variable sup_cv_;
    std::thread supervisor_thread_;

    std::mutex cmd_mu_;
    struct PendingCommand {
        std::function<void(ActiveSession*)> run;
        std::function<void(std::string_view)> fail;
    };
    std::deque<PendingCommand> cmd_queue_;

    mutable std::mutex session_mu_;
    std::condition_variable session_cv_;
    ActiveSession* active_session_ = nullptr;
    int active_media_readers_ = 0;
};

}  // namespace uims
