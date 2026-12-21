// SPDX-License-Identifier: Apache-2.0
#include "uims/engine.h"

#include "uims/carrier_profile.h"
#include "uims/eap_aka.h"
#include "uims/ike/initiator.h"
#include "uims/ims/call_session.h"
#include "uims/ims/ims_client.h"
#include "uims/ims/sms_session.h"
#include "uims/ims/transport_esp.h"
#include "uims/net/transport.h"
#include "uims/netstack.h"

#include <arpa/inet.h>
#include <nlohmann/json.hpp>

#include <time.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstring>
#include <exception>
#include <future>
#include <memory>
#include <string>
#include <vector>

#ifdef __ANDROID__
#include <android/log.h>
#endif

namespace uims {

namespace {

#ifdef __ANDROID__
constexpr const char* kLogTag = "UserImsNative";
#endif

void LogInfo(const std::string& msg) {
#ifdef __ANDROID__
    __android_log_write(ANDROID_LOG_INFO, kLogTag, msg.c_str());
#else
    (void)msg;
#endif
}

void LogWarn(const std::string& msg) {
#ifdef __ANDROID__
    __android_log_write(ANDROID_LOG_WARN, kLogTag, msg.c_str());
#else
    (void)msg;
#endif
}

std::string JsonStr(const nlohmann::json& obj, const char* key, std::string_view def = "") {
    if (!obj.is_object()) return std::string(def);
    const auto it = obj.find(key);
    if (it != obj.end() && it->is_string()) {
        return it->get<std::string>();
    }
    return std::string(def);
}

int JsonInt(const nlohmann::json& obj, const char* key, int def = 0) {
    if (!obj.is_object()) return def;
    const auto it = obj.find(key);
    if (it != obj.end() && it->is_number_integer()) {
        return it->get<int>();
    }
    return def;
}

bool JsonBool(const nlohmann::json& obj, const char* key, bool def = false) {
    if (!obj.is_object()) return def;
    const auto it = obj.find(key);
    if (it != obj.end() && it->is_boolean()) {
        return it->get<bool>();
    }
    return def;
}

std::string MakeErrorJson(std::string_view msg) {
    return nlohmann::json{{"error", msg}}.dump();
}

std::string MakeRawSmsErrorJson(int msg_ref, std::string_view msg) {
    return nlohmann::json{
        {"accepted", false},
        {"message_ref", msg_ref},
        {"sip_code", 0},
        {"error", msg},
    }
        .dump();
}

std::string Trim(std::string_view sv) {
    size_t s = 0;
    while (s < sv.size() && std::isspace(static_cast<unsigned char>(sv[s]))) ++s;
    size_t e = sv.size();
    while (e > s && std::isspace(static_cast<unsigned char>(sv[e - 1]))) --e;
    return std::string(sv.substr(s, e - s));
}

std::string ToLowerAscii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string HexEncode(std::span<const uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0f]);
        out.push_back(kHex[b & 0x0f]);
    }
    return out;
}

bool HexDecode(std::string_view hex, std::vector<uint8_t>* out) {
    out->clear();
    std::string clean = Trim(hex);
    if (clean.empty() || (clean.size() % 2) != 0) return false;
    out->reserve(clean.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < clean.size(); i += 2) {
        const int hi = nib(clean[i]);
        const int lo = nib(clean[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out->push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

bool IsIpLiteral(std::string_view host) {
    std::string s = Trim(host);
    if (s.size() >= 2 && s.front() == '[' && s.back() == ']') {
        s = s.substr(1, s.size() - 2);
    }
    struct in_addr v4{};
    struct in6_addr v6{};
    return inet_pton(AF_INET, s.c_str(), &v4) == 1 ||
           inet_pton(AF_INET6, s.c_str(), &v6) == 1;
}

bool ParseHostPort(std::string_view raw,
                   uint16_t default_port,
                   std::string* out_host,
                   uint16_t* out_port) {
    std::string s = Trim(raw);
    if (s.empty()) return false;
    if (s.front() == '[') {
        const size_t close = s.find(']');
        if (close == std::string::npos) return false;
        *out_host = s.substr(1, close - 1);
        *out_port = default_port;
        if (close + 1 < s.size() && s[close + 1] == ':') {
            int p = std::stoi(s.substr(close + 2));
            if (p <= 0 || p > 65535) return false;
            *out_port = static_cast<uint16_t>(p);
        }
        return !out_host->empty();
    }
    const size_t colon = s.rfind(':');
    if (colon != std::string::npos && s.find(':') == colon) {
        *out_host = s.substr(0, colon);
        try {
            int p = std::stoi(s.substr(colon + 1));
            if (p <= 0 || p > 65535) return false;
            *out_port = static_cast<uint16_t>(p);
        } catch (...) {
            return false;
        }
        return !out_host->empty();
    }
    *out_host = s;
    *out_port = default_port;
    return !out_host->empty();
}

nlohmann::json CallInfoToJson(const ims::CallInfo& call) {
    return nlohmann::json{
        {"id", call.id},
        {"number", call.number},
        {"called", call.called},
        {"direction", call.direction},
        {"state", call.state},
        {"sip_code", call.sip_code},
        {"reason", call.reason},
        {"media_ready", call.media_ready},
        {"codec", call.codec},
    };
}

struct SimIdentityData {
    int sub_id = -1;
    int slot_id = -1;
    std::string sim_state;
    std::string iccid;
    std::string imsi;
    std::string msisdn;
    std::string imei;
    std::string mcc;
    std::string mnc;
    std::string spn;
    std::string gid1;
    std::string smsc;
    std::string isim_impi;
    std::string isim_domain;
    std::string isim_impu;
    bool airplane_mode = false;
};

bool BridgeCallJson(const std::shared_ptr<HostBridge>& bridge,
                    std::string_view path,
                    const nlohmann::json* req,
                    nlohmann::json* out_resp,
                    std::string* out_error) {
    if (!bridge) {
        if (out_error) *out_error = "host bridge is unavailable";
        return false;
    }
    std::string req_str = req ? req->dump() : std::string();
    std::vector<uint8_t> resp_bytes;
    std::string call_err;
    const auto req_span = std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(req_str.data()), req_str.size());
    if (!bridge->Call(path, req_span, &resp_bytes, &call_err)) {
        if (out_error) *out_error = call_err.empty() ? "bridge call failed" : call_err;
        return false;
    }
    if (out_resp) {
        if (resp_bytes.empty()) {
            *out_resp = nlohmann::json::object();
        } else {
            const auto parsed = nlohmann::json::parse(
                resp_bytes.begin(), resp_bytes.end(), nullptr, false);
            if (parsed.is_discarded()) {
                if (out_error) *out_error = "invalid JSON from host bridge";
                return false;
            }
            *out_resp = parsed;
        }
    }
    return true;
}

bool FetchIdentity(const std::shared_ptr<HostBridge>& bridge,
                   SimIdentityData* out,
                   std::string* out_error) {
    nlohmann::json resp;
    if (!BridgeCallJson(bridge, "/identity", nullptr, &resp, out_error)) {
        return false;
    }
    if (!resp.is_object()) {
        if (out_error) *out_error = "invalid /identity JSON payload";
        return false;
    }
    const std::string status = Trim(JsonStr(resp, "status"));
    if (status != "ok") {
        const std::string err = Trim(JsonStr(resp, "error"));
        if (out_error) *out_error = err.empty() ? "SIM identity unavailable" : err;
        return false;
    }
    out->sub_id = JsonInt(resp, "subId", -1);
    out->slot_id = JsonInt(resp, "slotId", -1);
    out->sim_state = Trim(JsonStr(resp, "simState"));
    if (ToLowerAscii(out->sim_state) == "absent") {
        if (out_error) *out_error = "SIM is absent";
        return false;
    }
    out->iccid = Trim(JsonStr(resp, "iccid"));
    out->imsi = Trim(JsonStr(resp, "imsi"));
    out->msisdn = Trim(JsonStr(resp, "msisdn"));
    out->imei = Trim(JsonStr(resp, "imei"));
    out->mcc = Trim(JsonStr(resp, "mcc"));
    out->mnc = Trim(JsonStr(resp, "mnc"));
    out->spn = Trim(JsonStr(resp, "spn"));
    out->gid1 = Trim(JsonStr(resp, "gid1"));
    out->smsc = Trim(JsonStr(resp, "smsc"));
    out->isim_impi = Trim(JsonStr(resp, "isimImpi"));
    out->isim_domain = Trim(JsonStr(resp, "isimDomain"));
    out->isim_impu = Trim(JsonStr(resp, "isimImpu"));
    out->airplane_mode = JsonBool(resp, "airplaneMode", false);

    if ((out->mcc.empty() || out->mnc.empty()) && out->imsi.size() >= 5) {
        out->mcc = out->imsi.substr(0, 3);
        out->mnc = out->imsi.substr(3, 2);
    }
    if (out->imsi.empty()) {
        if (out_error) *out_error = "SIM IMSI is empty";
        return false;
    }
    if (out->mcc.size() != 3 || (out->mnc.size() != 2 && out->mnc.size() != 3)) {
        if (out_error) *out_error = "SIM MCC/MNC unavailable";
        return false;
    }
    return true;
}

AkaAuthResult PerformBridgeAka(const std::shared_ptr<HostBridge>& bridge,
                               std::string_view preferred_app,
                               std::span<const uint8_t> rand16,
                               std::span<const uint8_t> autn16) {
    AkaAuthResult res;
    if (!bridge || rand16.size() != 16 || autn16.size() != 16) {
        return res;
    }
    auto invoke = [&](std::string_view app, AkaAuthResult* out) -> bool {
        nlohmann::json req{
            {"rand", HexEncode(rand16)},
            {"autn", HexEncode(autn16)},
            {"app", app},
        };
        nlohmann::json resp;
        std::string err;
        if (!BridgeCallJson(bridge, "/aka", &req, &resp, &err) || !resp.is_object()) {
            return false;
        }
        const std::string st = ToLowerAscii(Trim(JsonStr(resp, "status")));
        if (st == "ok") {
            if (!HexDecode(JsonStr(resp, "res"), &out->res) ||
                !HexDecode(JsonStr(resp, "ck"), &out->ck) ||
                !HexDecode(JsonStr(resp, "ik"), &out->ik)) {
                return false;
            }
            out->status = AkaAuthResult::Status::kOk;
            return true;
        }
        if (st == "sync_failure") {
            if (!HexDecode(JsonStr(resp, "auts"), &out->auts) || out->auts.empty()) {
                return false;
            }
            out->status = AkaAuthResult::Status::kSyncFailure;
            return true;
        }
        return false;
    };

    if (invoke(preferred_app, &res)) {
        return res;
    }
    if (preferred_app == "isim") {
        // Fallback to USIM if ISIM AKA application failed to respond.
        (void)invoke("usim", &res);
    }
    return res;
}

}  // namespace

struct Engine::ActiveSession {
    std::unique_ptr<ims::CallManager> call_manager;
    std::unique_ptr<ims::SmsSession> sms_session;
    std::string sim_smsc;
    std::atomic<bool> accepting_commands{true};
};

Engine::~Engine() {
    Stop();
}

std::string Engine::Start(std::shared_ptr<HostBridge> bridge, std::string_view config_json) {
    if (!bridge) {
        return MakeErrorJson("host bridge is required");
    }

    EngineConfig cfg;
    if (!config_json.empty()) {
        const auto parsed = nlohmann::json::parse(config_json, nullptr, false);
        if (parsed.is_discarded() || !parsed.is_object()) {
            return MakeErrorJson("invalid config json");
        }
        cfg.device_id = JsonStr(parsed, "device_id", "android-ims");
        if (cfg.device_id.empty()) cfg.device_id = "android-ims";
        cfg.dataplane = ToLowerAscii(Trim(JsonStr(parsed, "dataplane", "netstack")));
        if (cfg.dataplane.empty()) cfg.dataplane = "netstack";
        if (cfg.dataplane != "netstack" && cfg.dataplane != "tun") {
            return MakeErrorJson("unsupported dataplane (expected netstack or tun)");
        }
        cfg.socks5 = Trim(JsonStr(parsed, "socks5"));
        cfg.epdg = Trim(JsonStr(parsed, "epdg"));
        cfg.pcscf_override = Trim(JsonStr(parsed, "pcscf"));
        if (parsed.contains("carrier_profiles")) {
            const auto& cp = parsed["carrier_profiles"];
            if (cp.is_string()) {
                cfg.carrier_profiles_json = cp.get<std::string>();
            } else if (cp.is_object()) {
                cfg.carrier_profiles_json = cp.dump();
            }
        }
        if (parsed.contains("ike_port") && parsed["ike_port"].is_number_integer()) {
            const int p = parsed["ike_port"].get<int>();
            if (p > 0 && p <= 65535) cfg.ike_port = static_cast<uint16_t>(p);
        }
        if (parsed.contains("ims_port") && parsed["ims_port"].is_number_integer()) {
            const int p = parsed["ims_port"].get<int>();
            if (p > 0 && p <= 65535) cfg.ims_port = static_cast<uint16_t>(p);
        }
        cfg.verbose = JsonBool(parsed, "verbose", false);
    }

    std::string state_json;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (running_) {
            return "";
        }
        if (supervisor_thread_.joinable()) {
            // Shouldn't happen when !running_, but avoid std::terminate.
            supervisor_thread_.join();
        }
        stop_requested_.store(false);
        reconnect_requested_.store(false);
        running_ = true;
        bridge_ = std::move(bridge);
        config_ = cfg;
        pending_sms_tokens_.clear();
        cm_registered_ = false;
        cm_msisdn_.clear();

        state_ = EngineState{};
        state_.phase = "starting";
        state_.epdg = cfg.epdg;
        state_.dataplane = "netstack";
        state_.sequence = 1;
        state_json = SerializeStateLocked();

        supervisor_thread_ = std::thread([this]() { RunSupervisor(); });
    }

    EmitEvent("state", state_json);
    LogInfo("native C++ VoWiFi engine started");
    return "";
}

void Engine::Stop() {
    std::thread sup_thread;
    std::shared_ptr<HostBridge> prev_bridge;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!running_ && !supervisor_thread_.joinable()) {
            return;
        }
        stop_requested_.store(true);
        sup_cv_.notify_all();
        sup_thread = std::move(supervisor_thread_);
    }

    if (sup_thread.joinable()) {
        sup_thread.join();
    }

    FailAllPendingCommands("engine stopped");

    std::string idle_json;
    {
        std::lock_guard<std::mutex> lock(mu_);
        prev_bridge = std::move(bridge_);
        running_ = false;
        state_.phase = "idle";
        state_.registered = false;
        state_.ims_ready = false;
        state_.sms_ready = false;
        state_.voice_ready = false;
        state_.tunnel.clear();
        state_.last_error.clear();
        state_.sequence += 1;
        idle_json = SerializeStateLocked();
    }

    SyncSimCallManager(prev_bridge, false, true, "");

    if (prev_bridge) {
        const auto bytes = std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(idle_json.data()), idle_json.size());
        prev_bridge->OnEvent("state", bytes);
    }

    LogInfo("native C++ VoWiFi engine stopped");
}

std::string Engine::GetStateJson() const {
    std::lock_guard<std::mutex> lock(mu_);
    return SerializeStateLocked();
}

void Engine::TriggerReconnect() {
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!running_ || stop_requested_.load()) {
            return;
        }
    }
    reconnect_requested_.store(true);
    sup_cv_.notify_all();
    UpdateState([](EngineState& st) {
        st.phase = "reconnecting";
        st.registered = false;
        st.ims_ready = false;
        st.sms_ready = false;
        st.voice_ready = false;
    });
}

std::string Engine::SendRawSms(std::string_view req_json) {
    const auto parsed = nlohmann::json::parse(req_json, nullptr, false);
    if (parsed.is_discarded() || !parsed.is_object()) {
        return MakeRawSmsErrorJson(0, "invalid raw SMS request JSON");
    }

    const int message_ref = JsonInt(parsed, "message_ref", 0);
    const bool is_retry = JsonBool(parsed, "is_retry", false);
    const std::string smsc = Trim(JsonStr(parsed, "smsc"));
    const std::string format = ToLowerAscii(Trim(JsonStr(parsed, "format", "3gpp")));
    const std::string pdu_hex = Trim(JsonStr(parsed, "pdu_hex"));

    if (!format.empty() && format != "3gpp") {
        return MakeRawSmsErrorJson(message_ref, "unsupported SMS format: " + format);
    }

    std::vector<uint8_t> tpdu;
    if (!HexDecode(pdu_hex, &tpdu) || tpdu.size() < 4) {
        return MakeRawSmsErrorJson(message_ref, "invalid or truncated SMS TPDU hex");
    }

    ims::RawSmsResult sms_res;
    sms_res.message_ref = message_ref;
    std::string post_err;
    const bool posted = PostSessionTask(
        [&](ActiveSession* sess) {
            if (!sess || !sess->sms_session) {
                sms_res.error = "IMS SMS session is not active";
                return;
            }
            const std::string effective_smsc = !sess->sim_smsc.empty() ? sess->sim_smsc : smsc;
            std::string err;
            (void)sess->sms_session->SendRawSms(
                tpdu, effective_smsc, message_ref, is_retry, &sms_res, &err);
            if (!sms_res.accepted && sms_res.error.empty() && !err.empty()) {
                sms_res.error = err;
            }
        },
        25000,
        &post_err);

    if (!posted && sms_res.error.empty()) {
        sms_res.error = post_err.empty() ? "IMS is not registered" : post_err;
    }
    LogInfo("MO SMS result rp_ref=" + std::to_string(sms_res.message_ref) +
            " sip=" + std::to_string(sms_res.sip_code) +
            " accepted=" + (sms_res.accepted ? "1" : "0"));

    return nlohmann::json{
        {"accepted", sms_res.accepted},
        {"message_ref", sms_res.message_ref},
        {"sip_code", sms_res.sip_code},
        {"error", sms_res.error},
    }
        .dump();
}

void Engine::AckSms(int token, int /*message_ref*/, int /*result*/) {
    if (token <= 0) return;
    std::lock_guard<std::mutex> lock(mu_);
    auto it = std::find(pending_sms_tokens_.begin(), pending_sms_tokens_.end(), token);
    if (it != pending_sms_tokens_.end()) {
        pending_sms_tokens_.erase(it);
    }
}

std::string Engine::DialCall(std::string_view number) {
    const std::string num = Trim(number);
    if (num.empty()) {
        return MakeErrorJson("number is required");
    }
    ims::CallInfo call;
    std::string call_err;
    bool ok = false;
    std::string post_err;
    const bool posted = PostSessionTask(
        [&](ActiveSession* sess) {
            if (!sess || !sess->call_manager) {
                call_err = "IMS voice session is not active";
                return;
            }
            ok = sess->call_manager->DialCall(num, &call, &call_err);
        },
        15000,
        &post_err);
    if (!posted) return MakeErrorJson(post_err);
    if (!ok) return MakeErrorJson(call_err.empty() ? "dial failed" : call_err);
    return nlohmann::json{{"call", CallInfoToJson(call)}}.dump();
}

std::string Engine::AnswerCall(std::string_view call_id) {
    const std::string id = Trim(call_id);
    if (id.empty()) {
        return MakeErrorJson("call_id is required");
    }
    ims::CallInfo call;
    std::string call_err;
    bool ok = false;
    std::string post_err;
    const bool posted = PostSessionTask(
        [&](ActiveSession* sess) {
            if (!sess || !sess->call_manager) {
                call_err = "IMS voice session is not active";
                return;
            }
            ok = sess->call_manager->AnswerCall(id, &call, &call_err);
        },
        10000,
        &post_err);
    if (!posted) return MakeErrorJson(post_err);
    if (!ok) return MakeErrorJson(call_err.empty() ? "answer failed" : call_err);
    return nlohmann::json{{"call", CallInfoToJson(call)}}.dump();
}

std::string Engine::HangupCall(std::string_view call_id) {
    const std::string id = Trim(call_id);
    if (id.empty()) {
        return MakeErrorJson("call_id is required");
    }
    std::string call_err;
    bool ok = false;
    std::string post_err;
    const bool posted = PostSessionTask(
        [&](ActiveSession* sess) {
            if (!sess || !sess->call_manager) {
                call_err = "IMS voice session is not active";
                return;
            }
            ok = sess->call_manager->HangupCall(id, &call_err);
        },
        10000,
        &post_err);
    if (!posted) return MakeErrorJson(post_err);
    if (!ok) return MakeErrorJson(call_err.empty() ? "hangup failed" : call_err);
    return "{}";
}

std::string Engine::SendDtmf(std::string_view call_id, int digit) {
    const std::string id = Trim(call_id);
    if (id.empty()) {
        return MakeErrorJson("call_id is required");
    }
    const char ch = (digit >= 0 && digit <= 9) ? static_cast<char>('0' + digit)
                                               : static_cast<char>(digit);
    std::string call_err;
    bool ok = false;
    std::string post_err;
    const bool posted = PostSessionTask(
        [&](ActiveSession* sess) {
            if (!sess || !sess->call_manager) {
                call_err = "IMS voice session is not active";
                return;
            }
            ok = sess->call_manager->SendDtmf(id, ch, &call_err);
        },
        5000,
        &post_err);
    if (!posted) return MakeErrorJson(post_err);
    if (!ok) return MakeErrorJson(call_err.empty() ? "dtmf failed" : call_err);
    return "{}";
}

std::string Engine::OpenCallMedia(std::string_view call_id) {
    const std::string id = Trim(call_id);
    if (id.empty()) {
        return MakeErrorJson("call_id is required");
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    std::string last_err = "call media not ready";
    while (!stop_requested_.load()) {
        {
            std::lock_guard<std::mutex> lock(session_mu_);
            if (active_session_ && active_session_->call_manager &&
                active_session_->accepting_commands.load()) {
                const auto res = active_session_->call_manager->OpenCallMedia(id);
                if (res.ok) {
                    return nlohmann::json{
                        {"handle", res.handle},
                        {"codec", res.codec},
                    }
                        .dump();
                }
                if (!res.error.empty()) {
                    last_err = res.error;
                }
            } else {
                last_err = "IMS voice session is not active";
                break;
            }
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    return MakeErrorJson(last_err);
}

int Engine::ReadCallPcm(int64_t handle, std::span<uint8_t> buf) {
    if (handle <= 0 || buf.empty() || stop_requested_.load()) {
        return -1;
    }

    std::unique_lock<std::mutex> lock(session_mu_);
    if (!active_session_ || !active_session_->call_manager ||
        !active_session_->accepting_commands.load()) {
        return -1;
    }
    ims::CallManager* cm = active_session_->call_manager.get();
    ++active_media_readers_;
    lock.unlock();

    const int n = cm->ReadCallPcm(handle, buf, 200, false);

    lock.lock();
    --active_media_readers_;
    if (active_media_readers_ == 0) {
        session_cv_.notify_all();
    }
    return n;
}

int Engine::WriteCallPcm(int64_t handle, std::span<const uint8_t> buf) {
    if (handle <= 0 || buf.empty() || stop_requested_.load()) {
        return -1;
    }
    int written = -1;
    std::string post_err;
    const bool posted = PostSessionTask(
        [&](ActiveSession* sess) {
            if (!sess || !sess->call_manager) return;
            written = sess->call_manager->WriteCallPcm(handle, buf);
        },
        1000,
        &post_err);
    return posted ? written : -1;
}

void Engine::CloseCallMedia(int64_t handle) {
    if (handle <= 0) return;
    std::string err;
    (void)PostSessionTask(
        [handle](ActiveSession* sess) {
            if (sess && sess->call_manager) {
                sess->call_manager->CloseCallMedia(handle);
            }
        },
        1000,
        &err);
}

void Engine::RunSupervisor() {
    static constexpr std::array<int, 5> kBackoffSecs = {2, 4, 8, 15, 30};
    size_t attempt_idx = 0;

    while (!stop_requested_.load()) {
        reconnect_requested_.store(false);
        bool had_registration = false;
        std::string session_err;
        try {
            RunOneSession(&had_registration, &session_err);
        } catch (const std::exception& ex) {
            session_err = ex.what();
            LogWarn(std::string("RunOneSession exception: ") + session_err);
        } catch (...) {
            session_err = "unknown native exception";
            LogWarn("RunOneSession unknown native exception");
        }

        if (stop_requested_.load()) {
            break;
        }
        if (reconnect_requested_.load()) {
            attempt_idx = 0;
            continue;
        }
        if (had_registration) {
            attempt_idx = 0;
        }

        const int wait_secs = kBackoffSecs[std::min(attempt_idx, kBackoffSecs.size() - 1)];
        if (attempt_idx + 1 < kBackoffSecs.size()) {
            ++attempt_idx;
        }

        const std::string err_msg =
            session_err.empty() ? "VoWiFi session interrupted" : session_err;
        LogWarn("session failed: " + err_msg);
        UpdateState([&](EngineState& st) {
            st.phase = "failed";
            st.registered = false;
            st.ims_ready = false;
            st.sms_ready = false;
            st.voice_ready = false;
            st.tunnel.clear();
            st.last_error = err_msg;
        });

        std::unique_lock<std::mutex> lock(sup_mu_);
        sup_cv_.wait_for(lock, std::chrono::seconds(wait_secs), [&]() {
            return stop_requested_.load() || reconnect_requested_.load();
        });
    }
}

void Engine::RunOneSession(bool* out_had_registration, std::string* out_error) {
    *out_had_registration = false;
    out_error->clear();

    std::shared_ptr<HostBridge> bridge;
    EngineConfig cfg;
    {
        std::lock_guard<std::mutex> lock(mu_);
        bridge = bridge_;
        cfg = config_;
    }
    if (!bridge) {
        *out_error = "host bridge unavailable";
        return;
    }

    auto aborted = [&]() {
        return stop_requested_.load() || reconnect_requested_.load();
    };

    // 1. Read SIM identity & metadata via HostBridge.
    UpdateState([](EngineState& st) {
        st.phase = "sim_ready";
        st.registered = false;
        st.ims_ready = false;
        st.sms_ready = false;
        st.voice_ready = false;
        st.last_error.clear();
    });

    SimIdentityData sim;
    if (!FetchIdentity(bridge, &sim, out_error)) {
        return;
    }
    UpdateState([&](EngineState& st) {
        st.imsi = sim.imsi;
        st.iccid = sim.iccid;
        if (!sim.msisdn.empty()) {
            st.msisdn = sim.msisdn;
        }
    });
    if (aborted()) return;

    std::string mnc3 = sim.mnc;
    while (mnc3.size() < 3) {
        mnc3.insert(mnc3.begin(), '0');
    }

    CarrierCatalog catalog = CarrierCatalog::Builtin();
    if (!cfg.carrier_profiles_json.empty()) {
        std::string cp_err;
        if (!catalog.LoadFromJson(cfg.carrier_profiles_json, /*as_override=*/true, &cp_err)) {
            LogWarn("ignoring invalid carrier_profiles override: " + cp_err);
        }
    }
    const CarrierProfile profile = catalog.Match(SimMatchInput{
        sim.mcc,
        sim.mnc,
        sim.imsi,
        sim.iccid,
        sim.spn,
        sim.gid1,
    });
    LogInfo("carrier profile matched id=" + profile.id);

    // 2. Derive / resolve ePDG IP candidates.
    std::string epdg_host = cfg.epdg;
    if (epdg_host.empty()) {
        epdg_host = !profile.epdg_host.empty()
                        ? profile.epdg_host
                        : CarrierCatalog::DefaultEpdgHost(sim.mcc, sim.mnc);
    }
    UpdateState([&](EngineState& st) {
        st.phase = "epdg_resolving";
        st.carrier_profile = profile.id;
        st.epdg = epdg_host;
    });

    std::vector<std::string> epdg_ips;
    if (IsIpLiteral(epdg_host)) {
        std::string cleaned = epdg_host;
        if (cleaned.size() >= 2 && cleaned.front() == '[' && cleaned.back() == ']') {
            cleaned = cleaned.substr(1, cleaned.size() - 2);
        }
        epdg_ips.push_back(cleaned);
    } else {
        std::string dns_err;
        epdg_ips = net::ResolveEpdg(epdg_host, profile.ecs_subnet, &dns_err, aborted);
        if (aborted()) return;
        if (epdg_ips.empty()) {
            *out_error = dns_err.empty() ? ("ePDG DNS resolution failed for " + epdg_host) : dns_err;
            return;
        }
    }
    LogInfo("ePDG resolved candidates=" + std::to_string(epdg_ips.size()));
    if (aborted()) return;

    // 3. Negotiate IKEv2 SA + EAP-AKA over UDP :4500 (Direct or SOCKS5 relay).
    UpdateState([&](EngineState& st) {
        st.phase = "ike_connecting";
    });

    std::string socks_host;
    uint16_t socks_port = 1080;
    const bool use_socks5 = !cfg.socks5.empty() &&
                            ParseHostPort(cfg.socks5, 1080, &socks_host, &socks_port);
    if (!cfg.socks5.empty() && !use_socks5) {
        *out_error = "invalid socks5 proxy address";
        return;
    }

    std::unique_ptr<net::DirectUdpTransport> direct_tx;
    std::unique_ptr<net::Socks5UdpTransport> socks_tx;
    ike::IkeDatagramTransport* active_tx = nullptr;
    ike::TunnelNegotiationResult neg_res;
    bool ike_connected = false;
    std::string ike_last_err;

    for (const auto& ip : epdg_ips) {
        if (aborted()) return;

        direct_tx.reset();
        socks_tx.reset();
        active_tx = nullptr;

        std::string tx_err;
        std::string local_ip = "0.0.0.0";
        uint16_t local_port = cfg.ike_port;
        if (use_socks5) {
            socks_tx = std::make_unique<net::Socks5UdpTransport>();
            if (!socks_tx->Open(socks_host, socks_port, ip, cfg.ike_port, "", "", &tx_err, 5000, aborted)) {
                ike_last_err = tx_err;
                continue;
            }
            active_tx = socks_tx.get();
        } else {
            direct_tx = std::make_unique<net::DirectUdpTransport>();
            if (!direct_tx->Open(ip, cfg.ike_port, &tx_err)) {
                ike_last_err = tx_err;
                continue;
            }
            local_ip = direct_tx->local_ip();
            local_port = direct_tx->local_port();
            active_tx = direct_tx.get();
        }

        ike::IkeConfig ike_cfg;
        ike_cfg.identity = "0" + sim.imsi + "@nai.epc.mnc" + mnc3 + ".mcc" + sim.mcc + ".3gppnetwork.org";
        ike_cfg.remote_id = profile.ike_remote_id.empty() ? "ims" : profile.ike_remote_id;
        ike_cfg.imei = sim.imei;
        ike_cfg.aka_prime = profile.aka_prime;
        ike_cfg.use_legacy_dh_first = profile.use_legacy_dh_first;
        ike_cfg.local_ip = local_ip;
        ike_cfg.local_port = local_port;
        ike_cfg.remote_ip = ip;
        ike_cfg.remote_port = cfg.ike_port;
        ike_cfg.nat_t_encap = true;
        ike_cfg.should_abort = aborted;
        ike_cfg.umts_auth_cb = [&bridge, &aborted](std::span<const uint8_t> rand16,
                                                   std::span<const uint8_t> autn16) {
            if (aborted()) return AkaAuthResult{};
            return PerformBridgeAka(bridge, "usim", rand16, autn16);
        };

        ike::IkeInitiator initiator(ike_cfg);
        std::string conn_err;
        if (initiator.Connect(*active_tx, &neg_res, &conn_err)) {
            LogInfo("IKEv2 SA established");
            LogInfo("tunnel ready v4=" + std::to_string(!neg_res.inner_ipv4.empty()) +
                    " v6=" + std::to_string(!neg_res.inner_ipv6.empty()) +
                    " pcscf_v4=" + std::to_string(neg_res.pcscf_ipv4.size()) +
                    " pcscf_v6=" + std::to_string(neg_res.pcscf_ipv6.size()));
            ike_connected = true;
            break;
        }
        if (aborted()) return;
        ike_last_err = conn_err;
        LogWarn("IKEv2 attempt failed: " + conn_err);
    }

    if (!ike_connected || !active_tx) {
        *out_error = ike_last_err.empty() ? "IKEv2 SA establishment failed" : ike_last_err;
        return;
    }
    if (aborted()) return;

    // 4. Bring up pure userspace lwIP Netstack + ESP TunnelSession.
    std::string tun_ip = !neg_res.inner_ipv4.empty() ? neg_res.inner_ipv4 : neg_res.inner_ipv6;
    if (tun_ip.empty()) {
        *out_error = "ePDG did not assign inner IPv4 or IPv6 address";
        return;
    }
    UpdateState([&](EngineState& st) {
        st.phase = "ims_registering";
        st.tunnel = tun_ip;
    });

    auto now_ms_fn = []() -> int64_t {
#ifdef CLOCK_BOOTTIME
        struct timespec ts{};
        if (::clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
            return static_cast<int64_t>(ts.tv_sec) * 1000LL +
                   static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
        }
#endif
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
    };

    LwipNetstack netstack;
    ims::TransportEspTable transport_esp;
    net::TunnelSession tunnel;
    std::atomic<bool> ike_peer_deleted{false};
    ike::DpdKeepaliveTracker keepalive(now_ms_fn());

    auto send_outer = [&](std::span<const uint8_t> dgram) -> bool {
        std::string send_err;
        if (active_tx->Send(dgram, &send_err)) {
            keepalive.OnOutboundPacket(now_ms_fn());
            return true;
        }
        return false;
    };

    auto on_ike_control = [&](std::span<const uint8_t> ike_dgram) {
        std::vector<uint8_t> reply;
        bool is_delete = false;
        std::string ctrl_err;
        if (ike::IkeInitiator::HandleInformational(
                neg_res, ike_dgram, &reply, &is_delete, &ctrl_err)) {
            if (!reply.empty()) {
                std::string send_err;
                if (active_tx->Send(reply, &send_err)) {
                    keepalive.OnOutboundPacket(now_ms_fn());
                }
            }
            if (is_delete) {
                ike_peer_deleted.store(true);
            }
        }
    };

    if (!tunnel.Start(neg_res, &netstack, send_outer, on_ike_control, out_error)) {
        return;
    }
    tunnel.SetTransportEsp(&transport_esp);

    auto cleanup_tunnel = [&](bool send_delete) {
        if (send_delete && active_tx) {
            std::vector<uint8_t> del_pkt;
            std::string del_err;
            const uint32_t mid = neg_res.next_message_id++;
            if (ike::IkeInitiator::BuildDeleteIkeRequest(neg_res, mid, &del_pkt, &del_err)) {
                (void)active_tx->Send(del_pkt, &del_err);
            }
        }
        tunnel.Stop();
        if (direct_tx) direct_tx->Close();
        if (socks_tx) socks_tx->Close();
    };

    // 5. Select P-CSCF & Establish Protected IMS Session (TCP -> UDP fallback).
    std::vector<std::string> pcscf_candidates;
    if (!cfg.pcscf_override.empty()) {
        pcscf_candidates.push_back(cfg.pcscf_override);
    } else if (profile.prefer_ipv6_pcscf) {
        if (!neg_res.inner_ipv6.empty() && !neg_res.pcscf_ipv6.empty()) {
            pcscf_candidates = neg_res.pcscf_ipv6;
        } else if (!neg_res.pcscf_ipv4.empty()) {
            pcscf_candidates = neg_res.pcscf_ipv4;
        } else if (!neg_res.pcscf_ipv6.empty()) {
            pcscf_candidates = neg_res.pcscf_ipv6;
        }
    } else if (!neg_res.inner_ipv4.empty() && !neg_res.pcscf_ipv4.empty()) {
        pcscf_candidates = neg_res.pcscf_ipv4;
    } else if (!neg_res.pcscf_ipv6.empty()) {
        pcscf_candidates = neg_res.pcscf_ipv6;
    } else if (!neg_res.pcscf_ipv4.empty()) {
        pcscf_candidates = neg_res.pcscf_ipv4;
    }
    if (pcscf_candidates.empty()) {
        *out_error = "no P-CSCF addresses provided by ePDG";
        cleanup_tunnel(true);
        return;
    }

    std::string ims_domain =
        "ims.mnc" + mnc3 + ".mcc" + sim.mcc + ".3gppnetwork.org";
    std::string impi = sim.imsi + "@" + ims_domain;
    std::string impu = "sip:" + sim.imsi + "@" + ims_domain;
    if (profile.prefer_isim_identity && !sim.isim_impi.empty() && !sim.isim_domain.empty()) {
        ims_domain = sim.isim_domain;
        impi = sim.isim_impi;
        if (!sim.isim_impu.empty()) {
            impu = sim.isim_impu;
        } else {
            impu = "sip:" + impi;
        }
    }

    auto pump_once = [&](int step_ms) {
        const int slice = std::max(1, std::min(step_ms, 15));
        std::vector<uint8_t> dgram;
        std::string recv_err;
        if (active_tx->Recv(&dgram, slice, &recv_err) && !dgram.empty()) {
            std::string tun_err;
            const bool valid = tunnel.OnOuterDatagram(dgram, &tun_err);
            if (valid && !(dgram.size() == 1 && dgram[0] == 0xFF)) {
                keepalive.OnValidPeerPacket(now_ms_fn());
            }
        }
        netstack.PollTimers();
    };

    const std::string ims_aka_app = profile.prefer_isim_aka ? "isim" : "usim";
    std::vector<bool> transports;
    switch (profile.ims_transport) {
        case ImsTransportPref::kTcpFirst:
            transports = {true, false};
            break;
        case ImsTransportPref::kUdpFirst:
            transports = {false, true};
            break;
        case ImsTransportPref::kTcpOnly:
            transports = {true};
            break;
        case ImsTransportPref::kUdpOnly:
            transports = {false};
            break;
    }

    std::unique_ptr<ims::ImsClient> ims_client;
    ims::ImsRegisterResult reg_res;
    std::string ims_last_err;

    for (const auto& pcscf_ip : pcscf_candidates) {
        if (aborted() || ike_peer_deleted.load()) break;
        const bool is_v6 = (pcscf_ip.find(':') != std::string::npos);
        const std::string local_sip_ip =
            (is_v6 && !neg_res.inner_ipv6.empty()) ? neg_res.inner_ipv6 : tun_ip;

        for (bool use_tcp : transports) {
            if (aborted() || ike_peer_deleted.load()) break;
            reg_res = ims::ImsRegisterResult{};

            ims::ImsClientConfig ims_cfg;
            ims_cfg.local_ip = local_sip_ip;
            ims_cfg.pcscf_ip = pcscf_ip;
            ims_cfg.pcscf_port = cfg.ims_port;
            ims_cfg.use_tcp = use_tcp;
            ims_cfg.imsi = sim.imsi;
            ims_cfg.impi = impi;
            ims_cfg.impu = impu;
            ims_cfg.home_domain = ims_domain;
            if (sim.imei.size() == 15) {
                ims_cfg.imei_urn = "urn:gsma:imei:" + sim.imei + "-0";
            } else if (!sim.imei.empty()) {
                ims_cfg.imei_urn = "urn:gsma:imei:" + sim.imei;
            }
            ims_cfg.expires_sec = profile.ims_expires_sec;
            ims_cfg.security_mode = profile.ims_security_mode;
            ims_cfg.ipsec_encryption_algs = profile.ims_ipsec_encryption;
            ims_cfg.user_agent = profile.ims_user_agent;
            ims_cfg.p_access_network_info = profile.p_access_network_info;
            ims_cfg.umts_auth_cb = [&bridge, &ims_aka_app, &aborted](
                                       std::span<const uint8_t> rand16,
                                       std::span<const uint8_t> autn16) {
                if (aborted()) return AkaAuthResult{};
                return PerformBridgeAka(bridge, ims_aka_app, rand16, autn16);
            };
            ims_cfg.pump_io = pump_once;
            ims_cfg.should_abort = aborted;

            auto candidate = std::make_unique<ims::ImsClient>(ims_cfg, &netstack, &transport_esp);
            std::string reg_err;
            if (candidate->Register(&reg_res, &reg_err)) {
                LogInfo(std::string("IMS REGISTER succeeded transport=") +
                        (use_tcp ? "tcp" : "udp"));
                ims_client = std::move(candidate);
                break;
            }
            ims_last_err = reg_err;
            LogWarn(std::string("IMS REGISTER failed transport=") +
                    (use_tcp ? "tcp" : "udp") + " code=" + std::to_string(reg_res.status_code) +
                    " err=" + reg_err);
            // If peer responded with explicit SIP rejection (non-timeout), do not fallback transport.
            if (reg_res.status_code >= 400 && reg_res.status_code != 408) {
                break;
            }
        }
        if (ims_client) break;
    }

    if (!ims_client || !reg_res.registered) {
        *out_error = ims_last_err.empty() ? "IMS registration failed" : ims_last_err;
        cleanup_tunnel(true);
        return;
    }

    *out_had_registration = true;

    // 6. Wire SmsSession + CallManager & announce Registered state + SimCallManager.
    auto session = std::make_unique<ActiveSession>();
    session->sim_smsc = !sim.smsc.empty() ? sim.smsc : profile.smsc_override;
    session->sms_session = std::make_unique<ims::SmsSession>(ims_client.get());
    session->call_manager = std::make_unique<ims::CallManager>(ims_client.get());

    session->sms_session->SetCallbacks(
        [this](const ims::SmsReceivedEvent& ev) {
            const int token = AllocateSmsToken();
            const std::string json = nlohmann::json{
                {"token", token},
                {"format", ev.format},
                {"pdu_hex", ev.pdu_hex},
                {"from", ev.from},
                {"text", ev.text},
                {"rp_ref", ev.rp_ref},
            }
                                         .dump();
            EmitEvent("sms_received", json);
        },
        [this](const ims::SmsStatusReportEvent& ev) {
            const int token = AllocateSmsToken();
            const std::string json = nlohmann::json{
                {"token", token},
                {"format", ev.format},
                {"pdu_hex", ev.pdu_hex},
                {"message_ref", ev.message_ref},
                {"status_code", ev.status_code},
                {"delivery_status", ev.delivery_status},
            }
                                         .dump();
            EmitEvent("sms_status_report", json);
        });

    session->call_manager->SetCallbacks(
        [this](const ims::CallInfo& call) {
            EmitEvent("call_incoming", CallInfoToJson(call).dump());
        },
        [this](const ims::CallInfo& call) {
            EmitEvent("call_state", CallInfoToJson(call).dump());
        });

    ims_client->SetIncomingRequestHandler(
        [&session, &ims_client](const ims::ParsedSipMessage& req) -> ims::SipResponseData {
            LogInfo("inbound SIP request method=" + req.method);
            if (req.method == "MESSAGE") {
                return session->sms_session->HandleIncomingMessage(req);
            }
            if (req.method == "INVITE" || req.method == "ACK" || req.method == "PRACK" ||
                req.method == "BYE" || req.method == "CANCEL") {
                return session->call_manager->HandleIncomingRequest(req);
            }
            if (req.method == "OPTIONS") {
                return ims::SipResponseData{
                    200,
                    "OK",
                    {
                        {"Allow", "INVITE, ACK, CANCEL, BYE, PRACK, OPTIONS, MESSAGE, NOTIFY"},
                        {"Accept", "application/sdp, application/vnd.3gpp.sms"},
                        {"Supported", "100rel"},
                        {"Contact", ims_client->FormatContactHeader()},
                    },
                    "",
                    ""};
            }
            if (req.method == "NOTIFY") {
                return ims::SipResponseData{200, "OK", {}, "", ""};
            }
            ims::SipResponseData resp;
            resp.status_code = 405;
            resp.reason = "Method Not Allowed";
            return resp;
        });

    {
        std::lock_guard<std::mutex> lock(session_mu_);
        active_session_ = session.get();
    }

    const std::string final_msisdn = !reg_res.msisdn.empty() ? reg_res.msisdn : sim.msisdn;
    UpdateState([&](EngineState& st) {
        st.phase = "registered";
        st.registered = true;
        st.ims_ready = true;
        st.sms_ready = true;
        st.voice_ready = true;
        if (!final_msisdn.empty()) {
            st.msisdn = final_msisdn;
        }
        st.last_error.clear();
    });
    LogInfo("native C++ VoWiFi IMS registered");

    SyncSimCallManager(bridge, true, false, final_msisdn);

    // Flush any network-buffered inbound MT SMS via RP-SMMA (best-effort).
    if (!aborted()) {
        std::string smma_err;
        (void)session->sms_session->SendSmma(session->sim_smsc, &smma_err);
    }

    // 7. Steady-state supervisor pump loop (DPD + IMS re-REGISTER + commands).
    const uint32_t granted_ttl = reg_res.granted_expires > 0 ? reg_res.granted_expires : 3600U;
    const int64_t refresh_interval_ms =
        static_cast<int64_t>(std::max<uint32_t>(60U, granted_ttl / 2U)) * 1000LL;
    int64_t next_refresh_ms = now_ms_fn() + refresh_interval_ms;

    while (!aborted() && !ike_peer_deleted.load()) {
        DrainCommands(session.get());
        pump_once(10);
        ims_client->Poll();
        session->sms_session->FlushPendingReports();
        DrainCommands(session.get());

        const int64_t now_ms = now_ms_fn();
        std::vector<uint8_t> ka_pkt;
        std::string ka_err;
        const auto ka_action = keepalive.Tick(now_ms, &neg_res, &ka_pkt, &ka_err);
        if (ka_action == ike::KeepaliveAction::kSendNatKeepalive ||
            ka_action == ike::KeepaliveAction::kSendDpd) {
            (void)active_tx->Send(ka_pkt, &ka_err);
        } else if (ka_action == ike::KeepaliveAction::kDpdTimeout) {
            LogWarn("IKEv2 DPD timed out; reconnecting");
            *out_error = "IKEv2 DPD timeout";
            break;
        }
        if (now_ms >= next_refresh_ms) {
            ims::ImsRegisterResult refresh_res;
            std::string ref_err;
            if (!ims_client->RefreshRegister(&refresh_res, &ref_err)) {
                *out_error = ref_err.empty() ? "IMS re-REGISTER failed" : ref_err;
                break;
            }
            const uint32_t ttl =
                refresh_res.granted_expires > 0 ? refresh_res.granted_expires : granted_ttl;
            next_refresh_ms =
                now_ms_fn() + static_cast<int64_t>(std::max<uint32_t>(60U, ttl / 2U)) * 1000LL;
        }
    }

    // 8. Ordered teardown: stop new commands, wait active media readers, close calls before netstack!
    session->accepting_commands.store(false);
    FailAllPendingCommands("session terminating");

    {
        std::unique_lock<std::mutex> lock(session_mu_);
        session_cv_.wait(lock, [&]() { return active_media_readers_ == 0; });
        active_session_ = nullptr;
    }

    session->call_manager->CloseAll();
    if (stop_requested_.load() && !ike_peer_deleted.load() && !reconnect_requested_.load()) {
        std::string unreg_err;
        (void)ims_client->Unregister(&unreg_err);
    }
    SyncSimCallManager(bridge, false, false, "");

    session->call_manager.reset();
    session->sms_session.reset();
    ims_client.reset();
    cleanup_tunnel(!ike_peer_deleted.load());
    LogWarn("native C++ VoWiFi session ended");
}

void Engine::DrainCommands(ActiveSession* session) {
    for (;;) {
        PendingCommand cmd;
        {
            std::lock_guard<std::mutex> lock(cmd_mu_);
            if (cmd_queue_.empty()) {
                break;
            }
            cmd = std::move(cmd_queue_.front());
            cmd_queue_.pop_front();
        }
        if (session && session->accepting_commands.load()) {
            cmd.run(session);
        } else {
            cmd.fail("IMS session closing");
        }
    }
}

void Engine::FailAllPendingCommands(std::string_view reason) {
    std::deque<PendingCommand> pending;
    {
        std::lock_guard<std::mutex> lock(cmd_mu_);
        pending.swap(cmd_queue_);
    }
    for (auto& cmd : pending) {
        if (cmd.fail) {
            cmd.fail(reason);
        }
    }
}

bool Engine::PostSessionTask(std::function<void(ActiveSession*)> fn,
                             int timeout_ms,
                             std::string* out_error) {
    {
        std::lock_guard<std::mutex> lock(session_mu_);
        if (!active_session_ || !active_session_->accepting_commands.load()) {
            if (out_error) *out_error = "IMS is not registered";
            return false;
        }
    }

    auto done_promise = std::make_shared<std::promise<std::string>>();
    std::future<std::string> done_future = done_promise->get_future();

    {
        std::lock_guard<std::mutex> lock(cmd_mu_);
        cmd_queue_.push_back(PendingCommand{
            [fn = std::move(fn), done_promise](ActiveSession* sess) {
                fn(sess);
                done_promise->set_value("");
            },
            [done_promise](std::string_view err) {
                done_promise->set_value(std::string(err));
            },
        });
    }

    const auto status = done_future.wait_for(std::chrono::milliseconds(timeout_ms));
    if (status != std::future_status::ready) {
        if (out_error) *out_error = "IMS operation timed out";
        return false;
    }
    const std::string err = done_future.get();
    if (!err.empty()) {
        if (out_error) *out_error = err;
        return false;
    }
    return true;
}

void Engine::UpdateState(const std::function<void(EngineState&)>& mutator, bool emit) {
    std::string state_json;
    {
        std::lock_guard<std::mutex> lock(mu_);
        mutator(state_);
        state_.sequence += 1;
        state_json = SerializeStateLocked();
    }
    if (emit) {
        EmitEvent("state", state_json);
    }
}

std::string Engine::SerializeStateLocked() const {
    return nlohmann::json{
        {"phase", state_.phase},
        {"registered", state_.registered},
        {"ims_ready", state_.ims_ready},
        {"sms_ready", state_.sms_ready},
        {"voice_ready", state_.voice_ready},
        {"carrier_profile", state_.carrier_profile},
        {"msisdn", state_.msisdn},
        {"imsi", state_.imsi},
        {"iccid", state_.iccid},
        {"epdg", state_.epdg},
        {"tunnel", state_.tunnel},
        {"dataplane", state_.dataplane},
        {"last_error", state_.last_error},
        {"sequence", state_.sequence},
    }
        .dump();
}

void Engine::EmitEvent(std::string_view event_type, std::string_view payload_json) {
    std::shared_ptr<HostBridge> bridge;
    {
        std::lock_guard<std::mutex> lock(mu_);
        bridge = bridge_;
    }
    if (!bridge) return;
    const auto bytes = std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(payload_json.data()), payload_json.size());
    bridge->OnEvent(event_type, bytes);
}

int Engine::AllocateSmsToken() {
    std::lock_guard<std::mutex> lock(mu_);
    int tok = next_sms_token_++;
    if (next_sms_token_ <= 0) next_sms_token_ = 1;
    if (pending_sms_tokens_.size() >= 32) {
        pending_sms_tokens_.pop_front();
    }
    pending_sms_tokens_.push_back(tok);
    return tok;
}

void Engine::SyncSimCallManager(const std::shared_ptr<HostBridge>& bridge,
                                bool available,
                                bool unregister,
                                std::string_view msisdn) {
    if (!bridge) return;
    std::lock_guard<std::mutex> lock(cm_mu_);
    const std::string msisdn_str(msisdn);
    if (!unregister && cm_registered_ == available && cm_msisdn_ == msisdn_str) {
        return;
    }
    nlohmann::json req{
        {"available", available},
        {"unregister", unregister},
        {"msisdn", msisdn_str},
    };
    nlohmann::json resp;
    std::string err;
    if (BridgeCallJson(bridge, "/telecom/sim-call-manager", &req, &resp, &err)) {
        if (unregister) {
            cm_registered_ = false;
            cm_msisdn_.clear();
        } else {
            cm_registered_ = available;
            cm_msisdn_ = msisdn_str;
        }
    }
}

}  // namespace uims
