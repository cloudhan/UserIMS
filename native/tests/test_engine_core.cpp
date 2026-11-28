// SPDX-License-Identifier: Apache-2.0
#include "uims/engine.h"
#include "test_util.h"

#include <nlohmann/json.hpp>

#include <chrono>
#include <condition_variable>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace {

class MockHostBridge final : public uims::HostBridge {
public:
    bool Call(std::string_view path,
              std::span<const uint8_t> req_body,
              std::vector<uint8_t>* out_resp,
              std::string* /*out_error*/) override {
        std::lock_guard<std::mutex> lock(mu);
        calls.emplace_back(
            std::string(path),
            std::string(reinterpret_cast<const char*>(req_body.data()), req_body.size()));

        std::string resp_str;
        if (path == "/identity") {
            identity_cv.notify_all();
            if (!identity_override.empty()) {
                resp_str = identity_override;
            } else {
                resp_str = nlohmann::json{
                    {"status", "error"},
                    {"error", "mock SIM absent"},
                    {"simState", "ABSENT"},
                }
                               .dump();
            }
        } else if (path == "/telecom/sim-call-manager") {
            resp_str = R"({"status":"ok"})";
        } else {
            resp_str = R"({"status":"ok"})";
        }
        if (out_resp) {
            out_resp->assign(resp_str.begin(), resp_str.end());
        }
        return true;
    }

    void OnEvent(std::string_view event_type, std::span<const uint8_t> payload_utf8) override {
        std::lock_guard<std::mutex> lock(mu);
        events.emplace_back(
            std::string(event_type),
            std::string(reinterpret_cast<const char*>(payload_utf8.data()), payload_utf8.size()));
        identity_cv.notify_all();
    }

    bool WaitForIdentityCall() {
        std::unique_lock<std::mutex> lock(mu);
        return identity_cv.wait_for(lock, std::chrono::seconds(2), [&]() {
            for (const auto& [p, _] : calls) {
                if (p == "/identity") return true;
            }
            return false;
        });
    }

    bool WaitForImsiState(std::string_view expected_imsi) {
        std::unique_lock<std::mutex> lock(mu);
        return identity_cv.wait_for(lock, std::chrono::seconds(2), [&]() {
            for (const auto& [ev, body] : events) {
                if (ev == "state") {
                    const auto j = nlohmann::json::parse(body, nullptr, false);
                    if (!j.is_discarded() && j.value("imsi", "") == expected_imsi) {
                        return true;
                    }
                }
            }
            return false;
        });
    }

    std::string identity_override;
    std::mutex mu;
    std::condition_variable identity_cv;
    std::vector<std::pair<std::string, std::string>> calls;
    std::vector<std::pair<std::string, std::string>> events;
};

}  // namespace

int main() {
    auto bridge = std::make_shared<MockHostBridge>();
    uims::Engine engine;

    // Invalid config is rejected cleanly.
    UIMS_CHECK(!engine.Start(bridge, "{bad").empty());

    const std::string start_err = engine.Start(
        bridge, R"({"epdg":"epdg.epc.mnc240.mcc310.pub.3gppnetwork.org","dataplane":"netstack"})");
    UIMS_CHECK(start_err.empty());
    UIMS_CHECK(bridge->WaitForIdentityCall());

    // Idempotent duplicate Start returns empty string.
    UIMS_CHECK(engine.Start(bridge, "{}").empty());

    // Verify state event emitted and dataplane matches schema.
    {
        std::lock_guard<std::mutex> lock(bridge->mu);
        UIMS_CHECK(!bridge->events.empty());
        UIMS_CHECK(bridge->events.front().first == "state");
    }
    const auto state_json = nlohmann::json::parse(engine.GetStateJson());
    UIMS_CHECK(state_json["epdg"] == "epdg.epc.mnc240.mcc310.pub.3gppnetwork.org");
    UIMS_CHECK(state_json["dataplane"] == "netstack");
    UIMS_CHECK(state_json["sequence"].get<uint64_t>() >= 1);

    // Raw SMS without any destination restriction returns unregistered error when IMS is not up.
    {
        const std::string req_cn =
            R"({"token":1,"message_ref":1,"format":"3gpp","pdu_hex":"01000d91685105011032f400000141"})";
        const auto resp_cn = nlohmann::json::parse(engine.SendRawSms(req_cn));
        UIMS_CHECK(resp_cn["accepted"] == false);
        UIMS_CHECK(resp_cn["error"] == "IMS is not registered");

        const std::string req_us =
            R"({"token":2,"message_ref":2,"format":"3gpp","pdu_hex":"01000b915155100021f300000141"})";
        const auto resp_us = nlohmann::json::parse(engine.SendRawSms(req_us));
        UIMS_CHECK(resp_us["accepted"] == false);
        UIMS_CHECK(resp_us["error"] == "IMS is not registered");

        // Malformed hex is rejected locally.
        const auto resp_bad = nlohmann::json::parse(
            engine.SendRawSms(R"({"message_ref":3,"pdu_hex":"zz"})"));
        UIMS_CHECK(resp_bad["accepted"] == false);
        UIMS_CHECK(!resp_bad["error"].get<std::string>().empty());
    }

    // Voice & media guardrails when unregistered.
    UIMS_CHECK(nlohmann::json::parse(engine.DialCall(""))["error"] == "number is required");
    UIMS_CHECK(nlohmann::json::parse(engine.DialCall("+15550100100"))["error"] ==
              "IMS is not registered");
    UIMS_CHECK(nlohmann::json::parse(engine.OpenCallMedia("call-1")).contains("error"));
    std::array<uint8_t, 320> pcm{};
    UIMS_CHECK(engine.ReadCallPcm(1, pcm) == -1);
    UIMS_CHECK(engine.WriteCallPcm(1, pcm) == -1);

    engine.TriggerReconnect();
    engine.AckSms(99, 1, 1);

    engine.Stop();
    {
        std::lock_guard<std::mutex> lock(bridge->mu);
        bool saw_cm_unregister = false;
        for (const auto& [p, body] : bridge->calls) {
            if (p == "/telecom/sim-call-manager") {
                const auto j = nlohmann::json::parse(body, nullptr, false);
                if (!j.is_discarded() && j.value("unregister", false) &&
                    !j.value("available", true)) {
                    saw_cm_unregister = true;
                }
            }
        }
        UIMS_CHECK(saw_cm_unregister);
    }
    const auto idle_json = nlohmann::json::parse(engine.GetStateJson());
    UIMS_CHECK(idle_json["phase"] == "idle");
    UIMS_CHECK(idle_json["registered"] == false);
    UIMS_CHECK(idle_json["ims_ready"] == false);
    UIMS_CHECK(idle_json["sms_ready"] == false);
    UIMS_CHECK(idle_json["voice_ready"] == false);

    // Regression test: /identity with explicit JSON null fields (as emitted by LocalSimBridge)
    // must not throw nlohmann::json::type_error or abort.
    {
        auto null_bridge = std::make_shared<MockHostBridge>();
        null_bridge->identity_override = R"({
            "status": "ok",
            "subId": 1,
            "slotId": 1,
            "simState": "LOADED",
            "iccid": "8901000000000000001",
            "imsi": "310240000000001",
            "msisdn": null,
            "imei": null,
            "mcc": "310",
            "mnc": "240",
            "smsc": null,
            "isimImpi": null,
            "isimDomain": null,
            "isimImpu": null,
            "airplaneMode": false
        })";
        uims::Engine engine2;
        UIMS_CHECK(engine2.Start(null_bridge, R"({"epdg":"127.0.0.1","ike_port":1})").empty());
        UIMS_CHECK(null_bridge->WaitForImsiState("310240000000001"));
        engine2.Stop();
        const auto s2 = nlohmann::json::parse(engine2.GetStateJson());
        UIMS_CHECK(s2["phase"] == "idle");
        UIMS_CHECK(s2["imsi"] == "310240000000001");
    }

    std::cout << "test_engine_core PASSED\n";
    return 0;
}
