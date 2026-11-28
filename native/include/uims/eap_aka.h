// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace uims {

struct AkaAuthResult {
    enum class Status {
        kOk,
        kSyncFailure,
        kError,
    };

    Status status = Status::kError;
    std::vector<uint8_t> res;
    std::vector<uint8_t> ck;
    std::vector<uint8_t> ik;
    std::vector<uint8_t> auts;
};

using UmtsAuthCallback = std::function<AkaAuthResult(std::span<const uint8_t> rand16,
                                                     std::span<const uint8_t> autn16)>;

struct EapAkaStepResult {
    bool ok = false;
    bool ignored = false;
    bool key_available = false;
    bool method_done = false;
    bool success_decision = false;
    std::vector<uint8_t> response;
    std::vector<uint8_t> msk;
    std::vector<uint8_t> emsk;
    std::string error;
};

// Wraps hostap's BSD-3-Clause EAP-AKA / EAP-AKA' peer state machine.
class EapAkaPeer {
public:
    EapAkaPeer(std::string identity, bool aka_prime, UmtsAuthCallback umts_auth_cb);
    ~EapAkaPeer();

    EapAkaPeer(const EapAkaPeer&) = delete;
    EapAkaPeer& operator=(const EapAkaPeer&) = delete;

    // Processes an incoming EAP-Request packet (including 4-byte EAP header) and
    // returns the corresponding EAP-Response plus derived MSK/EMSK when ready.
    EapAkaStepResult ProcessRequest(std::span<const uint8_t> eap_request);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace uims
