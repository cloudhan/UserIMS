// SPDX-License-Identifier: Apache-2.0
#include "uims/eap_aka.h"

#include "hostap_shim.h"

extern "C" {
#include "includes.h"
#include "common.h"
#include "eap_peer/eap_config.h"
#include "eap_peer/eap_i.h"
#include "eap_peer/eap_methods.h"
#include "utils/wpabuf.h"

int eap_peer_aka_register(void);
int eap_peer_aka_prime_register(void);
}

#include <algorithm>
#include <cstring>
#include <mutex>

namespace uims {

namespace {

std::once_flag g_eap_register_once;

void EnsureMethodsRegistered() {
    std::call_once(g_eap_register_once, []() {
        eap_peer_aka_register();
        eap_peer_aka_prime_register();
    });
}

}  // namespace

struct EapAkaPeer::Impl {
    std::string identity;
    bool aka_prime = false;
    UmtsAuthCallback umts_auth_cb;

    eap_peer_config config{};
    eap_sm sm{};
    uims_scard_ctx scard_ctx{};
    const eap_method* method = nullptr;
    void* priv = nullptr;

    static int OnUmtsAuth(void* user_ctx,
                          const uint8_t* rand16,
                          const uint8_t* autn16,
                          uint8_t* res,
                          size_t* res_len,
                          uint8_t* ik16,
                          uint8_t* ck16,
                          uint8_t* auts14) {
        auto* self = static_cast<Impl*>(user_ctx);
        if (!self || !self->umts_auth_cb) {
            return -1;
        }
        AkaAuthResult r = self->umts_auth_cb(
            std::span<const uint8_t>(rand16, 16),
            std::span<const uint8_t>(autn16, 16));
        if (r.status == AkaAuthResult::Status::kSyncFailure) {
            if (r.auts.size() != 14) {
                return -1;
            }
            std::copy_n(r.auts.data(), 14, auts14);
            return -2;
        }
        if (r.status != AkaAuthResult::Status::kOk) {
            return -1;
        }
        if (r.res.empty() || r.res.size() > 16 || r.ik.size() != 16 || r.ck.size() != 16) {
            return -1;
        }
        std::copy(r.res.begin(), r.res.end(), res);
        *res_len = r.res.size();
        std::copy_n(r.ik.data(), 16, ik16);
        std::copy_n(r.ck.data(), 16, ck16);
        return 0;
    }

    Impl(std::string id, bool prime, UmtsAuthCallback cb)
        : identity(std::move(id)), aka_prime(prime), umts_auth_cb(std::move(cb)) {
        EnsureMethodsRegistered();

        scard_ctx.fn = &Impl::OnUmtsAuth;
        scard_ctx.user_ctx = this;

        config.identity = reinterpret_cast<u8*>(identity.empty() ? nullptr : identity.data());
        config.identity_len = identity.size();
        config.pcsc = const_cast<char*>("1");

        sm.eapol_ctx = &config;
        sm.scard_ctx = &scard_ctx;
        sm.identity = config.identity;
        sm.identity_len = config.identity_len;

        method = eap_peer_get_eap_method(
            EAP_VENDOR_IETF,
            aka_prime ? EAP_TYPE_AKA_PRIME : EAP_TYPE_AKA);
        if (method && method->init) {
            priv = method->init(&sm);
        }
    }

    ~Impl() {
        if (method && method->deinit && priv) {
            method->deinit(&sm, priv);
            priv = nullptr;
        }
    }
};

EapAkaPeer::EapAkaPeer(std::string identity, bool aka_prime, UmtsAuthCallback umts_auth_cb)
    : impl_(std::make_unique<Impl>(std::move(identity), aka_prime, std::move(umts_auth_cb))) {}

EapAkaPeer::~EapAkaPeer() = default;

EapAkaStepResult EapAkaPeer::ProcessRequest(std::span<const uint8_t> eap_request) {
    EapAkaStepResult out;
    if (!impl_->method || !impl_->priv) {
        out.error = "EAP-AKA method not initialized";
        return out;
    }
    if (eap_request.empty()) {
        out.error = "empty EAP request";
        return out;
    }

    // RFC 3748 EAP-Request/Identity (Code=1, Type=1): handled before method dispatch
    // because responders (including strongSwan) may query identity before EAP-AKA.
    if (eap_request.size() >= 5 && eap_request[0] == 1 && eap_request[4] == 1) {
        const size_t total_len = 5U + impl_->identity.size();
        if (total_len > 65535U) {
            out.error = "EAP identity too long";
            return out;
        }
        out.response.reserve(total_len);
        out.response.push_back(2);  // EAP Response
        out.response.push_back(eap_request[1]);
        out.response.push_back(static_cast<uint8_t>((total_len >> 8) & 0xff));
        out.response.push_back(static_cast<uint8_t>(total_len & 0xff));
        out.response.push_back(1);  // Type = Identity
        out.response.insert(out.response.end(),
                            impl_->identity.begin(), impl_->identity.end());
        out.ok = true;
        return out;
    }

    struct wpabuf* req_buf = wpabuf_alloc_copy(eap_request.data(), eap_request.size());
    if (!req_buf) {
        out.error = "wpabuf allocation failed";
        return out;
    }

    struct eap_method_ret ret{};
    struct wpabuf* resp_buf = impl_->method->process(&impl_->sm, impl_->priv, &ret, req_buf);
    wpabuf_free(req_buf);

    out.ignored = ret.ignore;
    out.method_done = (ret.methodState == METHOD_DONE);
    out.success_decision = (ret.decision == DECISION_COND_SUCC ||
                            ret.decision == DECISION_UNCOND_SUCC);

    if (resp_buf) {
        const auto* ptr = static_cast<const uint8_t*>(wpabuf_head(resp_buf));
        out.response.assign(ptr, ptr + wpabuf_len(resp_buf));
        wpabuf_free(resp_buf);
    }

    if (impl_->method->isKeyAvailable &&
        impl_->method->isKeyAvailable(&impl_->sm, impl_->priv)) {
        size_t msk_len = 0;
        u8* msk = impl_->method->getKey(&impl_->sm, impl_->priv, &msk_len);
        if (msk && msk_len > 0) {
            out.msk.assign(msk, msk + msk_len);
            os_free(msk);
            out.key_available = true;
        }
        if (impl_->method->get_emsk) {
            size_t emsk_len = 0;
            u8* emsk = impl_->method->get_emsk(&impl_->sm, impl_->priv, &emsk_len);
            if (emsk && emsk_len > 0) {
                out.emsk.assign(emsk, emsk + emsk_len);
                os_free(emsk);
            }
        }
    }

    if (ret.ignore || (!resp_buf && ret.decision == DECISION_FAIL)) {
        out.ok = false;
        out.error = "EAP-AKA rejected or failed";
        return out;
    }

    out.ok = true;
    return out;
}

}  // namespace uims
