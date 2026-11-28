// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "uims/ike/wire.h"

#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <vector>

namespace uims::ike {

struct IkeSuite {
    uint16_t encr_id = kEncrAesCbc;
    uint16_t encr_key_bits = 256;
    uint16_t prf_id = kPrfHmacSha2_256;
    uint16_t integ_id = kIntegHmacSha2_256_128;
    uint16_t dh_group = 14;

    bool is_aead() const { return encr_id == kEncrAesGcm16; }
};

struct EspSuite {
    uint16_t encr_id = kEncrAesCbc;
    uint16_t encr_key_bits = 256;
    uint16_t integ_id = kIntegHmacSha2_256_128;
    bool esn = false;

    bool is_aead() const { return encr_id == kEncrAesGcm16; }
};

struct IkeKeys {
    std::vector<uint8_t> sk_d;
    std::vector<uint8_t> sk_ai;
    std::vector<uint8_t> sk_ar;
    std::vector<uint8_t> sk_ei;
    std::vector<uint8_t> sk_er;
    std::vector<uint8_t> sk_pi;
    std::vector<uint8_t> sk_pr;
};

struct ChildKeys {
    std::vector<uint8_t> enc_i;
    std::vector<uint8_t> auth_i;
    std::vector<uint8_t> enc_r;
    std::vector<uint8_t> auth_r;
};

bool IkePrf(uint16_t prf_id,
            std::span<const uint8_t> key,
            std::span<const uint8_t> data,
            std::vector<uint8_t>* out);

bool IkePrfPlus(uint16_t prf_id,
                std::span<const uint8_t> key,
                std::span<const uint8_t> seed,
                size_t out_len,
                std::vector<uint8_t>* out);

bool SelectIkeSuite(std::span<const IkeProposal> peer_proposals,
                    IkeSuite* out_suite,
                    std::string* out_error);

bool SelectEspSuite(std::span<const IkeProposal> peer_proposals,
                    EspSuite* out_suite,
                    uint32_t* out_peer_spi,
                    std::string* out_error);

bool DeriveIkeKeys(const IkeSuite& suite,
                   std::span<const uint8_t> shared_secret,
                   std::span<const uint8_t> ni,
                   std::span<const uint8_t> nr,
                   std::span<const uint8_t> spi_i,
                   std::span<const uint8_t> spi_r,
                   IkeKeys* out_keys,
                   std::string* out_error);

bool DeriveChildKeys(const IkeSuite& ike_suite,
                     std::span<const uint8_t> sk_d,
                     std::span<const uint8_t> ni,
                     std::span<const uint8_t> nr,
                     const EspSuite& esp_suite,
                     ChildKeys* out_keys,
                     std::string* out_error);

bool ProtectSkPacket(const IkeSuite& suite,
                     const IkeKeys& keys,
                     bool is_initiator,
                     const IkeHeader& hdr_template,
                     uint8_t inner_first_payload,
                     std::span<const uint8_t> inner_plain,
                     std::vector<uint8_t>* out_packet,
                     std::string* out_error);

bool UnprotectSkPacket(const IkeSuite& suite,
                       const IkeKeys& keys,
                       bool sender_is_initiator,
                       std::span<const uint8_t> raw_packet,
                       IkeHeader* out_hdr,
                       uint8_t* out_inner_first_payload,
                       std::vector<uint8_t>* out_inner_plain,
                       std::string* out_error);

// RFC 7383 IKEv2 Fragmentation (SKF, payload type 53)
bool ProtectSkfFragments(const IkeSuite& suite,
                         const IkeKeys& keys,
                         bool is_initiator,
                         const IkeHeader& hdr_template,
                         uint8_t inner_first_payload,
                         std::span<const uint8_t> inner_plain,
                         size_t max_frag_plain_bytes,
                         std::vector<std::vector<uint8_t>>* out_packets,
                         std::string* out_error);

class SkfReassembler {
public:
    enum class Status {
        kNeedMore,
        kComplete,
        kError,
    };

    Status AddFragment(const IkeSuite& suite,
                       const IkeKeys& keys,
                       bool sender_is_initiator,
                       std::span<const uint8_t> raw_packet,
                       IkeHeader* out_hdr,
                       uint8_t* out_inner_first_payload,
                       std::vector<uint8_t>* out_reassembled_plain,
                       std::string* out_error);

    void Reset();

private:
    uint32_t msg_id_ = 0;
    uint16_t total_fragments_ = 0;
    uint8_t inner_first_payload_ = kPayloadNone;
    bool initialized_ = false;
    std::map<uint16_t, std::vector<uint8_t>> fragments_;
};

// EAP AUTH payload computation & verification (RFC 7296 §2.15 / §2.16)
bool ComputeInitiatorEapAuth(const IkeSuite& suite,
                             std::span<const uint8_t> msk,
                             std::span<const uint8_t> init_req_packet,
                             std::span<const uint8_t> nr,
                             std::span<const uint8_t> sk_pi,
                             std::span<const uint8_t> idi_body,
                             IkePayload* out_auth_payload,
                             std::string* out_error);

bool VerifyResponderEapAuth(const IkeSuite& suite,
                            std::span<const uint8_t> msk,
                            std::span<const uint8_t> init_resp_packet,
                            std::span<const uint8_t> ni,
                            std::span<const uint8_t> sk_pr,
                            std::span<const uint8_t> idr_body,
                            std::span<const uint8_t> auth_body,
                            std::string* out_error);

bool VerifyResponderCertAuth(const IkeSuite& suite,
                             std::span<const uint8_t> init_resp_packet,
                             std::span<const uint8_t> ni,
                             std::span<const uint8_t> sk_pr,
                             std::span<const uint8_t> idr_body,
                             std::span<const uint8_t> cert_body,
                             std::span<const uint8_t> auth_body,
                             std::string* out_error);

}  // namespace uims::ike
