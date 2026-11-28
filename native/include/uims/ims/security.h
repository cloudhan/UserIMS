// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace uims::ims {

enum class SecurityMode {
    kRequired,  // Fail closed on 401 without a valid ipsec-3gpp Security-Server
    kOptional,  // Negotiate ipsec-3gpp if offered; permit plain SIP if omitted
    kDisabled,  // Disable sec-agree headers and Transport-Mode ESP
};

struct SecurityProposal {
    uint32_t spi_c = 0;
    uint32_t spi_s = 0;
    uint16_t port_c = 0;
    uint16_t port_s = 0;
    std::vector<std::string> integrity_algs = {"hmac-md5-96", "hmac-sha-1-96"};
    std::vector<std::string> encryption_algs = {"null", "des-ede3-cbc", "aes-cbc"};

    // Generates random distinct non-zero SPIs (>= 256) with valid protected UE ports.
    static bool Generate(uint16_t port_c,
                         uint16_t port_s,
                         SecurityProposal* out_proposal,
                         std::string* out_error = nullptr);

    std::string FormatSecurityClient() const;
    bool SupportsIntegrity(std::string_view alg) const;
    bool SupportsEncryption(std::string_view ealg) const;
};

struct SecurityMechanism {
    std::string raw;
    std::string name;
    std::string alg;
    std::string prot;
    std::string mod;
    std::string ealg;
    uint32_t spi_c = 0;
    uint32_t spi_s = 0;
    uint16_t port_c = 0;
    uint16_t port_s = 0;
    int q_milli = 0;
};

struct SecurityAgreement {
    SecurityMechanism selected;
    std::string verify_value;  // Verbatim Security-Server list for RFC 3329 Security-Verify
};

bool ParseSecurityServer(std::span<const std::string> header_values,
                         const SecurityProposal& proposal,
                         SecurityAgreement* out_agreement,
                         std::string* out_error = nullptr);

// Expands 16-byte AKA CK/IK into Transport-Mode ESP encryption and integrity keys per TS 33.203.
bool ExpandIpsecKeys(std::span<const uint8_t> ck16,
                     std::span<const uint8_t> ik16,
                     std::string_view ealg,
                     std::string_view alg,
                     std::vector<uint8_t>* out_enc_key,
                     std::vector<uint8_t>* out_int_key,
                     std::string* out_error = nullptr);

struct DigestChallenge {
    std::string realm;
    std::string nonce;
    std::string opaque;
    std::string algorithm;
    std::string qop;  // "auth" or empty
    bool stale = false;
};

struct DigestCredentials {
    std::string username;
    std::vector<uint8_t> aka_res;  // Raw USIM RES octets (empty on AUTS resync)
    std::string auts_b64;          // Non-empty only on synchronization failure
    std::string uri;
    std::string method = "REGISTER";
    std::string cnonce;
    uint32_t nc = 1;
};

bool ParseDigestChallenge(std::string_view header_value,
                          DigestChallenge* out_challenge,
                          std::string* out_error = nullptr);

bool DecodeAkaNonce(std::string_view nonce_b64,
                    std::vector<uint8_t>* out_rand16,
                    std::vector<uint8_t>* out_autn16,
                    std::string* out_error = nullptr);

bool BuildDigestAuthorization(const DigestChallenge& challenge,
                              const DigestCredentials& creds,
                              std::string* out_header,
                              std::string* out_error = nullptr);

std::string EncodeBase64(std::span<const uint8_t> data);
bool DecodeBase64Flexible(std::string_view encoded, std::vector<uint8_t>* out);

}  // namespace uims::ims
