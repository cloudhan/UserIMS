// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace uims::ike {

constexpr size_t kIkeHeaderLength = 28;
constexpr uint8_t kIkeMajorVersion = 2;
constexpr uint8_t kIkeMinorVersion = 0;

// Exchange types (RFC 7296)
constexpr uint8_t kExchangeIkeSaInit = 34;
constexpr uint8_t kExchangeIkeAuth = 35;
constexpr uint8_t kExchangeCreateChildSa = 36;
constexpr uint8_t kExchangeInformational = 37;

// Header flags
constexpr uint8_t kFlagResponse = 0x20;
constexpr uint8_t kFlagVersion = 0x10;
constexpr uint8_t kFlagInitiator = 0x08;

// Payload types
constexpr uint8_t kPayloadNone = 0;
constexpr uint8_t kPayloadSA = 33;
constexpr uint8_t kPayloadKE = 34;
constexpr uint8_t kPayloadIDi = 35;
constexpr uint8_t kPayloadIDr = 36;
constexpr uint8_t kPayloadCERT = 37;
constexpr uint8_t kPayloadAUTH = 39;
constexpr uint8_t kPayloadNonce = 40;
constexpr uint8_t kPayloadNotify = 41;
constexpr uint8_t kPayloadDelete = 42;
constexpr uint8_t kPayloadTSi = 44;
constexpr uint8_t kPayloadTSr = 45;
constexpr uint8_t kPayloadSK = 46;
constexpr uint8_t kPayloadCP = 47;
constexpr uint8_t kPayloadEAP = 48;
constexpr uint8_t kPayloadSKF = 53;

// Protocol IDs
constexpr uint8_t kProtoIke = 1;
constexpr uint8_t kProtoEsp = 3;

// ID types
constexpr uint8_t kIdIpv4Addr = 1;
constexpr uint8_t kIdFqdn = 2;
constexpr uint8_t kIdRfc822Addr = 3;
constexpr uint8_t kIdIpv6Addr = 5;
constexpr uint8_t kIdKeyId = 11;

// Transform types
constexpr uint8_t kTransformEncr = 1;
constexpr uint8_t kTransformPrf = 2;
constexpr uint8_t kTransformInteg = 3;
constexpr uint8_t kTransformDh = 4;
constexpr uint8_t kTransformEsn = 5;
constexpr uint16_t kTransformAttrKeyLen = 14;

// Transform IDs
constexpr uint16_t kEncrAesCbc = 12;
constexpr uint16_t kEncrAesGcm16 = 20;

constexpr uint16_t kPrfHmacSha1 = 2;
constexpr uint16_t kPrfAes128Xcbc = 4;
constexpr uint16_t kPrfHmacSha2_256 = 5;
constexpr uint16_t kPrfHmacSha2_384 = 6;

constexpr uint16_t kIntegHmacSha1_96 = 2;
constexpr uint16_t kIntegAesXcbc96 = 5;
constexpr uint16_t kIntegHmacSha2_256_128 = 12;
constexpr uint16_t kIntegHmacSha2_384_192 = 13;

constexpr uint16_t kEsnNo = 0;

// Notify message types
constexpr uint16_t kNotifyNoProposalChosen = 14;
constexpr uint16_t kNotifyInvalidKePayload = 17;
constexpr uint16_t kNotifyAuthenticationFailed = 24;
constexpr uint16_t kNotifyTemporaryFailure = 43;
constexpr uint16_t kNotifyInitialContact = 16384;
constexpr uint16_t kNotifyNatDetectionSourceIp = 16388;
constexpr uint16_t kNotifyNatDetectionDestIp = 16389;
constexpr uint16_t kNotifyCookie = 16390;
constexpr uint16_t kNotifyMobikeSupported = 16396;
constexpr uint16_t kNotifyEapOnlyAuthentication = 16417;
constexpr uint16_t kNotifyIkev2FragSupported = 16430;
constexpr uint16_t kNotifyDeviceIdentity = 41101;

// Configuration Payload (CP) types & attributes (RFC 7296 / 3GPP TS 24.302)
constexpr uint8_t kCfgRequest = 1;
constexpr uint8_t kCfgReply = 2;

constexpr uint16_t kCfgAttrInternalIp4Addr = 1;
constexpr uint16_t kCfgAttrInternalIp4Netmask = 2;
constexpr uint16_t kCfgAttrInternalIp4Dns = 3;
constexpr uint16_t kCfgAttrInternalIp6Addr = 8;
constexpr uint16_t kCfgAttrInternalIp6Dns = 10;
constexpr uint16_t kCfgAttrPcscfIp4Addr = 20;
constexpr uint16_t kCfgAttrPcscfIp6Addr = 21;

struct IkeHeader {
    std::array<uint8_t, 8> initiator_spi{};
    std::array<uint8_t, 8> responder_spi{};
    uint8_t next_payload = kPayloadNone;
    uint8_t version = (kIkeMajorVersion << 4) | kIkeMinorVersion;
    uint8_t exchange = 0;
    uint8_t flags = 0;
    uint32_t message_id = 0;
    uint32_t length = 0;
};

struct IkePayload {
    uint8_t type = kPayloadNone;
    bool critical = false;
    std::vector<uint8_t> body;
};

struct IkeTransform {
    uint8_t type = 0;
    uint16_t id = 0;
    bool has_key_bits = false;
    uint16_t key_bits = 0;
};

struct IkeProposal {
    uint8_t number = 1;
    uint8_t protocol_id = kProtoIke;
    std::vector<uint8_t> spi;
    std::vector<IkeTransform> transforms;
};

struct IkeNotify {
    uint8_t protocol_id = 0;
    uint16_t notify_type = 0;
    std::vector<uint8_t> spi;
    std::vector<uint8_t> data;
};

struct CfgConfigAttributes {
    std::string internal_ipv4;
    std::string internal_ipv4_netmask;
    std::string internal_ipv6;
    uint8_t internal_ipv6_prefix = 64;
    std::vector<std::string> dns_ipv4;
    std::vector<std::string> dns_ipv6;
    std::vector<std::string> pcscf_ipv4;
    std::vector<std::string> pcscf_ipv6;
};

// Packet & Payload Chain
std::vector<uint8_t> MarshalPacket(const IkeHeader& hdr, std::span<const uint8_t> body);
bool ParsePacket(std::span<const uint8_t> packet,
                 IkeHeader* out_hdr,
                 std::span<const uint8_t>* out_body,
                 std::string* out_error);

bool MarshalPayloadChain(std::span<const IkePayload> payloads,
                         uint8_t* out_first_payload,
                         std::vector<uint8_t>* out_bytes,
                         std::string* out_error);
bool ParsePayloadChain(uint8_t first_payload,
                       std::span<const uint8_t> bytes,
                       std::vector<IkePayload>* out_payloads,
                       std::string* out_error);

// SA Proposals
bool MarshalSaPayload(std::span<const IkeProposal> proposals,
                      std::vector<uint8_t>* out_body,
                      std::string* out_error);
bool ParseSaPayload(std::span<const uint8_t> body,
                    std::vector<IkeProposal>* out_proposals,
                    std::string* out_error);

std::vector<IkeProposal> BuildDefaultIkeSaProposals(bool legacy_dh_first);
std::vector<IkeProposal> BuildDefaultEspSaProposals(uint32_t inbound_spi);

// Individual Payloads
IkePayload BuildKePayload(uint16_t dh_group, std::span<const uint8_t> public_key);
bool ParseKePayload(std::span<const uint8_t> body,
                    uint16_t* out_dh_group,
                    std::span<const uint8_t>* out_public_key,
                    std::string* out_error);

IkePayload BuildIdPayload(uint8_t payload_type, uint8_t id_type, std::string_view value);
bool ParseIdPayload(std::span<const uint8_t> body,
                    uint8_t* out_id_type,
                    std::span<const uint8_t>* out_data,
                    std::string* out_error);

IkePayload BuildNotifyPayload(uint16_t notify_type,
                              uint8_t proto_id = 0,
                              std::span<const uint8_t> spi = {},
                              std::span<const uint8_t> data = {});
bool ParseNotifyPayload(std::span<const uint8_t> body, IkeNotify* out, std::string* out_error);

bool BuildDeviceIdentityNotify(std::string_view imei,
                               IkePayload* out_payload,
                               std::string* out_error);

IkePayload BuildDeleteIkePayload();
IkePayload BuildTrafficSelectorAll(uint8_t payload_type);
IkePayload BuildCfgRequestPayload();
bool ParseCfgReplyPayload(std::span<const uint8_t> body,
                          CfgConfigAttributes* out_cfg,
                          std::string* out_error);

std::vector<uint8_t> ComputeNatDetectionHash(std::span<const uint8_t> spi_i,
                                             std::span<const uint8_t> spi_r,
                                             std::span<const uint8_t> ip_bytes,
                                             uint16_t port);

// UDP :4500 Non-ESP marker helpers
std::vector<uint8_t> PrependNonEspMarker(std::span<const uint8_t> ike_packet);
bool IsNonEspIkePacket(std::span<const uint8_t> datagram);
std::span<const uint8_t> StripNonEspMarker(std::span<const uint8_t> datagram);

}  // namespace uims::ike
