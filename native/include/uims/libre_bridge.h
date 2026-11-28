// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace uims::ims {

struct ParsedSipSummary {
    bool ok = false;
    bool is_request = false;
    uint16_t status_code = 0;
    std::string method;
    std::string reason;
    std::string call_id;
    uint32_t cseq_num = 0;
    std::string cseq_method;
    std::string content_type;
    std::string body;
    std::string error;
};

struct RtpPacketView {
    bool ok = false;
    uint8_t pt = 0;
    bool marker = false;
    uint16_t seq = 0;
    uint32_t ts = 0;
    uint32_t ssrc = 0;
    std::vector<uint8_t> payload;
    std::string error;
};

struct ParsedSipHeader {
    std::string name;
    std::string value;
};

struct ParsedSipMessage {
    bool ok = false;
    bool is_request = false;
    uint16_t status_code = 0;
    std::string method;
    std::string request_uri;
    std::string reason;
    std::string call_id;
    uint32_t cseq_num = 0;
    std::string cseq_method;
    std::string from_raw;
    std::string from_tag;
    std::string to_raw;
    std::string to_tag;
    std::string via_raw;
    std::string content_type;
    std::string body;
    std::vector<ParsedSipHeader> headers;
    std::string error;

    std::string GetHeader(std::string_view name) const;
    std::vector<std::string> GetHeaders(std::string_view name) const;
};

// Ensures baresip/re (libre) is initialized once per process.
void EnsureLibreInit();

// Decodes a SIP request or response purely from memory via libre sip_msg_decode.
ParsedSipSummary DecodeSipMessage(std::string_view raw_sip);

// Full SIP header/body decode via libre sip_msg_decode.
ParsedSipMessage DecodeSipMessageFull(std::string_view raw_sip);

// Encodes an RFC 4566 SDP offer containing PCMU (0) and telephone-event (101).
bool BuildSampleSdpOffer(std::string_view local_ip,
                         uint16_t rtp_port,
                         std::string* out_sdp,
                         std::string* out_error);

// Encodes and decodes an RTP packet purely in memory via libre rtp_encode/rtp_decode.
bool EncodeRtpPacket(uint8_t pt,
                     bool marker,
                     uint16_t seq,
                     uint32_t ts,
                     uint32_t ssrc,
                     std::span<const uint8_t> payload,
                     std::vector<uint8_t>* out_packet);

RtpPacketView DecodeRtpPacket(std::span<const uint8_t> packet);

}  // namespace uims::ims
