// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "uims/netstack.h"

#include <atomic>
#include <cstdint>
#include <deque>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace uims::ims {

// Bidirectional G.711 (PCMA/PCMU) + RFC 4733 DTMF RTP session over LwipNetstack UDP.
class RtpMediaSession {
public:
    explicit RtpMediaSession(LwipNetstack* netstack);
    ~RtpMediaSession();

    RtpMediaSession(const RtpMediaSession&) = delete;
    RtpMediaSession& operator=(const RtpMediaSession&) = delete;

    bool Open(std::string* out_error = nullptr);
    void Close();

    std::string BuildOfferSdp(std::string_view local_ip) const;
    std::string BuildAnswerSdp(std::string_view local_ip) const;
    bool ConfigureRemoteSdp(std::string_view sdp_body, std::string* out_error = nullptr);

    // Encodes 16-bit LE PCM frames (320 bytes = 160 samples = 20 ms) and transmits RTP.
    bool WritePcm(std::span<const uint8_t> pcm_le16, std::string* out_error = nullptr);

    // Pops decoded 16-bit LE PCM audio received from remote RTP; returns byte count (0 if empty, -1 if closed).
    int ReadPcm(std::span<uint8_t> dst);

    bool SendDtmf(char digit, std::string* out_error = nullptr);

    uint16_t local_port() const { return local_port_; }
    bool ready() const;
    std::string codec() const;

private:
    void OnRtpPacket(std::span<const uint8_t> packet);

    LwipNetstack* netstack_ = nullptr;
    int udp_sock_ = -1;
    uint16_t local_port_ = 0;

    mutable std::mutex cfg_mu_;
    bool closed_ = false;
    std::string remote_ip_;
    uint16_t remote_port_ = 0;
    std::string codec_;
    uint8_t payload_type_ = 8;
    uint8_t dtmf_pt_ = 100;

    std::mutex tx_mu_;
    std::vector<int16_t> pending_samples_;
    uint16_t rtp_seq_ = 1;
    uint32_t rtp_ts_ = 0;
    uint32_t rtp_ssrc_ = 0x564f4331U;

    std::mutex rx_mu_;
    std::deque<uint8_t> downlink_pcm_bytes_;
};

// ITU-T G.711 helpers exposed for unit verification.
uint8_t LinearToMuLaw(int16_t pcm);
int16_t MuLawToLinear(uint8_t u);
uint8_t LinearToALaw(int16_t pcm);
int16_t ALawToLinear(uint8_t a);

}  // namespace uims::ims
