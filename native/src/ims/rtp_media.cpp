// SPDX-License-Identifier: Apache-2.0
#include "uims/ims/rtp_media.h"
#include "uims/crypto.h"
#include "uims/libre_bridge.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstring>
#include <sstream>

namespace uims::ims {

namespace {

constexpr size_t kRtpSamplesPerFrame = 160;
constexpr size_t kMaxDownlinkBytes = 160U * 2U * 64U;

std::string ToUpperAscii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return out;
}

std::string Trim(std::string_view sv) {
    size_t s = 0;
    while (s < sv.size() && (sv[s] == ' ' || sv[s] == '\t' || sv[s] == '\r' || sv[s] == '\n')) ++s;
    size_t e = sv.size();
    while (e > s && (sv[e - 1] == ' ' || sv[e - 1] == '\t' || sv[e - 1] == '\r' || sv[e - 1] == '\n')) --e;
    return std::string(sv.substr(s, e - s));
}

int DtmfEventCode(char digit) {
    if (digit >= '0' && digit <= '9') return digit - '0';
    if (digit == '*') return 10;
    if (digit == '#') return 11;
    if (digit >= 'A' && digit <= 'D') return 12 + (digit - 'A');
    if (digit >= 'a' && digit <= 'd') return 12 + (digit - 'a');
    return -1;
}

}  // namespace

uint8_t LinearToMuLaw(int16_t pcm) {
    constexpr int kBias = 0x84;
    constexpr int kClip = 32635;
    int sign = (pcm < 0) ? 0x80 : 0;
    int sample = pcm;
    if (sample < 0) sample = (sample == -32768) ? 32767 : -sample;
    if (sample > kClip) sample = kClip;
    sample += kBias;

    int exp = 7;
    for (int mask = 0x4000; (sample & mask) == 0 && exp > 0; mask >>= 1) {
        --exp;
    }
    const int mant = (sample >> (exp + 3)) & 0x0f;
    return static_cast<uint8_t>(~(sign | (exp << 4) | mant));
}

int16_t MuLawToLinear(uint8_t u) {
    u = static_cast<uint8_t>(~u);
    int t = ((u & 0x0f) << 3) + 0x84;
    t <<= ((u & 0x70) >> 4);
    return static_cast<int16_t>((u & 0x80) ? (0x84 - t) : (t - 0x84));
}

uint8_t LinearToALaw(int16_t pcm) {
    int sign = (~pcm >> 8) & 0x80;
    int sample = pcm;
    if (sample < 0) {
        sample = (sample == -32768) ? 32767 : -sample;
    } else {
        sign = 0x80;
    }
    if (sample > 32635) sample = 32635;

    uint8_t comp = 0;
    if (sample >= 256) {
        int exp = 7;
        for (int mask = 0x4000; (sample & mask) == 0 && exp > 1; mask >>= 1) {
            --exp;
        }
        const int mant = (sample >> (exp + 3)) & 0x0f;
        comp = static_cast<uint8_t>((exp << 4) | mant);
    } else {
        comp = static_cast<uint8_t>(sample >> 4);
    }
    return static_cast<uint8_t>(comp ^ (sign ^ 0x55));
}

int16_t ALawToLinear(uint8_t a) {
    a ^= 0x55U;
    int t = (a & 0x0f) << 4;
    const int seg = (a & 0x70) >> 4;
    if (seg == 0) {
        t += 8;
    } else if (seg == 1) {
        t += 0x108;
    } else {
        t += 0x108;
        t <<= (seg - 1);
    }
    return static_cast<int16_t>((a & 0x80) ? t : -t);
}

RtpMediaSession::RtpMediaSession(LwipNetstack* netstack) : netstack_(netstack) {
    std::array<uint8_t, 8> seed{};
    if (uims::crypto::RandomBytes(seed)) {
        rtp_seq_ = static_cast<uint16_t>((static_cast<uint16_t>(seed[0]) << 8) | seed[1]);
        rtp_ts_ = (static_cast<uint32_t>(seed[2]) << 24) |
                  (static_cast<uint32_t>(seed[3]) << 16) |
                  (static_cast<uint32_t>(seed[4]) << 8) |
                  seed[5];
        rtp_ssrc_ = (static_cast<uint32_t>(seed[6]) << 24) |
                    (static_cast<uint32_t>(seed[7]) << 16) | 0x4331U;
    }
}

RtpMediaSession::~RtpMediaSession() {
    Close();
}

bool RtpMediaSession::Open(std::string* out_error) {
    if (!netstack_) {
        if (out_error) *out_error = "netstack is null";
        return false;
    }
    if (udp_sock_ > 0) return true;

    udp_sock_ = netstack_->BindUdp(
        0, [this](std::string_view, uint16_t, std::span<const uint8_t> data) {
            OnRtpPacket(data);
        });
    if (udp_sock_ <= 0) {
        if (out_error) *out_error = "BindUdp failed for RTP session";
        return false;
    }
    local_port_ = netstack_->GetUdpLocalPort(udp_sock_);
    if (local_port_ == 0) {
        netstack_->CloseUdp(udp_sock_);
        udp_sock_ = -1;
        if (out_error) *out_error = "RTP socket local port is 0";
        return false;
    }
    return true;
}

void RtpMediaSession::Close() {
    {
        std::lock_guard<std::mutex> lock(cfg_mu_);
        closed_ = true;
    }
    if (netstack_ && udp_sock_ > 0) {
        netstack_->CloseUdp(udp_sock_);
        udp_sock_ = -1;
    }
    local_port_ = 0;
}

std::string RtpMediaSession::BuildOfferSdp(std::string_view local_ip) const {
    const std::string ip(local_ip.empty() ? "0.0.0.0" : local_ip);
    const char* fam = (ip.find(':') != std::string::npos) ? "IP6" : "IP4";
    std::ostringstream oss;
    oss << "v=0\r\n"
        << "o=- " << rtp_ssrc_ << " " << rtp_ssrc_ << " IN " << fam << " " << ip << "\r\n"
        << "s=UserIMS\r\n"
        << "c=IN " << fam << " " << ip << "\r\n"
        << "t=0 0\r\n"
        << "m=audio " << local_port_ << " RTP/AVP 8 0 100\r\n"
        << "a=rtpmap:8 PCMA/8000\r\n"
        << "a=rtpmap:0 PCMU/8000\r\n"
        << "a=rtpmap:100 telephone-event/8000\r\n"
        << "a=fmtp:100 0-15\r\n"
        << "a=ptime:20\r\n"
        << "a=sendrecv\r\n";
    return oss.str();
}

std::string RtpMediaSession::BuildAnswerSdp(std::string_view local_ip) const {
    std::string cur_codec;
    uint8_t pt = 8;
    uint8_t dtmf = 100;
    {
        std::lock_guard<std::mutex> lock(cfg_mu_);
        cur_codec = codec_;
        pt = payload_type_;
        dtmf = dtmf_pt_;
    }
    if (cur_codec.empty()) return BuildOfferSdp(local_ip);
    const std::string ip(local_ip.empty() ? "0.0.0.0" : local_ip);
    const char* fam = (ip.find(':') != std::string::npos) ? "IP6" : "IP4";
    std::ostringstream oss;
    oss << "v=0\r\n"
        << "o=- " << rtp_ssrc_ << " " << rtp_ssrc_ << " IN " << fam << " " << ip << "\r\n"
        << "s=UserIMS\r\n"
        << "c=IN " << fam << " " << ip << "\r\n"
        << "t=0 0\r\n"
        << "m=audio " << local_port_ << " RTP/AVP " << static_cast<int>(pt);
    if (dtmf != 0) oss << " " << static_cast<int>(dtmf);
    oss << "\r\n"
        << "a=rtpmap:" << static_cast<int>(pt) << " " << cur_codec << "/8000\r\n";
    if (dtmf != 0) {
        oss << "a=rtpmap:" << static_cast<int>(dtmf) << " telephone-event/8000\r\n"
            << "a=fmtp:" << static_cast<int>(dtmf) << " 0-15\r\n";
    }
    oss << "a=ptime:20\r\n"
        << "a=sendrecv\r\n";
    return oss.str();
}

bool RtpMediaSession::ConfigureRemoteSdp(std::string_view sdp_body, std::string* out_error) {
    std::string sess_ip, media_ip;
    uint16_t port = 0;
    std::vector<int> formats;
    std::vector<std::pair<int, std::string>> rtpmap;
    bool in_audio = false;

    std::istringstream iss{std::string(sdp_body)};
    std::string line;
    while (std::getline(iss, line)) {
        line = Trim(line);
        if (line.rfind("m=", 0) == 0) {
            std::istringstream ls(line.substr(2));
            std::string media, port_str, proto;
            ls >> media >> port_str >> proto;
            in_audio = (ToUpperAscii(media) == "AUDIO" &&
                        ToUpperAscii(proto).rfind("RTP/AVP", 0) == 0);
            if (in_audio) {
                const size_t slash = port_str.find('/');
                const std::string psub = port_str.substr(0, slash);
                uint32_t p = 0;
                const auto [ptr, ec] = std::from_chars(psub.data(), psub.data() + psub.size(), p, 10);
                if (ec == std::errc{} && ptr == psub.data() + psub.size() && p <= 65535U) {
                    port = static_cast<uint16_t>(p);
                }
                std::string fmt;
                while (ls >> fmt) {
                    int f = 0;
                    const auto [fp, fec] = std::from_chars(fmt.data(), fmt.data() + fmt.size(), f, 10);
                    if (fec == std::errc{} && fp == fmt.data() + fmt.size() && f >= 0 && f <= 127) {
                        formats.push_back(f);
                    }
                }
            }
        } else if (line.rfind("c=", 0) == 0) {
            std::istringstream ls(line.substr(2));
            std::string nettype, addrtype, addr;
            ls >> nettype >> addrtype >> addr;
            const size_t slash = addr.find('/');
            addr = addr.substr(0, slash);
            if (!addr.empty()) {
                if (in_audio) media_ip = addr;
                else sess_ip = addr;
            }
        } else if (in_audio && ToUpperAscii(line.substr(0, 9)) == "A=RTPMAP:") {
            std::istringstream ls(line.substr(9));
            std::string pt_str, enc_str;
            ls >> pt_str >> enc_str;
            int pt = -1;
            const auto [pp, pec] = std::from_chars(pt_str.data(), pt_str.data() + pt_str.size(), pt, 10);
            if (pec == std::errc{} && pp == pt_str.data() + pt_str.size() && pt >= 0 && pt <= 127) {
                const size_t slash = enc_str.find('/');
                rtpmap.emplace_back(pt, ToUpperAscii(enc_str.substr(0, slash)));
            }
        }
    }

    const std::string target_ip = media_ip.empty() ? sess_ip : media_ip;
    if (target_ip.empty() || port == 0 || formats.empty()) {
        if (out_error) *out_error = "remote SDP missing audio endpoint";
        return false;
    }

    auto find_name = [&](int pt) -> std::string {
        for (const auto& [k, v] : rtpmap) {
            if (k == pt) return v;
        }
        if (pt == 0) return "PCMU";
        if (pt == 8) return "PCMA";
        if (pt == 100) return "TELEPHONE-EVENT";
        return "PAYLOAD-" + std::to_string(pt);
    };

    std::string chosen_codec, fallback_codec;
    uint8_t chosen_pt = 0, fallback_pt = 0, dtmf_pt = 0;
    for (int f : formats) {
        const std::string name = find_name(f);
        if (name == "TELEPHONE-EVENT") {
            if (dtmf_pt == 0) dtmf_pt = static_cast<uint8_t>(f);
            continue;
        }
        if ((name == "PCMA" || name == "PCMU") && chosen_codec.empty()) {
            chosen_codec = name;
            chosen_pt = static_cast<uint8_t>(f);
        } else if (fallback_codec.empty()) {
            fallback_codec = name;
            fallback_pt = static_cast<uint8_t>(f);
        }
    }
    if (chosen_codec.empty()) {
        chosen_codec = fallback_codec;
        chosen_pt = fallback_pt;
    }
    if (chosen_codec.empty()) {
        if (out_error) *out_error = "remote SDP has no usable audio codec";
        return false;
    }

    std::lock_guard<std::mutex> lock(cfg_mu_);
    remote_ip_ = target_ip;
    remote_port_ = port;
    codec_ = chosen_codec;
    payload_type_ = chosen_pt;
    dtmf_pt_ = dtmf_pt ? dtmf_pt : 100U;
    return true;
}

bool RtpMediaSession::ready() const {
    std::lock_guard<std::mutex> lock(cfg_mu_);
    return !closed_ && udp_sock_ > 0 && !remote_ip_.empty() && remote_port_ > 0 && !codec_.empty();
}

std::string RtpMediaSession::codec() const {
    std::lock_guard<std::mutex> lock(cfg_mu_);
    return codec_;
}

bool RtpMediaSession::WritePcm(std::span<const uint8_t> pcm_le16, std::string* out_error) {
    if ((pcm_le16.size() % 2U) != 0U) {
        if (out_error) *out_error = "PCM byte count must be even";
        return false;
    }
    std::string dst_ip, cur_codec;
    uint16_t dst_port = 0;
    uint8_t pt = 0;
    int sock = -1;
    {
        std::lock_guard<std::mutex> lock(cfg_mu_);
        if (closed_ || udp_sock_ <= 0 || remote_ip_.empty() || remote_port_ == 0 || codec_.empty()) {
            if (out_error) *out_error = "RTP media not ready";
            return false;
        }
        dst_ip = remote_ip_;
        dst_port = remote_port_;
        cur_codec = codec_;
        pt = payload_type_;
        sock = udp_sock_;
    }

    std::lock_guard<std::mutex> lock(tx_mu_);
    const size_t count = pcm_le16.size() / 2U;
    pending_samples_.reserve(pending_samples_.size() + count);
    for (size_t i = 0; i < count; ++i) {
        const uint16_t raw = static_cast<uint16_t>(pcm_le16[i * 2U]) |
                             (static_cast<uint16_t>(pcm_le16[i * 2U + 1U]) << 8);
        pending_samples_.push_back(static_cast<int16_t>(raw));
    }

    size_t consumed = 0;
    while (pending_samples_.size() - consumed >= kRtpSamplesPerFrame) {
        std::array<uint8_t, kRtpSamplesPerFrame> g711{};
        for (size_t i = 0; i < kRtpSamplesPerFrame; ++i) {
            const int16_t s = pending_samples_[consumed + i];
            g711[i] = (cur_codec == "PCMA") ? LinearToALaw(s) : LinearToMuLaw(s);
        }
        std::vector<uint8_t> rtp;
        if (!EncodeRtpPacket(pt, false, rtp_seq_++, rtp_ts_, rtp_ssrc_, g711, &rtp)) {
            if (out_error) *out_error = "EncodeRtpPacket failed";
            return false;
        }
        rtp_ts_ += static_cast<uint32_t>(kRtpSamplesPerFrame);
        if (!netstack_->SendUdp(sock, dst_ip, dst_port, rtp)) {
            if (out_error) *out_error = "SendUdp RTP failed";
            return false;
        }
        consumed += kRtpSamplesPerFrame;
    }
    if (consumed > 0) {
        pending_samples_.erase(pending_samples_.begin(),
                               pending_samples_.begin() + static_cast<std::ptrdiff_t>(consumed));
    }
    return true;
}

bool RtpMediaSession::SendDtmf(char digit, std::string* out_error) {
    const int event = DtmfEventCode(digit);
    if (event < 0) {
        if (out_error) *out_error = "invalid DTMF digit";
        return false;
    }
    std::string dst_ip;
    uint16_t dst_port = 0;
    uint8_t dtmf_pt = 100;
    int sock = -1;
    {
        std::lock_guard<std::mutex> lock(cfg_mu_);
        if (closed_ || udp_sock_ <= 0 || remote_ip_.empty() || remote_port_ == 0) {
            if (out_error) *out_error = "RTP media not ready for DTMF";
            return false;
        }
        dst_ip = remote_ip_;
        dst_port = remote_port_;
        dtmf_pt = dtmf_pt_;
        sock = udp_sock_;
    }

    std::lock_guard<std::mutex> lock(tx_mu_);
    const uint32_t event_ts = rtp_ts_;
    for (int step = 0; step < 7; ++step) {
        const bool is_end = (step >= 4);
        const uint16_t dur = static_cast<uint16_t>(is_end ? 800U : (step + 1U) * 160U);
        const std::array<uint8_t, 4> payload = {
            static_cast<uint8_t>(event),
            static_cast<uint8_t>((is_end ? 0x80U : 0x00U) | 0x0aU),
            static_cast<uint8_t>((dur >> 8) & 0xffU),
            static_cast<uint8_t>(dur & 0xffU)};
        std::vector<uint8_t> rtp;
        if (!EncodeRtpPacket(dtmf_pt, step == 0, rtp_seq_++, event_ts, rtp_ssrc_, payload, &rtp) ||
            !netstack_->SendUdp(sock, dst_ip, dst_port, rtp)) {
            if (out_error) *out_error = "SendUdp DTMF failed";
            return false;
        }
    }
    rtp_ts_ += 800U;
    return true;
}

void RtpMediaSession::OnRtpPacket(std::span<const uint8_t> packet) {
    const auto view = DecodeRtpPacket(packet);
    if (!view.ok || view.payload.empty()) return;

    std::string cur_codec;
    uint8_t dtmf_pt = 100;
    {
        std::lock_guard<std::mutex> lock(cfg_mu_);
        if (closed_) return;
        cur_codec = codec_;
        dtmf_pt = dtmf_pt_;
    }
    if (view.pt == dtmf_pt) return;

    const bool use_pcma = (view.pt == 8U || (view.pt != 0U && cur_codec == "PCMA"));
    std::lock_guard<std::mutex> lock(rx_mu_);
    while (downlink_pcm_bytes_.size() + view.payload.size() * 2U > kMaxDownlinkBytes &&
           downlink_pcm_bytes_.size() >= kRtpSamplesPerFrame * 2U) {
        downlink_pcm_bytes_.erase(
            downlink_pcm_bytes_.begin(),
            downlink_pcm_bytes_.begin() + static_cast<std::ptrdiff_t>(kRtpSamplesPerFrame * 2U));
    }
    for (uint8_t b : view.payload) {
        const int16_t s = use_pcma ? ALawToLinear(b) : MuLawToLinear(b);
        downlink_pcm_bytes_.push_back(static_cast<uint8_t>(s & 0xff));
        downlink_pcm_bytes_.push_back(static_cast<uint8_t>((static_cast<uint16_t>(s) >> 8) & 0xff));
    }
}

int RtpMediaSession::ReadPcm(std::span<uint8_t> dst) {
    {
        std::lock_guard<std::mutex> lock(cfg_mu_);
        if (closed_) return -1;
    }
    if (dst.empty()) return 0;
    std::lock_guard<std::mutex> lock(rx_mu_);
    if (downlink_pcm_bytes_.empty()) return 0;
    const size_t n = std::min(dst.size(), downlink_pcm_bytes_.size());
    for (size_t i = 0; i < n; ++i) {
        dst[i] = downlink_pcm_bytes_.front();
        downlink_pcm_bytes_.pop_front();
    }
    return static_cast<int>(n);
}

}  // namespace uims::ims
