// SPDX-License-Identifier: Apache-2.0
#include "uims/ims/transport_esp.h"
#include "uims/crypto.h"

#include <arpa/inet.h>
#include <mbedtls/platform_util.h>

#include <algorithm>
#include <array>
#include <cstring>

namespace uims::ims {

namespace {

constexpr size_t kTransportEspHdrLen = 8;
constexpr size_t kTransportIcvLen = 12;

enum class EncAlg {
    kNull,
    kAesCbc,
    kDes3Cbc,
};

enum class IntAlg {
    kHmacMd5_96,
    kHmacSha1_96,
};

struct FlowIdentity {
    std::array<uint8_t, 16> src_ip{};
    std::array<uint8_t, 16> dst_ip{};
    size_t addr_len = 0;  // 4 or 16
    uint16_t src_port = 0;
    uint16_t dst_port = 0;

    bool MatchesIp(std::span<const uint8_t> src, std::span<const uint8_t> dst) const {
        return src.size() == addr_len && dst.size() == addr_len &&
               std::memcmp(src.data(), src_ip.data(), addr_len) == 0 &&
               std::memcmp(dst.data(), dst_ip.data(), addr_len) == 0;
    }

    bool MatchesFlow(std::span<const uint8_t> src,
                     std::span<const uint8_t> dst,
                     uint16_t sport,
                     uint16_t dport) const {
        if (!MatchesIp(src, dst)) return false;
        if (src_port != 0 && src_port != sport) return false;
        if (dst_port != 0 && dst_port != dport) return false;
        return true;
    }
};

struct ReplayWindow {
    uint32_t highest_seq = 0;
    uint64_t bitmap = 0;

    bool WouldAccept(uint32_t seq) const {
        if (seq == 0) return false;
        if (highest_seq == 0 || seq > highest_seq) return true;
        const uint32_t diff = highest_seq - seq;
        if (diff >= 64U) return false;
        return ((bitmap >> diff) & 1ULL) == 0;
    }

    void Commit(uint32_t seq) {
        if (highest_seq == 0) {
            highest_seq = seq;
            bitmap = 1ULL;
            return;
        }
        if (seq > highest_seq) {
            const uint32_t shift = seq - highest_seq;
            bitmap = (shift >= 64U) ? 1ULL : ((bitmap << shift) | 1ULL);
            highest_seq = seq;
            return;
        }
        const uint32_t diff = highest_seq - seq;
        if (diff < 64U) {
            bitmap |= (1ULL << diff);
        }
    }
};

struct SaCrypto {
    uint32_t spi = 0;
    EncAlg enc_alg = EncAlg::kNull;
    IntAlg int_alg = IntAlg::kHmacSha1_96;
    size_t iv_len = 0;
    size_t align = 4;
    std::vector<uint8_t> enc_key;
    std::vector<uint8_t> int_key;

    ~SaCrypto() { Zero(); }

    void Zero() {
        if (!enc_key.empty()) {
            mbedtls_platform_zeroize(enc_key.data(), enc_key.size());
            enc_key.clear();
        }
        if (!int_key.empty()) {
            mbedtls_platform_zeroize(int_key.data(), int_key.size());
            int_key.clear();
        }
    }

    bool ComputeIcv12(std::span<const uint8_t> data, uint8_t out12[12]) const {
        const uims::crypto::HashAlg md = (int_alg == IntAlg::kHmacMd5_96)
                                            ? uims::crypto::HashAlg::kMd5
                                            : uims::crypto::HashAlg::kSha1;
        std::vector<uint8_t> mac;
        if (!uims::crypto::Hmac(md, int_key, data, &mac) || mac.size() < kTransportIcvLen) {
            return false;
        }
        std::copy_n(mac.data(), kTransportIcvLen, out12);
        return true;
    }
};

bool ConstantTimeEq12(const uint8_t a[12], const uint8_t b[12]) {
    uint8_t d = 0;
    for (size_t i = 0; i < 12; ++i) {
        d |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return d == 0;
}

uint16_t ReadBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t ReadBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void WriteBe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xff);
    p[1] = static_cast<uint8_t>(v & 0xff);
}

void WriteBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xff);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xff);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xff);
    p[3] = static_cast<uint8_t>(v & 0xff);
}

uint16_t Ipv4HeaderChecksum(std::span<const uint8_t> hdr) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < hdr.size(); i += 2) {
        sum += ReadBe16(hdr.data() + i);
    }
    while ((sum >> 16) != 0) {
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xffffU);
}

bool ParseIpAddress(std::string_view ip_str, std::array<uint8_t, 16>* out_bytes, size_t* out_len) {
    std::string s(ip_str);
    std::array<uint8_t, 4> v4{};
    if (inet_pton(AF_INET, s.c_str(), v4.data()) == 1) {
        out_bytes->fill(0);
        std::copy_n(v4.data(), 4, out_bytes->data());
        *out_len = 4;
        return true;
    }
    std::array<uint8_t, 16> v6{};
    if (inet_pton(AF_INET6, s.c_str(), v6.data()) == 1) {
        *out_bytes = v6;
        *out_len = 16;
        return true;
    }
    return false;
}

bool IsUnspecified(std::span<const uint8_t> addr) {
    for (uint8_t b : addr) {
        if (b != 0) return false;
    }
    return true;
}

bool ValidTransportPort(uint16_t port) {
    return port > 1024 && port != 5060 && port != 5061;
}

std::string ToLowerAscii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return out;
}

struct ParsedIpPacket {
    uint8_t version = 0;
    size_t header_len = 0;
    size_t next_hdr_offset = 0;
    uint8_t protocol = 0;
    std::span<const uint8_t> src_ip;
    std::span<const uint8_t> dst_ip;
    std::span<const uint8_t> payload;
    std::span<const uint8_t> raw;

    bool Rebuild(uint8_t new_proto,
                 std::span<const uint8_t> new_payload,
                 std::vector<uint8_t>* out) const {
        if (version == 4) {
            const size_t total_len = header_len + new_payload.size();
            if (total_len > 65535U) return false;
            out->resize(total_len);
            std::copy_n(raw.data(), header_len, out->data());
            WriteBe16(out->data() + 2, static_cast<uint16_t>(total_len));
            (*out)[9] = new_proto;
            (*out)[10] = 0;
            (*out)[11] = 0;
            WriteBe16(out->data() + 10,
                      Ipv4HeaderChecksum(std::span<const uint8_t>(out->data(), header_len)));
            if (!new_payload.empty()) {
                std::copy_n(new_payload.data(), new_payload.size(), out->data() + header_len);
            }
            return true;
        }
        const size_t payload_len = (header_len - 40U) + new_payload.size();
        if (payload_len > 65535U) return false;
        out->resize(header_len + new_payload.size());
        std::copy_n(raw.data(), header_len, out->data());
        WriteBe16(out->data() + 4, static_cast<uint16_t>(payload_len));
        (*out)[next_hdr_offset] = new_proto;
        if (!new_payload.empty()) {
            std::copy_n(new_payload.data(), new_payload.size(), out->data() + header_len);
        }
        return true;
    }
};

bool ParsePacketForTransportEsp(std::span<const uint8_t> pkt, ParsedIpPacket* out) {
    if (pkt.empty()) return false;
    const uint8_t ver = static_cast<uint8_t>(pkt[0] >> 4);
    if (ver == 4) {
        if (pkt.size() < 20U) return false;
        const size_t ihl = static_cast<size_t>(pkt[0] & 0x0fU) * 4U;
        if (ihl < 20U || ihl > pkt.size()) return false;
        const size_t total_len = ReadBe16(pkt.data() + 2);
        if (total_len < ihl || total_len > pkt.size()) return false;
        if ((ReadBe16(pkt.data() + 6) & 0x3fffU) != 0) return false;  // fragmented
        const auto trimmed = pkt.subspan(0, total_len);
        out->version = 4;
        out->header_len = ihl;
        out->next_hdr_offset = 9;
        out->protocol = trimmed[9];
        out->src_ip = trimmed.subspan(12, 4);
        out->dst_ip = trimmed.subspan(16, 4);
        out->payload = trimmed.subspan(ihl);
        out->raw = trimmed;
        return true;
    }
    if (ver == 6) {
        if (pkt.size() < 40U) return false;
        const size_t payload_len = ReadBe16(pkt.data() + 4);
        const size_t total_len = 40U + payload_len;
        if (total_len > pkt.size()) return false;
        const auto trimmed = pkt.subspan(0, total_len);
        uint8_t proto = trimmed[6];
        size_t next_off = 6;
        size_t offset = 40;
        for (;;) {
            if (proto == 0 || proto == 43 || proto == 60) {
                if (offset + 2U > trimmed.size()) return false;
                const size_t ext_len = (static_cast<size_t>(trimmed[offset + 1]) + 1U) * 8U;
                if (ext_len < 8U || offset + ext_len > trimmed.size()) return false;
                next_off = offset;
                proto = trimmed[offset];
                offset += ext_len;
            } else if (proto == 44) {
                return false;  // fragmented IPv6
            } else {
                out->version = 6;
                out->header_len = offset;
                out->next_hdr_offset = next_off;
                out->protocol = proto;
                out->src_ip = trimmed.subspan(8, 16);
                out->dst_ip = trimmed.subspan(24, 16);
                out->payload = trimmed.subspan(offset);
                out->raw = trimmed;
                return true;
            }
        }
    }
    return false;
}

}  // namespace

struct TransportEspTable::OutboundSa {
    uint64_t group_id = 0;
    FlowIdentity flow;
    std::mutex mu;
    bool closed = false;
    uint32_t seq = 0;
    SaCrypto crypto;

    bool SealL4(std::span<const uint8_t> l4, uint8_t orig_proto, std::vector<uint8_t>* out_esp) {
        std::lock_guard<std::mutex> lock(mu);
        if (closed || seq == 0xffffffffU) {
            return false;
        }
        const uint32_t current_seq = ++seq;
        const size_t pad_len = (crypto.align - ((l4.size() + 2U) % crypto.align)) % crypto.align;
        const size_t plain_len = l4.size() + pad_len + 2U;

        std::vector<uint8_t> plain(plain_len);
        if (!l4.empty()) {
            std::copy_n(l4.data(), l4.size(), plain.data());
        }
        for (size_t i = 0; i < pad_len; ++i) {
            plain[l4.size() + i] = static_cast<uint8_t>(i + 1U);
        }
        plain[plain_len - 2U] = static_cast<uint8_t>(pad_len);
        plain[plain_len - 1U] = orig_proto;

        const size_t auth_len = kTransportEspHdrLen + crypto.iv_len + plain_len;
        out_esp->resize(auth_len + kTransportIcvLen);
        WriteBe32(out_esp->data(), crypto.spi);
        WriteBe32(out_esp->data() + 4, current_seq);

        if (crypto.enc_alg == EncAlg::kNull) {
            std::copy_n(plain.data(), plain.size(), out_esp->data() + kTransportEspHdrLen);
        } else {
            std::vector<uint8_t> iv(crypto.iv_len);
            if (!uims::crypto::RandomBytes(iv)) {
                return false;
            }
            std::copy_n(iv.data(), crypto.iv_len, out_esp->data() + kTransportEspHdrLen);
            std::vector<uint8_t> ct;
            const bool enc_ok = (crypto.enc_alg == EncAlg::kAesCbc)
                                    ? uims::crypto::AesCbcEncrypt(crypto.enc_key, iv, plain, &ct)
                                    : uims::crypto::Des3CbcEncrypt(crypto.enc_key, iv, plain, &ct);
            if (!enc_ok || ct.size() != plain_len) {
                return false;
            }
            std::copy_n(ct.data(), ct.size(),
                        out_esp->data() + kTransportEspHdrLen + crypto.iv_len);
        }

        uint8_t icv[kTransportIcvLen]{};
        if (!crypto.ComputeIcv12(std::span<const uint8_t>(out_esp->data(), auth_len), icv)) {
            return false;
        }
        std::copy_n(icv, kTransportIcvLen, out_esp->data() + auth_len);
        return true;
    }

    void Close() {
        std::lock_guard<std::mutex> lock(mu);
        closed = true;
        crypto.Zero();
    }
};

struct TransportEspTable::InboundSa {
    uint64_t group_id = 0;
    FlowIdentity flow;
    std::mutex mu;
    bool closed = false;
    ReplayWindow replay;
    SaCrypto crypto;

    bool OpenL4(std::span<const uint8_t> esp, std::vector<uint8_t>* out_l4, uint8_t* out_proto) {
        std::lock_guard<std::mutex> lock(mu);
        if (closed) return false;

        const size_t min_block = (crypto.enc_alg == EncAlg::kNull) ? 2U : crypto.iv_len;
        const size_t min_len = kTransportEspHdrLen + crypto.iv_len + min_block + kTransportIcvLen;
        if (esp.size() < min_len) return false;
        if (ReadBe32(esp.data()) != crypto.spi) return false;

        const uint32_t seq = ReadBe32(esp.data() + 4);
        if (!replay.WouldAccept(seq)) return false;

        const size_t auth_len = esp.size() - kTransportIcvLen;
        uint8_t expected_icv[kTransportIcvLen]{};
        if (!crypto.ComputeIcv12(esp.subspan(0, auth_len), expected_icv) ||
            !ConstantTimeEq12(expected_icv, esp.data() + auth_len)) {
            return false;
        }

        const auto ct = esp.subspan(kTransportEspHdrLen + crypto.iv_len,
                                    auth_len - (kTransportEspHdrLen + crypto.iv_len));
        std::vector<uint8_t> plain;
        if (crypto.enc_alg == EncAlg::kNull) {
            plain.assign(ct.begin(), ct.end());
        } else {
            if (ct.empty() || (ct.size() % crypto.iv_len) != 0) return false;
            const auto iv = esp.subspan(kTransportEspHdrLen, crypto.iv_len);
            const bool dec_ok = (crypto.enc_alg == EncAlg::kAesCbc)
                                    ? uims::crypto::AesCbcDecrypt(crypto.enc_key, iv, ct, &plain)
                                    : uims::crypto::Des3CbcDecrypt(crypto.enc_key, iv, ct, &plain);
            if (!dec_ok) return false;
        }

        if (plain.size() < 2U) return false;
        const size_t pad_len = plain[plain.size() - 2U];
        if (pad_len > plain.size() - 2U) return false;
        const size_t payload_end = plain.size() - 2U - pad_len;
        const uint8_t orig_proto = plain[plain.size() - 1U];
        if ((orig_proto != 6U && orig_proto != 17U) || payload_end < 4U) {
            return false;
        }

        const uint16_t sport = ReadBe16(plain.data());
        const uint16_t dport = ReadBe16(plain.data() + 2);
        if ((flow.src_port != 0 && sport != flow.src_port) ||
            (flow.dst_port != 0 && dport != flow.dst_port)) {
            return false;
        }

        replay.Commit(seq);
        out_l4->assign(plain.begin(), plain.begin() + static_cast<std::ptrdiff_t>(payload_end));
        *out_proto = orig_proto;
        return true;
    }

    void Close() {
        std::lock_guard<std::mutex> lock(mu);
        closed = true;
        crypto.Zero();
    }
};

TransportEspTable::~TransportEspTable() {
    CloseAll();
}

bool TransportEspTable::Install(const TransportEspConfig& cfg,
                                uint64_t* out_group_id,
                                std::string* out_error) {
    std::array<uint8_t, 16> local_bytes{}, remote_bytes{};
    size_t local_len = 0, remote_len = 0;
    if (!ParseIpAddress(cfg.local_ip, &local_bytes, &local_len) ||
        !ParseIpAddress(cfg.remote_ip, &remote_bytes, &remote_len) ||
        local_len != remote_len ||
        IsUnspecified(std::span<const uint8_t>(local_bytes.data(), local_len)) ||
        IsUnspecified(std::span<const uint8_t>(remote_bytes.data(), remote_len))) {
        if (out_error) *out_error = "transport ESP endpoints invalid or family mismatch";
        return false;
    }

    const std::array<uint32_t, 4> spis = {
        cfg.ue_client_spi, cfg.ue_server_spi, cfg.pcscf_client_spi, cfg.pcscf_server_spi};
    for (size_t i = 0; i < spis.size(); ++i) {
        if (spis[i] == 0) {
            if (out_error) *out_error = "transport ESP SPI must be non-zero";
            return false;
        }
        for (size_t j = i + 1; j < spis.size(); ++j) {
            if (spis[i] == spis[j]) {
                if (out_error) *out_error = "transport ESP SPIs must be unique";
                return false;
            }
        }
    }

    if (!ValidTransportPort(cfg.ue_client_port) || !ValidTransportPort(cfg.ue_server_port) ||
        !ValidTransportPort(cfg.pcscf_client_port) || !ValidTransportPort(cfg.pcscf_server_port) ||
        cfg.ue_client_port == cfg.ue_server_port ||
        cfg.pcscf_client_port == cfg.pcscf_server_port) {
        if (out_error) *out_error = "transport ESP ports invalid or colliding";
        return false;
    }

    const std::string enc_name =
        cfg.encryption_alg.empty() ? "aes-cbc" : ToLowerAscii(cfg.encryption_alg);
    const std::string int_name =
        cfg.integrity_alg.empty() ? "hmac-sha-1-96" : ToLowerAscii(cfg.integrity_alg);

    EncAlg enc_alg = EncAlg::kAesCbc;
    size_t want_enc_len = 16;
    size_t iv_len = 16;
    size_t align = 16;
    if (enc_name == "null") {
        enc_alg = EncAlg::kNull;
        want_enc_len = 0;
        iv_len = 0;
        align = 4;
    } else if (enc_name == "aes-cbc") {
        enc_alg = EncAlg::kAesCbc;
        want_enc_len = 16;
        iv_len = 16;
        align = 16;
    } else if (enc_name == "des-ede3-cbc") {
        enc_alg = EncAlg::kDes3Cbc;
        want_enc_len = 24;
        iv_len = 8;
        align = 8;
    } else {
        if (out_error) *out_error = "unsupported transport ESP encryption algorithm";
        return false;
    }

    IntAlg int_alg = IntAlg::kHmacSha1_96;
    size_t want_int_len = 20;
    if (int_name == "hmac-md5-96") {
        int_alg = IntAlg::kHmacMd5_96;
        want_int_len = 16;
    } else if (int_name == "hmac-sha-1-96") {
        int_alg = IntAlg::kHmacSha1_96;
        want_int_len = 20;
    } else {
        if (out_error) *out_error = "unsupported transport ESP integrity algorithm";
        return false;
    }

    if (cfg.enc_key.size() != want_enc_len || cfg.int_key.size() != want_int_len) {
        if (out_error) *out_error = "invalid transport ESP key length";
        return false;
    }

    auto make_crypto = [&](uint32_t spi) {
        SaCrypto c;
        c.spi = spi;
        c.enc_alg = enc_alg;
        c.int_alg = int_alg;
        c.iv_len = iv_len;
        c.align = align;
        c.enc_key = cfg.enc_key;
        c.int_key = cfg.int_key;
        return c;
    };

    std::lock_guard<std::mutex> lock(mu_);
    const uint64_t group_id = next_group_id_++;

    auto make_out = [&](std::array<uint8_t, 16> s, std::array<uint8_t, 16> d,
                        uint16_t sp, uint16_t dp, uint32_t spi) {
        auto sa = std::make_shared<OutboundSa>();
        sa->group_id = group_id;
        sa->flow = FlowIdentity{s, d, local_len, sp, dp};
        sa->crypto = make_crypto(spi);
        return sa;
    };
    auto make_in = [&](std::array<uint8_t, 16> s, std::array<uint8_t, 16> d,
                       uint16_t sp, uint16_t dp, uint32_t spi) {
        auto sa = std::make_shared<InboundSa>();
        sa->group_id = group_id;
        sa->flow = FlowIdentity{s, d, local_len, sp, dp};
        sa->crypto = make_crypto(spi);
        return sa;
    };

    outbound_.push_back(make_out(local_bytes, remote_bytes,
                                 cfg.ue_client_port, cfg.pcscf_server_port, cfg.pcscf_server_spi));
    outbound_.push_back(make_out(local_bytes, remote_bytes,
                                 cfg.ue_server_port, 0, cfg.pcscf_client_spi));

    inbound_.push_back(make_in(remote_bytes, local_bytes,
                               cfg.pcscf_server_port, cfg.ue_client_port, cfg.ue_client_spi));
    inbound_.push_back(make_in(remote_bytes, local_bytes,
                               0, cfg.ue_server_port, cfg.ue_server_spi));

    if (out_group_id) *out_group_id = group_id;
    return true;
}

void TransportEspTable::RemoveGroup(uint64_t group_id) {
    std::vector<std::shared_ptr<OutboundSa>> removed_out;
    std::vector<std::shared_ptr<InboundSa>> removed_in;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto split_out = std::stable_partition(
            outbound_.begin(), outbound_.end(),
            [group_id](const auto& sa) { return sa->group_id != group_id; });
        removed_out.assign(std::make_move_iterator(split_out),
                           std::make_move_iterator(outbound_.end()));
        outbound_.erase(split_out, outbound_.end());

        auto split_in = std::stable_partition(
            inbound_.begin(), inbound_.end(),
            [group_id](const auto& sa) { return sa->group_id != group_id; });
        removed_in.assign(std::make_move_iterator(split_in),
                          std::make_move_iterator(inbound_.end()));
        inbound_.erase(split_in, inbound_.end());
    }
    for (auto& sa : removed_out) sa->Close();
    for (auto& sa : removed_in) sa->Close();
}

void TransportEspTable::CloseAll() {
    std::vector<std::shared_ptr<OutboundSa>> all_out;
    std::vector<std::shared_ptr<InboundSa>> all_in;
    {
        std::lock_guard<std::mutex> lock(mu_);
        all_out.swap(outbound_);
        all_in.swap(inbound_);
    }
    for (auto& sa : all_out) sa->Close();
    for (auto& sa : all_in) sa->Close();
}

bool TransportEspTable::HasActiveSAs() const {
    std::lock_guard<std::mutex> lock(mu_);
    return !outbound_.empty() || !inbound_.empty();
}

bool TransportEspTable::SealOutboundIp(std::span<const uint8_t> ip_packet,
                                       std::vector<uint8_t>* out_packet) const {
    if (!out_packet) return false;
    std::shared_ptr<OutboundSa> matched;
    ParsedIpPacket parsed{};
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (outbound_.empty()) {
            out_packet->assign(ip_packet.begin(), ip_packet.end());
            return true;
        }
        if (!ParsePacketForTransportEsp(ip_packet, &parsed) ||
            (parsed.protocol != 6U && parsed.protocol != 17U) ||
            parsed.payload.size() < 4U) {
            out_packet->assign(ip_packet.begin(), ip_packet.end());
            return true;
        }
        const uint16_t sport = ReadBe16(parsed.payload.data());
        const uint16_t dport = ReadBe16(parsed.payload.data() + 2);
        for (auto it = outbound_.rbegin(); it != outbound_.rend(); ++it) {
            if ((*it)->flow.MatchesFlow(parsed.src_ip, parsed.dst_ip, sport, dport)) {
                matched = *it;
                break;
            }
        }
    }
    if (!matched) {
        out_packet->assign(ip_packet.begin(), ip_packet.end());
        return true;
    }
    std::vector<uint8_t> esp_payload;
    if (!matched->SealL4(parsed.payload, parsed.protocol, &esp_payload)) {
        return false;
    }
    return parsed.Rebuild(50U, esp_payload, out_packet);
}

bool TransportEspTable::OpenInboundIp(std::span<const uint8_t> ip_packet,
                                      std::vector<uint8_t>* out_packet) const {
    if (!out_packet) return false;
    std::shared_ptr<InboundSa> matched;
    ParsedIpPacket parsed{};
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (inbound_.empty()) {
            out_packet->assign(ip_packet.begin(), ip_packet.end());
            return true;
        }
        if (!ParsePacketForTransportEsp(ip_packet, &parsed)) {
            out_packet->assign(ip_packet.begin(), ip_packet.end());
            return true;
        }
        if (parsed.protocol == 50U) {
            if (parsed.payload.size() < 4U) return false;
            const uint32_t spi = ReadBe32(parsed.payload.data());
            for (auto it = inbound_.rbegin(); it != inbound_.rend(); ++it) {
                if ((*it)->crypto.spi == spi &&
                    (*it)->flow.MatchesIp(parsed.src_ip, parsed.dst_ip)) {
                    matched = *it;
                    break;
                }
            }
            if (!matched) return false;
        } else {
            if ((parsed.protocol == 6U || parsed.protocol == 17U) && parsed.payload.size() >= 4U) {
                const uint16_t sport = ReadBe16(parsed.payload.data());
                const uint16_t dport = ReadBe16(parsed.payload.data() + 2);
                for (const auto& sa : inbound_) {
                    if (sa->flow.MatchesFlow(parsed.src_ip, parsed.dst_ip, sport, dport)) {
                        return false;  // Fail closed on plaintext matching protected flow
                    }
                }
            }
            out_packet->assign(ip_packet.begin(), ip_packet.end());
            return true;
        }
    }

    std::vector<uint8_t> l4;
    uint8_t orig_proto = 0;
    if (!matched->OpenL4(parsed.payload, &l4, &orig_proto)) {
        return false;
    }
    return parsed.Rebuild(orig_proto, l4, out_packet);
}

}  // namespace uims::ims
