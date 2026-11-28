// SPDX-License-Identifier: Apache-2.0
#include "uims/ike/wire.h"
#include "uims/crypto.h"

#include <arpa/inet.h>

#include <algorithm>
#include <cstring>

namespace uims::ike {

namespace {

void PutBe16(std::vector<uint8_t>* out, uint16_t v) {
    out->push_back(static_cast<uint8_t>(v >> 8));
    out->push_back(static_cast<uint8_t>(v & 0xff));
}

void PutBe32(std::vector<uint8_t>* out, uint32_t v) {
    out->push_back(static_cast<uint8_t>((v >> 24) & 0xff));
    out->push_back(static_cast<uint8_t>((v >> 16) & 0xff));
    out->push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    out->push_back(static_cast<uint8_t>(v & 0xff));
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

std::string FormatIp(int af, const uint8_t* bytes) {
    char buf[INET6_ADDRSTRLEN]{};
    if (!inet_ntop(af, bytes, buf, sizeof(buf))) {
        return {};
    }
    return std::string(buf);
}

bool AllZeroBytes(std::span<const uint8_t> s) {
    return std::all_of(s.begin(), s.end(), [](uint8_t b) { return b == 0; });
}

void AppendUniqueIp(std::vector<std::string>* list, const std::string& ip) {
    if (ip.empty()) return;
    if (std::find(list->begin(), list->end(), ip) == list->end()) {
        list->push_back(ip);
    }
}

IkeTransform MakeEncr(uint16_t id, uint16_t key_bits) {
    return IkeTransform{kTransformEncr, id, true, key_bits};
}

IkeTransform MakeSimpleTransform(uint8_t type, uint16_t id) {
    return IkeTransform{type, id, false, 0};
}

}  // namespace

std::vector<uint8_t> MarshalPacket(const IkeHeader& hdr, std::span<const uint8_t> body) {
    const uint32_t total_len = static_cast<uint32_t>(kIkeHeaderLength + body.size());
    std::vector<uint8_t> out(total_len);
    std::copy_n(hdr.initiator_spi.data(), 8, out.data());
    std::copy_n(hdr.responder_spi.data(), 8, out.data() + 8);
    out[16] = hdr.next_payload;
    out[17] = hdr.version != 0 ? hdr.version : ((kIkeMajorVersion << 4) | kIkeMinorVersion);
    out[18] = hdr.exchange;
    out[19] = hdr.flags;
    out[20] = static_cast<uint8_t>((hdr.message_id >> 24) & 0xff);
    out[21] = static_cast<uint8_t>((hdr.message_id >> 16) & 0xff);
    out[22] = static_cast<uint8_t>((hdr.message_id >> 8) & 0xff);
    out[23] = static_cast<uint8_t>(hdr.message_id & 0xff);
    out[24] = static_cast<uint8_t>((total_len >> 24) & 0xff);
    out[25] = static_cast<uint8_t>((total_len >> 16) & 0xff);
    out[26] = static_cast<uint8_t>((total_len >> 8) & 0xff);
    out[27] = static_cast<uint8_t>(total_len & 0xff);
    if (!body.empty()) {
        std::copy(body.begin(), body.end(), out.begin() + kIkeHeaderLength);
    }
    return out;
}

bool ParsePacket(std::span<const uint8_t> packet,
                 IkeHeader* out_hdr,
                 std::span<const uint8_t>* out_body,
                 std::string* out_error) {
    if (packet.size() < kIkeHeaderLength) {
        if (out_error) *out_error = "IKE header truncated";
        return false;
    }
    IkeHeader hdr{};
    std::copy_n(packet.data(), 8, hdr.initiator_spi.data());
    std::copy_n(packet.data() + 8, 8, hdr.responder_spi.data());
    hdr.next_payload = packet[16];
    hdr.version = packet[17];
    hdr.exchange = packet[18];
    hdr.flags = packet[19];
    hdr.message_id = ReadBe32(packet.data() + 20);
    hdr.length = ReadBe32(packet.data() + 24);
    if ((hdr.version >> 4) != kIkeMajorVersion) {
        if (out_error) *out_error = "unsupported IKE major version";
        return false;
    }
    if (hdr.length < kIkeHeaderLength || hdr.length > packet.size()) {
        if (out_error) *out_error = "IKE packet length invalid or truncated";
        return false;
    }
    if (out_hdr) *out_hdr = hdr;
    if (out_body) *out_body = packet.subspan(kIkeHeaderLength, hdr.length - kIkeHeaderLength);
    return true;
}

bool MarshalPayloadChain(std::span<const IkePayload> payloads,
                         uint8_t* out_first_payload,
                         std::vector<uint8_t>* out_bytes,
                         std::string* out_error) {
    if (!out_first_payload || !out_bytes) {
        return false;
    }
    out_bytes->clear();
    if (payloads.empty()) {
        *out_first_payload = kPayloadNone;
        return true;
    }
    *out_first_payload = payloads.front().type;
    for (size_t i = 0; i < payloads.size(); ++i) {
        const auto& p = payloads[i];
        if (p.type == kPayloadNone || p.type == kPayloadSK || p.type == kPayloadSKF) {
            if (out_error) *out_error = "invalid ordinary payload type in chain";
            return false;
        }
        const size_t len = 4U + p.body.size();
        if (len > 65535U) {
            if (out_error) *out_error = "payload exceeds 65535 bytes";
            return false;
        }
        const uint8_t next = (i + 1 < payloads.size()) ? payloads[i + 1].type : kPayloadNone;
        out_bytes->push_back(next);
        out_bytes->push_back(p.critical ? 0x80 : 0x00);
        PutBe16(out_bytes, static_cast<uint16_t>(len));
        out_bytes->insert(out_bytes->end(), p.body.begin(), p.body.end());
    }
    return true;
}

bool ParsePayloadChain(uint8_t first_payload,
                       std::span<const uint8_t> bytes,
                       std::vector<IkePayload>* out_payloads,
                       std::string* out_error) {
    if (!out_payloads) {
        return false;
    }
    out_payloads->clear();
    uint8_t current = first_payload;
    size_t offset = 0;
    while (current != kPayloadNone) {
        if (offset + 4 > bytes.size()) {
            if (out_error) *out_error = "truncated payload generic header";
            return false;
        }
        const uint8_t next = bytes[offset];
        const bool critical = (bytes[offset + 1] & 0x80) != 0;
        const uint16_t len = ReadBe16(bytes.data() + offset + 2);
        if (len < 4 || offset + len > bytes.size()) {
            if (out_error) *out_error = "invalid payload length";
            return false;
        }
        IkePayload item;
        item.type = current;
        item.critical = critical;
        item.body.assign(bytes.begin() + static_cast<std::ptrdiff_t>(offset + 4),
                         bytes.begin() + static_cast<std::ptrdiff_t>(offset + len));
        out_payloads->push_back(std::move(item));
        offset += len;
        current = next;
    }
    if (offset != bytes.size()) {
        if (out_error) *out_error = "trailing bytes after payload chain";
        return false;
    }
    return true;
}

bool MarshalSaPayload(std::span<const IkeProposal> proposals,
                      std::vector<uint8_t>* out_body,
                      std::string* out_error) {
    if (!out_body || proposals.empty()) {
        if (out_error) *out_error = "SA requires at least one proposal";
        return false;
    }
    out_body->clear();
    for (size_t i = 0; i < proposals.size(); ++i) {
        const auto& prop = proposals[i];
        std::vector<uint8_t> tf_bytes;
        for (size_t t = 0; t < prop.transforms.size(); ++t) {
            const auto& tf = prop.transforms[t];
            const size_t tf_len = tf.has_key_bits ? 12U : 8U;
            tf_bytes.push_back((t + 1 < prop.transforms.size()) ? 3 : 0);
            tf_bytes.push_back(0);
            PutBe16(&tf_bytes, static_cast<uint16_t>(tf_len));
            tf_bytes.push_back(tf.type);
            tf_bytes.push_back(0);
            PutBe16(&tf_bytes, tf.id);
            if (tf.has_key_bits) {
                PutBe16(&tf_bytes, static_cast<uint16_t>(0x8000U | kTransformAttrKeyLen));
                PutBe16(&tf_bytes, tf.key_bits);
            }
        }
        const size_t prop_len = 8U + prop.spi.size() + tf_bytes.size();
        if (prop_len > 65535U || prop.spi.size() > 255U) {
            if (out_error) *out_error = "SA proposal too large";
            return false;
        }
        out_body->push_back((i + 1 < proposals.size()) ? 2 : 0);
        out_body->push_back(0);
        PutBe16(out_body, static_cast<uint16_t>(prop_len));
        out_body->push_back(prop.number);
        out_body->push_back(prop.protocol_id);
        out_body->push_back(static_cast<uint8_t>(prop.spi.size()));
        out_body->push_back(static_cast<uint8_t>(prop.transforms.size()));
        out_body->insert(out_body->end(), prop.spi.begin(), prop.spi.end());
        out_body->insert(out_body->end(), tf_bytes.begin(), tf_bytes.end());
    }
    return true;
}

bool ParseSaPayload(std::span<const uint8_t> body,
                    std::vector<IkeProposal>* out_proposals,
                    std::string* out_error) {
    if (!out_proposals) return false;
    out_proposals->clear();
    size_t offset = 0;
    bool expect_more = !body.empty();
    while (expect_more) {
        if (offset + 8 > body.size()) {
            if (out_error) *out_error = "truncated SA proposal header";
            return false;
        }
        const uint8_t last_or_more = body[offset];
        const uint16_t prop_len = ReadBe16(body.data() + offset + 2);
        if (prop_len < 8 || offset + prop_len > body.size()) {
            if (out_error) *out_error = "invalid SA proposal length";
            return false;
        }
        IkeProposal prop;
        prop.number = body[offset + 4];
        prop.protocol_id = body[offset + 5];
        const uint8_t spi_size = body[offset + 6];
        const uint8_t num_tf = body[offset + 7];
        size_t pos = offset + 8;
        if (pos + spi_size > offset + prop_len) {
            if (out_error) *out_error = "truncated SA proposal SPI";
            return false;
        }
        prop.spi.assign(body.begin() + static_cast<std::ptrdiff_t>(pos),
                        body.begin() + static_cast<std::ptrdiff_t>(pos + spi_size));
        pos += spi_size;
        for (uint8_t t = 0; t < num_tf; ++t) {
            if (pos + 8 > offset + prop_len) {
                if (out_error) *out_error = "truncated SA transform";
                return false;
            }
            const uint16_t tf_len = ReadBe16(body.data() + pos + 2);
            if (tf_len < 8 || pos + tf_len > offset + prop_len) {
                if (out_error) *out_error = "invalid SA transform length";
                return false;
            }
            IkeTransform tf;
            tf.type = body[pos + 4];
            tf.id = ReadBe16(body.data() + pos + 6);
            size_t attr_pos = pos + 8;
            while (attr_pos < pos + tf_len) {
                if (attr_pos + 4 > pos + tf_len) {
                    if (out_error) *out_error = "truncated SA attribute";
                    return false;
                }
                const uint16_t attr_type_af = ReadBe16(body.data() + attr_pos);
                const bool tv_format = (attr_type_af & 0x8000U) != 0;
                const uint16_t attr_type = static_cast<uint16_t>(attr_type_af & 0x7fffU);
                if (tv_format) {
                    const uint16_t val = ReadBe16(body.data() + attr_pos + 2);
                    if (attr_type == kTransformAttrKeyLen) {
                        tf.has_key_bits = true;
                        tf.key_bits = val;
                    }
                    attr_pos += 4;
                } else {
                    const uint16_t attr_len = ReadBe16(body.data() + attr_pos + 2);
                    if (attr_len < 4 || attr_pos + attr_len > pos + tf_len) {
                        if (out_error) *out_error = "invalid TLV attribute in SA transform";
                        return false;
                    }
                    attr_pos += attr_len;
                }
            }
            prop.transforms.push_back(tf);
            pos += tf_len;
        }
        out_proposals->push_back(std::move(prop));
        offset += prop_len;
        expect_more = (last_or_more == 2);
        if (!expect_more && last_or_more != 0) {
            if (out_error) *out_error = "unexpected SA last/more marker";
            return false;
        }
    }
    return !out_proposals->empty();
}

std::vector<IkeProposal> BuildDefaultIkeSaProposals(bool legacy_dh_first) {
    IkeProposal modern_cbc{
        1,
        kProtoIke,
        {},
        {
            MakeEncr(kEncrAesCbc, 256),
            MakeEncr(kEncrAesCbc, 128),
            MakeSimpleTransform(kTransformPrf, kPrfHmacSha2_256),
            MakeSimpleTransform(kTransformPrf, kPrfHmacSha1),
            MakeSimpleTransform(kTransformInteg, kIntegHmacSha2_256_128),
            MakeSimpleTransform(kTransformInteg, kIntegHmacSha1_96),
            MakeSimpleTransform(kTransformDh, legacy_dh_first ? 2 : 14),
            MakeSimpleTransform(kTransformDh, 19),
            MakeSimpleTransform(kTransformDh, 20),
            MakeSimpleTransform(kTransformDh, legacy_dh_first ? 14 : 2),
        },
    };
    IkeProposal aead_gcm{
        2,
        kProtoIke,
        {},
        {
            MakeEncr(kEncrAesGcm16, 256),
            MakeEncr(kEncrAesGcm16, 128),
            MakeSimpleTransform(kTransformPrf, kPrfHmacSha2_256),
            MakeSimpleTransform(kTransformPrf, kPrfHmacSha2_384),
            MakeSimpleTransform(kTransformDh, 14),
            MakeSimpleTransform(kTransformDh, 19),
            MakeSimpleTransform(kTransformDh, 20),
        },
    };
    return {std::move(modern_cbc), std::move(aead_gcm)};
}

std::vector<IkeProposal> BuildDefaultEspSaProposals(uint32_t inbound_spi) {
    std::vector<uint8_t> spi_bytes(4);
    spi_bytes[0] = static_cast<uint8_t>((inbound_spi >> 24) & 0xff);
    spi_bytes[1] = static_cast<uint8_t>((inbound_spi >> 16) & 0xff);
    spi_bytes[2] = static_cast<uint8_t>((inbound_spi >> 8) & 0xff);
    spi_bytes[3] = static_cast<uint8_t>(inbound_spi & 0xff);

    IkeProposal cbc{
        1,
        kProtoEsp,
        spi_bytes,
        {
            MakeEncr(kEncrAesCbc, 256),
            MakeEncr(kEncrAesCbc, 128),
            MakeSimpleTransform(kTransformInteg, kIntegHmacSha2_256_128),
            MakeSimpleTransform(kTransformInteg, kIntegHmacSha1_96),
            MakeSimpleTransform(kTransformEsn, kEsnNo),
        },
    };
    IkeProposal gcm{
        2,
        kProtoEsp,
        spi_bytes,
        {
            MakeEncr(kEncrAesGcm16, 256),
            MakeEncr(kEncrAesGcm16, 128),
            MakeSimpleTransform(kTransformEsn, kEsnNo),
        },
    };
    return {std::move(cbc), std::move(gcm)};
}

IkePayload BuildKePayload(uint16_t dh_group, std::span<const uint8_t> public_key) {
    std::vector<uint8_t> body;
    body.reserve(4 + public_key.size());
    PutBe16(&body, dh_group);
    PutBe16(&body, 0);
    body.insert(body.end(), public_key.begin(), public_key.end());
    return IkePayload{kPayloadKE, false, std::move(body)};
}

bool ParseKePayload(std::span<const uint8_t> body,
                    uint16_t* out_dh_group,
                    std::span<const uint8_t>* out_public_key,
                    std::string* out_error) {
    if (body.size() < 4) {
        if (out_error) *out_error = "KE payload truncated";
        return false;
    }
    if (out_dh_group) *out_dh_group = ReadBe16(body.data());
    if (out_public_key) *out_public_key = body.subspan(4);
    return true;
}

IkePayload BuildIdPayload(uint8_t payload_type, uint8_t id_type, std::string_view value) {
    std::vector<uint8_t> body(4 + value.size(), 0);
    body[0] = id_type;
    if (!value.empty()) {
        std::copy(value.begin(), value.end(), body.begin() + 4);
    }
    return IkePayload{payload_type, false, std::move(body)};
}

bool ParseIdPayload(std::span<const uint8_t> body,
                    uint8_t* out_id_type,
                    std::span<const uint8_t>* out_data,
                    std::string* out_error) {
    if (body.size() < 4) {
        if (out_error) *out_error = "ID payload truncated";
        return false;
    }
    if (out_id_type) *out_id_type = body[0];
    if (out_data) *out_data = body.subspan(4);
    return true;
}

IkePayload BuildNotifyPayload(uint16_t notify_type,
                              uint8_t proto_id,
                              std::span<const uint8_t> spi,
                              std::span<const uint8_t> data) {
    std::vector<uint8_t> body;
    body.reserve(4 + spi.size() + data.size());
    body.push_back(proto_id);
    body.push_back(static_cast<uint8_t>(spi.size()));
    PutBe16(&body, notify_type);
    body.insert(body.end(), spi.begin(), spi.end());
    body.insert(body.end(), data.begin(), data.end());
    return IkePayload{kPayloadNotify, false, std::move(body)};
}

bool ParseNotifyPayload(std::span<const uint8_t> body, IkeNotify* out, std::string* out_error) {
    if (body.size() < 4) {
        if (out_error) *out_error = "Notify payload truncated";
        return false;
    }
    const uint8_t spi_size = body[1];
    if (4U + spi_size > body.size()) {
        if (out_error) *out_error = "Notify SPI exceeds body length";
        return false;
    }
    if (out) {
        out->protocol_id = body[0];
        out->notify_type = ReadBe16(body.data() + 2);
        out->spi.assign(body.begin() + 4, body.begin() + 4 + spi_size);
        out->data.assign(body.begin() + 4 + spi_size, body.end());
    }
    return true;
}

bool BuildDeviceIdentityNotify(std::string_view imei,
                               IkePayload* out_payload,
                               std::string* out_error) {
    if ((imei.size() != 15 && imei.size() != 16) ||
        !std::all_of(imei.begin(), imei.end(), [](char c) { return c >= '0' && c <= '9'; })) {
        if (out_error) *out_error = "device identity must be 15 or 16 decimal digits";
        return false;
    }
    std::vector<uint8_t> data(11, 0);
    // 3GPP TS 24.302 Figure 8.2.9.2: inner length excludes its own 2 octets (9 bytes).
    data[0] = 0x00;
    data[1] = 0x09;
    data[2] = (imei.size() == 16) ? 2 : 1;  // 1=IMEI, 2=IMEISV
    for (size_t i = 0; i < 8; ++i) {
        const uint8_t lo = static_cast<uint8_t>(imei[i * 2] - '0');
        const uint8_t hi = (i * 2 + 1 < imei.size())
                               ? static_cast<uint8_t>(imei[i * 2 + 1] - '0')
                               : 0x0f;
        data[3 + i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    if (out_payload) {
        *out_payload = BuildNotifyPayload(kNotifyDeviceIdentity, 0, {}, data);
    }
    return true;
}

IkePayload BuildDeleteIkePayload() {
    // Proto=IKE(1), SPI size=0, Num SPIs=0 -> 4 bytes
    return IkePayload{kPayloadDelete, false, {kProtoIke, 0, 0, 0}};
}

IkePayload BuildTrafficSelectorAll(uint8_t payload_type) {
    // 2 traffic selectors: IPv4 any + IPv6 any
    std::vector<uint8_t> body;
    body.push_back(2);  // Number of TS
    body.push_back(0);
    body.push_back(0);
    body.push_back(0);

    // TS #1: TS_IPV4_ADDR_RANGE (7), proto 0 (any), len 16
    body.push_back(7);
    body.push_back(0);
    PutBe16(&body, 16);
    PutBe16(&body, 0);
    PutBe16(&body, 65535);
    PutBe32(&body, 0x00000000U);
    PutBe32(&body, 0xffffffffU);

    // TS #2: TS_IPV6_ADDR_RANGE (8), proto 0 (any), len 40
    body.push_back(8);
    body.push_back(0);
    PutBe16(&body, 40);
    PutBe16(&body, 0);
    PutBe16(&body, 65535);
    body.insert(body.end(), 16, 0x00);
    body.insert(body.end(), 16, 0xff);

    return IkePayload{payload_type, false, std::move(body)};
}

IkePayload BuildCfgRequestPayload() {
    std::vector<uint8_t> body;
    body.push_back(kCfgRequest);
    body.push_back(0);
    body.push_back(0);
    body.push_back(0);

    const std::array<uint16_t, 6> attrs = {
        kCfgAttrInternalIp4Addr,
        kCfgAttrInternalIp4Dns,
        kCfgAttrInternalIp6Addr,
        kCfgAttrInternalIp6Dns,
        kCfgAttrPcscfIp4Addr,
        kCfgAttrPcscfIp6Addr,
    };
    for (uint16_t attr : attrs) {
        PutBe16(&body, attr);
        PutBe16(&body, 0);
    }
    return IkePayload{kPayloadCP, false, std::move(body)};
}

bool ParseCfgReplyPayload(std::span<const uint8_t> body,
                          CfgConfigAttributes* out_cfg,
                          std::string* out_error) {
    if (body.size() < 4) {
        if (out_error) *out_error = "CP payload truncated";
        return false;
    }
    if (body[0] != kCfgReply) {
        if (out_error) *out_error = "CP payload is not CFG_REPLY";
        return false;
    }
    if (!out_cfg) return true;
    *out_cfg = CfgConfigAttributes{};

    size_t pos = 4;
    while (pos < body.size()) {
        if (pos + 4 > body.size()) {
            if (out_error) *out_error = "CP attribute header truncated";
            return false;
        }
        const uint16_t type = static_cast<uint16_t>(ReadBe16(body.data() + pos) & 0x7fffU);
        const uint16_t len = ReadBe16(body.data() + pos + 2);
        pos += 4;
        if (pos + len > body.size()) {
            if (out_error) *out_error = "CP attribute value truncated";
            return false;
        }
        const auto val = body.subspan(pos, len);
        pos += len;

        switch (type) {
            case kCfgAttrInternalIp4Addr:
                if (val.size() >= 4 && !AllZeroBytes(val.subspan(0, 4)) &&
                    out_cfg->internal_ipv4.empty()) {
                    out_cfg->internal_ipv4 = FormatIp(AF_INET, val.data());
                }
                break;
            case kCfgAttrInternalIp4Netmask:
                if (val.size() >= 4 && out_cfg->internal_ipv4_netmask.empty()) {
                    out_cfg->internal_ipv4_netmask = FormatIp(AF_INET, val.data());
                }
                break;
            case kCfgAttrInternalIp4Dns:
                if (val.size() >= 4 && !AllZeroBytes(val.subspan(0, 4))) {
                    AppendUniqueIp(&out_cfg->dns_ipv4, FormatIp(AF_INET, val.data()));
                }
                break;
            case kCfgAttrPcscfIp4Addr:
                if (val.size() >= 4 && !AllZeroBytes(val.subspan(0, 4))) {
                    AppendUniqueIp(&out_cfg->pcscf_ipv4, FormatIp(AF_INET, val.data()));
                }
                break;
            case kCfgAttrInternalIp6Addr:
                if (val.size() >= 16 && !AllZeroBytes(val.subspan(0, 16)) &&
                    out_cfg->internal_ipv6.empty()) {
                    out_cfg->internal_ipv6 = FormatIp(AF_INET6, val.data());
                    if (val.size() >= 17 && val[16] > 0 && val[16] <= 128) {
                        out_cfg->internal_ipv6_prefix = val[16];
                    }
                }
                break;
            case kCfgAttrInternalIp6Dns:
                if (val.size() >= 16 && !AllZeroBytes(val.subspan(0, 16))) {
                    AppendUniqueIp(&out_cfg->dns_ipv6, FormatIp(AF_INET6, val.data()));
                }
                break;
            case kCfgAttrPcscfIp6Addr:
                if (val.size() >= 16 && !AllZeroBytes(val.subspan(0, 16))) {
                    AppendUniqueIp(&out_cfg->pcscf_ipv6, FormatIp(AF_INET6, val.data()));
                }
                break;
            default:
                break;
        }
    }
    return true;
}

std::vector<uint8_t> ComputeNatDetectionHash(std::span<const uint8_t> spi_i,
                                             std::span<const uint8_t> spi_r,
                                             std::span<const uint8_t> ip_bytes,
                                             uint16_t port) {
    std::vector<uint8_t> input;
    input.reserve(spi_i.size() + spi_r.size() + 2 + ip_bytes.size());
    input.insert(input.end(), spi_i.begin(), spi_i.end());
    input.insert(input.end(), spi_r.begin(), spi_r.end());
    PutBe16(&input, port);
    input.insert(input.end(), ip_bytes.begin(), ip_bytes.end());
    std::vector<uint8_t> out;
    uims::crypto::Hash(uims::crypto::HashAlg::kSha1, input, &out);
    return out;
}

std::vector<uint8_t> PrependNonEspMarker(std::span<const uint8_t> ike_packet) {
    std::vector<uint8_t> out(4 + ike_packet.size(), 0);
    if (!ike_packet.empty()) {
        std::copy(ike_packet.begin(), ike_packet.end(), out.begin() + 4);
    }
    return out;
}

bool IsNonEspIkePacket(std::span<const uint8_t> datagram) {
    return datagram.size() >= 4 &&
           datagram[0] == 0 && datagram[1] == 0 &&
           datagram[2] == 0 && datagram[3] == 0;
}

std::span<const uint8_t> StripNonEspMarker(std::span<const uint8_t> datagram) {
    if (IsNonEspIkePacket(datagram)) {
        return datagram.subspan(4);
    }
    return datagram;
}

}  // namespace uims::ike
