// SPDX-License-Identifier: Apache-2.0
#include "uims/libre_bridge.h"

extern "C" {
#include <re.h>
}

#include <algorithm>
#include <cstring>
#include <mutex>

namespace uims::ims {

namespace {

std::once_flag g_libre_init_once;

std::string PlToString(const struct pl& p) {
    if (!p.p || p.l == 0) {
        return {};
    }
    return std::string(p.p, p.l);
}

bool EqualsIgnoreCase(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        const char ca = (a[i] >= 'A' && a[i] <= 'Z') ? static_cast<char>(a[i] - 'A' + 'a') : a[i];
        const char cb = (b[i] >= 'A' && b[i] <= 'Z') ? static_cast<char>(b[i] - 'A' + 'a') : b[i];
        if (ca != cb) return false;
    }
    return true;
}

}  // namespace

std::string ParsedSipMessage::GetHeader(std::string_view name) const {
    for (const auto& h : headers) {
        if (EqualsIgnoreCase(h.name, name)) {
            return h.value;
        }
    }
    return {};
}

std::vector<std::string> ParsedSipMessage::GetHeaders(std::string_view name) const {
    std::vector<std::string> out;
    for (const auto& h : headers) {
        if (EqualsIgnoreCase(h.name, name)) {
            out.push_back(h.value);
        }
    }
    return out;
}

void EnsureLibreInit() {
    std::call_once(g_libre_init_once, []() {
        libre_init();
    });
}

ParsedSipSummary DecodeSipMessage(std::string_view raw_sip) {
    EnsureLibreInit();
    ParsedSipSummary out;
    if (raw_sip.empty()) {
        out.error = "empty SIP message";
        return out;
    }

    struct mbuf* mb = mbuf_alloc(raw_sip.size());
    if (!mb) {
        out.error = "mbuf_alloc failed";
        return out;
    }
    if (mbuf_write_mem(mb, reinterpret_cast<const uint8_t*>(raw_sip.data()), raw_sip.size()) != 0) {
        mem_deref(mb);
        out.error = "mbuf_write_mem failed";
        return out;
    }
    mb->pos = 0;

    struct sip_msg* msg = nullptr;
    const int err = sip_msg_decode(&msg, mb);
    mem_deref(mb);
    if (err != 0 || !msg) {
        if (msg) {
            mem_deref(msg);
        }
        out.error = "sip_msg_decode failed (" + std::to_string(err) + ")";
        return out;
    }

    out.ok = true;
    out.is_request = msg->req;
    out.status_code = msg->scode;
    out.method = PlToString(msg->met);
    out.reason = PlToString(msg->reason);
    out.call_id = PlToString(msg->callid);
    out.cseq_num = msg->cseq.num;
    out.cseq_method = PlToString(msg->cseq.met);
    if (msg->ctyp.type.l > 0 || msg->ctyp.subtype.l > 0) {
        out.content_type = PlToString(msg->ctyp.type) + "/" + PlToString(msg->ctyp.subtype);
    }
    if (msg->mb && mbuf_get_left(msg->mb) > 0) {
        const size_t left = mbuf_get_left(msg->mb);
        out.body.assign(reinterpret_cast<const char*>(mbuf_buf(msg->mb)), left);
    }

    mem_deref(msg);
    return out;
}

ParsedSipMessage DecodeSipMessageFull(std::string_view raw_sip) {
    EnsureLibreInit();
    ParsedSipMessage out;
    if (raw_sip.empty()) {
        out.error = "empty SIP message";
        return out;
    }

    struct mbuf* mb = mbuf_alloc(raw_sip.size());
    if (!mb) {
        out.error = "mbuf_alloc failed";
        return out;
    }
    if (mbuf_write_mem(mb, reinterpret_cast<const uint8_t*>(raw_sip.data()), raw_sip.size()) != 0) {
        mem_deref(mb);
        out.error = "mbuf_write_mem failed";
        return out;
    }
    mb->pos = 0;

    struct sip_msg* msg = nullptr;
    const int err = sip_msg_decode(&msg, mb);
    mem_deref(mb);
    if (err != 0 || !msg) {
        if (msg) mem_deref(msg);
        out.error = "sip_msg_decode failed (" + std::to_string(err) + ")";
        return out;
    }

    out.ok = true;
    out.is_request = msg->req;
    out.status_code = msg->scode;
    out.method = PlToString(msg->met);
    out.request_uri = PlToString(msg->ruri);
    out.reason = PlToString(msg->reason);
    out.call_id = PlToString(msg->callid);
    out.cseq_num = msg->cseq.num;
    out.cseq_method = PlToString(msg->cseq.met);
    out.from_raw = PlToString(msg->from.val);
    out.from_tag = PlToString(msg->from.tag);
    out.to_raw = PlToString(msg->to.val);
    out.to_tag = PlToString(msg->to.tag);
    out.via_raw = PlToString(msg->via.val);
    if (msg->ctyp.type.l > 0 || msg->ctyp.subtype.l > 0) {
        out.content_type = PlToString(msg->ctyp.type) + "/" + PlToString(msg->ctyp.subtype);
    }
    for (struct le* le = msg->hdrl.head; le != nullptr; le = le->next) {
        const auto* hdr = static_cast<const struct sip_hdr*>(le->data);
        if (!hdr) continue;
        out.headers.push_back(ParsedSipHeader{PlToString(hdr->name), PlToString(hdr->val)});
    }
    if (msg->mb && mbuf_get_left(msg->mb) > 0) {
        const size_t left = mbuf_get_left(msg->mb);
        out.body.assign(reinterpret_cast<const char*>(mbuf_buf(msg->mb)), left);
    }

    mem_deref(msg);
    return out;
}

bool BuildSampleSdpOffer(std::string_view local_ip,
                         uint16_t rtp_port,
                         std::string* out_sdp,
                         std::string* out_error) {
    EnsureLibreInit();
    if (!out_sdp) {
        if (out_error) *out_error = "out_sdp is null";
        return false;
    }
    out_sdp->clear();

    struct sa laddr{};
    std::string ip_str(local_ip);
    if (sa_set_str(&laddr, ip_str.c_str(), rtp_port) != 0) {
        if (out_error) *out_error = "invalid local_ip";
        return false;
    }

    struct sdp_session* sess = nullptr;
    if (sdp_session_alloc(&sess, &laddr) != 0 || !sess) {
        if (out_error) *out_error = "sdp_session_alloc failed";
        return false;
    }

    struct sdp_media* media = nullptr;
    if (sdp_media_add(&media, sess, "audio", rtp_port, "RTP/AVP") != 0 || !media) {
        mem_deref(sess);
        if (out_error) *out_error = "sdp_media_add failed";
        return false;
    }

    if (sdp_format_add(nullptr, media, false, "0", "PCMU", 8000, 1,
                       nullptr, nullptr, nullptr, false, nullptr) != 0 ||
        sdp_format_add(nullptr, media, false, "101", "telephone-event", 8000, 1,
                       nullptr, nullptr, nullptr, false, "0-15") != 0) {
        mem_deref(sess);
        if (out_error) *out_error = "sdp_format_add failed";
        return false;
    }

    struct mbuf* mb = nullptr;
    const int err = sdp_encode(&mb, sess, true);
    mem_deref(sess);
    if (err != 0 || !mb) {
        if (mb) mem_deref(mb);
        if (out_error) *out_error = "sdp_encode failed (" + std::to_string(err) + ")";
        return false;
    }

    out_sdp->assign(reinterpret_cast<const char*>(mb->buf), mb->end);
    mem_deref(mb);
    return true;
}

bool EncodeRtpPacket(uint8_t pt,
                     bool marker,
                     uint16_t seq,
                     uint32_t ts,
                     uint32_t ssrc,
                     std::span<const uint8_t> payload,
                     std::vector<uint8_t>* out_packet) {
    EnsureLibreInit();
    if (!out_packet) {
        return false;
    }
    struct rtp_header hdr{};
    hdr.ver = RTP_VERSION;
    hdr.pad = false;
    hdr.ext = false;
    hdr.cc = 0;
    hdr.m = marker;
    hdr.pt = pt;
    hdr.seq = seq;
    hdr.ts = ts;
    hdr.ssrc = ssrc;

    struct mbuf* mb = mbuf_alloc(RTP_HEADER_SIZE + payload.size());
    if (!mb) {
        return false;
    }
    mb->pos = RTP_HEADER_SIZE;
    if (!payload.empty() && mbuf_write_mem(mb, payload.data(), payload.size()) != 0) {
        mem_deref(mb);
        return false;
    }
    mb->pos = 0;
    if (rtp_hdr_encode(mb, &hdr) != 0) {
        mem_deref(mb);
        return false;
    }
    out_packet->assign(mb->buf, mb->buf + mb->end);
    mem_deref(mb);
    return true;
}

RtpPacketView DecodeRtpPacket(std::span<const uint8_t> packet) {
    EnsureLibreInit();
    RtpPacketView view;
    if (packet.size() < RTP_HEADER_SIZE) {
        view.error = "packet shorter than RTP header";
        return view;
    }

    struct mbuf* mb = mbuf_alloc(packet.size());
    if (!mb) {
        view.error = "mbuf_alloc failed";
        return view;
    }
    if (mbuf_write_mem(mb, packet.data(), packet.size()) != 0) {
        mem_deref(mb);
        view.error = "mbuf_write_mem failed";
        return view;
    }
    mb->pos = 0;

    struct rtp_header hdr{};
    const int err = rtp_hdr_decode(&hdr, mb);
    if (err != 0) {
        mem_deref(mb);
        view.error = "rtp_hdr_decode failed (" + std::to_string(err) + ")";
        return view;
    }

    view.ok = true;
    view.pt = hdr.pt;
    view.marker = hdr.m;
    view.seq = hdr.seq;
    view.ts = hdr.ts;
    view.ssrc = hdr.ssrc;
    const size_t left = mbuf_get_left(mb);
    if (left > 0) {
        const uint8_t* ptr = mbuf_buf(mb);
        view.payload.assign(ptr, ptr + left);
    }
    mem_deref(mb);
    return view;
}

}  // namespace uims::ims
