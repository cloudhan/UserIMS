// SPDX-License-Identifier: Apache-2.0
#include "uims/ims/sms_session.h"
#include "uims/ims/security.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>

#ifdef __ANDROID__
#include <android/log.h>
#endif

namespace uims::ims {

namespace {

void LogSmsInfo(const std::string& msg) {
#ifdef __ANDROID__
    __android_log_write(ANDROID_LOG_INFO, "UserImsNative", msg.c_str());
#else
    (void)msg;
#endif
}

std::string Trim(std::string_view sv) {
    size_t s = 0;
    while (s < sv.size() && (sv[s] == ' ' || sv[s] == '\t' || sv[s] == '\r' || sv[s] == '\n')) ++s;
    size_t e = sv.size();
    while (e > s && (sv[e - 1] == ' ' || sv[e - 1] == '\t' || sv[e - 1] == '\r' || sv[e - 1] == '\n')) --e;
    return std::string(sv.substr(s, e - s));
}

std::string ToLower(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string ToHexUpper(std::span<const uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size() * 2U);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0fU]);
        out.push_back(kHex[b & 0x0fU]);
    }
    return out;
}

std::string BuildSmsPsi(std::string_view smsc, std::string_view home_domain) {
    std::string norm = Trim(smsc);
    if (norm.empty()) {
        return "sip:sc@" + std::string(home_domain);
    }
    if (norm.front() != '+') {
        norm.insert(norm.begin(), '+');
    }
    return "tel:" + norm;
}

std::string ExtractFirstSipOrTelUri(std::string_view hdr) {
    const size_t lt = hdr.find('<');
    if (lt != std::string_view::npos) {
        const size_t gt = hdr.find('>', lt + 1U);
        if (gt != std::string_view::npos && gt > lt + 1U) {
            const std::string inner = Trim(hdr.substr(lt + 1U, gt - lt - 1U));
            const std::string lower = ToLower(inner);
            if (lower.rfind("sip:", 0) == 0 || lower.rfind("sips:", 0) == 0 ||
                lower.rfind("tel:", 0) == 0) {
                return inner;
            }
        }
    }
    const std::string lower = ToLower(hdr);
    for (const char* scheme : {"sip:", "sips:", "tel:"}) {
        const size_t p = lower.find(scheme);
        if (p != std::string_view::npos) {
            const size_t end = hdr.find_first_of(",;> \t\r\n", p);
            return std::string(hdr.substr(p, end == std::string_view::npos ? std::string::npos : end - p));
        }
    }
    return {};
}

struct ClassifiedTpdu {
    bool ok = false;
    bool is_status_report = false;
    std::string from;
    int message_ref = 0;
    int status_code = 0;
    std::string delivery_status;
    std::string text;
};

ClassifiedTpdu ClassifyIncomingTpdu(std::span<const uint8_t> tpdu) {
    ClassifiedTpdu out{};
    if (tpdu.size() < 3U) return out;
    const uint8_t mti = static_cast<uint8_t>(tpdu[0] & 0x03U);
    if (mti == 0x02U) {
        // 3GPP TS 23.040 SMS-STATUS-REPORT
        out.is_status_report = true;
        out.message_ref = static_cast<int>(tpdu[1]);
        const size_t digits = tpdu[2];
        const size_t addr_octets = (digits + 1U) / 2U;
        const size_t st_offset = 4U + addr_octets + 7U + 7U;
        if (st_offset < tpdu.size()) {
            out.status_code = static_cast<int>(tpdu[st_offset]);
        }
        if (out.status_code == 0) out.delivery_status = "delivered";
        else if (out.status_code < 64) out.delivery_status = "pending";
        else out.delivery_status = "failed";
        out.ok = true;
        return out;
    }

    // SMS-DELIVER (mti == 0x00)
    const size_t oa_digits = tpdu[1];
    const size_t oa_octets = (oa_digits + 1U) / 2U;
    if (3U + oa_octets <= tpdu.size()) {
        const uint8_t ton_npi = tpdu[2];
        const uint8_t ton = static_cast<uint8_t>((ton_npi >> 4) & 0x07U);
        if (ton == 5U) {
            // Alphanumeric GSM-7 7-bit packed (best-effort ASCII extraction)
            std::string alpha;
            const auto oa = tpdu.subspan(3, oa_octets);
            for (size_t i = 0; i < (oa_digits * 4U) / 7U; ++i) {
                const size_t bit_pos = i * 7U;
                const size_t bidx = bit_pos / 8U;
                const size_t shift = bit_pos % 8U;
                if (bidx >= oa.size()) break;
                uint8_t ch = static_cast<uint8_t>(oa[bidx] >> shift);
                if (shift > 1U && bidx + 1U < oa.size()) {
                    ch |= static_cast<uint8_t>(oa[bidx + 1U] << (8U - shift));
                }
                ch &= 0x7fU;
                if (ch >= 0x20U && ch <= 0x7eU) alpha.push_back(static_cast<char>(ch));
            }
            out.from = alpha;
        } else {
            out.from = DecodeBcdAddress(tpdu.subspan(2, 1U + oa_octets));
        }
    }
    const size_t meta_off = 3U + oa_octets;
    if (meta_off + 9U < tpdu.size()) {
        // pid(1) + dcs(1) + scts(7) + udl(1) + ud...
        const bool has_udh = (tpdu[0] & 0x40U) != 0;
        const uint8_t dcs = tpdu[meta_off + 1U];
        const size_t udl = tpdu[meta_off + 9U];
        const auto ud = tpdu.subspan(meta_off + 10U);
        size_t ud_hdr_bytes = 0U;
        if (has_udh && !ud.empty()) {
            const size_t udhl = ud[0];
            if (1U + udhl <= ud.size()) {
                ud_hdr_bytes = 1U + udhl;
            }
        }
        const uint8_t alphabet = static_cast<uint8_t>(dcs & 0x0cU);
        if (alphabet == 0x00U) {
            // GSM-7 simple ASCII subset preview (skipping UDH septets if present)
            const size_t start_septet = has_udh ? ((ud_hdr_bytes * 8U + 6U) / 7U) : 0U;
            for (size_t i = start_septet; i < udl; ++i) {
                const size_t bit_pos = i * 7U;
                const size_t bidx = bit_pos / 8U;
                const size_t shift = bit_pos % 8U;
                if (bidx >= ud.size()) break;
                uint8_t ch = static_cast<uint8_t>(ud[bidx] >> shift);
                if (shift > 1U && bidx + 1U < ud.size()) {
                    ch |= static_cast<uint8_t>(ud[bidx + 1U] << (8U - shift));
                }
                ch &= 0x7fU;
                if (ch >= 0x20U && ch <= 0x7eU) out.text.push_back(static_cast<char>(ch));
            }
        } else if (alphabet == 0x08U) {
            // UCS-2 / UTF-16BE to UTF-8 preview
            const size_t byte_limit = std::min(udl, ud.size());
            size_t pos = std::min(ud_hdr_bytes, byte_limit);
            while (pos + 1U < byte_limit) {
                uint32_t cp = (static_cast<uint32_t>(ud[pos]) << 8) | ud[pos + 1U];
                pos += 2U;
                if (cp >= 0xD800U && cp <= 0xDBFFU && pos + 1U < byte_limit) {
                    const uint32_t lo = (static_cast<uint32_t>(ud[pos]) << 8) | ud[pos + 1U];
                    if (lo >= 0xDC00U && lo <= 0xDFFFU) {
                        cp = 0x10000U + (((cp - 0xD800U) << 10) | (lo - 0xDC00U));
                        pos += 2U;
                    }
                }
                if (cp < 0x80U) {
                    if (cp >= 0x20U || cp == '\n' || cp == '\r' || cp == '\t') {
                        out.text.push_back(static_cast<char>(cp));
                    }
                } else if (cp < 0x800U) {
                    out.text.push_back(static_cast<char>(0xC0U | (cp >> 6)));
                    out.text.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
                } else if (cp < 0x10000U) {
                    out.text.push_back(static_cast<char>(0xE0U | (cp >> 12)));
                    out.text.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
                    out.text.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
                } else {
                    out.text.push_back(static_cast<char>(0xF0U | (cp >> 18)));
                    out.text.push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
                    out.text.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
                    out.text.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
                }
            }
        }
    }
    out.ok = true;
    return out;
}

}  // namespace

bool EncodeBcdAddress(std::string_view number, std::vector<uint8_t>* out) {
    if (!out) return false;
    out->clear();
    std::string trimmed = Trim(number);
    uint8_t ton_npi = 0x81U;
    if (!trimmed.empty() && trimmed.front() == '+') {
        ton_npi = 0x91U;
        trimmed.erase(trimmed.begin());
    }
    std::string digits;
    for (char c : trimmed) {
        if (c >= '0' && c <= '9') {
            digits.push_back(c);
        }
    }
    if (digits.empty()) return false;

    out->push_back(ton_npi);
    for (size_t i = 0; i < digits.size(); i += 2U) {
        const uint8_t lo = static_cast<uint8_t>(digits[i] - '0');
        const uint8_t hi = (i + 1U < digits.size()) ? static_cast<uint8_t>(digits[i + 1U] - '0') : 0x0fU;
        out->push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string DecodeBcdAddress(std::span<const uint8_t> bcd) {
    if (bcd.size() < 2U) return {};
    const uint8_t ton = static_cast<uint8_t>((bcd[0] >> 4) & 0x07U);
    std::string out;
    if (ton == 1U) out.push_back('+');
    for (size_t i = 1; i < bcd.size(); ++i) {
        const uint8_t lo = static_cast<uint8_t>(bcd[i] & 0x0fU);
        const uint8_t hi = static_cast<uint8_t>((bcd[i] >> 4) & 0x0fU);
        if (lo <= 9U) out.push_back(static_cast<char>('0' + lo));
        if (hi <= 9U) out.push_back(static_cast<char>('0' + hi));
    }
    return out;
}

bool BuildRpDataMo(uint8_t rp_ref,
                   std::string_view smsc,
                   std::span<const uint8_t> tpdu,
                   std::vector<uint8_t>* out_rpdu,
                   std::string* out_error) {
    if (!out_rpdu) return false;
    std::vector<uint8_t> bcd;
    if (!EncodeBcdAddress(smsc, &bcd) || bcd.size() > 255U) {
        if (out_error) *out_error = "invalid SMSC address for RP-DATA";
        return false;
    }
    if (tpdu.empty() || tpdu.size() > 232U) {
        if (out_error) *out_error = "invalid TPDU size for RP-DATA";
        return false;
    }
    out_rpdu->clear();
    out_rpdu->reserve(5U + bcd.size() + tpdu.size());
    out_rpdu->push_back(0x00U);  // MTI = MO RP-DATA
    out_rpdu->push_back(rp_ref);
    out_rpdu->push_back(0x00U);  // RP-Originator Address len = 0
    out_rpdu->push_back(static_cast<uint8_t>(bcd.size()));
    out_rpdu->insert(out_rpdu->end(), bcd.begin(), bcd.end());
    out_rpdu->push_back(static_cast<uint8_t>(tpdu.size()));
    out_rpdu->insert(out_rpdu->end(), tpdu.begin(), tpdu.end());
    return true;
}

bool ParseRpdu(std::span<const uint8_t> rpdu,
               ParsedRpdu* out,
               std::string* out_error) {
    if (!out || rpdu.size() < 2U) {
        if (out_error) *out_error = "RPDU truncated";
        return false;
    }
    ParsedRpdu p{};
    p.msg_type = static_cast<uint8_t>(rpdu[0] & 0x07U);
    p.rp_ref = rpdu[1];

    if (p.msg_type == 2U || p.msg_type == 3U || p.msg_type == 6U) {
        *out = std::move(p);
        return true;
    }
    if (p.msg_type == 4U || p.msg_type == 5U) {
        if (rpdu.size() >= 4U && rpdu[2] >= 1U) {
            p.cause = static_cast<uint8_t>(rpdu[3] & 0x7fU);
        }
        *out = std::move(p);
        return true;
    }
    if (p.msg_type != 0U && p.msg_type != 1U) {
        if (out_error) *out_error = "unsupported RPDU message type";
        return false;
    }

    size_t pos = 2U;
    if (pos >= rpdu.size()) {
        if (out_error) *out_error = "RP-DATA missing originator length";
        return false;
    }
    const size_t orig_len = rpdu[pos++];
    if (pos + orig_len > rpdu.size()) {
        if (out_error) *out_error = "RP-DATA originator truncated";
        return false;
    }
    p.orig_address.assign(rpdu.begin() + static_cast<std::ptrdiff_t>(pos),
                          rpdu.begin() + static_cast<std::ptrdiff_t>(pos + orig_len));
    pos += orig_len;

    if (pos >= rpdu.size()) {
        if (out_error) *out_error = "RP-DATA missing destination length";
        return false;
    }
    const size_t dst_len = rpdu[pos++];
    if (pos + dst_len > rpdu.size()) {
        if (out_error) *out_error = "RP-DATA destination truncated";
        return false;
    }
    p.dest_address.assign(rpdu.begin() + static_cast<std::ptrdiff_t>(pos),
                          rpdu.begin() + static_cast<std::ptrdiff_t>(pos + dst_len));
    pos += dst_len;

    if (pos >= rpdu.size()) {
        if (out_error) *out_error = "RP-DATA missing TPDU length";
        return false;
    }
    const size_t tpdu_len = rpdu[pos++];
    if (pos + tpdu_len > rpdu.size()) {
        if (out_error) *out_error = "RP-DATA TPDU truncated";
        return false;
    }
    p.tpdu.assign(rpdu.begin() + static_cast<std::ptrdiff_t>(pos),
                  rpdu.begin() + static_cast<std::ptrdiff_t>(pos + tpdu_len));
    *out = std::move(p);
    return true;
}

std::vector<uint8_t> BuildRpAckMo(uint8_t rp_ref) {
    return {0x02U, rp_ref};
}

std::vector<uint8_t> BuildRpErrorMo(uint8_t rp_ref, uint8_t cause) {
    return {0x04U, rp_ref, 0x01U, cause};
}

std::string BuildAndroidPduHex(std::span<const uint8_t> smsc_octets,
                               std::span<const uint8_t> tpdu) {
    if (smsc_octets.empty() || smsc_octets.size() > 255U) {
        return "00" + ToHexUpper(tpdu);
    }
    std::array<uint8_t, 1> len_b = {static_cast<uint8_t>(smsc_octets.size())};
    return ToHexUpper(len_b) + ToHexUpper(smsc_octets) + ToHexUpper(tpdu);
}

SmsSession::SmsSession(ImsClient* ims_client) : ims_client_(ims_client) {}

void SmsSession::SetCallbacks(SmsReceivedCallback on_sms, SmsStatusCallback on_status) {
    on_sms_ = std::move(on_sms);
    on_status_ = std::move(on_status);
}

std::string SmsSession::BuildSipMessage(std::string_view psi,
                                        std::span<const uint8_t> rpdu,
                                        std::string_view in_reply_to,
                                        bool is_ack_report) const {
    const auto& cfg = ims_client_->config();
    const uint32_t cseq = ims_client_->NextCSeq();
    const std::string branch = ims_client_->NewBranch();
    const std::string transp_upper = cfg.use_tcp ? "TCP" : "UDP";
    const uint16_t via_port = cfg.use_tcp ? ims_client_->ue_client_port() : ims_client_->ue_server_port();
    const std::string ppi = ims_client_->preferred_identity();

    std::string msg = "MESSAGE " + std::string(psi) + " SIP/2.0\r\n";
    msg += "Via: SIP/2.0/" + transp_upper + " " + FormatSipHostPort(cfg.local_ip, via_port) +
           ";branch=" + branch + ";rport\r\n";
    msg += "Max-Forwards: 70\r\n";
    msg += ims_client_->FormatSecurityHeaders();
    msg += ims_client_->FormatRouteHeaders();
    msg += "From: <" + ppi + ">;tag=" + ims_client_->from_tag() + "\r\n";
    msg += "To: <" + std::string(psi) + ">\r\n";
    msg += "Call-ID: sms-" + std::to_string(cseq) + "-" + branch + "@" +
           SafeCallIdHost(cfg.local_ip, cfg.home_domain) + "\r\n";
    msg += "CSeq: " + std::to_string(cseq) + " MESSAGE\r\n";
    const std::string pani = !cfg.p_access_network_info.empty()
                                 ? cfg.p_access_network_info
                                 : "IEEE-802.11;i-wlan-node-id=ffffffffffff";
    const std::string ua = !cfg.user_agent.empty() ? cfg.user_agent : "userims/1";
    msg += "P-Preferred-Identity: <" + ppi + ">\r\n";
    msg += "P-Access-Network-Info: " + pani + "\r\n";
    msg += "Allow: MESSAGE\r\n";
    msg += "User-Agent: " + ua + "\r\n";
    if (!in_reply_to.empty()) {
        msg += "In-Reply-To: " + std::string(in_reply_to) + "\r\n";
    }
    if (!is_ack_report) {
        msg += "Request-Disposition: no-fork\r\n";
        msg += "Accept-Contact: *;+g.3gpp.smsip\r\n";
    }
    msg += "Content-Type: application/vnd.3gpp.sms\r\n";
    msg += "Content-Transfer-Encoding: binary\r\n";
    msg += "Content-Length: " + std::to_string(rpdu.size()) + "\r\n\r\n";
    msg.append(reinterpret_cast<const char*>(rpdu.data()), rpdu.size());
    return msg;
}

bool SmsSession::SendRawSms(std::span<const uint8_t> tpdu,
                            std::string_view smsc,
                            int requested_msg_ref,
                            bool is_retry,
                            RawSmsResult* out_result,
                            std::string* out_error) {
    if (!ims_client_ || !ims_client_->is_registered()) {
        if (out_error) *out_error = "IMS session not registered";
        return false;
    }
    if (tpdu.size() < 2U || tpdu.size() > 232U) {
        if (out_error) *out_error = "SMS TPDU length is invalid";
        return false;
    }

    uint8_t ref = next_rp_ref_++;
    if (is_retry && requested_msg_ref > 0 && requested_msg_ref <= 255) {
        ref = static_cast<uint8_t>(requested_msg_ref);
    }

    std::vector<uint8_t> tpdu_copy(tpdu.begin(), tpdu.end());
    tpdu_copy[1] = ref;

    std::vector<uint8_t> rpdu;
    if (!BuildRpDataMo(ref, smsc, tpdu_copy, &rpdu, out_error)) {
        return false;
    }

    const std::string psi = BuildSmsPsi(smsc, ims_client_->config().home_domain);
    const std::string sip_msg = BuildSipMessage(psi, rpdu, "", false);
    ParsedSipMessage resp{};
    if (!ims_client_->SendProtectedRequest(sip_msg, &resp, out_error)) {
        if (out_result) {
            out_result->accepted = false;
            out_result->message_ref = ref;
            out_result->error = out_error ? *out_error : "SIP MESSAGE failed";
        }
        return false;
    }

    if (out_result) {
        out_result->message_ref = ref;
        out_result->sip_code = resp.status_code;
        out_result->accepted = (resp.status_code >= 200 && resp.status_code < 300);
        if (!out_result->accepted) {
            out_result->error = "SIP " + std::to_string(resp.status_code) + " " + resp.reason;
        }
    }
    if (resp.status_code < 200 || resp.status_code >= 300) {
        if (out_error) *out_error = "IMS SMS MESSAGE rejected: SIP " + std::to_string(resp.status_code);
        return false;
    }
    return true;
}

bool SmsSession::SendSmma(std::string_view smsc, std::string* out_error) {
    if (!ims_client_ || !ims_client_->is_registered()) {
        if (out_error) *out_error = "IMS session not registered";
        return false;
    }
    const uint8_t ref = next_rp_ref_++;
    const std::array<uint8_t, 2> rp_smma = {0x06U, ref};
    const std::string psi = BuildSmsPsi(smsc, ims_client_->config().home_domain);
    const std::string sip_msg = BuildSipMessage(psi, rp_smma, "", false);
    ParsedSipMessage resp{};
    if (!ims_client_->SendProtectedRequest(sip_msg, &resp, out_error)) {
        return false;
    }
    if (resp.status_code < 200 || resp.status_code >= 300) {
        if (out_error) *out_error = "RP-SMMA rejected: SIP " + std::to_string(resp.status_code);
        return false;
    }
    return true;
}

SipResponseData SmsSession::HandleIncomingMessage(const ParsedSipMessage& req) {
    const std::string ctype = ToLower(Trim(req.GetHeader("Content-Type")));
    if (ctype.find("application/vnd.3gpp.sms") == std::string::npos) {
        return SipResponseData{415, "Unsupported Media Type",
                               {{"Accept", "application/vnd.3gpp.sms"}}, "", ""};
    }

    std::vector<uint8_t> payload;
    const std::string cte = ToLower(Trim(req.GetHeader("Content-Transfer-Encoding")));
    if (cte == "base64") {
        if (!DecodeBase64Flexible(req.body, &payload)) {
            return SipResponseData{400, "Bad Request", {}, "", ""};
        }
    } else {
        payload.assign(req.body.begin(), req.body.end());
    }

    ParsedRpdu rpdu{};
    if (!ParseRpdu(payload, &rpdu)) {
        const uint8_t ref = payload.size() > 1U ? payload[1] : 0U;
        LogSmsInfo("inbound SMS RPDU parse failed rp_ref=" + std::to_string(ref) +
                   " len=" + std::to_string(payload.size()));
        const std::string psi = "sip:smsc@" + ims_client_->config().home_domain;
        pending_reports_.push_back(BuildSipMessage(psi, BuildRpErrorMo(ref, 95U), req.call_id, true));
        return SipResponseData{200, "OK", {}, "", ""};
    }

    LogSmsInfo("inbound SMS RPDU type=" + std::to_string(rpdu.msg_type) +
               " rp_ref=" + std::to_string(rpdu.rp_ref) +
               " cause=" + std::to_string(rpdu.cause));

    if (rpdu.msg_type == 1U) {  // Network -> MS RP-DATA
        const auto info = ClassifyIncomingTpdu(rpdu.tpdu);
        const std::string android_hex = BuildAndroidPduHex(rpdu.orig_address, rpdu.tpdu);
        if (info.is_status_report) {
            if (on_status_) {
                on_status_(SmsStatusReportEvent{
                    "3gpp", android_hex, info.message_ref, info.status_code, info.delivery_status});
            }
        } else {
            if (on_sms_) {
                on_sms_(SmsReceivedEvent{
                    "3gpp", android_hex, info.from, info.text, rpdu.rp_ref});
            }
        }

        std::string psi = ExtractFirstSipOrTelUri(req.GetHeader("P-Asserted-Identity"));
        if (psi.empty()) {
            psi = ExtractFirstSipOrTelUri(req.from_raw);
        }
        if (psi.empty()) {
            const std::string sc_addr = DecodeBcdAddress(rpdu.orig_address);
            psi = sc_addr.empty()
                      ? ("sip:smsc@" + ims_client_->config().home_domain)
                      : BuildSmsPsi(sc_addr, ims_client_->config().home_domain);
        }
        pending_reports_.push_back(BuildSipMessage(psi, BuildRpAckMo(rpdu.rp_ref), req.call_id, true));
    }

    return SipResponseData{200, "OK", {}, "", ""};
}

void SmsSession::FlushPendingReports() {
    if (!ims_client_ || pending_reports_.empty()) return;
    auto batch = std::move(pending_reports_);
    pending_reports_.clear();
    for (const auto& msg : batch) {
        std::string err;
        (void)ims_client_->SendProtectedOneWay(msg, &err);
    }
}

}  // namespace uims::ims
