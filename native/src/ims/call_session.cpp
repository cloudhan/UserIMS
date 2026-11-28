// SPDX-License-Identifier: Apache-2.0
#include "uims/ims/call_session.h"

#include <cctype>
#include <chrono>
#include <sstream>
#include <thread>

namespace uims::ims {

namespace {

std::string Trim(std::string_view sv) {
    size_t s = 0;
    while (s < sv.size() && (sv[s] == ' ' || sv[s] == '\t' || sv[s] == '\r' || sv[s] == '\n')) ++s;
    size_t e = sv.size();
    while (e > s && (sv[e - 1] == ' ' || sv[e - 1] == '\t' || sv[e - 1] == '\r' || sv[e - 1] == '\n')) --e;
    return std::string(sv.substr(s, e - s));
}

bool ContainsTokenCaseInsensitive(std::string_view haystack, std::string_view needle) {
    if (needle.empty() || haystack.size() < needle.size()) return false;
    for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            const char a = static_cast<char>(std::tolower(static_cast<unsigned char>(haystack[i + j])));
            const char b = static_cast<char>(std::tolower(static_cast<unsigned char>(needle[j])));
            if (a != b) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

std::string ExtractUriTarget(std::string_view header_val) {
    const size_t lt = header_val.find('<');
    const size_t gt = header_val.find('>', lt == std::string_view::npos ? 0 : lt);
    if (lt != std::string_view::npos && gt != std::string_view::npos && gt > lt + 1U) {
        return std::string(header_val.substr(lt + 1U, gt - lt - 1U));
    }
    return std::string(header_val);
}

std::string BuildCallTargetUri(std::string_view number, std::string_view domain) {
    std::string s(number);
    if (s.rfind("sip:", 0) == 0 || s.rfind("tel:", 0) == 0) {
        return s;
    }
    return "sip:" + s + "@" + std::string(domain) + ";user=phone";
}

}  // namespace

CallManager::CallManager(ImsClient* ims_client) : ims_client_(ims_client) {}

CallManager::~CallManager() {
    CloseAll();
}

void CallManager::SetCallbacks(CallEventCallback on_incoming, CallEventCallback on_state) {
    on_incoming_ = std::move(on_incoming);
    on_state_ = std::move(on_state);
}

void CallManager::PublishState(CallEventCallback cb, const CallInfo& info) {
    if (cb) {
        cb(info);
    }
}

std::string CallManager::BuildInvite(const CallRecord& rec, std::string_view sdp) const {
    const auto& cfg = ims_client_->config();
    const std::string transp = cfg.use_tcp ? "TCP" : "UDP";
    const uint16_t via_port = cfg.use_tcp ? ims_client_->ue_client_port() : ims_client_->ue_server_port();
    const std::string branch = ims_client_->NewBranch();
    const std::string ppi = ims_client_->preferred_identity();

    std::ostringstream oss;
    oss << "INVITE " << rec.remote_uri << " SIP/2.0\r\n"
        << "Via: SIP/2.0/" << transp << " " << FormatSipHostPort(cfg.local_ip, via_port)
        << ";branch=" << branch << ";rport\r\n"
        << "Max-Forwards: 70\r\n"
        << ims_client_->FormatSecurityHeaders()
        << ims_client_->FormatRouteHeaders()
        << "From: " << rec.from_hdr << "\r\n"
        << "To: " << rec.to_hdr << "\r\n"
        << "Call-ID: " << rec.info.id << "\r\n"
        << "CSeq: " << rec.invite_cseq << " INVITE\r\n"
        << "Contact: " << ims_client_->FormatContactHeader() << "\r\n"
        << "P-Preferred-Identity: <" << ppi << ">\r\n"
        << "P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel\r\n"
        << "P-Access-Network-Info: IEEE-802.11;i-wlan-node-id=ffffffffffff\r\n"
        << "Supported: 100rel\r\n"
        << "Allow: INVITE, ACK, CANCEL, BYE, PRACK, OPTIONS, MESSAGE\r\n"
        << "Accept: application/sdp\r\n"
        << "Content-Type: application/sdp\r\n"
        << "Content-Length: " << sdp.size() << "\r\n\r\n"
        << sdp;
    return oss.str();
}

std::string CallManager::BuildPrack(const CallRecord& rec,
                                    std::string_view rseq,
                                    uint32_t cseq_num) const {
    const auto& cfg = ims_client_->config();
    const std::string transp = cfg.use_tcp ? "TCP" : "UDP";
    const uint16_t via_port = cfg.use_tcp ? ims_client_->ue_client_port() : ims_client_->ue_server_port();
    const std::string branch = ims_client_->NewBranch();
    const uint32_t cseq = ims_client_->NextCSeq();

    std::ostringstream oss;
    oss << "PRACK " << rec.remote_uri << " SIP/2.0\r\n"
        << "Via: SIP/2.0/" << transp << " " << FormatSipHostPort(cfg.local_ip, via_port)
        << ";branch=" << branch << ";rport\r\n"
        << "Max-Forwards: 70\r\n"
        << ims_client_->FormatSecurityHeaders()
        << ims_client_->FormatRouteHeaders()
        << "From: " << rec.from_hdr << "\r\n"
        << "To: " << rec.to_hdr << "\r\n"
        << "Call-ID: " << rec.info.id << "\r\n"
        << "CSeq: " << cseq << " PRACK\r\n"
        << "RAck: " << rseq << " " << cseq_num << " INVITE\r\n"
        << "Content-Length: 0\r\n\r\n";
    return oss.str();
}

std::string CallManager::BuildInDialogRequest(const CallRecord& rec, std::string_view method) const {
    const auto& cfg = ims_client_->config();
    const std::string transp = cfg.use_tcp ? "TCP" : "UDP";
    const uint16_t via_port = cfg.use_tcp ? ims_client_->ue_client_port() : ims_client_->ue_server_port();
    const std::string branch = ims_client_->NewBranch();
    const uint32_t cseq = (method == "ACK") ? rec.invite_cseq : ims_client_->NextCSeq();

    std::ostringstream oss;
    oss << method << " " << rec.remote_uri << " SIP/2.0\r\n"
        << "Via: SIP/2.0/" << transp << " " << FormatSipHostPort(cfg.local_ip, via_port)
        << ";branch=" << branch << ";rport\r\n"
        << "Max-Forwards: 70\r\n"
        << ims_client_->FormatSecurityHeaders()
        << ims_client_->FormatRouteHeaders()
        << "From: " << rec.from_hdr << "\r\n"
        << "To: " << rec.to_hdr << "\r\n"
        << "Call-ID: " << rec.info.id << "\r\n"
        << "CSeq: " << cseq << " " << method << "\r\n"
        << "Content-Length: 0\r\n\r\n";
    return oss.str();
}

bool CallManager::DialCall(std::string_view number, CallInfo* out_call, std::string* out_error) {
    if (!ims_client_ || !ims_client_->is_registered() || !ims_client_->netstack()) {
        if (out_error) *out_error = "IMS client not registered";
        return false;
    }
    if (number.empty()) {
        if (out_error) *out_error = "dial number is empty";
        return false;
    }

    auto media = std::make_shared<RtpMediaSession>(ims_client_->netstack());
    if (!media->Open(out_error)) {
        return false;
    }

    const auto& cfg = ims_client_->config();
    const std::string ppi = ims_client_->preferred_identity();
    const std::string target = BuildCallTargetUri(number, cfg.home_domain);
    const uint32_t cseq = ims_client_->NextCSeq();
    const std::string call_id =
        ims_client_->NewBranch() + "@" + SafeCallIdHost(cfg.local_ip, cfg.home_domain);

    auto rec = std::make_shared<CallRecord>();
    rec->info.id = call_id;
    rec->info.number = std::string(number);
    rec->info.direction = "outgoing";
    rec->info.state = "dialing";
    rec->remote_uri = target;
    rec->from_hdr = "<" + ppi + ">;tag=" + ims_client_->from_tag();
    rec->to_hdr = "<" + target + ">";
    rec->invite_cseq = cseq;
    rec->media = media;

    {
        std::lock_guard<std::mutex> lock(mu_);
        calls_[call_id] = rec;
    }
    PublishState(on_state_, rec->info);

    const std::string offer = media->BuildOfferSdp(cfg.local_ip);
    const std::string invite_raw = BuildInvite(*rec, offer);

    ParsedSipMessage resp{};
    if (!ims_client_->SendProtectedRequest(
            invite_raw, &resp, out_error,
            [this, rec](const ParsedSipMessage& prov) {
                std::string prack_msg;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    rec->info.sip_code = prov.status_code;
                    rec->info.reason = prov.reason;
                    if (!prov.to_raw.empty()) rec->to_hdr = prov.to_raw;
                    const std::string prov_contact = Trim(prov.GetHeader("Contact"));
                    if (!prov_contact.empty()) rec->remote_uri = ExtractUriTarget(prov_contact);
                    if (!prov.body.empty()) {
                        if (rec->media && rec->media->ConfigureRemoteSdp(prov.body)) {
                            rec->info.state = "early_media";
                            rec->info.media_ready = true;
                            rec->info.codec = rec->media->codec();
                        }
                    } else if (prov.status_code >= 180) {
                        rec->info.state = "ringing";
                    }
                    const std::string req_hdr = prov.GetHeader("Require");
                    const std::string rseq_hdr = Trim(prov.GetHeader("RSeq"));
                    if (!rseq_hdr.empty() &&
                        ContainsTokenCaseInsensitive(req_hdr, "100rel") &&
                        rec->last_prack_rseq != rseq_hdr) {
                        rec->last_prack_rseq = rseq_hdr;
                        prack_msg = BuildPrack(*rec, rseq_hdr, rec->invite_cseq);
                    }
                }
                if (!prack_msg.empty()) {
                    std::string prack_err;
                    (void)ims_client_->SendProtectedOneWay(prack_msg, &prack_err);
                }
            })) {
        std::lock_guard<std::mutex> lock(mu_);
        rec->info.state = "failed";
        rec->info.reason = out_error ? *out_error : "INVITE failed";
        if (rec->media) rec->media->Close();
        PublishState(on_state_, rec->info);
        return false;
    }

    if (!resp.to_raw.empty()) rec->to_hdr = resp.to_raw;
    const std::string contact = resp.GetHeader("Contact");
    if (!contact.empty()) rec->remote_uri = ExtractUriTarget(contact);

    if (resp.status_code >= 200 && resp.status_code < 300) {
        std::string sdp_err;
        if (!resp.body.empty() && !media->ConfigureRemoteSdp(resp.body, &sdp_err) && !media->ready()) {
            const std::string ack = BuildInDialogRequest(*rec, "ACK");
            std::string tmp_err;
            (void)ims_client_->SendProtectedOneWay(ack, &tmp_err);
            media->Close();
            std::lock_guard<std::mutex> lock(mu_);
            rec->info.state = "failed";
            rec->info.sip_code = resp.status_code;
            rec->info.reason = sdp_err;
            if (out_error) *out_error = sdp_err;
            PublishState(on_state_, rec->info);
            return false;
        }
        const std::string ack = BuildInDialogRequest(*rec, "ACK");
        if (!ims_client_->SendProtectedOneWay(ack, out_error)) {
            media->Close();
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(mu_);
            rec->info.state = "active";
            rec->info.sip_code = resp.status_code;
            rec->info.reason = resp.reason;
            rec->info.media_ready = media->ready();
            rec->info.codec = media->codec();
        }
        if (out_call) *out_call = rec->info;
        PublishState(on_state_, rec->info);
        return true;
    }

    const std::string ack = BuildInDialogRequest(*rec, "ACK");
    std::string ack_err;
    (void)ims_client_->SendProtectedOneWay(ack, &ack_err);
    media->Close();
    {
        std::lock_guard<std::mutex> lock(mu_);
        rec->info.state = "failed";
        rec->info.sip_code = resp.status_code;
        rec->info.reason = resp.reason;
    }
    if (out_call) *out_call = rec->info;
    if (out_error) {
        *out_error = "INVITE rejected: SIP " + std::to_string(resp.status_code) + " " + resp.reason;
    }
    PublishState(on_state_, rec->info);
    return false;
}

bool CallManager::AnswerCall(std::string_view call_id, CallInfo* out_call, std::string* out_error) {
    if (!ims_client_) {
        if (out_error) *out_error = "IMS client is null";
        return false;
    }
    std::shared_ptr<CallRecord> rec;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = calls_.find(std::string(call_id));
        if (it == calls_.end()) {
            if (out_error) *out_error = "call not found";
            return false;
        }
        rec = it->second;
    }
    if (!rec->media || (!rec->remote_sdp.empty() && !rec->media->ConfigureRemoteSdp(rec->remote_sdp, out_error))) {
        return false;
    }

    const std::string answer_sdp = rec->media->BuildAnswerSdp(ims_client_->config().local_ip);
    std::ostringstream oss;
    oss << "SIP/2.0 200 OK\r\n";
    if (!rec->via_hdr.empty()) oss << "Via: " << rec->via_hdr << "\r\n";
    oss << "From: " << rec->from_hdr << "\r\n"
        << "To: " << rec->to_hdr << "\r\n"
        << "Call-ID: " << rec->info.id << "\r\n"
        << "CSeq: " << rec->invite_cseq << " INVITE\r\n"
        << "Contact: " << ims_client_->FormatContactHeader() << "\r\n"
        << "Content-Type: application/sdp\r\n"
        << "Content-Length: " << answer_sdp.size() << "\r\n\r\n"
        << answer_sdp;

    if (!ims_client_->SendProtectedOneWay(oss.str(), out_error)) {
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(mu_);
        rec->info.state = "active";
        rec->info.sip_code = 200;
        rec->info.reason = "OK";
        rec->info.media_ready = rec->media->ready();
        rec->info.codec = rec->media->codec();
        if (out_call) *out_call = rec->info;
    }
    PublishState(on_state_, rec->info);
    return true;
}

bool CallManager::HangupCall(std::string_view call_id, std::string* out_error) {
    if (!ims_client_) return false;
    std::shared_ptr<CallRecord> rec;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = calls_.find(std::string(call_id));
        if (it == calls_.end()) {
            if (out_error) *out_error = "call not found";
            return false;
        }
        rec = it->second;
    }

    if (rec->info.state == "active") {
        // Flip From/To if incoming, or keep as-is if outgoing
        CallRecord bye_rec = *rec;
        if (rec->info.direction == "incoming") {
            std::swap(bye_rec.from_hdr, bye_rec.to_hdr);
        }
        const std::string bye = BuildInDialogRequest(bye_rec, "BYE");
        ParsedSipMessage rep{};
        std::string tmp_err;
        (void)ims_client_->SendProtectedRequest(bye, &rep, &tmp_err);
    } else if (rec->info.direction == "incoming" && rec->info.state == "ringing") {
        std::ostringstream oss;
        oss << "SIP/2.0 603 Decline\r\n"
            << "Via: " << rec->via_hdr << "\r\n"
            << "From: " << rec->from_hdr << "\r\n"
            << "To: " << rec->to_hdr << "\r\n"
            << "Call-ID: " << rec->info.id << "\r\n"
            << "CSeq: " << rec->invite_cseq << " INVITE\r\n"
            << "Content-Length: 0\r\n\r\n";
        std::string tmp_err;
        (void)ims_client_->SendProtectedOneWay(oss.str(), &tmp_err);
    }

    if (rec->media) rec->media->Close();
    {
        std::lock_guard<std::mutex> lock(mu_);
        rec->info.state = "ended";
        rec->info.media_ready = false;
    }
    PublishState(on_state_, rec->info);
    return true;
}

bool CallManager::SendDtmf(std::string_view call_id, char digit, std::string* out_error) {
    std::shared_ptr<CallRecord> rec;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = calls_.find(std::string(call_id));
        if (it == calls_.end()) {
            if (out_error) *out_error = "call not found";
            return false;
        }
        rec = it->second;
    }
    if (!rec->media) {
        if (out_error) *out_error = "call has no active media";
        return false;
    }
    return rec->media->SendDtmf(digit, out_error);
}

OpenMediaResult CallManager::OpenCallMedia(std::string_view call_id) {
    OpenMediaResult res{};
    std::lock_guard<std::mutex> lock(mu_);
    auto it = calls_.find(std::string(call_id));
    if (it == calls_.end() || !it->second || !it->second->media) {
        res.error = "call media not found";
        return res;
    }
    const int64_t handle = next_media_handle_++;
    media_handles_[handle] = it->second->media;
    res.ok = true;
    res.handle = handle;
    res.codec = it->second->media->codec();
    if (res.codec.empty()) res.codec = "PCMA";
    return res;
}

int CallManager::ReadCallPcm(int64_t handle, std::span<uint8_t> buf, int timeout_ms, bool allow_pump) {
    std::shared_ptr<RtpMediaSession> media;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = media_handles_.find(handle);
        if (it == media_handles_.end()) return -1;
        media = it->second;
    }
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(0, timeout_ms));
    for (;;) {
        const int n = media->ReadPcm(buf);
        if (n < 0 || n > 0) return n;
        if (std::chrono::steady_clock::now() >= deadline) return 0;
        if (allow_pump && ims_client_ && ims_client_->config().pump_io) {
            ims_client_->config().pump_io(10);
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
}

int CallManager::WriteCallPcm(int64_t handle, std::span<const uint8_t> buf) {
    std::shared_ptr<RtpMediaSession> media;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = media_handles_.find(handle);
        if (it == media_handles_.end()) return -1;
        media = it->second;
    }
    std::string err;
    return media->WritePcm(buf, &err) ? static_cast<int>(buf.size()) : -1;
}

void CallManager::CloseCallMedia(int64_t handle) {
    std::lock_guard<std::mutex> lock(mu_);
    media_handles_.erase(handle);
}

void CallManager::CloseAll() {
    std::lock_guard<std::mutex> lock(mu_);
    media_handles_.clear();
    for (auto& [id, rec] : calls_) {
        if (rec && rec->media) rec->media->Close();
    }
    calls_.clear();
}

bool CallManager::GetCall(std::string_view call_id, CallInfo* out_call) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = calls_.find(std::string(call_id));
    if (it == calls_.end() || !it->second) return false;
    if (out_call) *out_call = it->second->info;
    return true;
}

SipResponseData CallManager::HandleIncomingRequest(const ParsedSipMessage& req) {
    if (req.method == "INVITE") {
        if (!ims_client_ || !ims_client_->netstack()) {
            return SipResponseData{500, "Server Internal Error", {}, "", ""};
        }
        auto media = std::make_shared<RtpMediaSession>(ims_client_->netstack());
        if (!media->Open()) {
            return SipResponseData{500, "Media Allocation Failed", {}, "", ""};
        }
        auto rec = std::make_shared<CallRecord>();
        rec->info.id = req.call_id;
        rec->info.number = ExtractUriTarget(req.from_raw);
        rec->info.called = ExtractUriTarget(req.to_raw);
        rec->info.direction = "incoming";
        rec->info.state = "ringing";
        rec->remote_uri = ExtractUriTarget(req.GetHeader("Contact"));
        if (rec->remote_uri.empty()) rec->remote_uri = req.request_uri;
        rec->from_hdr = req.from_raw;
        rec->to_hdr = req.to_raw;
        if (req.to_tag.empty()) rec->to_hdr += ";tag=uastag1";
        rec->via_hdr = req.via_raw;
        rec->remote_sdp = req.body;
        rec->invite_cseq = req.cseq_num;
        rec->media = media;

        {
            std::lock_guard<std::mutex> lock(mu_);
            calls_[req.call_id] = rec;
        }
        PublishState(on_incoming_, rec->info);
        PublishState(on_state_, rec->info);
        return SipResponseData{
            180, "Ringing",
            {{"Contact", ims_client_->FormatContactHeader()}}, "", ""};
    }

    if (req.method == "ACK") {
        std::shared_ptr<CallRecord> rec;
        {
            std::lock_guard<std::mutex> lock(mu_);
            auto it = calls_.find(req.call_id);
            if (it != calls_.end()) rec = it->second;
        }
        if (rec && rec->info.state != "active" && rec->info.state != "ended") {
            std::lock_guard<std::mutex> lock(mu_);
            rec->info.state = "active";
            PublishState(on_state_, rec->info);
        }
        return SipResponseData{0, "", {}, "", ""};  // ACK takes no SIP response
    }

    if (req.method == "PRACK") {
        return SipResponseData{200, "OK", {}, "", ""};
    }

    if (req.method == "BYE" || req.method == "CANCEL") {
        std::shared_ptr<CallRecord> rec;
        {
            std::lock_guard<std::mutex> lock(mu_);
            auto it = calls_.find(req.call_id);
            if (it != calls_.end()) rec = it->second;
        }
        if (rec) {
            if (rec->media) rec->media->Close();
            std::lock_guard<std::mutex> lock(mu_);
            rec->info.state = "ended";
            rec->info.media_ready = false;
            PublishState(on_state_, rec->info);
        }
        return SipResponseData{200, "OK", {}, "", ""};
    }

    return SipResponseData{405, "Method Not Allowed", {}, "", ""};
}

}  // namespace uims::ims
