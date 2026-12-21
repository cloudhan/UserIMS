// SPDX-License-Identifier: Apache-2.0
#include "uims/ims/ims_client.h"
#include "uims/crypto.h"

#include <mbedtls/platform_util.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <memory>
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

std::string ToLower(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string RandomTokenHex(size_t num_bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    const auto rnd = uims::crypto::RandomVector(num_bytes);
    std::string out;
    out.reserve(rnd.size() * 2U);
    for (uint8_t b : rnd) {
        out.push_back(kHex[(b >> 4) & 0x0fU]);
        out.push_back(kHex[b & 0x0fU]);
    }
    return out;
}

uint16_t PickProtectedPort(uint16_t exclude) {
    for (int i = 0; i < 64; ++i) {
        std::array<uint8_t, 2> buf{};
        if (!uims::crypto::RandomBytes(buf)) break;
        const uint16_t raw = static_cast<uint16_t>((static_cast<uint16_t>(buf[0]) << 8) | buf[1]);
        const uint16_t p = static_cast<uint16_t>(20000U + (raw % 44000U));
        if (p > 1024U && p != 5060U && p != 5061U && p != exclude) {
            return p;
        }
    }
    return (exclude == 32001U) ? 32002U : 32001U;
}

bool TryExtractSipMessage(std::string& buffer, std::string* out_msg) {
    const size_t sep = buffer.find("\r\n\r\n");
    if (sep == std::string::npos) return false;

    const size_t body_start = sep + 4U;
    size_t content_len = 0;

    std::string_view hdr_block(buffer.data(), sep);
    size_t line_start = 0;
    while (line_start < hdr_block.size()) {
        const size_t crlf = hdr_block.find("\r\n", line_start);
        const std::string_view line = (crlf == std::string_view::npos)
                                          ? hdr_block.substr(line_start)
                                          : hdr_block.substr(line_start, crlf - line_start);
        const size_t colon = line.find(':');
        if (colon != std::string_view::npos) {
            const std::string name = ToLower(Trim(line.substr(0, colon)));
            if (name == "content-length" || name == "l") {
                const std::string val = Trim(line.substr(colon + 1U));
                size_t parsed = 0;
                const auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), parsed, 10);
                if (ec == std::errc{} && ptr == val.data() + val.size()) {
                    content_len = parsed;
                }
            }
        }
        if (crlf == std::string_view::npos) break;
        line_start = crlf + 2U;
    }

    if (buffer.size() < body_start + content_len) {
        return false;
    }
    out_msg->assign(buffer, 0, body_start + content_len);
    buffer.erase(0, body_start + content_len);
    return true;
}

std::vector<std::string> SplitCommaUris(std::span<const std::string> raw_headers) {
    std::vector<std::string> out;
    for (const auto& hdr : raw_headers) {
        size_t pos = 0;
        while (pos < hdr.size()) {
            const size_t comma = hdr.find(',', pos);
            const std::string item = Trim(comma == std::string::npos
                                              ? std::string_view(hdr).substr(pos)
                                              : std::string_view(hdr).substr(pos, comma - pos));
            if (!item.empty()) out.push_back(item);
            if (comma == std::string::npos) break;
            pos = comma + 1U;
        }
    }
    return out;
}

std::string ExtractMsisdn(std::span<const std::string> uris) {
    for (const auto& u : uris) {
        const size_t tel = u.find("tel:");
        if (tel != std::string::npos) {
            size_t end = u.find_first_of(";>", tel + 4U);
            return Trim(std::string_view(u).substr(tel + 4U, end == std::string::npos ? std::string::npos : end - (tel + 4U)));
        }
        const size_t sip_plus = u.find("sip:+");
        if (sip_plus != std::string::npos) {
            size_t at = u.find('@', sip_plus + 4U);
            if (at != std::string::npos) {
                return u.substr(sip_plus + 4U, at - (sip_plus + 4U));
            }
        }
    }
    return {};
}

uint32_t ParseExpiresFromResponse(const ParsedSipMessage& msg, uint32_t fallback) {
    const std::string exp_hdr = Trim(msg.GetHeader("Expires"));
    if (!exp_hdr.empty()) {
        uint32_t v = 0;
        const auto [ptr, ec] = std::from_chars(exp_hdr.data(), exp_hdr.data() + exp_hdr.size(), v, 10);
        if (ec == std::errc{} && ptr == exp_hdr.data() + exp_hdr.size()) return v;
    }
    for (const auto& contact : msg.GetHeaders("Contact")) {
        const std::string lower = ToLower(contact);
        const size_t pos = lower.find("expires=");
        if (pos != std::string::npos) {
            size_t vs = pos + 8U;
            size_t ve = vs;
            while (ve < lower.size() && std::isdigit(static_cast<unsigned char>(lower[ve]))) ++ve;
            if (ve > vs) {
                uint32_t v = 0;
                const auto [ptr, ec] = std::from_chars(lower.data() + vs, lower.data() + ve, v, 10);
                if (ec == std::errc{} && ptr == lower.data() + ve) return v;
            }
        }
    }
    return fallback;
}

std::string FormatSipResponse(const ParsedSipMessage& req, const SipResponseData& resp) {
    std::string out = "SIP/2.0 " + std::to_string(resp.status_code) + " " +
                      (resp.reason.empty() ? "OK" : resp.reason) + "\r\n";
    for (const auto& v : req.GetHeaders("Via")) {
        out += "Via: " + v + "\r\n";
    }
    if (!req.from_raw.empty()) out += "From: " + req.from_raw + "\r\n";
    if (!req.to_raw.empty()) {
        std::string to = req.to_raw;
        if (req.to_tag.empty()) to += ";tag=uastag1";
        out += "To: " + to + "\r\n";
    }
    if (!req.call_id.empty()) out += "Call-ID: " + req.call_id + "\r\n";
    if (req.cseq_num > 0 && !req.cseq_method.empty()) {
        out += "CSeq: " + std::to_string(req.cseq_num) + " " + req.cseq_method + "\r\n";
    }
    for (const auto& [k, v] : resp.headers) {
        out += k + ": " + v + "\r\n";
    }
    if (!resp.content_type.empty()) {
        out += "Content-Type: " + resp.content_type + "\r\n";
    }
    out += "Content-Length: " + std::to_string(resp.body.size()) + "\r\n\r\n";
    out += resp.body;
    return out;
}

}  // namespace

ImsClient::ImsClient(ImsClientConfig cfg,
                     LwipNetstack* netstack,
                     TransportEspTable* transport_esp)
    : cfg_(std::move(cfg)), netstack_(netstack), transport_esp_(transport_esp) {
    if (cfg_.impi.empty() && !cfg_.imsi.empty() && !cfg_.home_domain.empty()) {
        cfg_.impi = cfg_.imsi + "@" + cfg_.home_domain;
    }
    if (cfg_.impu.empty() && !cfg_.impi.empty()) {
        cfg_.impu = "sip:" + cfg_.impi;
    }
    requested_expires_ = cfg_.expires_sec > 0 ? cfg_.expires_sec : 3600U;
    call_id_ = RandomTokenHex(12) + "@" + SafeCallIdHost(cfg_.local_ip, cfg_.home_domain);
    from_tag_ = RandomTokenHex(6);
}

std::string FormatSipHostPort(std::string_view host, uint16_t port) {
    const std::string h = Trim(host);
    if (h.empty()) {
        return ":" + std::to_string(port);
    }
    const bool bracket = (h.find(':') != std::string::npos && h.front() != '[');
    std::string out = bracket ? ("[" + h + "]") : h;
    if (port > 0) {
        out += ":" + std::to_string(port);
    }
    return out;
}

std::string SafeCallIdHost(std::string_view local_ip, std::string_view home_domain) {
    const std::string ip = Trim(local_ip);
    if (!ip.empty() && ip.find(':') == std::string::npos) {
        return ip;
    }
    const std::string dom = Trim(home_domain);
    if (!dom.empty()) {
        return dom;
    }
    return "ue.invalid";
}

ImsClient::~ImsClient() {
    CleanupSecurityAndSockets();
}

void ImsClient::SetIncomingRequestHandler(IncomingSipRequestHandler handler) {
    incoming_handler_ = std::move(handler);
}

void ImsClient::Poll() {
    if (netstack_) {
        netstack_->PollTimers();
    }
    HandleProtectedClientUnsolicited();
}

std::string ImsClient::NewBranch() const {
    return "z9hG4bK" + RandomTokenHex(8);
}

std::string ImsClient::preferred_identity() const {
    for (const auto& u : last_result_.associated_uris) {
        size_t s = u.find("sip:");
        if (s == std::string::npos) s = u.find("tel:");
        if (s != std::string::npos) {
            size_t e = u.find('>', s);
            return std::string(std::string_view(u).substr(s, e == std::string::npos ? std::string::npos : e - s));
        }
    }
    return cfg_.impu;
}

std::string ImsClient::FormatRouteHeaders() const {
    if (last_result_.service_routes.empty()) {
        const std::string transp = cfg_.use_tcp ? "tcp" : "udp";
        const uint16_t port = has_security_ ? pcscf_server_port_ : cfg_.pcscf_port;
        return "Route: <sip:" + FormatSipHostPort(cfg_.pcscf_ip, port) +
               ";transport=" + transp + ";lr>\r\n";
    }
    std::string out;
    for (const auto& r : last_result_.service_routes) {
        out += "Route: " + r + "\r\n";
    }
    return out;
}

std::string ImsClient::FormatSecurityHeaders() const {
    if (!has_security_) return {};
    std::string out = "Require: sec-agree\r\nProxy-Require: sec-agree\r\n";
    if (!security_client_hdr_.empty()) {
        out += "Security-Client: " + security_client_hdr_ + "\r\n";
    }
    if (!security_verify_hdr_.empty()) {
        out += "Security-Verify: " + security_verify_hdr_ + "\r\n";
    }
    return out;
}

std::string ImsClient::FormatContactHeader() const {
    const std::string transp = cfg_.use_tcp ? "tcp" : "udp";
    const uint16_t contact_port = (has_security_ || cfg_.security_mode != SecurityMode::kDisabled)
                                      ? ue_server_port_
                                      : cfg_.pcscf_port;
    std::string c = "<sip:" + cfg_.imsi + "@" + FormatSipHostPort(cfg_.local_ip, contact_port) +
                    ";transport=" + transp + ">";
    if (!cfg_.imei_urn.empty()) {
        c += ";+sip.instance=\"<" + cfg_.imei_urn + ">\"";
    }
    c += ";+g.3gpp.smsip;audio;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel,"
         "urn%3Aurn-7%3A3gpp-service.ims.icsi.sms\"";
    return c;
}

void ImsClient::CleanupSecurityAndSockets() {
    if (netstack_) {
        if (protected_client_conn_id_ > 0) {
            netstack_->CloseTcp(protected_client_conn_id_);
            protected_client_conn_id_ = -1;
        }
        if (protected_listener_id_ > 0) {
            netstack_->CloseTcp(protected_listener_id_);
            protected_listener_id_ = -1;
        }
        if (protected_udp_srv_id_ > 0) {
            netstack_->CloseUdp(protected_udp_srv_id_);
            protected_udp_srv_id_ = -1;
        }
    }
    server_rx_bufs_.clear();
    protected_client_rx_buf_.clear();
    protected_client_connected_ = false;
    protected_client_closed_ = false;
    if (transport_esp_ && esp_group_id_ != 0) {
        transport_esp_->RemoveGroup(esp_group_id_);
        esp_group_id_ = 0;
    }
    if (!cached_res_.empty()) {
        mbedtls_platform_zeroize(cached_res_.data(), cached_res_.size());
        cached_res_.clear();
    }
    has_security_ = false;
    has_cached_challenge_ = false;
    registered_ = false;
}

bool ImsClient::EnsureProtectedEndpoints(uint16_t pcscf_server_port, std::string* out_error) {
    if (!netstack_) {
        if (out_error) *out_error = "netstack is null";
        return false;
    }
    // Always rebuild client/server endpoints when a new SA set is installed.
    if (protected_client_conn_id_ > 0) {
        netstack_->CloseTcp(protected_client_conn_id_);
        protected_client_conn_id_ = -1;
    }
    protected_client_rx_buf_.clear();
    protected_client_connected_ = false;
    protected_client_closed_ = false;

    if (protected_listener_id_ > 0) {
        netstack_->CloseTcp(protected_listener_id_);
        protected_listener_id_ = -1;
    }
    if (protected_udp_srv_id_ > 0) {
        netstack_->CloseUdp(protected_udp_srv_id_);
        protected_udp_srv_id_ = -1;
    }
    server_rx_bufs_.clear();

    if (cfg_.use_tcp) {
        protected_listener_id_ = netstack_->ListenTcp(
            ue_server_port_,
            [this](int, int new_conn_id, std::string_view, uint16_t) {
                server_rx_bufs_.emplace_back(new_conn_id, std::string{});
            },
            [this](int conn_id, std::span<const uint8_t> data) {
                HandleAcceptedData(conn_id, data);
            },
            [this](int conn_id) {
                server_rx_bufs_.erase(
                    std::remove_if(server_rx_bufs_.begin(), server_rx_bufs_.end(),
                                   [conn_id](const auto& kv) { return kv.first == conn_id; }),
                    server_rx_bufs_.end());
            });
        if (protected_listener_id_ <= 0) {
            if (out_error) *out_error = "failed to bind protected UE TCP server port";
            return false;
        }
    }

    protected_udp_srv_id_ = netstack_->BindUdp(
        ue_server_port_,
        [this](std::string_view src_ip, uint16_t src_port, std::span<const uint8_t> data) {
            HandleAcceptedUdpRequest(src_ip, src_port, data);
        });
    if (protected_udp_srv_id_ <= 0) {
        if (out_error) *out_error = "failed to bind protected UE UDP server port";
        return false;
    }

    pcscf_server_port_ = pcscf_server_port;
    return true;
}

void ImsClient::HandleAcceptedData(int conn_id, std::span<const uint8_t> data) {
    auto it = std::find_if(server_rx_bufs_.begin(), server_rx_bufs_.end(),
                           [conn_id](const auto& kv) { return kv.first == conn_id; });
    if (it == server_rx_bufs_.end()) {
        server_rx_bufs_.emplace_back(conn_id, std::string{});
        it = std::prev(server_rx_bufs_.end());
    }
    it->second.append(reinterpret_cast<const char*>(data.data()), data.size());

    std::string raw_msg;
    while (TryExtractSipMessage(it->second, &raw_msg)) {
        const auto parsed = DecodeSipMessageFull(raw_msg);
        if (parsed.ok && parsed.is_request && incoming_handler_) {
            const auto resp = incoming_handler_(parsed);
            if (resp.status_code > 0) {
                const std::string wire = FormatSipResponse(parsed, resp);
                netstack_->SendTcp(
                    conn_id,
                    std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()));
            }
        }
    }
}

void ImsClient::HandleProtectedClientUnsolicited() {
    if (in_client_txn_ || !netstack_ || protected_client_conn_id_ <= 0) {
        return;
    }
    std::string raw_msg;
    while (!in_client_txn_ && TryExtractSipMessage(protected_client_rx_buf_, &raw_msg)) {
        const auto parsed = DecodeSipMessageFull(raw_msg);
        if (parsed.ok && parsed.is_request && incoming_handler_) {
            const auto resp = incoming_handler_(parsed);
            if (resp.status_code > 0 && protected_client_conn_id_ > 0) {
                const std::string wire = FormatSipResponse(parsed, resp);
                netstack_->SendTcp(
                    protected_client_conn_id_,
                    std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()));
            }
        }
    }
}

void ImsClient::HandleAcceptedUdpRequest(std::string_view src_ip,
                                         uint16_t src_port,
                                         std::span<const uint8_t> data) {
    if (!netstack_ || !incoming_handler_) return;
    const std::string raw(reinterpret_cast<const char*>(data.data()), data.size());
    const auto parsed = DecodeSipMessageFull(raw);
    if (!parsed.ok || !parsed.is_request) return;
    const auto resp = incoming_handler_(parsed);
    if (resp.status_code > 0) {
        const std::string wire = FormatSipResponse(parsed, resp);
        netstack_->SendUdp(
            protected_udp_srv_id_, src_ip, src_port,
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()));
    }
}

bool ImsClient::SendSipTransactionTcp(
    uint16_t local_port,
    uint16_t remote_port,
    bool reuse_protected_conn,
    std::string_view raw_request,
    ParsedSipMessage* out_response,
    std::string* out_error,
    std::function<void(const ParsedSipMessage&)> on_provisional,
    int timeout_override_ms,
    bool honor_abort) {
    if (!netstack_) {
        if (out_error) *out_error = "netstack is null";
        return false;
    }
    auto is_aborted = [&]() { return honor_abort && cfg_.should_abort && cfg_.should_abort(); };
    if (is_aborted()) {
        if (out_error) *out_error = "SIP TCP transaction aborted";
        return false;
    }

    struct EphemeralTcpState {
        bool connected = false;
        bool failed = false;
        std::string rx_buf;
    };

    int conn_id = -1;
    std::shared_ptr<EphemeralTcpState> eph_state;
    bool owned_ephemeral = false;

    if (reuse_protected_conn) {
        if (protected_client_conn_id_ > 0 && !protected_client_closed_) {
            conn_id = protected_client_conn_id_;
        } else {
            protected_client_rx_buf_.clear();
            protected_client_connected_ = false;
            protected_client_closed_ = false;
            conn_id = netstack_->ConnectTcp(
                local_port, cfg_.pcscf_ip, remote_port,
                [this](int, bool ok) {
                    protected_client_connected_ = ok;
                    if (!ok) protected_client_closed_ = true;
                },
                [this](int, std::span<const uint8_t> data) {
                    protected_client_rx_buf_.append(
                        reinterpret_cast<const char*>(data.data()), data.size());
                    HandleProtectedClientUnsolicited();
                },
                [this](int) {
                    protected_client_closed_ = true;
                    protected_client_conn_id_ = -1;
                });
            if (conn_id <= 0) {
                if (out_error) *out_error = "lwIP ConnectTcp failed";
                return false;
            }
            protected_client_conn_id_ = conn_id;
        }
    } else {
        eph_state = std::make_shared<EphemeralTcpState>();
        conn_id = netstack_->ConnectTcp(
            local_port, cfg_.pcscf_ip, remote_port,
            [eph_state](int, bool ok) {
                eph_state->connected = ok;
                if (!ok) eph_state->failed = true;
            },
            [eph_state](int, std::span<const uint8_t> data) {
                eph_state->rx_buf.append(
                    reinterpret_cast<const char*>(data.data()), data.size());
            },
            [eph_state](int) {
                eph_state->failed = true;
            });
        if (conn_id <= 0) {
            if (out_error) *out_error = "lwIP ConnectTcp failed";
            return false;
        }
        owned_ephemeral = true;
    }

    auto is_connected = [&]() {
        return reuse_protected_conn ? protected_client_connected_ : eph_state->connected;
    };
    auto is_failed = [&]() {
        return reuse_protected_conn ? protected_client_closed_ : eph_state->failed;
    };
    std::string& rx_buf = reuse_protected_conn ? protected_client_rx_buf_ : eph_state->rx_buf;

    auto pump_step = [&]() {
        if (cfg_.pump_io) {
            cfg_.pump_io(10);
        } else {
            netstack_->PollTimers();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    };

    const int eff_timeout_ms = timeout_override_ms > 0 ? timeout_override_ms : cfg_.tx_timeout_ms;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(eff_timeout_ms);
    while (!is_connected() && !is_failed() && !is_aborted() &&
           std::chrono::steady_clock::now() < deadline) {
        pump_step();
    }
    if (!is_connected()) {
        if (owned_ephemeral) netstack_->CloseTcp(conn_id);
        if (reuse_protected_conn && protected_client_conn_id_ == conn_id) {
            netstack_->CloseTcp(conn_id);
            protected_client_conn_id_ = -1;
        }
        if (out_error) {
            *out_error = is_aborted() ? "TCP connect to P-CSCF aborted"
                                      : "TCP connect to P-CSCF failed or timed out";
        }
        return false;
    }

    if (reuse_protected_conn) in_client_txn_ = true;
    if (!netstack_->SendTcp(
            conn_id,
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(raw_request.data()),
                                     raw_request.size()))) {
        if (reuse_protected_conn) in_client_txn_ = false;
        if (owned_ephemeral) netstack_->CloseTcp(conn_id);
        if (out_error) *out_error = "SendTcp failed";
        return false;
    }

    bool got_final = false;
    while (!got_final && !is_aborted() && std::chrono::steady_clock::now() < deadline) {
        std::string raw_msg;
        while (TryExtractSipMessage(rx_buf, &raw_msg)) {
            const auto decoded = DecodeSipMessageFull(raw_msg);
            if (!decoded.ok) continue;
            if (decoded.is_request) {
                if (incoming_handler_) {
                    const auto rep = incoming_handler_(decoded);
                    if (rep.status_code > 0) {
                        const std::string wire = FormatSipResponse(decoded, rep);
                        netstack_->SendTcp(
                            conn_id,
                            std::span<const uint8_t>(
                                reinterpret_cast<const uint8_t*>(wire.data()), wire.size()));
                    }
                }
                continue;
            }
            if (decoded.status_code >= 100 && decoded.status_code < 200) {
                if (on_provisional) on_provisional(decoded);
                continue;
            }
            *out_response = decoded;
            got_final = true;
            break;
        }
        if (got_final || (is_failed() && rx_buf.empty())) break;
        pump_step();
    }
    if (reuse_protected_conn) in_client_txn_ = false;

    if (owned_ephemeral) {
        netstack_->CloseTcp(conn_id);
    }

    if (!got_final) {
        if (out_error) {
            *out_error = is_aborted() ? "SIP TCP response aborted" : "SIP TCP response timed out";
        }
        return false;
    }
    return true;
}

bool ImsClient::SendSipTransactionUdp(
    uint16_t local_port,
    uint16_t remote_port,
    std::string_view raw_request,
    ParsedSipMessage* out_response,
    std::string* out_error,
    std::function<void(const ParsedSipMessage&)> on_provisional,
    int timeout_override_ms,
    bool honor_abort) {
    if (!netstack_) {
        if (out_error) *out_error = "netstack is null";
        return false;
    }
    auto is_aborted = [&]() { return honor_abort && cfg_.should_abort && cfg_.should_abort(); };
    if (is_aborted()) {
        if (out_error) *out_error = "SIP UDP transaction aborted";
        return false;
    }
    std::vector<std::string> rx_dgrams;
    const int sock = netstack_->BindUdp(
        local_port,
        [&](std::string_view, uint16_t, std::span<const uint8_t> payload) {
            rx_dgrams.emplace_back(reinterpret_cast<const char*>(payload.data()), payload.size());
        });
    if (sock <= 0) {
        if (out_error) *out_error = "BindUdp failed";
        return false;
    }
    if (!netstack_->SendUdp(
            sock, cfg_.pcscf_ip, remote_port,
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(raw_request.data()),
                                     raw_request.size()))) {
        netstack_->CloseUdp(sock);
        if (out_error) *out_error = "SendUdp failed";
        return false;
    }

    bool got_final = false;
    const int eff_timeout_ms = timeout_override_ms > 0 ? timeout_override_ms : cfg_.tx_timeout_ms;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(eff_timeout_ms);
    while (!got_final && !is_aborted() && std::chrono::steady_clock::now() < deadline) {
        while (!rx_dgrams.empty()) {
            const std::string raw = std::move(rx_dgrams.front());
            rx_dgrams.erase(rx_dgrams.begin());
            const auto decoded = DecodeSipMessageFull(raw);
            if (!decoded.ok || decoded.is_request) continue;
            if (decoded.status_code >= 100 && decoded.status_code < 200) {
                if (on_provisional) on_provisional(decoded);
                continue;
            }
            *out_response = decoded;
            got_final = true;
            break;
        }
        if (got_final) break;
        if (cfg_.pump_io) {
            cfg_.pump_io(10);
        } else {
            netstack_->PollTimers();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    netstack_->CloseUdp(sock);

    if (!got_final) {
        if (out_error) {
            *out_error = is_aborted() ? "SIP UDP response aborted" : "SIP UDP response timed out";
        }
        return false;
    }
    return true;
}

bool ImsClient::SendSipTransaction(
    uint16_t local_port,
    uint16_t remote_port,
    bool reuse_protected_conn,
    std::string_view raw_request,
    ParsedSipMessage* out_response,
    std::string* out_error,
    std::function<void(const ParsedSipMessage&)> on_provisional,
    int timeout_override_ms,
    bool honor_abort) {
    if (cfg_.use_tcp) {
        return SendSipTransactionTcp(local_port, remote_port, reuse_protected_conn,
                                     raw_request, out_response, out_error,
                                     std::move(on_provisional), timeout_override_ms, honor_abort);
    }
    return SendSipTransactionUdp(local_port, remote_port, raw_request, out_response,
                                 out_error, std::move(on_provisional), timeout_override_ms,
                                 honor_abort);
}

bool ImsClient::SendProtectedRequest(
    std::string_view raw_request,
    ParsedSipMessage* out_response,
    std::string* out_error,
    std::function<void(const ParsedSipMessage&)> on_provisional) {
    if (!registered_) {
        if (out_error) *out_error = "IMS client not registered";
        return false;
    }
    const uint16_t src_port = has_security_ ? ue_client_port_ : 0U;
    const uint16_t dst_port = has_security_ ? pcscf_server_port_ : cfg_.pcscf_port;
    return SendSipTransaction(src_port, dst_port, has_security_, raw_request,
                              out_response, out_error, std::move(on_provisional));
}

bool ImsClient::SendProtectedOneWay(std::string_view raw_message, std::string* out_error) {
    if (!netstack_) {
        if (out_error) *out_error = "netstack is null";
        return false;
    }
    const uint16_t src_port = has_security_ ? ue_client_port_ : 0U;
    const uint16_t dst_port = has_security_ ? pcscf_server_port_ : cfg_.pcscf_port;
    if (!cfg_.use_tcp) {
        const int sock = netstack_->BindUdp(src_port, nullptr);
        if (sock <= 0) {
            if (out_error) *out_error = "BindUdp failed for one-way SIP";
            return false;
        }
        const bool ok = netstack_->SendUdp(
            sock, cfg_.pcscf_ip, dst_port,
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(raw_message.data()), raw_message.size()));
        if (cfg_.pump_io) cfg_.pump_io(5);
        netstack_->CloseUdp(sock);
        if (!ok && out_error) *out_error = "SendUdp failed";
        return ok;
    }

    if (protected_client_conn_id_ <= 0 || protected_client_closed_) {
        protected_client_rx_buf_.clear();
        protected_client_connected_ = false;
        protected_client_closed_ = false;
        const int cid = netstack_->ConnectTcp(
            src_port, cfg_.pcscf_ip, dst_port,
            [this](int, bool ok) {
                protected_client_connected_ = ok;
                if (!ok) protected_client_closed_ = true;
            },
            [this](int, std::span<const uint8_t> data) {
                protected_client_rx_buf_.append(
                    reinterpret_cast<const char*>(data.data()), data.size());
                HandleProtectedClientUnsolicited();
            },
            [this](int) {
                protected_client_closed_ = true;
                protected_client_conn_id_ = -1;
            });
        if (cid <= 0) {
            if (out_error) *out_error = "ConnectTcp failed for one-way SIP";
            return false;
        }
        protected_client_conn_id_ = cid;
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(cfg_.tx_timeout_ms);
        while (!protected_client_connected_ && !protected_client_closed_ &&
               std::chrono::steady_clock::now() < deadline) {
            if (cfg_.pump_io) cfg_.pump_io(10);
            else netstack_->PollTimers();
        }
        if (!protected_client_connected_) {
            if (out_error) *out_error = "TCP connect timed out";
            return false;
        }
    }

    const bool sent = netstack_->SendTcp(
        protected_client_conn_id_,
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(raw_message.data()), raw_message.size()));
    if (sent && cfg_.pump_io) cfg_.pump_io(5);
    if (!sent && out_error) *out_error = "SendTcp failed for one-way SIP";
    return sent;
}

std::string ImsClient::BuildRegisterMessage(uint32_t cseq,
                                            std::string_view branch,
                                            uint16_t via_port,
                                            uint16_t route_port,
                                            uint16_t contact_port,
                                            uint32_t expires,
                                            std::string_view auth_header,
                                            std::string_view security_client,
                                            std::string_view security_verify) const {
    const std::string transp_upper = cfg_.use_tcp ? "TCP" : "UDP";
    const std::string transp_lower = cfg_.use_tcp ? "tcp" : "udp";
    const std::string registrar = "sip:" + cfg_.home_domain;

    std::string msg = "REGISTER " + registrar + " SIP/2.0\r\n";
    msg += "Via: SIP/2.0/" + transp_upper + " " + FormatSipHostPort(cfg_.local_ip, via_port) +
           ";branch=" + std::string(branch) + ";rport\r\n";
    msg += "Max-Forwards: 70\r\n";
    msg += "Route: <sip:" + FormatSipHostPort(cfg_.pcscf_ip, route_port) +
           ";transport=" + transp_lower + ";lr>\r\n";
    msg += "From: <" + cfg_.impu + ">;tag=" + from_tag_ + "\r\n";
    msg += "To: <" + cfg_.impu + ">\r\n";
    msg += "Call-ID: " + call_id_ + "\r\n";
    msg += "CSeq: " + std::to_string(cseq) + " REGISTER\r\n";

    std::string contact = "<sip:" + cfg_.imsi + "@" +
                          FormatSipHostPort(cfg_.local_ip, contact_port) +
                          ";transport=" + transp_lower + ">";
    if (!cfg_.imei_urn.empty()) {
        contact += ";+sip.instance=\"<" + cfg_.imei_urn + ">\"";
    }
    contact += ";+g.3gpp.smsip;audio;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel,"
               "urn%3Aurn-7%3A3gpp-service.ims.icsi.sms\"";
    msg += "Contact: " + contact + "\r\n";
    msg += "Expires: " + std::to_string(expires) + "\r\n";

    if (cfg_.security_mode != SecurityMode::kDisabled) {
        msg += "Supported: path, sec-agree\r\n";
    } else {
        msg += "Supported: path\r\n";
    }
    const std::string ua = !cfg_.user_agent.empty() ? cfg_.user_agent : "userims/1";
    const std::string pani = !cfg_.p_access_network_info.empty()
                                 ? cfg_.p_access_network_info
                                 : "IEEE-802.11;i-wlan-node-id=ffffffffffff";
    msg += "Allow: REGISTER, INVITE, ACK, CANCEL, BYE, OPTIONS, MESSAGE, SUBSCRIBE, NOTIFY\r\n";
    msg += "User-Agent: " + ua + "\r\n";
    msg += "P-Access-Network-Info: " + pani + "\r\n";
    msg += "Accept-Contact: *;+g.3gpp.smsip\r\n";
    msg += "Accept-Contact: *;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"\r\n";

    if (cfg_.security_mode != SecurityMode::kDisabled) {
        msg += "Require: sec-agree\r\n";
        msg += "Proxy-Require: sec-agree\r\n";
        if (!security_client.empty()) {
            msg += "Security-Client: " + std::string(security_client) + "\r\n";
        }
        if (!security_verify.empty()) {
            msg += "Security-Verify: " + std::string(security_verify) + "\r\n";
        }
    }

    if (!auth_header.empty()) {
        msg += "Authorization: " + std::string(auth_header) + "\r\n";
    }
    msg += "Content-Length: 0\r\n\r\n";
    return msg;
}

bool ImsClient::ExecuteRegisterFlow(bool is_refresh,
                                    bool is_unregister,
                                    ImsRegisterResult* out_result,
                                    std::string* out_error) {
    if (!netstack_ || cfg_.local_ip.empty() || cfg_.pcscf_ip.empty() ||
        cfg_.home_domain.empty() || cfg_.impi.empty() || !cfg_.umts_auth_cb) {
        if (out_error) *out_error = "ImsClient missing required configuration";
        return false;
    }

    if (!is_refresh && !is_unregister) {
        CleanupSecurityAndSockets();
        ue_client_port_ = cfg_.fixed_ue_client_port != 0
                              ? cfg_.fixed_ue_client_port
                              : PickProtectedPort(0);
        ue_server_port_ = cfg_.fixed_ue_server_port != 0
                              ? cfg_.fixed_ue_server_port
                              : PickProtectedPort(ue_client_port_);
    }

    SecurityProposal proposal{};
    if (!SecurityProposal::Generate(ue_client_port_, ue_server_port_, &proposal, out_error)) {
        return false;
    }
    if (!cfg_.ipsec_encryption_algs.empty()) {
        proposal.encryption_algs = cfg_.ipsec_encryption_algs;
    }
    if (!is_refresh && !is_unregister) {
        security_client_hdr_ = proposal.FormatSecurityClient();
    }

    const uint32_t target_expires = is_unregister ? 0U : requested_expires_;
    const std::string registrar_uri = "sip:" + cfg_.home_domain;

    bool send_protected = has_security_;
    std::string auth_header;
    if ((is_refresh || is_unregister) && has_cached_challenge_ && !cached_res_.empty()) {
        DigestCredentials creds;
        creds.username = cfg_.impi;
        creds.aka_res = cached_res_;
        creds.uri = registrar_uri;
        creds.method = "REGISTER";
        creds.nc = ++auth_nc_;
        if (!BuildDigestAuthorization(last_challenge_, creds, &auth_header, out_error)) {
            return false;
        }
    } else {
        auth_header = "Digest username=\"" + cfg_.impi + "\", realm=\"" + cfg_.home_domain +
                      "\", nonce=\"\", uri=\"" + registrar_uri +
                      "\", response=\"\", algorithm=AKAv1-MD5";
    }

    int resync_count = 0;
    uint32_t current_expires = target_expires;

    const int step_timeout_ms = is_unregister ? std::min(cfg_.tx_timeout_ms, 1500) : 0;
    const bool honor_abort = !is_unregister;

    for (int step = 0; step < 6; ++step) {
        if (honor_abort && cfg_.should_abort && cfg_.should_abort()) {
            if (out_error) *out_error = "IMS REGISTER aborted";
            return false;
        }
        const uint32_t cseq = next_cseq_++;
        const std::string branch = "z9hG4bK" + RandomTokenHex(8);
        const uint16_t src_port = send_protected ? ue_client_port_ : 0U;
        const uint16_t dst_port = send_protected ? pcscf_server_port_ : cfg_.pcscf_port;
        const uint16_t via_port = send_protected ? ue_client_port_ : cfg_.pcscf_port;
        const uint16_t contact_port = (cfg_.security_mode != SecurityMode::kDisabled)
                                          ? ue_server_port_
                                          : via_port;

        std::string effective_auth = auth_header;
        if (!effective_auth.empty() && cfg_.security_mode != SecurityMode::kDisabled &&
            effective_auth.find("integrity-protected=") == std::string::npos) {
            effective_auth += send_protected ? ", integrity-protected=yes"
                                             : ", integrity-protected=no";
        }

        const std::string req_str = BuildRegisterMessage(
            cseq, branch, via_port, dst_port, contact_port, current_expires,
            effective_auth,
            cfg_.security_mode == SecurityMode::kDisabled ? "" : security_client_hdr_,
            send_protected ? security_verify_hdr_ : "");

        ParsedSipMessage resp{};
        if (!SendSipTransaction(src_port, dst_port, send_protected, req_str, &resp, out_error,
                                nullptr, step_timeout_ms, honor_abort)) {
            return false;
        }

        if (resp.status_code == 423) {
            const std::string min_exp = Trim(resp.GetHeader("Min-Expires"));
            uint32_t parsed_min = 0;
            const auto [ptr, ec] = std::from_chars(min_exp.data(), min_exp.data() + min_exp.size(), parsed_min, 10);
            if (ec != std::errc{} || ptr != min_exp.data() + min_exp.size() || parsed_min == 0) {
                if (out_error) *out_error = "423 response missing valid Min-Expires";
                return false;
            }
            if (!is_unregister) {
                requested_expires_ = parsed_min;
                current_expires = parsed_min;
            }
            continue;
        }

        if (resp.status_code == 401) {
            const std::string www_auth = resp.GetHeader("WWW-Authenticate");
            DigestChallenge challenge{};
            if (!ParseDigestChallenge(www_auth, &challenge, out_error)) {
                return false;
            }
            std::vector<uint8_t> rand16, autn16;
            if (!DecodeAkaNonce(challenge.nonce, &rand16, &autn16, out_error)) {
                return false;
            }

            const AkaAuthResult aka = cfg_.umts_auth_cb(rand16, autn16);
            if (aka.status == AkaAuthResult::Status::kSyncFailure) {
                if (++resync_count > cfg_.max_resync_attempts) {
                    if (out_error) *out_error = "AKA synchronization retries exhausted";
                    return false;
                }
                if (aka.auts.size() != 14U) {
                    if (out_error) *out_error = "USIM returned invalid AUTS length";
                    return false;
                }
                DigestCredentials sync_creds;
                sync_creds.username = cfg_.impi;
                sync_creds.uri = registrar_uri;
                sync_creds.method = "REGISTER";
                sync_creds.nc = 1;
                sync_creds.auts_b64 = EncodeBase64(aka.auts);
                if (!BuildDigestAuthorization(challenge, sync_creds, &auth_header, out_error)) {
                    return false;
                }
                continue;
            }
            if (aka.status != AkaAuthResult::Status::kOk) {
                if (out_error) *out_error = "USIM AKA authentication failed";
                return false;
            }

            last_challenge_ = challenge;
            auth_nc_ = 1;
            cached_res_ = aka.res;
            has_cached_challenge_ = true;

            if (cfg_.security_mode != SecurityMode::kDisabled) {
                const auto sec_srv_hdrs = resp.GetHeaders("Security-Server");
                SecurityAgreement agreement{};
                std::string sec_err;
                if (ParseSecurityServer(sec_srv_hdrs, proposal, &agreement, &sec_err)) {
                    std::vector<uint8_t> enc_key, int_key;
                    if (!ExpandIpsecKeys(aka.ck, aka.ik, agreement.selected.ealg,
                                         agreement.selected.alg, &enc_key, &int_key, out_error)) {
                        return false;
                    }
                    if (!transport_esp_) {
                        if (out_error) *out_error = "TransportEspTable is null";
                        return false;
                    }
                    if (esp_group_id_ != 0) {
                        transport_esp_->RemoveGroup(esp_group_id_);
                        esp_group_id_ = 0;
                    }

                    TransportEspConfig esp_cfg;
                    esp_cfg.local_ip = cfg_.local_ip;
                    esp_cfg.remote_ip = cfg_.pcscf_ip;
                    esp_cfg.encryption_alg = agreement.selected.ealg;
                    esp_cfg.integrity_alg = agreement.selected.alg;
                    esp_cfg.ue_client_spi = proposal.spi_c;
                    esp_cfg.ue_server_spi = proposal.spi_s;
                    esp_cfg.pcscf_client_spi = agreement.selected.spi_c;
                    esp_cfg.pcscf_server_spi = agreement.selected.spi_s;
                    esp_cfg.ue_client_port = proposal.port_c;
                    esp_cfg.ue_server_port = proposal.port_s;
                    esp_cfg.pcscf_client_port = agreement.selected.port_c;
                    esp_cfg.pcscf_server_port = agreement.selected.port_s;
                    esp_cfg.enc_key = enc_key;
                    esp_cfg.int_key = int_key;

                    const bool installed = transport_esp_->Install(esp_cfg, &esp_group_id_, out_error);
                    if (!enc_key.empty()) mbedtls_platform_zeroize(enc_key.data(), enc_key.size());
                    if (!int_key.empty()) mbedtls_platform_zeroize(int_key.data(), int_key.size());
                    if (!esp_cfg.enc_key.empty()) mbedtls_platform_zeroize(esp_cfg.enc_key.data(), esp_cfg.enc_key.size());
                    if (!esp_cfg.int_key.empty()) mbedtls_platform_zeroize(esp_cfg.int_key.data(), esp_cfg.int_key.size());
                    if (!installed) {
                        return false;
                    }

                    if (!EnsureProtectedEndpoints(agreement.selected.port_s, out_error)) {
                        return false;
                    }
                    security_verify_hdr_ = agreement.verify_value;
                    has_security_ = true;
                    send_protected = true;
                    last_result_.selected_enc_alg = agreement.selected.ealg;
                    last_result_.selected_int_alg = agreement.selected.alg;
                    last_result_.pcscf_server_port = agreement.selected.port_s;
                } else if (cfg_.security_mode == SecurityMode::kRequired) {
                    if (out_error) *out_error = sec_err;
                    return false;
                }
            }

            DigestCredentials creds;
            creds.username = cfg_.impi;
            creds.aka_res = aka.res;
            creds.uri = registrar_uri;
            creds.method = "REGISTER";
            creds.nc = auth_nc_;
            if (!BuildDigestAuthorization(challenge, creds, &auth_header, out_error)) {
                return false;
            }
            continue;
        }

        if (resp.status_code == 200) {
            ImsRegisterResult result{};
            result.status_code = 200;
            result.registered = !is_unregister;
            result.granted_expires = ParseExpiresFromResponse(resp, current_expires);
            result.associated_uris = SplitCommaUris(resp.GetHeaders("P-Associated-URI"));
            result.service_routes = SplitCommaUris(resp.GetHeaders("Service-Route"));
            result.msisdn = ExtractMsisdn(result.associated_uris);
            result.ipsec_active = has_security_;
            result.ue_client_port = ue_client_port_;
            result.ue_server_port = ue_server_port_;
            result.pcscf_server_port = pcscf_server_port_;
            result.selected_enc_alg = last_result_.selected_enc_alg;
            result.selected_int_alg = last_result_.selected_int_alg;

            registered_ = !is_unregister;
            last_result_ = result;
            if (is_unregister) {
                CleanupSecurityAndSockets();
            }
            if (out_result) *out_result = std::move(result);
            return true;
        }

        if (out_result) {
            out_result->status_code = resp.status_code;
            out_result->registered = false;
        }
        if (out_error) {
            std::string msg = "step=" + std::to_string(step) + " unexpected REGISTER response " +
                              std::to_string(resp.status_code) + " " + resp.reason;
            for (const char* hdr : {"Reason", "Warning"}) {
                const std::string val = Trim(resp.GetHeader(hdr));
                if (!val.empty()) {
                    msg += "; ";
                    msg += hdr;
                    msg += ": ";
                    msg += val;
                }
            }
            *out_error = std::move(msg);
        }
        return false;
    }

    if (out_error) *out_error = "IMS REGISTER exceeded maximum state machine steps";
    return false;
}

bool ImsClient::Register(ImsRegisterResult* out_result, std::string* out_error) {
    return ExecuteRegisterFlow(false, false, out_result, out_error);
}

bool ImsClient::RefreshRegister(ImsRegisterResult* out_result, std::string* out_error) {
    if (!registered_) {
        if (out_error) *out_error = "cannot refresh REGISTER before initial registration";
        return false;
    }
    return ExecuteRegisterFlow(true, false, out_result, out_error);
}

bool ImsClient::Unregister(std::string* out_error) {
    if (!registered_) {
        CleanupSecurityAndSockets();
        return true;
    }
    ImsRegisterResult dummy{};
    return ExecuteRegisterFlow(false, true, &dummy, out_error);
}

}  // namespace uims::ims
