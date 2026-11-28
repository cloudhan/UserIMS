// SPDX-License-Identifier: Apache-2.0
#include "uims/ims/security.h"
#include "uims/crypto.h"

#include <mbedtls/base64.h>
#include <mbedtls/platform_util.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <sstream>

namespace uims::ims {

namespace {

std::string Trim(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() &&
           (sv[start] == ' ' || sv[start] == '\t' || sv[start] == '\r' || sv[start] == '\n')) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start &&
           (sv[end - 1] == ' ' || sv[end - 1] == '\t' || sv[end - 1] == '\r' || sv[end - 1] == '\n')) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

std::string ToLower(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

bool EqualsIgnoreCase(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::string ToHexLower(std::span<const uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2U);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0fU]);
        out.push_back(kHex[b & 0x0fU]);
    }
    return out;
}

std::string Md5HexString(std::string_view input) {
    std::vector<uint8_t> sum;
    if (!uims::crypto::Hash(
            uims::crypto::HashAlg::kMd5,
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(input.data()), input.size()),
            &sum)) {
        return {};
    }
    return ToHexLower(sum);
}

std::string QuoteDigest(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (char c : value) {
        if (c == '\\' || c == '"') {
            out.push_back('\\');
        }
        out.push_back(c);
    }
    return out;
}

bool ValidProtectedPort(uint16_t port) {
    return port > 1024 && port != 5060 && port != 5061;
}

bool RandomSpi(uint32_t exclude, uint32_t* out_spi) {
    for (int i = 0; i < 32; ++i) {
        std::array<uint8_t, 4> buf{};
        if (!uims::crypto::RandomBytes(buf)) return false;
        const uint32_t spi = (static_cast<uint32_t>(buf[0]) << 24) |
                             (static_cast<uint32_t>(buf[1]) << 16) |
                             (static_cast<uint32_t>(buf[2]) << 8) |
                             static_cast<uint32_t>(buf[3]);
        if (spi >= 256U && spi != exclude) {
            *out_spi = spi;
            return true;
        }
    }
    return false;
}

uint8_t WithOddDesParity(uint8_t v) {
    v &= static_cast<uint8_t>(~1U);
    int ones = 0;
    for (uint8_t bits = v; bits != 0; bits = static_cast<uint8_t>(bits >> 1)) {
        ones += (bits & 1U);
    }
    if ((ones % 2) == 0) {
        v |= 1U;
    }
    return v;
}

std::vector<std::string> SplitHeaderCommaItems(std::span<const std::string> values) {
    std::vector<std::string> out;
    for (const auto& v : values) {
        bool in_quotes = false;
        bool escaped = false;
        size_t start = 0;
        for (size_t i = 0; i < v.size(); ++i) {
            const char c = v[i];
            if (escaped) {
                escaped = false;
                continue;
            }
            if (c == '\\' && in_quotes) {
                escaped = true;
                continue;
            }
            if (c == '"') {
                in_quotes = !in_quotes;
                continue;
            }
            if (c == ',' && !in_quotes) {
                auto part = Trim(std::string_view(v).substr(start, i - start));
                if (!part.empty()) out.push_back(std::move(part));
                start = i + 1U;
            }
        }
        auto tail = Trim(std::string_view(v).substr(start));
        if (!tail.empty()) out.push_back(std::move(tail));
    }
    return out;
}

bool ParseUint32Strict(std::string_view s, uint32_t* out) {
    if (s.empty() || s.size() > 10U) return false;
    uint32_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v, 10);
    if (ec != std::errc{} || ptr != s.data() + s.size()) return false;
    *out = v;
    return true;
}

bool ParsePortStrict(std::string_view s, uint16_t* out) {
    uint32_t v = 0;
    if (!ParseUint32Strict(s, &v) || v < 1U || v > 65535U) return false;
    *out = static_cast<uint16_t>(v);
    return true;
}

bool ParsePreferenceQ(std::string_view s, int* out_milli) {
    if (s.empty()) {
        *out_milli = 0;
        return true;
    }
    const size_t dot = s.find('.');
    const std::string_view whole = (dot == std::string_view::npos) ? s : s.substr(0, dot);
    if (whole != "0" && whole != "1") return false;
    if (dot == std::string_view::npos) {
        *out_milli = (whole == "1") ? 1000 : 0;
        return true;
    }
    std::string frac(s.substr(dot + 1U));
    if (frac.size() > 3U) return false;
    while (frac.size() < 3U) frac.push_back('0');
    uint32_t fval = 0;
    const auto [ptr, ec] = std::from_chars(frac.data(), frac.data() + frac.size(), fval, 10);
    if (ec != std::errc{} || ptr != frac.data() + frac.size()) return false;
    if (whole == "1" && fval != 0) return false;
    *out_milli = (whole == "1") ? 1000 : static_cast<int>(fval);
    return true;
}

enum class MechParseStatus {
    kOk,
    kIncomplete,
    kMalformed,
};

MechParseStatus ParseSecurityMechanism(std::string_view item,
                                       SecurityMechanism* out_mech,
                                       std::string* out_error) {
    std::vector<std::string_view> parts;
    size_t pos = 0;
    while (pos <= item.size()) {
        const size_t semi = item.find(';', pos);
        if (semi == std::string_view::npos) {
            parts.push_back(item.substr(pos));
            break;
        }
        parts.push_back(item.substr(pos, semi - pos));
        pos = semi + 1U;
    }
    if (parts.empty()) {
        if (out_error) *out_error = "empty Security-Server mechanism";
        return MechParseStatus::kMalformed;
    }

    SecurityMechanism m{};
    m.raw = Trim(item);
    m.name = ToLower(Trim(parts[0]));
    m.prot = "esp";
    m.mod = "trans";
    m.ealg = "null";

    std::vector<std::pair<std::string, std::string>> params;
    auto find_param = [&](std::string_view k) -> std::string_view {
        for (const auto& [pk, pv] : params) {
            if (pk == k) return pv;
        }
        return {};
    };

    for (size_t i = 1; i < parts.size(); ++i) {
        const std::string trimmed = Trim(parts[i]);
        const size_t eq = trimmed.find('=');
        if (eq == std::string::npos) {
            if (out_error) *out_error = "malformed Security-Server parameter";
            return MechParseStatus::kMalformed;
        }
        std::string key = ToLower(Trim(std::string_view(trimmed).substr(0, eq)));
        std::string val = Trim(std::string_view(trimmed).substr(eq + 1U));
        if (val.size() >= 2U && val.front() == '"' && val.back() == '"') {
            val = val.substr(1U, val.size() - 2U);
        }
        if (key.empty() || val.empty()) {
            if (out_error) *out_error = "empty Security-Server parameter";
            return MechParseStatus::kMalformed;
        }
        if (!find_param(key).empty()) {
            if (out_error) *out_error = "duplicate Security-Server parameter";
            return MechParseStatus::kMalformed;
        }
        params.emplace_back(std::move(key), std::move(val));
    }

    m.alg = ToLower(find_param("alg"));
    if (auto p = find_param("prot"); !p.empty()) m.prot = ToLower(p);
    if (auto p = find_param("mod"); !p.empty()) m.mod = ToLower(p);
    if (auto p = find_param("ealg"); !p.empty()) m.ealg = ToLower(p);

    int sa_param_count = 0;
    for (const char* k : {"spi-c", "spi-s", "port-c", "port-s"}) {
        if (!find_param(k).empty()) ++sa_param_count;
    }
    if (sa_param_count == 0) {
        return MechParseStatus::kIncomplete;
    }
    if (sa_param_count != 4) {
        if (out_error) *out_error = "partially specified Security-Server SA parameters";
        return MechParseStatus::kMalformed;
    }

    if (!ParseUint32Strict(find_param("spi-c"), &m.spi_c) ||
        !ParseUint32Strict(find_param("spi-s"), &m.spi_s)) {
        if (out_error) *out_error = "invalid Security-Server SPI";
        return MechParseStatus::kMalformed;
    }
    if (!ParsePortStrict(find_param("port-c"), &m.port_c) ||
        !ParsePortStrict(find_param("port-s"), &m.port_s)) {
        if (out_error) *out_error = "invalid Security-Server port";
        return MechParseStatus::kMalformed;
    }
    if (!ParsePreferenceQ(find_param("q"), &m.q_milli)) {
        if (out_error) *out_error = "invalid Security-Server preference";
        return MechParseStatus::kMalformed;
    }
    *out_mech = std::move(m);
    return MechParseStatus::kOk;
}

bool ParseAuthDirectives(std::string_view params,
                         std::vector<std::pair<std::string, std::string>>* out,
                         std::string* out_error) {
    out->clear();
    size_t i = 0;
    while (i < params.size()) {
        while (i < params.size() &&
               (params[i] == ' ' || params[i] == '\t' || params[i] == ',')) {
            ++i;
        }
        if (i == params.size()) break;

        const size_t key_start = i;
        while (i < params.size() && params[i] != '=' && params[i] != ',') {
            ++i;
        }
        if (i == params.size() || params[i] != '=') {
            if (out_error) *out_error = "malformed digest directive";
            return false;
        }
        std::string key = ToLower(Trim(params.substr(key_start, i - key_start)));
        ++i;
        while (i < params.size() && (params[i] == ' ' || params[i] == '\t')) {
            ++i;
        }

        std::string val;
        if (i < params.size() && params[i] == '"') {
            ++i;
            bool closed = false;
            while (i < params.size()) {
                if (params[i] == '\\') {
                    ++i;
                    if (i == params.size()) {
                        if (out_error) *out_error = "malformed quoted digest directive";
                        return false;
                    }
                    val.push_back(params[i++]);
                } else if (params[i] == '"') {
                    ++i;
                    closed = true;
                    break;
                } else {
                    val.push_back(params[i++]);
                }
            }
            if (!closed) {
                if (out_error) *out_error = "unterminated quoted digest directive";
                return false;
            }
        } else {
            const size_t val_start = i;
            while (i < params.size() && params[i] != ',') {
                ++i;
            }
            val = Trim(params.substr(val_start, i - val_start));
        }
        if (key.empty()) {
            if (out_error) *out_error = "empty digest directive name";
            return false;
        }
        out->emplace_back(std::move(key), std::move(val));
        while (i < params.size() && params[i] != ',') {
            if (params[i] != ' ' && params[i] != '\t') {
                if (out_error) *out_error = "malformed digest directive separator";
                return false;
            }
            ++i;
        }
    }
    return true;
}

}  // namespace

bool SecurityProposal::Generate(uint16_t port_c,
                                uint16_t port_s,
                                SecurityProposal* out_proposal,
                                std::string* out_error) {
    if (!out_proposal) return false;
    if (!ValidProtectedPort(port_c) || !ValidProtectedPort(port_s) || port_c == port_s) {
        if (out_error) *out_error = "protected UE ports must be distinct non-5060/5061 ports (>1024)";
        return false;
    }
    uint32_t spi_c = 0, spi_s = 0;
    if (!RandomSpi(0, &spi_c) || !RandomSpi(spi_c, &spi_s)) {
        if (out_error) *out_error = "RNG failed for ipsec-3gpp SPI";
        return false;
    }
    SecurityProposal p;
    p.spi_c = spi_c;
    p.spi_s = spi_s;
    p.port_c = port_c;
    p.port_s = port_s;
    *out_proposal = std::move(p);
    return true;
}

std::string SecurityProposal::FormatSecurityClient() const {
    std::vector<std::string> items;
    int idx = 0;
    char buf[256]{};
    for (const auto& alg : integrity_algs) {
        for (const auto& ealg : encryption_algs) {
            char qbuf[16]{};
            if (idx == 0) {
                std::snprintf(qbuf, sizeof(qbuf), "1.000");
            } else {
                std::snprintf(qbuf, sizeof(qbuf), "0.%03d", 999 - idx);
            }
            std::snprintf(
                buf, sizeof(buf),
                "ipsec-3gpp;q=%s;alg=%s;prot=esp;mod=trans;ealg=%s;"
                "spi-c=%010u;spi-s=%010u;port-c=%u;port-s=%u",
                qbuf, alg.c_str(), ealg.c_str(), spi_c, spi_s, port_c, port_s);
            items.emplace_back(buf);
            ++idx;
        }
    }
    std::string joined;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) joined += ", ";
        joined += items[i];
    }
    return joined;
}

bool SecurityProposal::SupportsIntegrity(std::string_view alg) const {
    for (const auto& a : integrity_algs) {
        if (EqualsIgnoreCase(a, alg)) return true;
    }
    return false;
}

bool SecurityProposal::SupportsEncryption(std::string_view ealg) const {
    for (const auto& e : encryption_algs) {
        if (EqualsIgnoreCase(e, ealg)) return true;
    }
    return false;
}

bool ParseSecurityServer(std::span<const std::string> header_values,
                         const SecurityProposal& proposal,
                         SecurityAgreement* out_agreement,
                         std::string* out_error) {
    if (!out_agreement) return false;
    const auto items = SplitHeaderCommaItems(header_values);
    if (items.empty()) {
        if (out_error) *out_error = "missing Security-Server ipsec-3gpp offer";
        return false;
    }

    std::vector<SecurityMechanism> candidates;
    for (const auto& item : items) {
        SecurityMechanism m{};
        std::string parse_err;
        const auto st = ParseSecurityMechanism(item, &m, &parse_err);
        if (st == MechParseStatus::kIncomplete) {
            continue;
        }
        if (st == MechParseStatus::kMalformed) {
            const size_t semi = item.find(';');
            const std::string name = ToLower(Trim(std::string_view(item).substr(0, semi)));
            if (name == "ipsec-3gpp") {
                if (out_error) *out_error = "malformed ipsec-3gpp Security-Server: " + parse_err;
                return false;
            }
            continue;
        }
        if (!EqualsIgnoreCase(m.name, "ipsec-3gpp") ||
            !proposal.SupportsIntegrity(m.alg) ||
            !EqualsIgnoreCase(m.prot, "esp") ||
            !EqualsIgnoreCase(m.mod, "trans") ||
            !proposal.SupportsEncryption(m.ealg)) {
            continue;
        }
        if (m.spi_c == 0 || m.spi_s == 0 || m.spi_c == m.spi_s ||
            m.spi_c == proposal.spi_c || m.spi_c == proposal.spi_s ||
            m.spi_s == proposal.spi_c || m.spi_s == proposal.spi_s ||
            !ValidProtectedPort(m.port_c) || !ValidProtectedPort(m.port_s) ||
            m.port_c == m.port_s) {
            continue;
        }
        candidates.push_back(std::move(m));
    }

    if (candidates.empty()) {
        if (out_error) *out_error = "no compatible ipsec-3gpp Security-Server mechanism";
        return false;
    }

    std::stable_sort(candidates.begin(), candidates.end(),
                     [](const SecurityMechanism& a, const SecurityMechanism& b) {
                         return a.q_milli > b.q_milli;
                     });

    out_agreement->selected = std::move(candidates.front());
    out_agreement->verify_value.clear();
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out_agreement->verify_value += ", ";
        out_agreement->verify_value += items[i];
    }
    return true;
}

bool ExpandIpsecKeys(std::span<const uint8_t> ck16,
                     std::span<const uint8_t> ik16,
                     std::string_view ealg,
                     std::string_view alg,
                     std::vector<uint8_t>* out_enc_key,
                     std::vector<uint8_t>* out_int_key,
                     std::string* out_error) {
    if (!out_enc_key || !out_int_key) return false;
    if (ck16.size() != 16 || ik16.size() != 16) {
        if (out_error) *out_error = "AKA did not return 16-byte CK and IK";
        return false;
    }

    const std::string enc = ToLower(Trim(ealg));
    out_enc_key->clear();
    if (enc == "null") {
        // empty encryption key
    } else if (enc == "aes-cbc" || enc.empty()) {
        out_enc_key->assign(ck16.begin(), ck16.end());
    } else if (enc == "des-ede3-cbc") {
        out_enc_key->assign(ck16.begin(), ck16.end());
        out_enc_key->insert(out_enc_key->end(), ck16.begin(), ck16.begin() + 8);
        for (uint8_t& b : *out_enc_key) {
            b = WithOddDesParity(b);
        }
    } else {
        if (out_error) *out_error = "unsupported ipsec-3gpp encryption algorithm";
        return false;
    }

    const std::string integ = ToLower(Trim(alg));
    out_int_key->clear();
    if (integ == "hmac-md5-96") {
        out_int_key->assign(ik16.begin(), ik16.end());
    } else if (integ == "hmac-sha-1-96" || integ.empty()) {
        out_int_key->assign(20, 0x00);
        std::copy_n(ik16.data(), 16, out_int_key->data());
    } else {
        if (out_error) *out_error = "unsupported ipsec-3gpp integrity algorithm";
        return false;
    }
    return true;
}

std::string EncodeBase64(std::span<const uint8_t> data) {
    size_t olen = 0;
    (void)mbedtls_base64_encode(nullptr, 0, &olen, data.data(), data.size());
    if (olen == 0) return {};
    std::string out(olen, '\0');
    if (mbedtls_base64_encode(reinterpret_cast<unsigned char*>(out.data()),
                              out.size(), &olen, data.data(), data.size()) != 0) {
        return {};
    }
    while (!out.empty() && out.back() == '\0') {
        out.pop_back();
    }
    if (out.size() > olen) out.resize(olen);
    return out;
}

bool DecodeBase64Flexible(std::string_view encoded, std::vector<uint8_t>* out) {
    if (!out) return false;
    std::string norm = Trim(encoded);
    for (char& c : norm) {
        if (c == '-') c = '+';
        else if (c == '_') c = '/';
    }
    while ((norm.size() % 4U) != 0U) {
        norm.push_back('=');
    }
    if (norm.empty()) {
        out->clear();
        return true;
    }
    size_t olen = 0;
    const int rc1 = mbedtls_base64_decode(
        nullptr, 0, &olen,
        reinterpret_cast<const unsigned char*>(norm.data()), norm.size());
    if (rc1 != 0 && rc1 != MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL) {
        return false;
    }
    out->assign(olen, 0);
    if (mbedtls_base64_decode(
            out->data(), out->size(), &olen,
            reinterpret_cast<const unsigned char*>(norm.data()), norm.size()) != 0) {
        out->clear();
        return false;
    }
    out->resize(olen);
    return true;
}

bool ParseDigestChallenge(std::string_view header_value,
                          DigestChallenge* out_challenge,
                          std::string* out_error) {
    if (!out_challenge) return false;
    const std::string trimmed = Trim(header_value);
    const size_t sp = trimmed.find(' ');
    if (sp == std::string::npos || !EqualsIgnoreCase(std::string_view(trimmed).substr(0, sp), "Digest")) {
        if (out_error) *out_error = "unsupported SIP authentication scheme";
        return false;
    }

    std::vector<std::pair<std::string, std::string>> dirs;
    if (!ParseAuthDirectives(std::string_view(trimmed).substr(sp + 1U), &dirs, out_error)) {
        return false;
    }

    auto get_dir = [&](std::string_view k) -> std::string {
        for (const auto& [dk, dv] : dirs) {
            if (dk == k) return dv;
        }
        return {};
    };

    DigestChallenge c{};
    c.realm = get_dir("realm");
    c.nonce = get_dir("nonce");
    c.opaque = get_dir("opaque");
    c.algorithm = get_dir("algorithm");
    c.stale = EqualsIgnoreCase(get_dir("stale"), "true");

    if (c.realm.empty() || c.nonce.empty()) {
        if (out_error) *out_error = "incomplete SIP digest challenge";
        return false;
    }
    if (c.algorithm.empty() || !EqualsIgnoreCase(c.algorithm, "AKAv1-MD5")) {
        if (out_error) *out_error = "digest challenge requires algorithm=AKAv1-MD5";
        return false;
    }

    const std::string qop_list = get_dir("qop");
    if (!qop_list.empty()) {
        std::stringstream ss(qop_list);
        std::string item;
        while (std::getline(ss, item, ',')) {
            if (EqualsIgnoreCase(Trim(item), "auth")) {
                c.qop = "auth";
                break;
            }
        }
        if (c.qop.empty()) {
            if (out_error) *out_error = "digest challenge does not offer qop=auth";
            return false;
        }
    }

    *out_challenge = std::move(c);
    return true;
}

bool DecodeAkaNonce(std::string_view nonce_b64,
                    std::vector<uint8_t>* out_rand16,
                    std::vector<uint8_t>* out_autn16,
                    std::string* out_error) {
    if (!out_rand16 || !out_autn16) return false;
    std::vector<uint8_t> decoded;
    if (!DecodeBase64Flexible(nonce_b64, &decoded) || decoded.size() < 32U) {
        if (out_error) *out_error = "invalid AKAv1-MD5 base64 nonce";
        return false;
    }
    out_rand16->assign(decoded.begin(), decoded.begin() + 16);
    out_autn16->assign(decoded.begin() + 16, decoded.begin() + 32);
    return true;
}

bool BuildDigestAuthorization(const DigestChallenge& challenge,
                              const DigestCredentials& creds,
                              std::string* out_header,
                              std::string* out_error) {
    if (!out_header) return false;
    char nc_buf[16]{};
    std::snprintf(nc_buf, sizeof(nc_buf), "%08x", creds.nc);
    const std::string nc_str(nc_buf);

    std::string cnonce = creds.cnonce;
    if (!challenge.qop.empty() && cnonce.empty()) {
        std::array<uint8_t, 16> rnd{};
        if (!uims::crypto::RandomBytes(rnd)) {
            if (out_error) *out_error = "RNG failed for digest cnonce";
            return false;
        }
        cnonce = ToHexLower(rnd);
    }

    // HA1 = MD5(username ":" realm ":" raw_RES_bytes) per RFC 3310
    std::vector<uint8_t> ha1_in;
    const std::string prefix = creds.username + ":" + challenge.realm + ":";
    ha1_in.insert(ha1_in.end(), prefix.begin(), prefix.end());
    ha1_in.insert(ha1_in.end(), creds.aka_res.begin(), creds.aka_res.end());
    std::vector<uint8_t> ha1_bytes;
    const bool ha1_ok = uims::crypto::Hash(uims::crypto::HashAlg::kMd5, ha1_in, &ha1_bytes);
    if (!ha1_in.empty()) mbedtls_platform_zeroize(ha1_in.data(), ha1_in.size());
    if (!ha1_ok) {
        if (out_error) *out_error = "MD5 failed computing HA1";
        return false;
    }
    const std::string ha1 = ToHexLower(ha1_bytes);
    const std::string ha2 = Md5HexString(creds.method + ":" + creds.uri);
    const std::string response = challenge.qop.empty()
                                     ? Md5HexString(ha1 + ":" + challenge.nonce + ":" + ha2)
                                     : Md5HexString(ha1 + ":" + challenge.nonce + ":" + nc_str +
                                                    ":" + cnonce + ":" + challenge.qop + ":" + ha2);
    if (response.empty()) {
        if (out_error) *out_error = "MD5 failed computing digest response";
        return false;
    }

    std::vector<std::string> parts;
    parts.push_back("username=\"" + QuoteDigest(creds.username) + "\"");
    parts.push_back("realm=\"" + QuoteDigest(challenge.realm) + "\"");
    parts.push_back("nonce=\"" + QuoteDigest(challenge.nonce) + "\"");
    parts.push_back("uri=\"" + QuoteDigest(creds.uri) + "\"");
    parts.push_back("response=\"" + response + "\"");
    parts.push_back("algorithm=AKAv1-MD5");
    if (!challenge.opaque.empty()) {
        parts.push_back("opaque=\"" + QuoteDigest(challenge.opaque) + "\"");
    }
    if (!challenge.qop.empty()) {
        parts.push_back("qop=" + challenge.qop);
        parts.push_back("nc=" + nc_str);
        parts.push_back("cnonce=\"" + QuoteDigest(cnonce) + "\"");
    }
    if (!creds.auts_b64.empty()) {
        parts.push_back("auts=\"" + QuoteDigest(creds.auts_b64) + "\"");
    }

    *out_header = "Digest ";
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) *out_header += ", ";
        *out_header += parts[i];
    }
    return true;
}

}  // namespace uims::ims
