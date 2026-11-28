// SPDX-License-Identifier: Apache-2.0
#include "uims/carrier_profile.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <utility>

namespace uims {

namespace {

std::string TrimAscii(std::string_view sv) {
    size_t s = 0;
    while (s < sv.size() && std::isspace(static_cast<unsigned char>(sv[s]))) ++s;
    size_t e = sv.size();
    while (e > s && std::isspace(static_cast<unsigned char>(sv[e - 1]))) --e;
    return std::string(sv.substr(s, e - s));
}

std::string LowerAscii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

bool StartsWithCaseInsensitive(std::string_view value, std::string_view prefix) {
    if (prefix.empty() || value.size() < prefix.size()) {
        return false;
    }
    return LowerAscii(value.substr(0, prefix.size())) == LowerAscii(prefix);
}

std::string PadMnc3(std::string_view mnc) {
    std::string out = TrimAscii(mnc);
    while (!out.empty() && out.size() < 3) {
        out.insert(out.begin(), '0');
    }
    return out;
}

std::vector<std::string> CandidatePlmns(const SimMatchInput& sim) {
    std::vector<std::string> out;
    const std::string mcc = TrimAscii(sim.mcc);
    const std::string mnc = TrimAscii(sim.mnc);
    if (!mcc.empty() && !mnc.empty()) {
        out.push_back(mcc + mnc);
        const std::string mnc3 = PadMnc3(mnc);
        if (mnc3 != mnc) {
            out.push_back(mcc + mnc3);
        }
        if (mnc.size() == 3 && mnc[0] == '0') {
            out.push_back(mcc + mnc.substr(1));
        }
    }
    return out;
}

bool MatchesPlmn(const std::vector<std::string>& rule_plmns,
                 const std::vector<std::string>& sim_plmns) {
    if (sim_plmns.empty()) return false;
    for (const auto& rp : rule_plmns) {
        const std::string trimmed = TrimAscii(rp);
        if (trimmed.empty()) continue;
        for (const auto& sp : sim_plmns) {
            if (sp == trimmed) return true;
        }
    }
    return false;
}

bool MatchesPrefix(const std::vector<std::string>& prefixes,
                   std::string_view value,
                   bool case_insensitive) {
    const std::string val = TrimAscii(value);
    if (val.empty()) return false;
    for (const auto& raw_pfx : prefixes) {
        const std::string pfx = TrimAscii(raw_pfx);
        if (pfx.empty()) continue;
        if (case_insensitive) {
            if (StartsWithCaseInsensitive(val, pfx)) return true;
        } else {
            if (val.rfind(pfx, 0) == 0) return true;
        }
    }
    return false;
}

bool MatchesExactIgnoreCase(const std::vector<std::string>& candidates,
                            std::string_view value) {
    const std::string val = LowerAscii(TrimAscii(value));
    if (val.empty()) return false;
    for (const auto& raw : candidates) {
        if (LowerAscii(TrimAscii(raw)) == val) return true;
    }
    return false;
}

std::vector<std::string> ReadStringArray(const nlohmann::json& obj, const char* key) {
    std::vector<std::string> out;
    const auto it = obj.find(key);
    if (it == obj.end()) return out;
    if (it->is_string()) {
        const std::string v = TrimAscii(it->get<std::string>());
        if (!v.empty()) out.push_back(v);
        return out;
    }
    if (it->is_array()) {
        for (const auto& elem : *it) {
            if (elem.is_string()) {
                const std::string v = TrimAscii(elem.get<std::string>());
                if (!v.empty()) out.push_back(v);
            }
        }
    }
    return out;
}

bool ParseImsTransport(std::string_view s, ImsTransportPref* out) {
    const std::string lower = LowerAscii(TrimAscii(s));
    if (lower == "tcp-first" || lower == "tcp_first") {
        *out = ImsTransportPref::kTcpFirst;
        return true;
    }
    if (lower == "udp-first" || lower == "udp_first") {
        *out = ImsTransportPref::kUdpFirst;
        return true;
    }
    if (lower == "tcp-only" || lower == "tcp_only" || lower == "tcp") {
        *out = ImsTransportPref::kTcpOnly;
        return true;
    }
    if (lower == "udp-only" || lower == "udp_only" || lower == "udp") {
        *out = ImsTransportPref::kUdpOnly;
        return true;
    }
    return false;
}

bool ParseSecurityMode(std::string_view s, ims::SecurityMode* out) {
    const std::string lower = LowerAscii(TrimAscii(s));
    if (lower == "required") {
        *out = ims::SecurityMode::kRequired;
        return true;
    }
    if (lower == "optional") {
        *out = ims::SecurityMode::kOptional;
        return true;
    }
    if (lower == "disabled" || lower == "none") {
        *out = ims::SecurityMode::kDisabled;
        return true;
    }
    return false;
}

CarrierProfileEntry MakeBuiltinEntry(std::string id,
                                     std::vector<std::string> plmns,
                                     std::string epdg_host = {},
                                     bool use_legacy_dh_first = false,
                                     bool prefer_ipv6_pcscf = false,
                                     std::vector<std::string> ims_ipsec_encryption = {}) {
    CarrierProfileEntry entry;
    entry.match.plmns = std::move(plmns);
    entry.profile.id = std::move(id);
    entry.profile.epdg_host = std::move(epdg_host);
    entry.profile.use_legacy_dh_first = use_legacy_dh_first;
    entry.profile.prefer_ipv6_pcscf = prefer_ipv6_pcscf;
    entry.profile.ims_ipsec_encryption = std::move(ims_ipsec_encryption);
    return entry;
}

}  // namespace

std::string CarrierCatalog::DefaultEpdgHost(std::string_view mcc, std::string_view mnc) {
    const std::string mcc_clean = TrimAscii(mcc);
    const std::string mnc3 = PadMnc3(mnc);
    if (mcc_clean.empty() || mnc3.empty()) {
        return "";
    }
    return "epdg.epc.mnc" + mnc3 + ".mcc" + mcc_clean + ".pub.3gppnetwork.org";
}

CarrierCatalog CarrierCatalog::Builtin() {
    CarrierCatalog catalog;

    // North America
    catalog.AddEntry(MakeBuiltinEntry(
        "att-us",
        {"310410", "310150", "310170", "310560", "310680", "310950"},
        "epdg.epc.att.net"));
    catalog.AddEntry(MakeBuiltinEntry(
        "tmobile-us",
        {"310260", "310240", "310160", "310200", "310210", "310220", "310230",
         "310250", "310270", "310310", "310490", "310660", "310800"},
        "ss.epdg.epc.mnc260.mcc310.pub.3gppnetwork.org",
        /*use_legacy_dh_first=*/false,
        /*prefer_ipv6_pcscf=*/true));
    catalog.AddEntry(MakeBuiltinEntry(
        "verizon-us",
        {"311480", "310004", "310012", "311270"},
        "wo.vzwwo.com",
        /*use_legacy_dh_first=*/false,
        /*prefer_ipv6_pcscf=*/true));
    catalog.AddEntry(MakeBuiltinEntry(
        "rogers-ca",
        {"302720", "302320"},
        "epdg.epc.mnc720.mcc302.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "telus-ca",
        {"302220", "302221"},
        "epdg.epc.mnc220.mcc302.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "bell-ca",
        {"302610", "302640"},
        "epdg.epc.mnc610.mcc302.pub.3gppnetwork.org"));

    // Europe
    catalog.AddEntry(MakeBuiltinEntry(
        "ee-uk",
        {"23430", "23433", "23434"},
        "epdg.epc.mnc030.mcc234.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "vodafone-uk",
        {"23415"},
        "epdg.epc.mnc015.mcc234.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "three-uk",
        {"23420"},
        "epdg.epc.mnc020.mcc234.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "o2-uk",
        {"23410"},
        "epdg.epc.mnc010.mcc234.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "telekom-de",
        {"26201", "26206"},
        "epdg.epc.mnc001.mcc262.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "vodafone-de",
        {"26202", "26204", "26209"},
        "epdg.epc.mnc002.mcc262.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "o2-de",
        {"26207", "26203", "26205"},
        "epdg.epc.mnc007.mcc262.pub.3gppnetwork.org",
        /*use_legacy_dh_first=*/false,
        /*prefer_ipv6_pcscf=*/false,
        {"aes-cbc"}));
    catalog.AddEntry(MakeBuiltinEntry(
        "orange-fr",
        {"20801", "20802"},
        "epdg.epc.mnc001.mcc208.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "free-fr",
        {"20815", "20816"},
        "epdg.epc.mnc015.mcc208.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "swisscom-ch",
        {"22801"},
        "epdg.epc.mnc001.mcc228.pub.3gppnetwork.org"));

    // APAC
    catalog.AddEntry(MakeBuiltinEntry(
        "telstra-au",
        {"50501", "50571", "50572"},
        "epdg.epc.mnc001.mcc505.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "optus-au",
        {"50502", "50590"},
        "epdg.epc.mnc002.mcc505.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "vodafone-au",
        {"50503", "50506"},
        "epdg.epc.mnc003.mcc505.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "2degrees-nz",
        {"53024"},
        "epdg.ims.2degrees.net.nz",
        /*use_legacy_dh_first=*/true,
        /*prefer_ipv6_pcscf=*/false,
        {"aes-cbc"}));
    catalog.AddEntry(MakeBuiltinEntry(
        "spark-nz",
        {"53005"},
        "epdg.epc.mnc005.mcc530.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "rakuten-jp",
        {"44011"},
        "epdg.epc.mnc011.mcc440.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "docomo-jp",
        {"44010"},
        "epdg.epc.mnc010.mcc440.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "singtel-sg",
        {"52501", "52502"},
        "epdg.epc.mnc001.mcc525.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "starhub-sg",
        {"52505"},
        "epdg.epc.mnc005.mcc525.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "airtel-in",
        {"40410", "40445", "40490", "40492", "40493", "40496",
         "40551", "40552", "40553", "40554", "40555", "40556"},
        "epdg.epc.mnc010.mcc404.pub.3gppnetwork.org"));
    catalog.AddEntry(MakeBuiltinEntry(
        "jio-in",
        {"405840", "405854", "405855", "405856", "405857", "405858", "405859",
         "405860", "405861", "405862", "405863", "405864", "405865", "405866",
         "405867", "405868", "405869", "405870", "405871", "405872", "405873",
         "405874"},
        "epdg.epc.mnc874.mcc405.pub.3gppnetwork.org"));

    return catalog;
}

void CarrierCatalog::AddEntry(CarrierProfileEntry entry) {
    entries_.push_back(std::move(entry));
}

bool CarrierCatalog::LoadFromJson(std::string_view json_text,
                                  bool as_override,
                                  std::string* out_error) {
    if (out_error) out_error->clear();
    const auto doc = nlohmann::json::parse(json_text, nullptr, false);
    if (doc.is_discarded() || !doc.is_object()) {
        if (out_error) *out_error = "invalid carrier_profiles JSON document";
        return false;
    }
    const int version = doc.contains("version") && doc["version"].is_number_integer()
                            ? doc["version"].get<int>()
                            : 1;
    if (version != 1) {
        if (out_error) *out_error = "unsupported carrier_profiles schema version";
        return false;
    }
    if (!doc.contains("profiles") || !doc["profiles"].is_array()) {
        if (out_error) *out_error = "carrier_profiles missing profiles array";
        return false;
    }

    std::vector<CarrierProfileEntry> parsed_entries;
    for (const auto& item : doc["profiles"]) {
        if (!item.is_object()) {
            if (out_error) *out_error = "carrier profile entry must be an object";
            return false;
        }
        CarrierProfileEntry entry;
        entry.is_override = as_override;
        if (item.contains("id") && item["id"].is_string()) {
            const std::string id = TrimAscii(item["id"].get<std::string>());
            if (!id.empty()) entry.profile.id = id;
        }

        if (item.contains("match")) {
            if (!item["match"].is_object()) {
                if (out_error) *out_error = "carrier profile match must be an object";
                return false;
            }
            const auto& m = item["match"];
            entry.match.plmns = ReadStringArray(m, "home_plmns");
            if (entry.match.plmns.empty()) {
                entry.match.plmns = ReadStringArray(m, "plmns");
            }
            entry.match.iccid_prefixes = ReadStringArray(m, "iccid_prefixes");
            entry.match.imsi_prefixes = ReadStringArray(m, "imsi_prefixes");
            entry.match.spns = ReadStringArray(m, "spns");
            entry.match.gid1_prefixes = ReadStringArray(m, "gid1_prefixes");
        }

        if (item.contains("epdg") && item["epdg"].is_object()) {
            const auto& ep = item["epdg"];
            if (ep.contains("hostname") && ep["hostname"].is_string()) {
                entry.profile.epdg_host = TrimAscii(ep["hostname"].get<std::string>());
            }
            if (ep.contains("ecs_subnet") && ep["ecs_subnet"].is_string()) {
                entry.profile.ecs_subnet = TrimAscii(ep["ecs_subnet"].get<std::string>());
            }
        }

        if (item.contains("ike") && item["ike"].is_object()) {
            const auto& ike = item["ike"];
            if (ike.contains("remote_id") && ike["remote_id"].is_string()) {
                const std::string rid = TrimAscii(ike["remote_id"].get<std::string>());
                if (!rid.empty()) entry.profile.ike_remote_id = rid;
            }
            if (ike.contains("proposal") && ike["proposal"].is_string()) {
                const std::string prop = LowerAscii(TrimAscii(ike["proposal"].get<std::string>()));
                if (prop == "legacy-sha1-modp1024" || prop == "legacy") {
                    entry.profile.use_legacy_dh_first = true;
                } else if (prop == "modern") {
                    entry.profile.use_legacy_dh_first = false;
                }
            }
            if (ike.contains("use_legacy_dh_first") && ike["use_legacy_dh_first"].is_boolean()) {
                entry.profile.use_legacy_dh_first = ike["use_legacy_dh_first"].get<bool>();
            }
            if (ike.contains("aka_prime") && ike["aka_prime"].is_boolean()) {
                entry.profile.aka_prime = ike["aka_prime"].get<bool>();
            }
        }

        if (item.contains("ims") && item["ims"].is_object()) {
            const auto& ims_obj = item["ims"];
            if (ims_obj.contains("transport") && ims_obj["transport"].is_string()) {
                ImsTransportPref pref{};
                if (!ParseImsTransport(ims_obj["transport"].get<std::string>(), &pref)) {
                    if (out_error) *out_error = "invalid ims.transport value";
                    return false;
                }
                entry.profile.ims_transport = pref;
            }
            if (ims_obj.contains("security_mode") && ims_obj["security_mode"].is_string()) {
                ims::SecurityMode mode{};
                if (!ParseSecurityMode(ims_obj["security_mode"].get<std::string>(), &mode)) {
                    if (out_error) *out_error = "invalid ims.security_mode value";
                    return false;
                }
                entry.profile.ims_security_mode = mode;
            }
            entry.profile.ims_ipsec_encryption = ReadStringArray(ims_obj, "ipsec_encryption");
            if (ims_obj.contains("prefer_isim_aka") && ims_obj["prefer_isim_aka"].is_boolean()) {
                entry.profile.prefer_isim_aka = ims_obj["prefer_isim_aka"].get<bool>();
            }
            if (ims_obj.contains("prefer_isim_identity") &&
                ims_obj["prefer_isim_identity"].is_boolean()) {
                entry.profile.prefer_isim_identity = ims_obj["prefer_isim_identity"].get<bool>();
            }
            if (ims_obj.contains("prefer_ipv6_pcscf") && ims_obj["prefer_ipv6_pcscf"].is_boolean()) {
                entry.profile.prefer_ipv6_pcscf = ims_obj["prefer_ipv6_pcscf"].get<bool>();
            }
            if (ims_obj.contains("expires_sec") && ims_obj["expires_sec"].is_number_integer()) {
                const int exp = ims_obj["expires_sec"].get<int>();
                if (exp > 0) entry.profile.ims_expires_sec = static_cast<uint32_t>(exp);
            }
            if (ims_obj.contains("user_agent") && ims_obj["user_agent"].is_string()) {
                const std::string ua = TrimAscii(ims_obj["user_agent"].get<std::string>());
                if (!ua.empty()) entry.profile.ims_user_agent = ua;
            }
            if (ims_obj.contains("p_access_network_info") &&
                ims_obj["p_access_network_info"].is_string()) {
                entry.profile.p_access_network_info =
                    TrimAscii(ims_obj["p_access_network_info"].get<std::string>());
            }
        }

        if (item.contains("sms") && item["sms"].is_object()) {
            const auto& sms_obj = item["sms"];
            if (sms_obj.contains("smsc") && sms_obj["smsc"].is_string()) {
                entry.profile.smsc_override = TrimAscii(sms_obj["smsc"].get<std::string>());
            }
        }

        parsed_entries.push_back(std::move(entry));
    }

    for (auto& e : parsed_entries) {
        entries_.push_back(std::move(e));
    }
    return true;
}

CarrierProfile CarrierCatalog::Match(const SimMatchInput& sim) const {
    const std::vector<std::string> sim_plmns = CandidatePlmns(sim);

    const CarrierProfile* best = nullptr;
    int best_score = -1;

    for (const auto& entry : entries_) {
        const auto& r = entry.match;
        const bool has_predicate = !r.plmns.empty() || !r.iccid_prefixes.empty() ||
                                   !r.imsi_prefixes.empty() || !r.spns.empty() ||
                                   !r.gid1_prefixes.empty();
        if (!has_predicate) continue;

        if (!r.plmns.empty() && !MatchesPlmn(r.plmns, sim_plmns)) continue;
        if (!r.imsi_prefixes.empty() &&
            !MatchesPrefix(r.imsi_prefixes, sim.imsi, /*case_insensitive=*/false)) {
            continue;
        }
        if (!r.iccid_prefixes.empty() &&
            !MatchesPrefix(r.iccid_prefixes, sim.iccid, /*case_insensitive=*/false)) {
            continue;
        }
        if (!r.gid1_prefixes.empty() &&
            !MatchesPrefix(r.gid1_prefixes, sim.gid1, /*case_insensitive=*/true)) {
            continue;
        }
        if (!r.spns.empty() && !MatchesExactIgnoreCase(r.spns, sim.spn)) continue;

        int score = entry.is_override ? 1000 : 0;
        if (!r.imsi_prefixes.empty()) score += 40;
        if (!r.iccid_prefixes.empty()) score += 30;
        if (!r.gid1_prefixes.empty()) score += 25;
        if (!r.spns.empty()) score += 20;
        if (!r.plmns.empty()) score += 10;

        if (score >= best_score) {
            best_score = score;
            best = &entry.profile;
        }
    }

    if (best) {
        return *best;
    }
    return CarrierProfile{};
}

}  // namespace uims
