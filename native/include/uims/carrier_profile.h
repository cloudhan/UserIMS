// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "uims/ims/security.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace uims {

enum class ImsTransportPref {
    kTcpFirst,
    kUdpFirst,
    kTcpOnly,
    kUdpOnly,
};

struct SimMatchInput {
    std::string mcc;
    std::string mnc;
    std::string imsi;
    std::string iccid;
    std::string spn;
    std::string gid1;
};

struct CarrierProfile {
    std::string id = "standard-3gpp";
    std::string epdg_host;              // Empty = standard 3GPP ePDG FQDN
    std::string ecs_subnet;             // Optional EDNS Client Subnet for DoH resolution
    std::string ike_remote_id = "ims";  // IKEv2 IDr
    bool use_legacy_dh_first = false;
    bool aka_prime = false;
    bool prefer_isim_aka = false;
    bool prefer_isim_identity = false;
    bool prefer_ipv6_pcscf = false;
    ImsTransportPref ims_transport = ImsTransportPref::kTcpFirst;
    ims::SecurityMode ims_security_mode = ims::SecurityMode::kRequired;
    std::vector<std::string> ims_ipsec_encryption;  // Empty = library default list
    uint32_t ims_expires_sec = 3600;
    std::string ims_user_agent = "userims/1";
    std::string p_access_network_info;  // Empty = library default PANI
    std::string smsc_override;
};

struct CarrierMatchRule {
    std::vector<std::string> plmns;          // MCC+MNC (5 or 6 digits, e.g. "310410", "23430")
    std::vector<std::string> iccid_prefixes;
    std::vector<std::string> imsi_prefixes;
    std::vector<std::string> spns;           // Case-insensitive exact or trimmed match
    std::vector<std::string> gid1_prefixes;  // Case-insensitive hex prefix match
};

struct CarrierProfileEntry {
    CarrierMatchRule match;
    CarrierProfile profile;
    bool is_override = false;
};

class CarrierCatalog {
public:
    CarrierCatalog() = default;

    static CarrierCatalog Builtin();
    static std::string DefaultEpdgHost(std::string_view mcc, std::string_view mnc);

    void AddEntry(CarrierProfileEntry entry);
    bool LoadFromJson(std::string_view json_text,
                      bool as_override,
                      std::string* out_error = nullptr);

    CarrierProfile Match(const SimMatchInput& sim) const;
    size_t size() const { return entries_.size(); }

private:
    std::vector<CarrierProfileEntry> entries_;
};

}  // namespace uims
