// SPDX-License-Identifier: Apache-2.0
#include "test_util.h"
#include "uims/carrier_profile.h"
#include "uims/engine.h"

#include <nlohmann/json.hpp>

#include <memory>
#include <string>
#include <vector>

namespace {

class DummyBridge final : public uims::HostBridge {
public:
    bool Call(std::string_view /*path*/,
              std::span<const uint8_t> /*req_body*/,
              std::vector<uint8_t>* /*out_resp*/,
              std::string* out_error) override {
        if (out_error) *out_error = "not used";
        return false;
    }

    void OnEvent(std::string_view /*event_type*/,
                 std::span<const uint8_t> /*payload_utf8*/) override {}
};

}  // namespace

int main() {
    using uims::CarrierCatalog;
    using uims::CarrierProfile;
    using uims::ImsTransportPref;
    using uims::SimMatchInput;

    // 1. Default 3GPP fallback & ePDG helper.
    {
        const CarrierCatalog cat = CarrierCatalog::Builtin();
        SimMatchInput unknown;
        unknown.mcc = "999";
        unknown.mnc = "01";
        unknown.imsi = "999010000000001";
        const CarrierProfile p = cat.Match(unknown);
        UIMS_CHECK(p.id == "standard-3gpp");
        UIMS_CHECK(p.epdg_host.empty());
        UIMS_CHECK(!p.use_legacy_dh_first);
        UIMS_CHECK(CarrierCatalog::DefaultEpdgHost("310", "41") ==
                   "epdg.epc.mnc041.mcc310.pub.3gppnetwork.org");
    }

    // 2. Built-in carrier matches (normalizing 2-digit / 3-digit MNC).
    {
        const CarrierCatalog cat = CarrierCatalog::Builtin();

        SimMatchInput att;
        att.mcc = "310";
        att.mnc = "410";
        const CarrierProfile p_att = cat.Match(att);
        UIMS_CHECK(p_att.id == "att-us");
        UIMS_CHECK(p_att.epdg_host == "epdg.epc.att.net");

        SimMatchInput nz;
        nz.mcc = "530";
        nz.mnc = "24";
        const CarrierProfile p_nz = cat.Match(nz);
        UIMS_CHECK(p_nz.id == "2degrees-nz");
        UIMS_CHECK(p_nz.epdg_host == "epdg.ims.2degrees.net.nz");
        UIMS_CHECK(p_nz.use_legacy_dh_first);
        UIMS_CHECK(p_nz.ims_ipsec_encryption.size() == 1 &&
                   p_nz.ims_ipsec_encryption[0] == "aes-cbc");

        SimMatchInput ee;
        ee.mcc = "234";
        ee.mnc = "030";
        UIMS_CHECK(cat.Match(ee).id == "ee-uk");
    }

    // 3. Specificity scoring & runtime JSON overrides.
    {
        CarrierCatalog cat = CarrierCatalog::Builtin();
        const char* override_json = R"json({
          "version": 1,
          "profiles": [
            {
              "id": "custom-plmn-override",
              "match": {
                "home_plmns": ["310410"]
              },
              "epdg": {
                "hostname": "custom.epdg.example.net",
                "ecs_subnet": "192.0.2.0/24"
              },
              "ike": {
                "remote_id": "ims.example.net",
                "proposal": "legacy-sha1-modp1024",
                "aka_prime": true
              },
              "ims": {
                "transport": "udp-first",
                "security_mode": "optional",
                "ipsec_encryption": ["aes-cbc"],
                "prefer_isim_aka": true,
                "prefer_isim_identity": true,
                "prefer_ipv6_pcscf": true,
                "expires_sec": 1800,
                "user_agent": "UserIMS-Test/2",
                "p_access_network_info": "IEEE-802.11;i-wlan-node-id=001122334455"
              },
              "sms": {
                "smsc": "+15550100999"
              }
            },
            {
              "id": "custom-mvno-spn-gid1",
              "match": {
                "home_plmns": ["310410"],
                "spns": ["ExampleMVNO"],
                "gid1_prefixes": ["A1B2"]
              },
              "epdg": {
                "hostname": "mvno.epdg.example.net"
              },
              "ims": {
                "transport": "tcp-only"
              }
            }
          ]
        })json";

        std::string err;
        UIMS_CHECK(cat.LoadFromJson(override_json, /*as_override=*/true, &err));
        UIMS_CHECK(err.empty());

        SimMatchInput base_att;
        base_att.mcc = "310";
        base_att.mnc = "410";
        const CarrierProfile matched_base = cat.Match(base_att);
        UIMS_CHECK(matched_base.id == "custom-plmn-override");
        UIMS_CHECK(matched_base.epdg_host == "custom.epdg.example.net");
        UIMS_CHECK(matched_base.ecs_subnet == "192.0.2.0/24");
        UIMS_CHECK(matched_base.ike_remote_id == "ims.example.net");
        UIMS_CHECK(matched_base.use_legacy_dh_first);
        UIMS_CHECK(matched_base.aka_prime);
        UIMS_CHECK(matched_base.ims_transport == ImsTransportPref::kUdpFirst);
        UIMS_CHECK(matched_base.ims_security_mode == uims::ims::SecurityMode::kOptional);
        UIMS_CHECK(matched_base.prefer_isim_aka);
        UIMS_CHECK(matched_base.prefer_isim_identity);
        UIMS_CHECK(matched_base.prefer_ipv6_pcscf);
        UIMS_CHECK(matched_base.ims_expires_sec == 1800U);
        UIMS_CHECK(matched_base.ims_user_agent == "UserIMS-Test/2");
        UIMS_CHECK(matched_base.p_access_network_info ==
                   "IEEE-802.11;i-wlan-node-id=001122334455");
        UIMS_CHECK(matched_base.smsc_override == "+15550100999");

        // Case-insensitive SPN + GID1 prefix raises specificity over PLMN-only override.
        SimMatchInput mvno = base_att;
        mvno.spn = "examplemvno";
        mvno.gid1 = "a1b20000";
        const CarrierProfile matched_mvno = cat.Match(mvno);
        UIMS_CHECK(matched_mvno.id == "custom-mvno-spn-gid1");
        UIMS_CHECK(matched_mvno.epdg_host == "mvno.epdg.example.net");
        UIMS_CHECK(matched_mvno.ims_transport == ImsTransportPref::kTcpOnly);
    }

    // 4. Invalid schema errors are rejected cleanly.
    {
        CarrierCatalog cat;
        std::string err;
        UIMS_CHECK(!cat.LoadFromJson("{bad json", true, &err));
        UIMS_CHECK(!err.empty());
        UIMS_CHECK(!cat.LoadFromJson(R"({"version":99,"profiles":[]})", true, &err));
        UIMS_CHECK(!cat.LoadFromJson(
            R"({"version":1,"profiles":[{"id":"x","ims":{"transport":"sctp"}}]})", true, &err));
    }

    // 5. Engine::Start accepts embedded carrier_profiles config cleanly.
    {
        uims::Engine engine;
        auto bridge = std::make_shared<DummyBridge>();
        const std::string cfg = nlohmann::json{
            {"device_id", "test-dev"},
            {"carrier_profiles",
             nlohmann::json{{"version", 1}, {"profiles", nlohmann::json::array()}}},
        }
                                    .dump();
        const std::string start_err = engine.Start(bridge, cfg);
        UIMS_CHECK(start_err.empty());
        const auto st = nlohmann::json::parse(engine.GetStateJson());
        UIMS_CHECK(st.contains("carrier_profile"));
        engine.Stop();
    }

    return 0;
}
