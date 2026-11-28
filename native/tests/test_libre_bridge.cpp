// SPDX-License-Identifier: Apache-2.0
#include "uims/libre_bridge.h"
#include "test_util.h"

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

int main() {
    // 1. Decode SIP/2.0 200 OK
    {
        const std::string raw =
            "SIP/2.0 200 OK\r\n"
            "Via: SIP/2.0/TCP 10.200.0.2:5060;branch=z9hG4bKtest123\r\n"
            "From: <sip:310240000000001@ims.mnc240.mcc310.3gppnetwork.org>;tag=f1\r\n"
            "To: <sip:310240000000001@ims.mnc240.mcc310.3gppnetwork.org>;tag=t1\r\n"
            "Call-ID: call-reg-1@10.200.0.2\r\n"
            "CSeq: 2 REGISTER\r\n"
            "Content-Length: 0\r\n\r\n";

        const auto parsed = uims::ims::DecodeSipMessage(raw);
        UIMS_CHECK(parsed.ok);
        UIMS_CHECK(!parsed.is_request);
        UIMS_CHECK(parsed.status_code == 200);
        UIMS_CHECK(parsed.reason == "OK");
        UIMS_CHECK(parsed.call_id == "call-reg-1@10.200.0.2");
        UIMS_CHECK(parsed.cseq_num == 2);
        UIMS_CHECK(parsed.cseq_method == "REGISTER");

        const auto full = uims::ims::DecodeSipMessageFull(raw);
        UIMS_CHECK(full.ok);
        UIMS_CHECK(!full.is_request);
        UIMS_CHECK(full.status_code == 200);
        UIMS_CHECK(full.GetHeader("call-id") == "call-reg-1@10.200.0.2");
        UIMS_CHECK(full.GetHeader("CONTENT-LENGTH") == "0");
    }

    // 2. Decode INVITE with body
    {
        const std::string raw =
            "INVITE sip:+15550100123@ims.example.net;user=phone SIP/2.0\r\n"
            "Via: SIP/2.0/UDP 10.200.0.2:5060;branch=z9hG4bKinv1\r\n"
            "From: <sip:+15550100111@ims.example.net>;tag=a1\r\n"
            "To: <sip:+15550100123@ims.example.net>\r\n"
            "Call-ID: inv-1@10.200.0.2\r\n"
            "CSeq: 1 INVITE\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 5\r\n\r\n"
            "hello";

        const auto parsed = uims::ims::DecodeSipMessage(raw);
        UIMS_CHECK(parsed.ok);
        UIMS_CHECK(parsed.is_request);
        UIMS_CHECK(parsed.method == "INVITE");
        UIMS_CHECK(parsed.content_type == "text/plain");
        UIMS_CHECK(parsed.body == "hello");
    }

    // 3. Build SDP offer
    {
        std::string sdp, err;
        UIMS_CHECK(uims::ims::BuildSampleSdpOffer("10.200.0.2", 40000, &sdp, &err));
        UIMS_CHECK(sdp.find("m=audio 40000 RTP/AVP 0 101") != std::string::npos);
        UIMS_CHECK(sdp.find("a=rtpmap:0 PCMU/8000") != std::string::npos);
    }

    // 4. RTP encode + decode roundtrip
    {
        const std::vector<uint8_t> audio(160, 0x5a);
        std::vector<uint8_t> pkt;
        UIMS_CHECK(uims::ims::EncodeRtpPacket(0, true, 1234, 160, 0x11223344U, audio, &pkt));
        UIMS_CHECK(pkt.size() == 12 + 160);

        const auto view = uims::ims::DecodeRtpPacket(pkt);
        UIMS_CHECK(view.ok);
        UIMS_CHECK(view.pt == 0);
        UIMS_CHECK(view.marker);
        UIMS_CHECK(view.seq == 1234);
        UIMS_CHECK(view.ts == 160);
        UIMS_CHECK(view.ssrc == 0x11223344U);
        UIMS_CHECK(view.payload == audio);
    }

    std::cout << "test_libre_bridge PASSED\n";
    return 0;
}
