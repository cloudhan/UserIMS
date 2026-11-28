# Third-Party Notices

The native C/C++20 VoWiFi runtime in `native/` incorporates only permissive-licensed third-party open-source components (no GPL dependencies). Exact upstream versions and BCR modules / release archives are pinned in `MODULE.bazel`:

| Component | Version / Release Tag | License | Role in `libuims.so` |
| :--- | :--- | :--- | :--- |
| **Mbed TLS** | `3.6.8` (BCR `mbedtls`) | Apache-2.0 (`OR GPL-2.0-or-later`; used under **Apache-2.0**) | AES-CBC, AES-GCM, AES-XCBC, HMAC-SHA1/256/384, DH, 3DES-CBC, MD5, CSPRNG (`mbedtls_ctr_drbg`) |
| **lwIP** | `STABLE-2_2_1_RELEASE` (`2.2.1`) | BSD-3-Clause | Pure-userspace single-threaded TCP/UDP/IPv4/IPv6 network stack (`NO_SYS=1`) |
| **hostap / wpa_supplicant** | `2.11` | BSD-3-Clause | EAP-AKA (`RFC 4187`) / EAP-AKA' (`RFC 5448`) peer state machine and AT_* attribute codec |
| **baresip / re (`libre`)** | `v4.9.0` | BSD-3-Clause | SIP parser, RTP/RTCP framing, and SDP/media helpers (`third_party/re.BUILD`) |
| **nlohmann/json** | `3.12.0.bcr.2` (BCR `nlohmann_json`) | MIT | JSON serialization/parsing across the JNI control bridge |

Each third-party component retains its original copyright notices and license texts in its upstream source archive fetched by Bazel Bzlmod.
