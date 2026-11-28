# UserIMS

> **English** | [中文](README.zh.md)

**Pure-Userspace Android VoWiFi (Wi-Fi Calling) & IMS Stack** — single-process `UserIms.apk` powered by C++20 `libuims.so`.

**UserIMS** implements an end-to-end **userspace VoWiFi** dataplane and **3GPP IMS (`ImsService` + `SimCallManager`)** runtime inside a privileged `system_ext` Android app (`org.userims.ims`), built deterministically with **Bazel Bzlmod**. It runs its entire ePDG DoH-ECS resolver, optional SOCKS5 UDP relay, NAT-T IKEv2 / EAP-AKA client, `lwIP` (`NO_SYS=1`) TCP/UDP/IPv4/IPv6 network stack, 3GPP TS 33.203 Double-ESP engine, multi-carrier compatibility catalog, and SIP/SMS-over-IP/RTP voice stack directly in userspace sockets inside the app process.

For the architecture specification, contributor guardrails, and third-party dependency notices, see [docs/USERIMS_DESIGN.md](docs/USERIMS_DESIGN.md) ([中文](docs/USERIMS_DESIGN.zh.md)), [AGENTS.md](AGENTS.md), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Key Capabilities

- **Single-Process Userspace Architecture**: Runs Java system integration, in-process Binder UICC authentication, and the C++20 `libuims.so` protocol stack inside `org.userims.ims` using standard userspace sockets.
- **Carrier-Agnostic & Proxy-Friendly Transport**: Built-in ePDG DNS / DoH-ECS resolution and optional **SOCKS5 UDP relay** for NAT-T IKEv2 (`UDP/4500`), enabling Wi-Fi Calling across diverse carriers and restricted networks.
- **Extensible Multi-Carrier Compatibility Catalog**: Built-in carrier profile matching (`CarrierCatalog` matching PLMN, IMSI/ICCID prefix, SPN, and GID1) with runtime JSON overrides for per-carrier ePDG hostnames, DoH ECS hints, IKEv2 DH/IDr preferences, SIP transport order, and IPsec cipher suites.
- **Per-SIM Dual-SIM Isolation**: Pin **UserIMS** to one SIM slot (`VoWiFi` + `SMS-over-IP` + `Voice`), while the companion SIM keeps stock cellular and vendor IMS undisturbed.
- **Per-SIM Cellular Radio Silence**: Silence cellular scanning/attachment solely on the selected VoWiFi SIM slot via `carrierActionSetRadioEnabled` while keeping global Airplane Mode off, preserving UICC `LOADED` state for USIM EAP-AKA/AKA' authentication and keeping the second SIM online.
- **Full Native Messaging & Calling Integration**: Works natively with **Google Messages** (`ImsSmsImplBase`, TS 24.011 / 23.040 TPDU pass-through) and the system **Dialer / InCallUI / Bluetooth audio / Call Log** (`SimCallManager` / `ConnectionService` + `UserImsCallAudio` 8 kHz Mono PCM16, `PCMA`/`PCMU`, RFC 3262 `100rel`/`PRACK`, RFC 4733 DTMF).
- **Permissive-License C++20 Stack**: Built from Apache-2.0 (`mbedTLS`), BSD-3-Clause (`lwIP`, `hostap` EAP-AKA, `libre`), and MIT (`nlohmann/json`).

## Layered Architecture Summary

| Layer | Components | Responsibility |
| :--- | :--- | :--- |
| **L1 · UI & Config** | `StatusActivity`, `UiTheme`, `UserImsPrefs`, `BootReceiver` | Adaptive Light/Dark dashboard, direct-boot DE `SharedPreferences`, SIM slot & radio silence controls, masked diagnostics, boot self-recovery |
| **L2 · Framework** | `UserImsService`, `UserImsMmTelFeature`, `UserImsRegistration`, `UserImsSmsImpl`, `UserImsConnectionService`, `UserImsConnection`, `UserImsCallAudio` | Slot-isolated `ImsService` IWLAN registration + SMS-over-IP and `SimCallManager` Voice + 8 kHz Mono PCM16 audio |
| **L3 · Host Bridge** | `LocalSimBridge`, `DaemonClient` | In-process Binder IPC (`ISub`, `IPhoneSubInfo`, `ITelephony`, `ISms`, `ICarrierConfigLoader`, `ITelecomService`), atomic `CarrierConfig` overrides, per-SIM radio silence, ordered event dispatch |
| **L4 · JNI Glue** | `NativeEngine`, `native/src/jni/jni_bridge.cpp` | UTF-8 `jbyteArray` JNI control boundary, non-pinning PCM streaming, `UserImsNative` logcat sink |
| **L5 · Engine Runtime** | `native/src/engine/engine.cpp` | Single-threaded `lwIP` event loop, carrier profile selection, backoff/reconnect supervisor, DPD & SIP re-REGISTER watchdog, serialized command queue |
| **L6 · Userspace Stack** | `native/src/{core,ike,eap,net,ims}/` | Carrier catalog, ePDG DoH-ECS/DNS resolver, SOCKS5 UDP relay, NAT-T IKEv2 + EAP-AKA/AKA', `lwIP` `NO_SYS=1` netstack, 3GPP TS 33.203 Double-ESP, Digest-AKAv1-MD5 SIP/SMS/RTP |

## Repository Layout

- `MODULE.bazel`, `.bazelrc`, `platforms/`, `third_party/`, `build_defs/` — Bazel Bzlmod dependency declarations, BCR `rules_android_ndk` configuration, third-party `BUILD` overlays (`lwip`, `hostap`, `re`), and APK/Magisk Starlark rules.
- `android-ims/` — Privileged `org.userims.ims` app sources, minimal compile-only `stubs/`, and Bazel [`BUILD.bazel`](android-ims/BUILD.bazel) / [`build.sh`](android-ims/build.sh).
- `native/` — Reusable cross-platform C++20 userspace VoWiFi/IKEv2/IMS library (`libuims`), JNI bridge (`src/jni/`), and host ASan/UBSan test suite (`tests/`).
- `magisk-module/` — Systemless `system_ext` Magisk module (`userims-magisk.zip`) bundling `UserIms.apk`, `privapp-permissions-userims.xml`, `userims-sysconfig.xml`, and [`service.sh`](magisk-module/service.sh).
- `docs/USERIMS_DESIGN.md`, `docs/USERIMS_DESIGN.zh.md`, `AGENTS.md`, `THIRD_PARTY_NOTICES.md` — Architecture specification (EN/ZH), contributor guide, and open-source notices.

## Build & Test

### Prerequisites

- **Bazel**: `9.3.3` via Bazelisk (`MODULE.bazel` Bzlmod)
- **Android NDK**: e.g., `android-ndk-r27c` (`${ANDROID_NDK_HOME:-/opt/android-ndk}`)
- **Java / Android Build Tools**: JDK 11+, `r8.jar` (`${R8_JAR:-/opt/build-tools/r8.jar}`), `aapt`, `zip`, `zipalign`, `apksigner`, `framework-res.apk` (`${FRAMEWORK_RES:-/usr/share/android-framework-res/framework-res.apk}`)

### Host C++20 Unit & E2E Tests (ASan + UBSan)

```bash
bazel test --config=asan //native/tests:all
```

### APK & Magisk Module Build (ARM64)

Build `android-ims/UserIms.apk` standalone:

```bash
bash android-ims/build.sh
```

Build the complete flashable `magisk-module/userims-magisk.zip`:

```bash
bash magisk-module/build_module.sh
```

*(Or directly via Bazel: `bazel build //magisk-module:userims_magisk`.)*

### Installing on Device

#### Option A: Systemless Magisk Module

`magisk-module/userims-magisk.zip` acts as a systemless installer for devices that are not building a custom system image—UserIMS runs inside the unprivileged app process without using root privileges at runtime. The module mounts three `system_ext` files plus an optional boot convenience script:

- `/system_ext/priv-app/UserIms/UserIms.apk` — Installs `org.userims.ims` as a privileged system app.
- [`/system_ext/etc/permissions/privapp-permissions-userims.xml`](magisk-module/system/system_ext/etc/permissions/privapp-permissions-userims.xml) — Grants the `signature|privileged` telephony and Telecom permissions (`MODIFY_PHONE_STATE`, `READ_PRIVILEGED_PHONE_STATE`, `READ_PRECISE_PHONE_STATE`, `REGISTER_CONNECTION_MANAGER`, `CALL_PRIVILEGED`) needed for UICC EAP-AKA authentication, `CarrierConfig` overrides, per-SIM radio silence, and `SimCallManager`.
- [`/system_ext/etc/sysconfig/userims-sysconfig.xml`](magisk-module/system/system_ext/sysconfig/userims-sysconfig.xml) — Enables hidden-API access (`hidden-api-whitelisted-app`) for internal Telephony/Telecom Binder interfaces and Doze exemption (`allow-in-power-save`) for background IKEv2/SIP keepalives.
- [`service.sh`](magisk-module/service.sh) — Optional boot helper that pre-grants the standard runtime permissions (`RECORD_AUDIO`, `READ_PHONE_STATE`) and applies an optional legacy `slot.conf` override if present.

Steps:

1. Push `magisk-module/userims-magisk.zip` to the device and flash it via the Magisk app or `su -c "magisk --install-module /data/local/tmp/userims-magisk.zip"`.
2. Reboot once so `system_ext` mounts `UserIms.apk`, `privapp-permissions-userims.xml`, and `userims-sysconfig.xml`.
3. Open **UserIMS** to pick the target SIM slot, optionally enable per-SIM cellular radio silence, and grant `RECORD_AUDIO` if needed.

#### Option B: Bundling Directly into a System Image (Rootless)

If you bundle the three `system_ext` payloads (`UserIms.apk`, `privapp-permissions-userims.xml`, and `userims-sysconfig.xml`) directly into an AOSP, custom ROM, or GSI system image, **UserIMS** works out of the box without Magisk or root access. Standard runtime permissions (`RECORD_AUDIO` and `READ_PHONE_STATE`) can either be granted by the user when opening the app or pre-granted by the ROM via `default-permissions`.

## License

`UserIMS` is licensed under the **Apache License 2.0** (`SPDX-License-Identifier: Apache-2.0`); see [LICENSE](LICENSE).
Third-party permissive open-source native dependencies used in `native/` (`libuims`) are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

<sub>Keywords: Android VoWiFi, Userspace VoWiFi, Wi-Fi Calling, IWLAN, ePDG, IKEv2, EAP-AKA, EAP-AKA', 3GPP TS 33.203, IPsec ESP, lwIP, SIP, SMS over IP, RTP, ImsService, SimCallManager, Dual-SIM, SOCKS5 UDP, Magisk, C++20, Bazel Bzlmod.</sub>
