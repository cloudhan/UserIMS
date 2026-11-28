# AGENTS.md

Operational guide and engineering guardrails for coding agents working in `UserIMS`.

---

## 1. Architecture Invariants

- **Single-Process Pure Userspace**: All runtime control, Binder IPC, and VoWiFi dataplane/SIP/RTP code run inside `org.userims.ims` (`UserIms.apk` embedding C++20 `libuims.so`). Do **not** introduce background root daemons, `/dev/net/tun` interfaces, `ip rule`, or kernel `ip xfrm` state/policy rules.
- **Permissive-License Pure C++20 Stack**: All `native/` code and dependencies (`mbedtls` Apache-2.0, `lwip` BSD-3-Clause, `hostap` EAP-AKA BSD-3-Clause, `libre` BSD-3-Clause, `nlohmann/json` MIT) must remain permissively licensed (zero GPL). Keep raw `lwIP` (`NO_SYS=1`) single-threaded on the `Engine` supervisor thread via `PostSessionTask`.
- **Zero-Gradle Bazel Bzlmod Build**: The entire project builds with Bazel (`MODULE.bazel`, zero CMake/Gradle): `rules_cc` + `rules_android_ndk` for C++20/C11, plus Starlark rules in `build_defs/android_packaging.bzl` orchestrating `javac --release 11`, minimal compile-only `android-ims/stubs/`, `r8.jar` (D8), `aapt`, `zipalign`, and `apksigner`. Any new Android SDK symbol referenced in `android-ims/src/` must have a matching minimal stub under `android-ims/stubs/`.

---

## 2. Repository Map

- `MODULE.bazel`, `.bazelrc`, `platforms/`, `third_party/`, `build_defs/` — Bazel Bzlmod dependency declarations, NDK `arm64` toolchain configuration, permissive third-party `BUILD` overlays (`lwip`, `hostap`, `re`), and APK/Magisk Starlark packaging rules.
- `android-ims/src/org/userims/ims/`
  - **L1 UI & Prefs**: `StatusActivity.java`, `UiTheme.java`, `UserImsPrefs.java`, `BootReceiver.java`
  - **L2 Framework Adapters**: `UserImsService.java`, `UserImsMmTelFeature.java`, `UserImsRegistration.java`, `UserImsSmsImpl.java`, `UserImsConnectionService.java`, `UserImsConnection.java`, `UserImsCallAudio.java`
  - **L3 Host Bridge**: `LocalSimBridge.java`, `DaemonClient.java`, `NativeEngine.java`
- `native/` — Clean-room C++20 userspace VoWiFi protocol engine, JNI bridge (`src/jni/jni_bridge.cpp`), and host unit/E2E tests (`tests/`):
  - `src/core/` — Crypto primitives & multi-carrier compatibility profile catalog (`carrier_profile.cpp`).
  - `src/engine/` — Async supervisor, exponential backoff, command queue, DPD/re-REGISTER watchdog, ordered teardown.
  - `src/ike/` & `src/eap/` — IKEv2 initiator, DH/crypto/SKF, ESP tunnel SA, hostap EAP-AKA/AKA' peer.
  - `src/net/` — `lwIP` `NO_SYS=1` netstack, DoH-ECS ePDG resolver, SOCKS5 UDP relay, `TunnelSession`.
  - `src/ims/` — 3GPP TS 33.203 Double-ESP `TransportEspTable`, Digest-AKAv1-MD5, SIP `ImsClient`, `SmsSession`, `RtpMediaSession` (PCMA/PCMU + DTMF), and `CallManager` (including `100rel`/`PRACK`).
- `magisk-module/` — Systemless `system_ext` priv-app packaging (`BUILD.bazel`, `build_module.sh`, `customize.sh`, `service.sh`, permissions & sysconfig XMLs).

---

## 3. Build & Verification Commands

Run Bazel tests and Android/Magisk builds from Linux/WSL (`Ubuntu-24.04` when using WSL2 on Windows; note `fish` may be default shell, so invoke `bash` explicitly):

```bash
# Host C++20 unit & E2E tests (ASan + UBSan)
bazel test --config=asan //native/tests:all

# Build ARM64 APK & flashable Magisk ZIP
bazel build //magisk-module:userims_magisk
# Or copy & verify outputs into android-ims/UserIms.apk & magisk-module/userims-magisk.zip:
bash magisk-module/build_module.sh
```

After building the APK, verify `lib/arm64-v8a/libuims.so` is `Stored` (0% compression), 16KB ELF `LOAD` alignment (`-Wl,-z,max-page-size=16384`) is preserved, `zipalign -c -p 4` passes, `apksigner verify` reports v3 verified, and all 15 JNI symbols (`JNI_OnLoad` + 14 `NativeEngine` methods) are exported.

---

## 4. Engineering Guardrails

1. **Per-SIM Isolation & Unified `CarrierConfig`**:
   - `ICarrierConfigLoader.overrideConfig(subId, bundle, persistent)` **replaces rather than merges** previous overrides. Always route overrides through `LocalSimBridge.applyUnifiedCarrierConfig` so WFC, IMS SMS, `config_ims_mmtel_package_override_string`, and `default_sim_call_manager_string` are written atomically in one `PersistableBundle`.
   - `ImsService`, `UserImsSmsImpl`, `UserImsConnectionService`, `resolveActiveSubscription`, and `handleAka` must enforce strict `targetSlot` / `targetSubId` checks and never silently fall back to another SIM slot.
   - Do **not** grant `USE_ICC_AUTH_WITH_DEVICE_IDENTIFIER` (`signature|appop`) in `privapp-permissions-userims.xml`; `READ_PRIVILEGED_PHONE_STATE` covers UICC AKA access.
2. **Per-SIM Cellular Radio Silence**:
   - Use `ITelephony.carrierActionSetRadioEnabled(subId, !silence)` (fallback `setRadioForSubscriber`), which targets a single `Phone` (`RADIO_POWER_REASON_CARRIER`) while keeping the UICC `LOADED` and leaving other SIM slots untouched.
   - Never call `ITelephony.requestRadioPowerOffForReason`, because Android Telephony iterates over all active modems inside that method.
3. **JNI & Thread-Safety Contract**:
   - Pass all JSON and text payloads across JNI as raw UTF-8 `jbyteArray` (never `NewStringUTF` / `GetStringUTFChars`, which use Modified UTF-8).
   - Never call raw `lwIP` (`LwipNetstack` / `pump_io`) from Java Binder or audio threads directly; marshal control operations through `Engine::PostSessionTask`, and ensure `Engine::Stop()` drains `active_media_readers_` and `CallManager::CloseAll()` before destroying `LwipNetstack` and releasing `HostBridge`.
4. **License & SPDX Hygiene**:
   - All first-party source, Starlark/Bazel, and build/packaging script files must carry `SPDX-License-Identifier: Apache-2.0`.
5. **Privacy & Repository Hygiene**:
   - Never commit real phone numbers, IMSI, ICCID, IMEI, SMSC numbers, personal names/emails, device codenames/serials, or region identifiers into tracked source, tests, or documentation. Use synthetic RFC-style test values (e.g., `+15550100xxx`, `310240000000001`).
   - Store local test environment metrics and troubleshooting/pitfall logs exclusively under gitignored `/local-notes/` (never in tracked docs).
   - Do not reboot test hardware or transmit live test SMS/voice traffic unless the user explicitly asks.
