# UserIMS System Architecture Design

English | [中文](USERIMS_DESIGN.zh.md)

UserIMS embeds a complete VoWiFi protocol stack (IKEv2/IPsec + IMS SIP/SMS/RTP) directly inside a single privileged Android application, [`UserIms.apk`](../android-ims/), powered by the clean-room C++20 engine [`libuims.so`](../native/). Using a pure-userspace network stack and deep integration with Android's native `ImsService` and `SimCallManager` frameworks, UserIMS delivers native Google Messages SMS and system Dialer voice calling for a selected SIM slot while maintaining full Dual-SIM independence.

---

## 1. Overall Architecture and Core Invariants

### 1.1 Background: Why Overriding `CarrierConfig` Alone Is Not Enough

`CarrierConfig` is only a **policy switch and routing table in the Android Framework** (controlling whether Wi-Fi Calling UI toggles appear, or whether IMS/SMS over IWLAN is permitted). It does not contain ePDG DNS resolution, IKEv2 negotiation, IPsec tunneling, or an IMS SIP stack. Because stock Android VoWiFi relies on closed-source lower layers, overriding `CarrierConfig` alone only works on devices where vendor MBN profiles and proprietary daemons are already provisioned for that carrier and merely hidden by UI flags.

Stock Android VoWiFi implementations fall into two patterns:

1. **Classic Baseband-Centric Architecture (Modem + MBN Black Box)**
   - After Android flips `CarrierConfig` toggles, vendor daemons (such as Qualcomm `cnd` / `imsdatadaemon`) only notify the baseband of the intent ("WFC enabled and Wi-Fi connected").
   - **The Modem firmware controls and executes the actual protocols**: it loads carrier MBN configs from EFS keyed by SIM `MCC/MNC/GID1`. Missing or mismatched MBN profiles cause the baseband to ignore upper-layer flags completely, sending neither ePDG DNS queries nor IKEv2 packets. Even when an MBN matches, cipher suites, DNS resolution, and retry strategies remain locked inside the Modem, preventing application-layer proxies (SOCKS5) or custom DoH-ECS / multi-IP failover.
2. **Android 11+ AP-Side `Iwlan` + Proprietary Vendor IMS**
   - `packages/services/Iwlan` moves ePDG DNS, IKEv2, and kernel XFRM IPsec tunnel setup up to an AP-side system service driven by `iwlan.*` `CarrierConfig` keys, but **IMS SIP signaling, voice DSP paths, and carrier entitlement/policy gates** remain tightly coupled to proprietary vendor IMS services and chipset HALs.

| Dimension | Stock Stack (Modem+MBN / `Iwlan`) | UserIMS Userspace Architecture |
| :--- | :--- | :--- |
| **Protocol Execution** | Closed baseband (MBN) or Vendor IMS + kernel XFRM | Userspace C++20 stack (`lwIP` + `mbedTLS` + `hostap` + `libre` + 3GPP ESP/IMS) |
| **Baseband MBN / Vendor Coupling** | High; missing MBN or vendor HAL prevents connection | Decoupled from baseband VoWiFi/IMS; Modem/Android only handle UICC EAP-AKA and native UI bindings |
| **Network Resilience & Proxies** | Direct links; difficult to customize DNS or SOCKS5 | Built-in system DNS + DoH-ECS fallback, multi-IP ePDG failover, and optional SOCKS5 UDP relay |
| **Carrier Interop Tuning** | Frozen in EFS MBN blobs or system OTA updates | Built-in `CarrierCatalog` (PLMN/IMSI/ICCID/SPN/GID1 matching) + runtime JSON overrides |
| **Per-SIM Silence & Dual-SIM** | Turning off radio on older stacks can break vendor VoWiFi | Selected slot can silence cellular scanning (`carrierActionSetRadioEnabled`) while staying UICC-powered and leaving the second SIM active |

> Consequently, overriding `CarrierConfig` in UserIMS is **not meant to wake up a closed baseband stack**—it instructs the Android Framework to **route MMTEL and `SimCallManager` for the chosen SIM slot to `org.userims.ims` and enable 3GPP IMS SMS over IWLAN.**

### 1.2 System Overview

At runtime, everything executes inside a single process (`org.userims.ims`, installed as a `system_ext` privileged app), structured top-to-bottom into six single-responsibility layers (**L1–L6**):

```mermaid
flowchart TB
    SYS_APP["Native Android Apps<br/>Google Messages / Dialer / InCallUI / Bluetooth Audio"]
    SYS_FW["Android System Services<br/>Telephony · ImsResolver · TelecomService · AudioFlinger"]

    subgraph L1["L1 · UI & Persistent Preferences"]
        UI["StatusActivity + UiTheme<br/>(Adaptive Light/Dark · Slot Control · Redacted Diagnostics)"]
        PREFS["UserImsPrefs<br/>(Direct-Boot Device-Encrypted Storage)"]
        BOOT["BootReceiver<br/>(Boot Slot Recovery & Per-SIM Radio Silence)"]
    end

    subgraph L2["L2 · Android Framework Integration & Per-SIM Isolation"]
        IMS_SVC["UserImsService / UserImsMmTelFeature<br/>UserImsRegistration / UserImsSmsImpl<br/>(IWLAN Registration + SMS-over-IP)"]
        CONN_SVC["UserImsConnectionService / UserImsConnection<br/>UserImsCallAudio<br/>(SimCallManager Voice + Low-Latency PCM)"]
    end

    subgraph L3["L3 · In-Process Host Bridge & Radio Control"]
        DC["DaemonClient<br/>(State Aggregation · Slot Switching · Ordered Event Dispatch)"]
        LSB["LocalSimBridge<br/>(ISub / IPhoneSubInfo / ITelephony / ISms /<br/>ICarrierConfigLoader / ITelecomService)"]
    end

    subgraph L4["L4 · JNI Boundary (libuims.so)"]
        JNI_J["NativeEngine.java"]
        JNI_C["native/src/jni/jni_bridge.cpp"]
    end

    subgraph L5["L5 · Engine Supervisor & Scheduler"]
        ENG["Engine (native/src/engine/engine.cpp)<br/>(Single-Thread lwIP Driver · Backoff · DPD · Re-REGISTER · Command Queue)"]
    end

    subgraph L6["L6 · C++20 Userspace Protocol Stack"]
        CORE["core: CarrierCatalog · Crypto (mbedTLS)"]
        NET["net/ike/eap: DoH-ECS · SOCKS5 · IKEv2 · hostap EAP-AKA · TunnelSession · lwIP NO_SYS=1"]
        IMS["ims: TS 33.203 Double-ESP · libre SIP · SmsSession · CallManager · G.711/DTMF RTP"]
    end

    UICC["Physical SIM / eSIM UICC<br/>(Target Slot Kept LOADED for EAP-AKA)"]
    CELL_MODEM["Cellular Baseband<br/>(Target Slot Radio Silenceable · Companion SIM Active)"]
    EPDG["Carrier ePDG & IMS Core"]

    SYS_APP <--> SYS_FW
    SYS_FW <-->|BIND_IMS_SERVICE| IMS_SVC
    SYS_FW <-->|BIND_TELECOM_CONNECTION_SERVICE| CONN_SVC
    SYS_FW <-->|8kHz Mono PCM16| CONN_SVC

    UI <--> DC
    UI --> PREFS
    BOOT --> DC
    IMS_SVC <--> DC
    CONN_SVC <--> DC
    DC <--> LSB
    LSB <-->|System Binder IPC| SYS_FW
    LSB <-->|UICC EAP-AKA / EF| UICC
    LSB -->|carrierActionSetRadioEnabled| CELL_MODEM

    DC <-->|Raw UTF-8 byte array| JNI_J
    CONN_SVC <-->|Direct PCM Handle| JNI_J
    JNI_J <--> JNI_C
    JNI_C <--> ENG
    ENG --> CORE
    ENG --> NET
    ENG --> IMS
    NET <-->|Userspace UDP:4500| EPDG
```

### 1.3 Core Architecture Invariants

1. **Single-Process Pure Userspace Execution**: Java system glue, in-process Binder IPC, and the C++20 protocol engine ([`libuims.so`](../native/BUILD.bazel)) run inside `org.userims.ims` using standard userspace sockets, handling all IP framing and two-layer ESP cryptography in userspace memory. Raw `lwIP` (`NO_SYS=1`) runs single-threaded on the `Engine` supervisor thread via `PostSessionTask`.
2. **Permissive-License C++20 Stack**: All first-party sources under `native/` carry `SPDX-License-Identifier: Apache-2.0`, and all third-party native dependencies use permissive licenses (`mbedTLS` Apache-2.0; `lwIP`, `hostap` EAP-AKA, and `libre` BSD-3-Clause; `nlohmann/json` MIT).
3. **Strict Per-SIM Slot Scope (Dual-SIM Coexistence)**: UserIMS binds solely to the single SIM slot selected by the user (`target_slot`). Companion SIM slots retain stock carrier IMS and cellular connectivity untouched.
4. **Per-SIM Cellular Radio Silence**: Uses a carrier-scoped per-slot radio control API to stop cellular scanning and attachment solely on the target SIM slot while keeping Airplane Mode off, keeping the UICC `LOADED` for USIM EAP-AKA/AKA' and leaving any companion SIM online.

---

## 2. Layer-by-Layer Breakdown

### 2.1 L1 · UI & Persistent Preferences

| Component | Source File | Responsibility |
| :--- | :--- | :--- |
| `StatusActivity` | [`StatusActivity.java`](../android-ims/src/org/userims/ims/StatusActivity.java) | Primary dashboard: master VoWiFi switch, connection status card, capability badges, Dual-SIM slot status and per-SIM radio silence controls, privacy masking toggle, ePDG/SOCKS5 settings dialog, diagnostics copy/export |
| `UiTheme` | [`UiTheme.java`](../android-ims/src/org/userims/ims/UiTheme.java) | Adaptive Light/Dark palette and rounded card builders synced to `UI_MODE_NIGHT_MASK` and system bar icon appearance |
| `UserImsPrefs` | [`UserImsPrefs.java`](../android-ims/src/org/userims/ims/UserImsPrefs.java) | Stores `target_slot`, `target_iccid`, `vowifi_enabled`, `radio_silence_enabled`, `epdg_override`, `socks5_proxy`, and `sensitive_revealed` via `createDeviceProtectedStorageContext()` for Direct-Boot availability |
| `BootReceiver` | [`BootReceiver.java`](../android-ims/src/org/userims/ims/BootReceiver.java) | Handles `LOCKED_BOOT_COMPLETED` and `BOOT_COMPLETED`, asynchronously initializes [`DaemonClient`](../android-ims/src/org/userims/ims/DaemonClient.java), and reapplies `CarrierConfig` and persisted per-SIM radio silence once the SIM is ready |

---

### 2.2 L2 · Android Framework Integration & Per-SIM Isolation

Without a modem data service advertising IWLAN, Android Telephony couples voice service state to cellular camp state and drops `ImsService`-backed voice calls when offline. L2 separates SMS and Voice onto two independent, slot-pinned framework paths:

1. **SMS and IWLAN Registration State (`ImsService`)**:
   - [`UserImsService.java`](../android-ims/src/org/userims/ims/UserImsService.java) monitors default network changes (`ConnectivityManager.NetworkCallback` with debounced reconnect) and manages per-slot `MmTelFeature`, [`UserImsRegistration`](../android-ims/src/org/userims/ims/UserImsRegistration.java), and [`UserImsSmsImpl`](../android-ims/src/org/userims/ims/UserImsSmsImpl.java).
   - [`UserImsMmTelFeature.java`](../android-ims/src/org/userims/ims/UserImsMmTelFeature.java) advertises `CAPABILITY_TYPE_SMS` (mask `8`) and reports `REGISTRATION_TECH_IWLAN` along with the associated MSISDN URI.
   - **Per-SIM Isolation**: `ImsService` publishes registration state and delivers SMS events only for `slotId == targetSlot`. [`UserImsSmsImpl`](../android-ims/src/org/userims/ims/UserImsSmsImpl.java) rejects `sendSms()` and `deliverEvent()` calls for any non-target slot, while companion slots stay unbound or deregistered.

2. **Native Calling & Low-Latency Audio (`SimCallManager` + `ConnectionService`)**:
   - [`UserImsConnectionService.java`](../android-ims/src/org/userims/ims/UserImsConnectionService.java) and [`UserImsConnection.java`](../android-ims/src/org/userims/ims/UserImsConnection.java) handle native Dialer MO calls, MT calls (`TelecomManager.addNewIncomingCall`), DTMF, mute, and disconnect cause mapping.
   - **Call Isolation**: Before creating an outgoing connection, the requested `PhoneAccountHandle` ID is verified against `targetSubId` / `targetIccid`. Calls placed on companion SIMs return `CONNECTION_MANAGER_NOT_SUPPORTED` so Telecom routes them through the stock cellular `TelephonyConnectionService`. Incoming calls match the target slot's PSTN `PhoneAccountHandle` for accurate Call Log attribution.
   - [`UserImsCallAudio.java`](../android-ims/src/org/userims/ims/UserImsCallAudio.java) drives full-duplex 8 kHz Mono PCM16 audio under `USAGE_VOICE_COMMUNICATION` + `PERFORMANCE_MODE_LOW_LATENCY`, attaching hardware `AcousticEchoCanceler` and `NoiseSuppressor` when supported.

---

### 2.3 L3 · In-Process Host Bridge & Radio Control

[`LocalSimBridge.java`](../android-ims/src/org/userims/ims/LocalSimBridge.java) runs inside the privileged `system_ext` process with Hidden API access, invoking `ISub`, `IPhoneSubInfo`, `ITelephony`, `ISms`, `ICarrierConfigLoader`, and `ITelecomService` directly over Binder via `ServiceManager`:

1. **Strict Slot Resolution & Dual-SIM Enumeration**:
   - `resolveActiveSubscription()` reads `targetSlot` and matches only the `SubscriptionInfo` for that slot, **failing fast when the target slot is absent rather than falling back to another SIM**.
   - `listSimSlots()` aggregates physical slot state, `subId`, PLMN, `getRadioPowerState()`, `getRadioPowerOffReasons()`, and `getBoundImsServicePackage()` for the dashboard UI.

2. **Unified `CarrierConfig` Overrides & Three-Step `SimCallManager` Registration**:
   - Because `ICarrierConfigLoader.overrideConfig(subId, bundle, persistent)` replaces rather than merges prior overrides, [`LocalSimBridge`](../android-ims/src/org/userims/ims/LocalSimBridge.java) routes all updates through `applyUnifiedCarrierConfig()` to write atomically:
     - WFC switches and Wi-Fi-only policies (`carrier_wfc_ims_available_bool`, `carrier_default_wfc_ims_mode_int=1`, `carrier_wfc_supports_wifi_only_bool`, etc.);
     - `imssms.*` flags enabling 3GPP SMS over IWLAN/LTE;
     - `config_ims_mmtel_package_override_string = "org.userims.ims"` so `ImsResolver` binds only the selected `subId` to UserIMS (slot switches call `clearCarrierConfig(oldSubId)` to restore stock IMS on the previous slot);
     - `default_sim_call_manager_string` pointing to `UserImsConnectionService` when VoWiFi voice is ready.
   - `PhoneAccount` registration uses a `registerPhoneAccount -> enablePhoneAccount(true) -> registerPhoneAccount` sequence so Telecom and Telephony refresh voice availability reliably.

3. **Per-SIM Cellular Radio Silence**:
   - Calls `ITelephony.carrierActionSetRadioEnabled(subId, !silence)` (requiring only `MODIFY_PHONE_STATE` and scoped internally to that `Phone`'s `CarrierActionAgent`, with `setRadioForSubscriber` as fallback).
   - Sets `RADIO_POWER_REASON_CARRIER (2)` on the target `Phone`, powering down its cellular radio while **keeping the physical UICC powered and `LOADED`** so USIM `EAP-AKA` challenges proceed and the companion SIM keeps full cellular service.

4. **Lifecycle Coordinator ([`DaemonClient.java`](../android-ims/src/org/userims/ims/DaemonClient.java))**:
   - Coordinates `UserImsPrefs`, `LocalSimBridge`, and `NativeEngine`, providing thread-safe slot switching (restoring old-slot `CarrierConfig` and radio state), live config restarts, single-threaded `ExecutorService` event dispatch, and a 60-entry in-memory diagnostic ring buffer.

---

### 2.4 L4 · JNI Boundary

[`NativeEngine.java`](../android-ims/src/org/userims/ims/NativeEngine.java) and [`jni_bridge.cpp`](../native/src/jni/jni_bridge.cpp) form the bidirectional interface to `lib/arm64-v8a/libuims.so` (exporting `JNI_OnLoad` plus 14 `NativeEngine` methods):

- **Raw UTF-8 `jbyteArray` Transport**: All control JSON payloads, phone numbers, and SMS payloads cross JNI as `jbyteArray` (avoiding JNI Modified UTF-8 `NewStringUTF`/`GetStringUTFChars` issues on non-ASCII or emoji text).
- **Non-Pinning Audio Framing**: `nativeReadCallPcm` and `nativeWriteCallPcm` copy PCM frames via `GetByteArrayRegion` / `SetByteArrayRegion` using stack buffers, leaving `lwIP` single-threaded on the `Engine` supervisor thread.
- **Ordered Teardown**: `nativeStart` caches a `HostBridge` global reference; `nativeStop` invokes `Engine::Stop()`, which drains active media readers and `CallManager::CloseAll()`, clears `SimCallManager`, destroys `LwipNetstack`, and only then releases `HostBridge` global references. Native logs emit to logcat tag `UserImsNative`.

| Direction | Entry Points | Purpose |
| :--- | :--- | :--- |
| Java -> Native | `nativeStart` / `nativeStop` / `nativeGetStateJson` / `nativeTriggerReconnect` | Lifecycle control (with optional `epdg`, `socks5`, `carrier_profiles`), state snapshot, network reconnect |
| Java -> Native | `nativeSendRawSms` / `nativeAckSms` | Submit raw 3GPP `SMS-SUBMIT` TPDUs; acknowledge MT SMS / status reports |
| Java -> Native | `nativeDialCall` / `nativeAnswerCall` / `nativeHangupCall` / `nativeSendDtmf` | Call signaling and RFC 4733 DTMF generation |
| Java -> Native | `nativeOpenCallMedia` / `nativeReadCallPcm` / `nativeWriteCallPcm` / `nativeCloseCallMedia` | Allocate call media handle, read/write 8 kHz PCM16 frames, wake/close cleanly |
| Native -> Java | `onHostCall(path, bodyUtf8)` | Synchronous calls to `/identity`, `/aka`, `/radio`, `/telecom/sim-call-manager` |
| Native -> Java | `onEngineEvent(eventType, payloadUtf8)` | Asynchronous push events: `state`, `sms_received`, `sms_status_report`, `call_incoming`, `call_state` |

---

### 2.5 L5 · Engine Supervisor & Scheduler

[`engine.h`](../native/include/uims/engine.h) and [`engine.cpp`](../native/src/engine/engine.cpp) implement the cross-platform C++20 lifecycle supervisor:

- **Async State Supervisor**: Progresses through `idle -> starting -> sim_ready -> epdg_resolving -> ike_connecting -> ims_registering -> registered`, with exponential backoff on failure (starting at `2s`, capped at `30s`) and immediate interruption on `TriggerReconnect()`.
- **Single-Threaded `lwIP` Command Serialization**: Binder-originated SMS (`SendRawSms`) and call control operations marshal onto the supervisor thread via `PostSessionTask` and `DrainCommands`, preserving single-threaded access to raw `lwIP`.
- **DPD & Re-REGISTER Watchdog**: Runs IKEv2 DPD probes (`45s` idle interval, `10s` retry, reconnect after 3 missed replies), handles `CREATE_CHILD_SA` (`TEMPORARY_FAILURE` + reconnect), replies `200 OK` to SIP `OPTIONS`/`NOTIFY`, refreshes SIP `REGISTER` at half the server-granted TTL, dispatches `RP-SMMA` upon registration, and prefers `sim.smsc` from `/identity` (falling back to profile SMSC override).

---

### 2.6 L6 · C++20 Userspace Protocol Stack

1. **Multi-Carrier Compatibility Catalog & Crypto ([`native/src/core/`](../native/src/core/))**:
   - [`carrier_profile.cpp`](../native/src/core/carrier_profile.cpp) provides `CarrierCatalog` with built-in profiles for major global carriers plus schema `version: 1` runtime JSON overrides, scoring matches by PLMN (5- and 6-digit MNC), IMSI prefix, ICCID prefix, SPN, and GID1 prefix to configure ePDG host, DoH ECS subnet, IKEv2 `IDr` / legacy DH / EAP-AKA', IPv6 P-CSCF preference, USIM vs. ISIM auth/identity, SIP transport preference (`tcp-first` / `udp-first` / `tcp-only` / `udp-only`), `SecurityMode`, IPsec encryption algorithms, registration TTL, `User-Agent`, and `P-Access-Network-Info`.
   - [`crypto.cpp`](../native/src/core/crypto.cpp) wraps `mbedTLS` primitives (AES-CBC, AES-GCM, AES-XCBC, HMAC-SHA1/256/384, 3DES-CBC, MD5, and `ctr_drbg` CSPRNG).
2. **ePDG Resolution & Relay Transport ([`native/src/net/`](../native/src/net/))**:
   - [`epdg_resolver.cpp`](../native/src/net/epdg_resolver.cpp) combines system DNS and TLS DoH-ECS queries with filtering, multi-IP failover, and 3GPP `3gppnetwork.org` FQDN derivation.
   - [`socks5_udp.cpp`](../native/src/net/socks5_udp.cpp) implements RFC 1928 SOCKS5 UDP relay framing for IPv4 and IPv6 targets.
3. **IKEv2, EAP-AKA & `lwIP` Tunnel ([`native/src/ike/`](../native/src/ike/), [`native/src/eap/`](../native/src/eap/), [`native/src/net/`](../native/src/net/))**:
   - [`initiator.cpp`](../native/src/ike/initiator.cpp) and [`eap_aka_peer.cpp`](../native/src/eap/eap_aka_peer.cpp) drive NAT-T (`UDP/4500`) IKEv2 negotiation and the `hostap` EAP-AKA/AKA' state machine, retrieving inner IPv4/IPv6 addresses and `P_CSCF_IP4/IP6_ADDRESS` attributes via `CP(CFG_REQUEST)`.
   - [`lwip_stack.cpp`](../native/src/net/lwip_stack.cpp) and [`tunnel_session.cpp`](../native/src/net/tunnel_session.cpp) wire outer SWu ESP (RFC 4303 + UDP NAT-T `0x00000000` demux) directly into a single-threaded `lwIP` (`NO_SYS=1`) netif.
4. **IMS Security, SMS & Voice Media ([`native/src/ims/`](../native/src/ims/))**:
   - [`transport_esp.cpp`](../native/src/ims/transport_esp.cpp) and [`security.cpp`](../native/src/ims/security.cpp) implement the 3GPP TS 33.203 4-SA `TransportEspTable` (inner transport-mode Double-ESP supporting `null` / `aes-cbc` / `des-ede3-cbc` + `hmac-md5-96` / `hmac-sha-1-96`) and Digest-AKAv1-MD5.
   - [`ims_client.cpp`](../native/src/ims/ims_client.cpp), [`sms_session.cpp`](../native/src/ims/sms_session.cpp), [`call_session.cpp`](../native/src/ims/call_session.cpp), [`rtp_media.cpp`](../native/src/ims/rtp_media.cpp), and [`libre_bridge.cpp`](../native/src/ims/libre_bridge.cpp) build on `libre` to run SIP `REGISTER`, unrestricted TS 24.011 / 24.341 TPDU SMS-over-IP (MO `RP-DATA`, inbound `RP-ACK`, UDH-aware GSM-7 & UCS-2 MT decoding), voice call control (including RFC 3262 `100rel`/`PRACK`), and bidirectional G.711 `PCMA`/`PCMU` + RFC 4733 DTMF RTP media streams.

---

## 3. End-to-End Runtime Flows

### 3.1 Cold Boot, Single-SIM Binding & Radio-Silenced Bring-Up

```mermaid
sequenceDiagram
    autonumber
    participant Boot as "BootReceiver / System"
    participant Tel as "Telephony & Telecom"
    participant App as "UserIms (L1-L3)"
    participant Nat as "libuims.so (L4-L6)"
    participant Net as "ePDG & IMS Core"

    Boot->>App: onReceive(LOCKED_BOOT / BOOT_COMPLETED) -> start()
    App->>App: Read UserImsPrefs (target_slot, radio_silence)
    App->>Tel: applyUnifiedCarrierConfig(targetSubId) binding target slot MMTEL
    opt Per-SIM Cellular Radio Silence Enabled
        App->>Tel: ITelephony.carrierActionSetRadioEnabled(targetSubId, false)
        Note over Tel: Target cellular RADIO_POWER_OFF (Reason=CARRIER)<br/>UICC remains LOADED; companion SIM stays active
    end
    Tel->>App: Bind UserImsService for target slot only
    App->>Nat: NativeEngine.start(HostBridge, {"dataplane":"netstack"})
    Nat->>App: onHostCall("/identity") -> read SIM identity/SPN/GID1/SMSC
    Nat->>Nat: CarrierCatalog::Match() selects carrier profile
    Nat->>Net: ePDG DoH/DNS resolution + IKE_SA_INIT (NAT-T UDP:4500)
    Nat->>App: onHostCall("/aka") -> target USIM EAP-AKA
    Net-->>Nat: Assign inner IP + P-CSCF addresses
    Nat->>Net: Complete SIP REGISTER over lwIP + Double-ESP
    par Readiness Sync
        Nat->>Net: Send RP-SMMA to flush buffered MT SMS
    and Voice Routing Ready
        Nat->>App: onHostCall("/telecom/sim-call-manager", available=true)
        App->>Tel: Update CarrierConfig + 3-step PhoneAccount registration
    and SMS Framework Ready
        Nat-->>App: onEngineEvent("state", registered=true)
        App->>Tel: Publish onRegistered(IWLAN) + CAPABILITY_TYPE_SMS on targetSlot
    end
```

### 3.2 Native Messaging & Voice Media Paths

```mermaid
sequenceDiagram
    autonumber
    participant User as "Messages / Dialer / InCallUI"
    participant FW as "Telephony / TelecomService"
    participant L23 as "L2-L3 (SmsImpl / Connection / CallAudio)"
    participant Nat as "L4-L6 (JNI + Engine + lwIP/IMS)"
    participant Net as "IMS Core / Media Gateway"

    alt Mobile-Originated SMS (MO SMS)
        User->>FW: Send SMS
        FW->>L23: UserImsSmsImpl.sendSms(tpdu)
        L23->>Nat: nativeSendRawSms -> verify target slot and post to supervisor
        Nat->>Net: SIP MESSAGE (Double-ESP over lwIP)
        Net-->>Nat: 202 Accepted (+ inbound RP-ACK)
        Nat-->>L23: accepted=true -> onSendSmsResultSuccess()
    else Mobile-Terminated SMS (MT SMS)
        Net-->>Nat: SIP MESSAGE (RP-DATA)
        Nat-->>L23: onEngineEvent("sms_received")
        L23->>FW: onSmsReceived() -> acknowledgeSms()
        L23->>Nat: nativeAckSms -> ACK and send RP-ACK via P-Asserted-Identity
    end

    alt MO / MT Voice Call (Direct PCM)
        User->>FW: Place call (or Net-->>Nat: INVITE -> addNewIncomingCall)
        FW->>L23: onCreateOutgoing/IncomingConnection
        L23->>Nat: nativeDialCall / nativeAnswerCall -> SIP INVITE / 100rel PRACK / 200 OK
        Nat-->>L23: onEngineEvent("call_state", media_ready=true)
        L23->>Nat: nativeOpenCallMedia(callId) -> allocate media handle
        L23<-->Nat: nativeReadCallPcm / nativeWriteCallPcm (20ms 8kHz PCM16 <-> G.711 RTP)
        User->>L23: Hang up -> nativeHangupCall + nativeCloseCallMedia -> setDisconnected()
    end
```

---

## 4. Build System, Permissions & Verification

### 4.1 Bazel Bzlmod Build Pipeline

The entire build is orchestrated from [`MODULE.bazel`](../MODULE.bazel) using `rules_cc`, BCR `rules_android_ndk`, `mbedtls`, `nlohmann_json`, and custom `http_archive` `BUILD` overlays in [`third_party/`](../third_party/) for `lwip`, `hostap`, and `re`:

1. **ARM64 Native Library (`//native:libuims.so`)**: [`build_defs/android_packaging.bzl`](../build_defs/android_packaging.bzl) applies `_android_arm64_transition` targeting [`//platforms:android_arm64`](../platforms/BUILD.bazel) in `opt` mode, compiling C++20/C11 sources and linking with `-Wl,-z,max-page-size=16384` for 16 KB ELF `LOAD` alignment.
2. **Java & DEX Compilation**: `javac --release 11` compiles app sources against compile-only [`android-ims/stubs/`](../android-ims/stubs/), followed by `r8.jar` (`D8 --min-api 29`) to emit `classes.dex`.
3. **APK Packaging & Signing (`//android-ims:UserIms`)**: `aapt package` links manifest/framework resources, `classes.dex` is zipped in, `lib/arm64-v8a/libuims.so` is added uncompressed (`zip -0`, matching `android:extractNativeLibs="false"`), followed by `zipalign -p -f 4` and APK v3 signing/verification with `apksigner`.
4. **Magisk Module Output (`//magisk-module:userims_magisk`)**: Bundles `UserIms.apk`, [`privapp-permissions-userims.xml`](../magisk-module/system/system_ext/etc/permissions/privapp-permissions-userims.xml), [`userims-sysconfig.xml`](../magisk-module/system/system_ext/etc/sysconfig/userims-sysconfig.xml), and [`service.sh`](../magisk-module/service.sh) into [`magisk-module/userims-magisk.zip`](../magisk-module/BUILD.bazel).

### 4.2 Privileges & System Allowlists

- **Privileged Permissions ([`privapp-permissions-userims.xml`](../magisk-module/system/system_ext/etc/permissions/privapp-permissions-userims.xml))**: `MODIFY_PHONE_STATE`, `READ_PRIVILEGED_PHONE_STATE`, `READ_PRECISE_PHONE_STATE`, `REGISTER_CONNECTION_MANAGER`, and `CALL_PRIVILEGED`.
- **Sysconfig Allowlist ([`userims-sysconfig.xml`](../magisk-module/system/system_ext/etc/sysconfig/userims-sysconfig.xml))**: `<hidden-api-whitelisted-app>` and `<allow-in-power-save>`.
- **Boot Script ([`service.sh`](../magisk-module/service.sh))**: Grants `RECORD_AUDIO` and `READ_PHONE_STATE` at runtime; optionally applies a static `cmd phone ims` override when `slot.conf` is explicitly placed in the module directory, otherwise leaving slot binding dynamically managed by L1/L3 `CarrierConfig`.

### 4.3 Test & Build Commands

```bash
# 1. Host C++20 unit & E2E test suite (ASan + UBSan)
bazel test --config=asan //native/tests:all

# 2. Standalone ARM64 APK build (with zipalign & apksigner verification)
bash android-ims/build.sh

# 3. Flashable Magisk module ZIP (or: bazel build //magisk-module:userims_magisk)
bash magisk-module/build_module.sh
```
