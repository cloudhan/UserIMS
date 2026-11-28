# UserIMS 系统架构设计

[English](USERIMS_DESIGN.md) | 中文

UserIMS 将完整的 VoWiFi（IKEv2/IPsec + IMS SIP/SMS/RTP）协议栈直接嵌入单个系统特权应用 [`UserIms.apk`](../android-ims/)（C++20 原生引擎 [`libuims.so`](../native/)）中，通过纯用户态网络栈与 Android 原生 `ImsService` / `SimCallManager` 框架深度集成，在保持双卡独立共存的前提下，为选定卡槽提供原生的 Google Messages 短信与系统拨号盘通话能力。

---

## 1. 总体架构与核心不变量

### 1.1 设计背景：为什么仅覆写 `CarrierConfig` 无法通用连通原生 VoWiFi

`CarrierConfig` 本质上只是 **Android Framework 层的策略开关与路由配置**（决定系统界面是否显示 Wi-Fi 通话选项、是否允许在 IWLAN 上注册 IMS/SMS 等），它本身并不包含 ePDG 解析、IKEv2 协商、IPsec 隧道与 IMS SIP 协议栈。原生 VoWiFi 依赖底层闭源执行机制，仅修改 `CarrierConfig` 只有在“底层 MBN 与 Vendor 组件已经完全就绪、仅被上层软开关隐藏”的设备上才能直接连通；在缺少对应运营商适配或受限网络环境中往往无法工作。

Android 平台原生 VoWiFi 主要有两类底层实现形态：

1. **经典基带主导架构（Modem + MBN 黑盒）**
   - 上层 Android 通过 `CarrierConfig` 开启功能后，仅能经由厂商守护进程（如高通侧 `cnd` / `imsdatadaemon`）向基带通知“WFC 已启用且 Wi-Fi 已连接”的状态意图。
   - **真正拥有建链决策权并执行协议的是 Modem 固件**：基带按 SIM 卡 `MCC/MNC/GID1` 加载 EFS 分区中的运营商 MBN 配置；若 MBN 缺失或版本不匹配，Modem 会直接忽略上层开关，不会发起 ePDG DNS 查询或 IKEv2 报文。即使 MBN 放行，其加密套件、DNS 解析与重连策略也封闭在 Modem/Vendor 侧，无法经由应用层代理（如 SOCKS5）或定制 DNS（如 DoH-ECS / 多 IP 故障转移）介入。
2. **Android 11+ AP 侧 `Iwlan` + 闭源 IMS 架构**
   - `packages/services/Iwlan` 将 ePDG DNS、IKEv2 与内核 XFRM IPsec 隧道上收到了 AP 侧系统服务中，依据 `CarrierConfig` 里的 `iwlan.*` 键值建链；但 **IMS SIP 协议栈、语音 DSP 通路与部分运营商准入/策略门控**依然耦合在厂商闭源 IMS 服务与基带中，仍依赖芯片 Vendor 接口。

| 对比维度 | 原生栈（Modem+MBN / `Iwlan`） | UserIMS 用户态接管架构 |
| :--- | :--- | :--- |
| **协议执行主体** | 闭源基带（MBN）或 Vendor IMS + 内核 XFRM | 用户态 C++20 协议栈（`lwIP` + `mbedTLS` + `hostap` + `libre` + 3GPP ESP/IMS） |
| **基带 MBN / Vendor 依赖** | 强依赖；缺 MBN 或 Vendor 能力即无法建链 | 独立于基带 VoWiFi/IMS；Modem 与系统仅承担 UICC EAP-AKA 透传与原生 UI 接入 |
| **网络容错与代理能力** | 直连为主，难以自定义 DNS 或 SOCKS5 出口 | 内置系统 DNS + DoH-ECS 解析、多 IP ePDG Failover 与可选 SOCKS5 UDP 出口 |
| **多运营商兼容适配** | 固化于 EFS MBN 或系统 OTA CarrierConfig | 内置 `CarrierCatalog` 匹配（PLMN/IMSI/ICCID/SPN/GID1）并支持运行时 JSON 覆写 |
| **单卡静默与双卡独立共存** | 部分平台关闭目标卡射频后会连带影响原厂 VoWiFi | 目标卡可单卡关闭蜂窝搜网（`carrierActionSetRadioEnabled`），仅凭 UICC 通电鉴权与 Wi-Fi/副卡网络独立运行 |

> 因此，在 UserIMS 中覆写 `CarrierConfig` 的真实作用**不是唤醒闭源基带协议栈**，而是明确通知 Android Framework：**将选定卡槽的 MMTEL 与 `SimCallManager` 路由交由 `org.userims.ims` 接管，并声明该卡槽允许在 IWLAN 上收发 3GPP IMS 短信。**

### 1.2 系统总览

系统运行时仅包含一个应用进程 `org.userims.ims`（`system_ext` 特权应用），由上至下严格划分为 **L1 – L6** 六个职责单一的层次：

```mermaid
flowchart TB
    SYS_APP["Android 原生应用层<br/>Google Messages / Dialer / InCallUI / 蓝牙音频"]
    SYS_FW["Android 系统框架服务<br/>Telephony · ImsResolver · TelecomService · AudioFlinger"]

    subgraph L1["L1 · 交互与持久化配置层"]
        UI["StatusActivity + UiTheme<br/>(自适应深浅色 · 槽位管理 · 脱敏诊断)"]
        PREFS["UserImsPrefs<br/>(Direct-Boot DE 加密无关存储)"]
        BOOT["BootReceiver<br/>(开机恢复槽位配置与单卡静默)"]
    end

    subgraph L2["L2 · Android 框架接入与单卡隔离层"]
        IMS_SVC["UserImsService / UserImsMmTelFeature<br/>UserImsRegistration / UserImsSmsImpl<br/>(IWLAN 注册状态 + SMS-over-IMS)"]
        CONN_SVC["UserImsConnectionService / UserImsConnection<br/>UserImsCallAudio<br/>(SimCallManager 语音接管 + 低延迟 PCM)"]
    end

    subgraph L3["L3 · 进程内宿主桥接与射频控制层"]
        DC["DaemonClient<br/>(状态聚合 · 切卡调度 · 顺序事件分发)"]
        LSB["LocalSimBridge<br/>(ISub / IPhoneSubInfo / ITelephony / ISms /<br/>ICarrierConfigLoader / ITelecomService)"]
    end

    subgraph L4["L4 · JNI 边界层 (libuims.so)"]
        JNI_J["NativeEngine.java"]
        JNI_C["native/src/jni/jni_bridge.cpp"]
    end

    subgraph L5["L5 · 引擎监督与调度层"]
        ENG["Engine (native/src/engine/engine.cpp)<br/>(单线程 lwIP 驱动 · 退避重连 · DPD · SIP 续期 · 命令队列)"]
    end

    subgraph L6["L6 · C++20 用户态协议栈"]
        CORE["core: CarrierCatalog · Crypto (mbedTLS)"]
        NET["net/ike/eap: DoH-ECS · SOCKS5 · IKEv2 · hostap EAP-AKA · TunnelSession · lwIP NO_SYS=1"]
        IMS["ims: TS 33.203 Double-ESP · libre SIP · SmsSession · CallManager · G.711/DTMF RTP"]
    end

    UICC["物理 SIM / eSIM UICC<br/>(目标卡保持 LOADED，支持 EAP-AKA)"]
    CELL_MODEM["蜂窝基带子系统<br/>(目标卡可单卡射频静默 · 副卡保持正常蜂窝)"]
    EPDG["运营商 ePDG & IMS Core"]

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

### 1.3 核心架构不变量

1. **单进程纯用户态运行**：Java 控制面、进程内 Binder IPC 与 C++20 协议栈（[`libuims.so`](../native/BUILD.bazel)）均运行于 `org.userims.ims` 同一进程内，全部 IP 分组与双层 ESP 加解密均在用户态内存中由标准 Socket 完成；原生 `lwIP`（`NO_SYS=1`）严格单线程运行在 `Engine` 监督线程上，所有控制操作经由 `PostSessionTask` 投递。
2. **Permissive 开源许可约束**：`native/` 下全部第一方代码采用 **Apache-2.0**（含 `SPDX-License-Identifier: Apache-2.0`），第三方依赖仅选用宽松许可证实现（`mbedTLS` Apache-2.0、`lwIP` / `hostap` EAP-AKA / `libre` BSD-3-Clause、`nlohmann/json` MIT）。
3. **严格单卡作用域（双卡共存）**：UserIMS 仅绑定用户在 UI 选定的单一 SIM 卡槽（`target_slot`），未选定的 SIM 卡保留系统默认 IMS 实现与原厂蜂窝链路。
4. **单卡蜂窝无线电静默**：在不开启全局飞行模式的前提下，通过运营商级单槽位射频控制接口静默目标卡的蜂窝扫描与附着，保留 UICC 通电鉴权且完全不影响机内另一张 SIM 卡的蜂窝通信。

---

## 2. 逐层架构拆解

### 2.1 L1 · 交互与持久化配置层

| 组件 | 源文件 | 核心职责 |
| :--- | :--- | :--- |
| `StatusActivity` | [`StatusActivity.java`](../android-ims/src/org/userims/ims/StatusActivity.java) | 主控仪表盘：全局 VoWiFi 启停总开关、连接状态主卡、能力胶囊、双卡状态与单卡静默管理、敏感字段脱敏切换、ePDG/SOCKS5 配置弹窗及诊断日志导出 |
| `UiTheme` | [`UiTheme.java`](../android-ims/src/org/userims/ims/UiTheme.java) | 自适应浅色/深色配色与圆角卡片构建器，按 `UI_MODE_NIGHT_MASK` 同步切换窗口主题及系统状态栏/导航栏明暗图标 |
| `UserImsPrefs` | [`UserImsPrefs.java`](../android-ims/src/org/userims/ims/UserImsPrefs.java) | 使用 `createDeviceProtectedStorageContext()` 存储 `target_slot`、`target_iccid`、`vowifi_enabled`、`radio_silence_enabled`、`epdg_override`、`socks5_proxy`、`sensitive_revealed`，确保解锁前直接启动即可读取 |
| `BootReceiver` | [`BootReceiver.java`](../android-ims/src/org/userims/ims/BootReceiver.java) | 监听 `LOCKED_BOOT_COMPLETED` 与 `BOOT_COMPLETED`，异步触发 [`DaemonClient`](../android-ims/src/org/userims/ims/DaemonClient.java) 启动，在 SIM 就绪后补齐目标卡 `CarrierConfig` 与持久化的单卡射频静默 |

---

### 2.2 L2 · Android 框架接入与单卡隔离层

Android Telephony 在缺乏支持 IWLAN 的调制解调器数据服务时，会将语音服务状态与蜂窝状态合并并在未驻网时中断纯 `ImsService` 语音呼叫。L2 层将短信与语音拆分为两条独立但以卡槽锚定的框架通道：

1. **短信与 IWLAN 注册状态（`ImsService`）**：
   - [`UserImsService.java`](../android-ims/src/org/userims/ims/UserImsService.java) 监听系统默认网络切换（`ConnectivityManager.NetworkCallback` 防抖重连），按槽位维护 `MmTelFeature`、[`UserImsRegistration`](../android-ims/src/org/userims/ims/UserImsRegistration.java) 与 [`UserImsSmsImpl`](../android-ims/src/org/userims/ims/UserImsSmsImpl.java)。
   - [`UserImsMmTelFeature.java`](../android-ims/src/org/userims/ims/UserImsMmTelFeature.java) 仅声明 `CAPABILITY_TYPE_SMS`（掩码 `8`），向框架上报 `REGISTRATION_TECH_IWLAN` 与关联 MSISDN。
   - **单卡隔离约束**：`ImsService` 仅对 `slotId == targetSlot` 的控制器同步已注册状态和投递短信事件；[`UserImsSmsImpl`](../android-ims/src/org/userims/ims/UserImsSmsImpl.java) 在 `sendSms()` 与 `deliverEvent()` 入口拒绝非目标槽位请求；非目标槽位维持未绑定或已注销态。

2. **原生通话接管与低延迟音频（`SimCallManager` + `ConnectionService`）**：
   - [`UserImsConnectionService.java`](../android-ims/src/org/userims/ims/UserImsConnectionService.java) 与 [`UserImsConnection.java`](../android-ims/src/org/userims/ims/UserImsConnection.java) 承接原生拨号盘去电、来电（`TelecomManager.addNewIncomingCall`）、DTMF、静音与挂断状态映射。
   - **去/来电隔离**：去电创建前比对请求的 `PhoneAccountHandle` ID 与 `targetSubId` / `targetIccid`；非目标 SIM 卡发起的去电直接返回 `CONNECTION_MANAGER_NOT_SUPPORTED`，由 Telecom 按默认规则交还原生蜂窝 `TelephonyConnectionService`；来电则精确匹配目标卡槽的 PSTN `PhoneAccountHandle` 写入对应通话记录。
   - [`UserImsCallAudio.java`](../android-ims/src/org/userims/ims/UserImsCallAudio.java) 在 `USAGE_VOICE_COMMUNICATION` + `PERFORMANCE_MODE_LOW_LATENCY` 下驱动 8 kHz Mono PCM16 双向音频流，并按可用情况挂载硬件 `AcousticEchoCanceler` 与 `NoiseSuppressor`。

---

### 2.3 L3 · 进程内宿主桥接与射频控制层

[`LocalSimBridge.java`](../android-ims/src/org/userims/ims/LocalSimBridge.java) 运行在拥有特权权限与 Hidden API 白名单的同一进程内，直接通过 `ServiceManager` 获取并调用 `ISub`、`IPhoneSubInfo`、`ITelephony`、`ISms`、`ICarrierConfigLoader` 与 `ITelecomService` Binder 代理：

1. **槽位严格解析与双卡枚举**：
   - `resolveActiveSubscription()` 优先读取已选定的 `targetSlot`，仅匹配该槽位对应的 `SubscriptionInfo`，**目标槽空卡时直接报错，绝不静默回退到另一张 SIM 卡**。
   - `listSimSlots()` 汇总物理槽位状态、`subId`、PLMN、`getRadioPowerState()`、`getRadioPowerOffReasons()` 与 `getBoundImsServicePackage()` 供 UI 展示。

2. **统一 `CarrierConfig` 覆盖与三步 `SimCallManager` 注册**：
   - 因为 `ICarrierConfigLoader.overrideConfig(subId, bundle, persistent)` 为整包替换而非增量合并，[`LocalSimBridge`](../android-ims/src/org/userims/ims/LocalSimBridge.java) 通过 `applyUnifiedCarrierConfig()` 原子合并写入以下键：
     - WFC 开关与仅 Wi-Fi 策略（`carrier_wfc_ims_available_bool`、`carrier_default_wfc_ims_mode_int=1`、`carrier_wfc_supports_wifi_only_bool` 等）；
     - `imssms.*`（支持基于 IWLAN/LTE 的 3GPP IMS 短信）；
     - `config_ims_mmtel_package_override_string = "org.userims.ims"`（促使 `ImsResolver` 仅将当前 `subId` 所在槽位绑定至 UserIMS，切卡时 `clearCarrierConfig(oldSubId)` 即可将旧槽位还原给系统默认 IMS）；
     - `default_sim_call_manager_string`（VoWiFi 就绪时指向 `UserImsConnectionService`）。
   - `PhoneAccount` 采用 `registerPhoneAccount -> enablePhoneAccount(true) -> registerPhoneAccount` 三步调用，确保 Telecom 与 Telephony 稳定刷新语音服务可用状态。

3. **单卡蜂窝无线电静默机制**：
   - 调用 `ITelephony.carrierActionSetRadioEnabled(subId, !silence)`（仅依赖 `MODIFY_PHONE_STATE` 且内部仅作用于目标 `Phone` 的 `CarrierActionAgent`，对未提供该方法的环境回退至 `setRadioForSubscriber`）。
   - 该机制向目标 `Phone` 写入 `RADIO_POWER_REASON_CARRIER (2)`，使该槽位调制解调器进入 `RADIO_POWER_OFF` 并停止一切蜂窝搜网/驻网尝试；与此同时，**物理 UICC 保持供电且为 `LOADED` 状态**，USIM `EAP-AKA` 挑战可正常运行，机内另一张 SIM 卡继续保持完整的蜂窝语音、短信与数据能力。

4. **引擎调度器（[`DaemonClient.java`](../android-ims/src/org/userims/ims/DaemonClient.java)）**：
   - 协调 `UserImsPrefs`、`LocalSimBridge` 与 `NativeEngine` 的生命周期，提供线程安全的切卡切换（自动还原旧卡射频与 `CarrierConfig`）、配置热重启、单线程 `ExecutorService` 顺序事件派发与最多 60 条的内存诊断日志环。

---

### 2.4 L4 · JNI 边界层

[`NativeEngine.java`](../android-ims/src/org/userims/ims/NativeEngine.java) 与 [`jni_bridge.cpp`](../native/src/jni/jni_bridge.cpp) 构成 Java 与 `lib/arm64-v8a/libuims.so` 之间的双向通道（共导出 `JNI_OnLoad` + 14 个 `NativeEngine` JNI 方法）：

- **原始 UTF-8 `jbyteArray` 传输**：全部控制 JSON、号码及短信载荷统一经 `jbyteArray` 传递（不使用 Modified UTF-8 的 `NewStringUTF` / `GetStringUTFChars`），避免非 ASCII 与 Emoji 编码问题。
- **不固定 Java 堆的音频搬运**：`nativeReadCallPcm` / `nativeWriteCallPcm` 使用 `GetByteArrayRegion` / `SetByteArrayRegion` 在栈上缓冲区与原生 `CallManager` 之间搬运 PCM 帧，由外围 `Engine` 监督线程单线程驱动 `lwIP`。
- **线程安全与有序停机**：`nativeStart` 在 `JniHostBridge` 中缓存全局引用与方法 ID；`nativeStop` 调用 `Engine::Stop()` 排空活跃音频读句柄与 `CallManager::CloseAll()`、注销 `SimCallManager`、销毁 `LwipNetstack` 后才释放 `HostBridge` 全局引用；原生日志统一输出至 `UserImsNative` logcat。

| 接口方向 | 主要入口 | 说明 |
| :--- | :--- | :--- |
| Java -> Native | `nativeStart` / `nativeStop` / `nativeGetStateJson` / `nativeTriggerReconnect` | 引擎启停（传入可选 `epdg` / `socks5` / `carrier_profiles`）、状态快照、切网重连 |
| Java -> Native | `nativeSendRawSms` / `nativeAckSms` | 发送原始 3GPP `SMS-SUBMIT` TPDU；确认入站短信/状态报告 |
| Java -> Native | `nativeDialCall` / `nativeAnswerCall` / `nativeHangupCall` / `nativeSendDtmf` | 呼叫信令控制与 RFC 4733 DTMF 发送 |
| Java -> Native | `nativeOpenCallMedia` / `nativeReadCallPcm` / `nativeWriteCallPcm` / `nativeCloseCallMedia` | 分配独立媒体句柄、双向 8 kHz PCM16 读写及安全关闭唤醒 |
| Native -> Java | `onHostCall(path, bodyUtf8)` | 同步调用 `/identity`、`/aka`、`/radio`、`/telecom/sim-call-manager` |
| Native -> Java | `onEngineEvent(eventType, payloadUtf8)` | 异步推送 `state`、`sms_received`、`sms_status_report`、`call_incoming`、`call_state` |

---

### 2.5 L5 · 引擎监督与调度层

[`engine.h`](../native/include/uims/engine.h) 与 [`engine.cpp`](../native/src/engine/engine.cpp) 在跨平台 C++20 中实现完整的生命周期监督：

- **异步监督状态机**：按 `idle -> starting -> sim_ready -> epdg_resolving -> ike_connecting -> ims_registering -> registered` 推进；异常时采用指数退避（`2s` 起步，上限 `30s`）恢复，网络变化回调触发 `TriggerReconnect()` 时立即中断当前退避重建。
- **单线程 `lwIP` 串行命令队列**：所有来自 Java Binder 的 SMS（`SendRawSms`）与通话信令（`DialCall` / `AnswerCall` / `HangupCall` / `SendDtmf` / `WriteCallPcm`）统一经 `PostSessionTask` 投递给监督线程在 `DrainCommands` 中串行执行，避免多线程竞争原始 `lwIP` 状态机。
- **DPD 与 IMS 续期看门狗**：维持 IKEv2 DPD 检测（45s 空闲探测、10s 重试、3 次超时重连）、`CREATE_CHILD_SA`（回复 `TEMPORARY_FAILURE` 并触发重连）、入站 `OPTIONS`/`NOTIFY` 响应，以及按服务器授权 `Expires` 一半周期执行 SIP `REGISTER` 续期；就绪时自动发送 `RP-SMMA` 刷新离线积压短信并优先使用来自 `/identity` 的 `sim.smsc`（或运营商配置覆写值）。

---

### 2.6 L6 · C++20 纯用户态协议栈

1. **多运营商兼容目录与加密原语（[`native/src/core/`](../native/src/core/)）**：
   - [`carrier_profile.cpp`](../native/src/core/carrier_profile.cpp) 提供 `CarrierCatalog`：内置主流运营商配置并支持通过 `version: 1` JSON 动态覆写/追加，按 `PLMN`（兼容 5/6 位 MNC）、`IMSI` 前缀、`ICCID` 前缀、`SPN` 与 `GID1` 前缀评分匹配，控制 ePDG 域名、DoH ECS 子网提示、IKEv2 `IDr` / 传统 DH 组偏好 / EAP-AKA'、P-CSCF IPv6 优先级、USIM vs ISIM、SIP 传输顺序（`tcp-first` / `udp-first` / `tcp-only` / `udp-only`）、`SecurityMode`、IPsec 加密算法集合、注册有效期与 `User-Agent` / `P-Access-Network-Info`。
   - [`crypto.cpp`](../native/src/core/crypto.cpp) 基于 `mbedTLS` 封装 AES-CBC、AES-GCM、AES-XCBC、HMAC-SHA1/256/384、3DES-CBC、MD5 与 `ctr_drbg` CSPRNG。
2. **ePDG 解析与传输代理（[`native/src/net/`](../native/src/net/)）**：
   - [`epdg_resolver.cpp`](../native/src/net/epdg_resolver.cpp) 结合系统 DNS 与 TLS DoH-ECS 解析，自动过滤并回退处理特殊/污染地址，支持多候选 IP 故障转移与标准 `3gppnetwork.org` ePDG FQDN 衍生。
   - [`socks5_udp.cpp`](../native/src/net/socks5_udp.cpp) 实现 RFC 1928 SOCKS5 UDP 封装中继，支持 IPv4 与 IPv6 目标。
3. **IKEv2、EAP-AKA 与用户态 `lwIP` 隧道（[`native/src/ike/`](../native/src/ike/)、[`native/src/eap/`](../native/src/eap/)、[`native/src/net/`](../native/src/net/)）**：
   - [`initiator.cpp`](../native/src/ike/initiator.cpp) 与 [`eap_aka_peer.cpp`](../native/src/eap/eap_aka_peer.cpp) 实现完整的 NAT-T（`UDP/4500`）IKEv2 协商与 `hostap` EAP-AKA/AKA' 状态机，下发 `CP(CFG_REQUEST)` 获取内网 IPv4/IPv6 与 `P_CSCF_IP4/IP6_ADDRESS`。
   - [`lwip_stack.cpp`](../native/src/net/lwip_stack.cpp) 与 [`tunnel_session.cpp`](../native/src/net/tunnel_session.cpp) 在纯用户态运行 `lwIP` `NO_SYS=1` 协议栈，完成外层 SWu ESP（RFC 4303 + UDP NAT-T `0x00000000` 解复用）与 `lwIP` netif 收发闭环。
4. **IMS 安全联盟、SIP 短信与语音媒体（[`native/src/ims/`](../native/src/ims/)）**：
   - [`transport_esp.cpp`](../native/src/ims/transport_esp.cpp) 与 [`security.cpp`](../native/src/ims/security.cpp) 实现 3GPP TS 33.203 4-SA `TransportEspTable`（Double-ESP 内层传输模式，`null` / `aes-cbc` / `des-ede3-cbc` + `hmac-md5-96` / `hmac-sha-1-96`）与 Digest-AKAv1-MD5。
   - [`ims_client.cpp`](../native/src/ims/ims_client.cpp)、[`sms_session.cpp`](../native/src/ims/sms_session.cpp)、[`call_session.cpp`](../native/src/ims/call_session.cpp)、[`rtp_media.cpp`](../native/src/ims/rtp_media.cpp) 与 [`libre_bridge.cpp`](../native/src/ims/libre_bridge.cpp) 基于 `libre` 实现 SIP `REGISTER`、TS 24.011 / 24.341 无限制 TPDU 短信透传（MO `RP-DATA` / 入站 `RP-ACK` / MT GSM-7 & UCS-2 与 UDH 解码）、语音通话（含 RFC 3262 `100rel`/`PRACK`）以及双向 G.711 `PCMA`/`PCMU` + RFC 4733 DTMF RTP 媒体流。

---

## 3. 端到端关键业务流程

### 3.1 开机冷启动、单卡绑定与静默上电流程

```mermaid
sequenceDiagram
    autonumber
    participant Boot as "BootReceiver / 系统调度"
    participant Tel as "Telephony & Telecom"
    participant App as "UserIms (L1-L3)"
    participant Nat as "libuims.so (L4-L6)"
    participant Net as "ePDG & IMS Core"

    Boot->>App: onReceive(LOCKED_BOOT / BOOT_COMPLETED) -> start()
    App->>App: 读取 UserImsPrefs (target_slot, radio_silence)
    App->>Tel: applyUnifiedCarrierConfig(targetSubId) 仅绑定目标卡槽 MMTEL
    opt 用户已开启单卡无线电静默
        App->>Tel: ITelephony.carrierActionSetRadioEnabled(targetSubId, false)
        Note over Tel: 目标卡蜂窝 RADIO_POWER_OFF (Reason=CARRIER)<br/>UICC 保持 LOADED，副卡蜂窝正常搜网
    end
    Tel->>App: 仅针对目标卡槽 bind UserImsService
    App->>Nat: NativeEngine.start(HostBridge, {"dataplane":"netstack"})
    Nat->>App: onHostCall("/identity") -> 读取 SIM 身份/SPN/GID1/SMSC
    Nat->>Nat: CarrierCatalog::Match() 选定运营商兼容配置
    Nat->>Net: ePDG DoH/DNS 解析 + IKE_SA_INIT (NAT-T UDP:4500)
    Nat->>App: onHostCall("/aka") -> 目标卡 USIM EAP-AKA
    Net-->>Nat: 下发内网 IP 与 P-CSCF 地址
    Nat->>Net: 经 lwIP + Double-ESP 完成 SIP REGISTER
    par 就绪同步
        Nat->>Net: RP-SMMA 触发离线积压短信下发
    and 语音路由器就绪
        Nat->>App: onHostCall("/telecom/sim-call-manager", available=true)
        App->>Tel: 合并写入 CarrierConfig + 三步注册 PhoneAccount
    and 短信框架就绪
        Nat-->>App: onEngineEvent("state", registered=true)
        App->>Tel: 仅在 targetSlot 上报 onRegistered(IWLAN) + CAPABILITY_TYPE_SMS
    end
```

### 3.2 原生短信与原生语音介质链路

```mermaid
sequenceDiagram
    autonumber
    participant User as "原生短信 / 拨号盘 / InCallUI"
    participant FW as "Telephony / TelecomService"
    participant L23 as "L2-L3 (SmsImpl / Connection / CallAudio)"
    participant Nat as "L4-L6 (JNI + Engine + lwIP/IMS)"
    participant Net as "IMS Core / 媒体网关"

    alt 去向短信 (MO SMS)
        User->>FW: 发送短信
        FW->>L23: UserImsSmsImpl.sendSms(tpdu)
        L23->>Nat: nativeSendRawSms -> 校验目标槽位并投递至监督线程
        Nat->>Net: SIP MESSAGE (Double-ESP over lwIP)
        Net-->>Nat: 202 Accepted (+ 入站 RP-ACK)
        Nat-->>L23: 返回 accepted=true -> onSendSmsResultSuccess()
    else 来向短信 (MT SMS)
        Net-->>Nat: SIP MESSAGE (RP-DATA)
        Nat-->>L23: onEngineEvent("sms_received")
        L23->>FW: onSmsReceived() -> acknowledgeSms()
        L23->>Nat: nativeAckSms -> 确认并按 P-Asserted-Identity 回发 RP-ACK
    end

    alt 去电 / 来电 (Voice Call + Direct PCM)
        User->>FW: 发起去电 (或 Net-->>Nat: 来电 INVITE -> addNewIncomingCall)
        FW->>L23: onCreateOutgoing/IncomingConnection
        L23->>Nat: nativeDialCall / nativeAnswerCall -> SIP INVITE / 100rel PRACK / 200 OK
        Nat-->>L23: onEngineEvent("call_state", media_ready=true)
        L23->>Nat: nativeOpenCallMedia(callId) -> 分配媒体句柄
        L23<-->Nat: nativeReadCallPcm / nativeWriteCallPcm (20ms 8kHz PCM16 <-> G.711 RTP)
        User->>L23: 挂断 -> nativeHangupCall + nativeCloseCallMedia -> setDisconnected()
    end
```

---

## 4. 构建系统、权限模型与测试体系

### 4.1 Bazel Bzlmod 构建流水线

全仓基于 [`MODULE.bazel`](../MODULE.bazel)（`rules_cc` + BCR `rules_android_ndk` + `mbedtls` + `nlohmann_json`，配合 [`third_party/`](../third_party/) 中的 `lwip` / `hostap` / `re` 覆盖规则）统一构建：

1. **ARM64 原生共享库（`//native:libuims.so`）**：由 [`build_defs/android_packaging.bzl`](../build_defs/android_packaging.bzl) 中的 `_android_arm64_transition` 自动切换至 [`//platforms:android_arm64`](../platforms/BUILD.bazel) 与 `opt` 模式编译 C++20/C11 代码，链接开启 `-Wl,-z,max-page-size=16384`（满足 16 KB ELF `LOAD` 页对齐）。
2. **Java 与 DEX 编译**：`javac --release 11` 基于 [`android-ims/stubs/`](../android-ims/stubs/) 编译应用源码 -> `r8.jar` (`D8 --min-api 29`) 生成 `classes.dex`。
3. **APK 封装与签名（`//android-ims:UserIms`）**：`aapt package` 打包清单与框架引用 -> 写入 `classes.dex` -> `zip -0` 无压缩写入 `lib/arm64-v8a/libuims.so`（配合 `android:extractNativeLibs="false"` 实现直接 `mmap` 加载）-> `zipalign -p -f 4` -> `apksigner` v3 签名并验证。
4. **Magisk 模块输出（`//magisk-module:userims_magisk`）**：封装 `UserIms.apk`、[`privapp-permissions-userims.xml`](../magisk-module/system/system_ext/etc/permissions/privapp-permissions-userims.xml)、[`userims-sysconfig.xml`](../magisk-module/system/system_ext/etc/sysconfig/userims-sysconfig.xml) 与 [`service.sh`](../magisk-module/service.sh) 生成 [`magisk-module/userims-magisk.zip`](../magisk-module/BUILD.bazel)。

### 4.2 系统权限与白名单清单

- **特权权限（[`privapp-permissions-userims.xml`](../magisk-module/system/system_ext/etc/permissions/privapp-permissions-userims.xml)）**：`MODIFY_PHONE_STATE`、`READ_PRIVILEGED_PHONE_STATE`、`READ_PRECISE_PHONE_STATE`、`REGISTER_CONNECTION_MANAGER`、`CALL_PRIVILEGED`。
- **Sysconfig 白名单（[`userims-sysconfig.xml`](../magisk-module/system/system_ext/etc/sysconfig/userims-sysconfig.xml)）**：`<hidden-api-whitelisted-app>` 与 `<allow-in-power-save>`。
- **开机脚本（[`service.sh`](../magisk-module/service.sh)）**：自动授予 `RECORD_AUDIO` 与 `READ_PHONE_STATE` 运行时权限；若模块目录存在显式 `slot.conf` 则附加静态 shell IMS 覆盖，默认情形由 L1/L3 持久化 `CarrierConfig` 动态管理槽位绑定。

### 4.3 单元测试与编译校验

```bash
# 1. C++20 主机单元与端到端测试套件（ASan + UBSan）
bazel test --config=asan //native/tests:all

# 2. 独立构建 ARM64 APK（并校对 zipalign 与 apksigner）
bash android-ims/build.sh

# 3. 构建完整可刷入的 Magisk 模块 ZIP（或直接运行 bazel build //magisk-module:userims_magisk）
bash magisk-module/build_module.sh
```
