# UserIMS

> [English](README.md) | **中文**

**纯用户态 Android VoWiFi（Wi-Fi 通话）与 IMS 协议栈** —— 单进程 `UserIms.apk`，由 C++20 `libuims.so` 驱动。

**UserIMS** 在单个特权 `system_ext` Android 应用（`org.userims.ims`）内实现了端到端的**用户态 VoWiFi** 数据面与 **3GPP IMS（`ImsService` + `SimCallManager`）** 运行时，并采用 **Bazel Bzlmod** 进行确定性构建。它将 ePDG DoH-ECS 解析器、可选 SOCKS5 UDP 中继、NAT-T IKEv2 / EAP-AKA 客户端、`lwIP`（`NO_SYS=1`）TCP/UDP/IPv4/IPv6 网络协议栈、3GPP TS 33.203 Double-ESP 引擎、多运营商兼容配置表，以及 SIP / SMS-over-IP / RTP 语音栈全部运行在应用进程的用户态 Socket 之上。

架构设计规范、开发约束与第三方依赖声明请参阅 [docs/USERIMS_DESIGN.zh.md](docs/USERIMS_DESIGN.zh.md)（[English](docs/USERIMS_DESIGN.md)）、[AGENTS.md](AGENTS.md) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 核心特性

- **单进程用户态架构**：Java 系统框架适配、进程内 Binder UICC 鉴权以及 C++20 `libuims.so` 协议栈全部运行于 `org.userims.ims` 进程内，通过标准用户态 Socket 收发流量。
- **跨运营商与代理友好传输**：内置 ePDG DNS / DoH-ECS 解析器与可选 **SOCKS5 UDP 中继**（用于 NAT-T IKEv2 `UDP/4500`），适应不同运营商网络与受限网络环境下的 Wi-Fi Calling。
- **可扩展多运营商兼容配置表**：内置运营商配置匹配引擎（`CarrierCatalog`，支持按 PLMN、IMSI/ICCID 前缀、SPN、GID1 匹配）及运行时 JSON 覆盖能力，按运营商定制 ePDG 主机名、DoH ECS 提示、IKEv2 DH/IDr 偏好、SIP 传输顺序与 IPsec 加密套件。
- **双卡按槽位隔离**：可将 **UserIMS** 绑定到指定 SIM 卡槽（`VoWiFi` + `SMS-over-IP` + `Voice`），同时让另一张卡继续使用原厂蜂窝网络与厂商 IMS。
- **单卡蜂窝射频静默**：通过 `carrierActionSetRadioEnabled` 仅对所选 VoWiFi 卡槽静默蜂窝搜网/驻网，同时保持全局飞行模式关闭，使 UICC 维持 `LOADED` 状态以完成 USIM EAP-AKA/AKA' 鉴权，并保证副卡正常在线。
- **完整原生短信与通话集成**：原生对接 **Google Messages**（`ImsSmsImplBase`，TS 24.011 / 23.040 TPDU 透传）及系统**拨号器 / InCallUI / 蓝牙音频 / 通话记录**（`SimCallManager` / `ConnectionService` + `UserImsCallAudio` 8 kHz Mono PCM16、`PCMA`/`PCMU`、RFC 3262 `100rel`/`PRACK`、RFC 4733 DTMF）。
- **宽松开源协议的 C++20 技术栈**：核心依赖均为宽松协议实现，包括 Apache-2.0（`mbedTLS`）、BSD-3-Clause（`lwIP`、`hostap` EAP-AKA、`libre`）和 MIT（`nlohmann/json`）。

## 分层架构概览

| 层级 | 组件 | 职责 |
| :--- | :--- | :--- |
| **L1 · UI 与配置** | `StatusActivity`, `UiTheme`, `UserImsPrefs`, `BootReceiver` | 自适应浅色/深色仪表盘、Direct-Boot 设备加密 `SharedPreferences`、卡槽与射频静默控制、脱敏诊断状态、开机自恢复 |
| **L2 · 系统框架** | `UserImsService`, `UserImsMmTelFeature`, `UserImsRegistration`, `UserImsSmsImpl`, `UserImsConnectionService`, `UserImsConnection`, `UserImsCallAudio` | 按卡槽隔离的 `ImsService` IWLAN 注册与 SMS-over-IP，以及 `SimCallManager` 语音通话与 8 kHz Mono PCM16 音频 |
| **L3 · 宿主桥接** | `LocalSimBridge`, `DaemonClient` | 进程内 Binder IPC（`ISub`, `IPhoneSubInfo`, `ITelephony`, `ISms`, `ICarrierConfigLoader`, `ITelecomService`）、原子化 `CarrierConfig` 覆盖、单卡射频静默、顺序事件分发 |
| **L4 · JNI 胶水** | `NativeEngine`, `native/src/jni/jni_bridge.cpp` | UTF-8 `jbyteArray` JNI 控制边界、非固定内存 PCM 流传输、`UserImsNative` Logcat 输出 |
| **L5 · 引擎运行时** | `native/src/engine/engine.cpp` | 单线程 `lwIP` 事件循环、运营商配置选择、退避重连监控器、DPD 与 SIP re-REGISTER 看门狗、串行化命令队列 |
| **L6 · 用户态协议栈** | `native/src/{core,ike,eap,net,ims}/` | 运营商配置表、ePDG DoH-ECS/DNS 解析、SOCKS5 UDP 中继、NAT-T IKEv2 + EAP-AKA/AKA'、`lwIP` `NO_SYS=1` 网络栈、3GPP TS 33.203 Double-ESP、Digest-AKAv1-MD5 SIP/SMS/RTP |

## 仓库结构

- `MODULE.bazel`、`.bazelrc`、`platforms/`、`third_party/`、`build_defs/` —— Bazel Bzlmod 依赖声明、BCR `rules_android_ndk` 工具链配置、第三方 `BUILD` 覆盖（`lwip`、`hostap`、`re`）以及 APK/Magisk Starlark 打包规则。
- `android-ims/` —— 特权应用 `org.userims.ims` Java 源码、最小编译期 `stubs/` 以及 Bazel [`BUILD.bazel`](android-ims/BUILD.bazel) / [`build.sh`](android-ims/build.sh)。
- `native/` —— 可复用的跨平台 C++20 用户态 VoWiFi/IKEv2/IMS 核心库（`libuims`）、JNI 桥接（`src/jni/`）以及主机端 ASan/UBSan 测试集（`tests/`）。
- `magisk-module/` —— Systemless `system_ext` Magisk 模块（`userims-magisk.zip`），包含 `UserIms.apk`、`privapp-permissions-userims.xml`、`userims-sysconfig.xml` 与 [`service.sh`](magisk-module/service.sh)。
- `docs/USERIMS_DESIGN.md`、`docs/USERIMS_DESIGN.zh.md`、`AGENTS.md`、`THIRD_PARTY_NOTICES.md` —— 架构设计规范（中/英文）、贡献者约束指南与第三方开源声明。

## 构建与测试

### 环境依赖

- **Bazel**：`9.3.3`（通过 Bazelisk，使用 `MODULE.bazel` Bzlmod）
- **Android NDK**：例如 `android-ndk-r27c`（`${ANDROID_NDK_HOME:-/opt/android-ndk}`）
- **Java / Android 构建工具**：JDK 11+、`r8.jar`（`${R8_JAR:-/opt/build-tools/r8.jar}`）、`aapt`、`zip`、`zipalign`、`apksigner`、`framework-res.apk`（`${FRAMEWORK_RES:-/usr/share/android-framework-res/framework-res.apk}`）

### 主机端 C++20 单元测试与端到端测试（ASan + UBSan）

```bash
bazel test --config=asan //native/tests:all
```

### 构建 ARM64 APK 与 Magisk 模块

单独构建 `android-ims/UserIms.apk`：

```bash
bash android-ims/build.sh
```

构建完整可刷入的 `magisk-module/userims-magisk.zip`：

```bash
bash magisk-module/build_module.sh
```

*（也可直接通过 Bazel 构建：`bazel build //magisk-module:userims_magisk`。）*

### 设备安装与部署

#### 方案 A：Systemless Magisk 模块（适合不重编系统镜像的已 Root 设备）

`magisk-module/userims-magisk.zip` 仅作为无侵入（Systemless）安装器使用——**UserIMS** 在运行时位于普通应用进程内，不使用 Root 权限。模块用于挂载以下三个 `system_ext` 文件和一个可选的开机便利脚本：

- `/system_ext/priv-app/UserIms/UserIms.apk` —— 将 `org.userims.ims` 安装为特权系统应用。
- [`/system_ext/etc/permissions/privapp-permissions-userims.xml`](magisk-module/system/system_ext/etc/permissions/privapp-permissions-userims.xml) —— 授予 UICC EAP-AKA 鉴权、`CarrierConfig` 覆盖、单卡射频静默与 `SimCallManager` 所需的 `signature|privileged` 电话/通话权限（`MODIFY_PHONE_STATE`、`READ_PRIVILEGED_PHONE_STATE`、`READ_PRECISE_PHONE_STATE`、`REGISTER_CONNECTION_MANAGER`、`CALL_PRIVILEGED`）。
- [`/system_ext/etc/sysconfig/userims-sysconfig.xml`](magisk-module/system/system_ext/etc/sysconfig/userims-sysconfig.xml) —— 为内部 Telephony/Telecom Binder 接口开启隐藏 API 白名单（`hidden-api-whitelisted-app`），并配置 Doze 省电白名单（`allow-in-power-save`）以维持后台 IKEv2/SIP 保活。
- [`service.sh`](magisk-module/service.sh) —— 可选的开机便利脚本，用于预先授予标准运行时权限（`RECORD_AUDIO`、`READ_PHONE_STATE`），并在存在旧版 `slot.conf` 时自动应用卡槽绑定。

安装步骤：

1. 将 `magisk-module/userims-magisk.zip` 推送到设备，通过 Magisk App 刷入或执行 `su -c "magisk --install-module /data/local/tmp/userims-magisk.zip"`。
2. 重启一次设备，使 `system_ext` 挂载 `UserIms.apk`、`privapp-permissions-userims.xml` 与 `userims-sysconfig.xml`。
3. 打开 **UserIMS** 选择目标 SIM 卡槽，按需开启单卡蜂窝射频静默，并确认授予 `RECORD_AUDIO` 权限。

#### 方案 B：直接集成到系统镜像（免 Root 运行）

如果在打包 AOSP、第三方 ROM 或 GSI 系统镜像时直接内置上述三个 `system_ext` 文件（`UserIms.apk`、`privapp-permissions-userims.xml`、`userims-sysconfig.xml`），**UserIMS** 即可在**无 Magisk、无 Root** 的环境下开箱运行。`RECORD_AUDIO` 与 `READ_PHONE_STATE` 等标准运行时权限可在打开应用时由用户正常授予，或由 ROM 通过 `default-permissions` 预先授予。

## 开源协议

`UserIMS` 基于 **Apache License 2.0**（`SPDX-License-Identifier: Apache-2.0`）开源，详见 [LICENSE](LICENSE)。
`native/`（`libuims`）中使用的第三方宽松协议开源原生依赖列表详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

---

<sub>Keywords: Android VoWiFi, Userspace VoWiFi, Wi-Fi Calling, IWLAN, ePDG, IKEv2, EAP-AKA, EAP-AKA', 3GPP TS 33.203, IPsec ESP, lwIP, SIP, SMS over IP, RTP, ImsService, SimCallManager, Dual-SIM, SOCKS5 UDP, Magisk, C++20, Bazel Bzlmod.</sub>
