# Intel BE200 硬件工程实践与离线验证说明

<p><a href="INTEL.md">English</a> | <strong>简体中文</strong></p>

`wifi/vendors/intel/bz/` 与 `bt/vendors/intel/` 实现了 WhateverAir 首个 Intel 硬件后端，直接对齐上游 Linux **`iwlwifi`（`mld/`）** 与 **`btintel`**，面向 macOS 26 Tahoe（`x86_64`）上的 **Intel Wi-Fi 7 BE200（`8086:272b`）** 及其配套 **Gale Peak2 蓝牙控制器（`8087:0036`）**。

所有 Intel 硬件实现严格隔离在 `wifi/vendors/intel/`、`wifi/targets/intel/` 与 `bt/vendors/intel/` 内（由 `tools/core/layers.py` 机械校验），完全复用公共 `wifi/protocols/`、`wifi/core/`、`wifi/bridge/`、`wifi/frontends/apple/tahoe/` 与 `bt/common/` 分层。

---

## 1. 上游对齐与固定校验输入

- **Wi-Fi 固件（`upstream/vendors/intel/be200.json`）**：按固定提交与 SHA-256 拉取 `iwlwifi-gl-c0-fm-c0-c110.ucode`；`tools/vendors/intel/ucode.py` 负责解析 TLV 段、IML 与内嵌 PNVM，内核侧仅使用纯整数 FFI。
- **蓝牙固件（`upstream/vendors/intel/be200_bt.json`）**：按固定提交与 SHA-256 拉取 Gale Peak2（`ibt-0291-0291.sfi` / `.ddc`）及 BlazarI 测试参照镜像（`ibt-0190-0291-*.sfi` / `.ddc`）。
- **Linux 参照源码（`upstream/vendors/intel/sources.json`）**：固定上游 Linux `iwlwifi`（`mld/`、`pcie/`、`fw/api/`）头文件与实现，作为寄存器时序、命令结构体与拆解顺序的唯一行为依据。

---

## 2. BE200 Wi-Fi 后端架构（`wifi/vendors/intel/bz/`、`wifi/targets/intel/`）

### A. Context Info v2 启动、分片 PNVM 与 Gen3 传输（`boot.cpp`、`transport.cpp`）
- **Context Info v2 与 ALIVE**：通过 Context Info v2（`IML` + `DRAM` + `PNVM`）启动 BE200（`hwRev=0x0472`），严格等待硬件 ALIVE 中断（`BIT(0)`）后再首次填充 RX 环（对齐 Linux `pcie/rx.c:1199`），随后下发分片 PNVM 并等待 `PNVM_INIT_COMPLETE_NTFY`。
- **16 位 TFH 硬件指针（`cfg/bz.c:23`）**：`HBUS_TARG_WRPTR` 写入完整 16 位索引（`0..65535`）而非对队列容量取模，避免第 128 条命令触发 UMAC `0x201010a3`。
- **Wide HCMD 线路规则**：将 `TB0 <= 20 B` 拆至 64 字节对齐独立缓冲区，将 legacy 组 `0x00` 改写为线路组 `0x01`，并严格串行下发全部启动配置命令（`INIT_EXTENDED_CFG` → `PHY_CONFIGURATION_CMD` → `INIT_COMPLETE` → `MCC_UPDATE_CMD` → 可选 LAR MCC 唤醒回放 → `TX_ANT_CONFIGURATION_CMD` → `BT_CONFIG` → `SOC_CONFIGURATION_CMD` → `SCAN_CFG_CMD` → `POWER_TABLE_CMD` → `MAC_CONFIG` → 常驻默认 `LINK 0` → `MAC_PM_POWER_TABLE`）。
- **MSI-X 首选与 MSI 自动回退**：`WhateverAirBE200::start()` 优先通过 `IOPCIDevice::configureInterrupts(kIOInterruptTypePCIMessagedX, 1, 1, 0)` 启用单向量 MSI-X，并在每次中断处理后 W1C `CSR_MSIX_AUTOMASK_ST_AD`（`0x2810`）重新武装；不可用时自动回退 MSI。

### B. MLD 控制面、LAR MCC 与无断言拆解（`mld.cpp`、`machine.cpp`、`board.cpp`）
- **常驻 Station `MAC 0` 与默认 `LINK 0`**：遵循 Linux `mld/mac80211.c`，空闲与扫描期间始终保持 `MAC 0` 与未激活默认 `LINK 0`（`phy_id=0xffffffff`）存活，确保未关联 UMAC 扫描引用有效链路。
- **遵循 `IEEE80211_VIF_REMOVE_AP_AFTER_DISASSOC` 的断链顺序**：先移除 RX BAID、Session Protection 与 CCMP 密钥，并发送 `MAC_CONFIG(MODIFY, is_assoc=0)` 等待 ACK，**再**执行 `TXPATH_FLUSH(0)` → 释放 TVQM 队列 → `STA_REMOVE(0)` → `LINK_CONFIG` 拆解 → `PHY_CONTEXT(REMOVE)`（根治 UMAC `0x20103311`）。
- **LAR `MCC_CHUB_UPDATE_CMD` 与休眠唤醒回放**：扫描期间暂存固件 `MCC_CHUB_UPDATE_CMD` 通知，空闲后在 `Machine::progress()` 异步回发 `MCC_UPDATE_CMD`（关联态按 `mld/mcc.c:267` 忽略 `MCC_SOURCE_WIFI`），解析 `MccUpdateRespV8Header` 记录固件确认的 `(mcc, source_id)`，休眠唤醒后在 `ZZ/GET_CURRENT` 之后、`TX_ANT_CONFIGURATION_CMD` 之前自动回放（对齐 `mld/mcc.c:175-199`）。

### C. Wi-Fi 6 HE80 数据通路（`datapath.cpp`、`scan.cpp`）
- **TX/RX Block Ack**：Station TX 聚合交由固件自治（`BlockAckPolicy::Device`，由 48 字节 `TX_RESP` v9 尾部 `ssn` 与 `BA_NOTIF` `0xc5` 回收），RX 侧支持 8 TID `RX_BAID_ALLOCATION_CONFIG_CMD`（`0x05/0x16`）、`BAR_FRAME_RELEASE`/`FRAME_RELEASE` 合成 20 字节 Compressed BAR 推进主机重排以及硬件 `DUPLICATE`/`OLD_SN` 过滤。
- **512 项 RX 环与硬件卸载**：逐 MPDU 刷新 `HostReorder`，解码 BZ v3 `rate_n_flags`（`HE80 2×2` / `VHT80` / `HT`），支持硬件单播/组播 AES-CCMP 以及公共层软件 TKIP 组播解密（兼容 `WPA/WPA2 (TKIP)` 混合模式家用路由）。
- **UMAC Scan v18**：固定 Linux 主动/被动驻留（`10 ms` / `110 ms`）、通配主动扫描 `directScan[]` 位图与 `WA_SCAN_SLICES` 关联态分片扫描。

---

## 3. 独立 Intel BE200 蓝牙模块（`bt/vendors/intel/`）

`WhateverBT-Intel-macOS26.kext` 在单个 kext 中同时集成**固件加载器（模块 A）**与**独立 Lilu Tahoe 补丁器（模块 B）**，不再依赖 `BlueToolFixup.kext` 或 `IntelBluetoothFirmware.kext`（仅需在 `Kernel → Add` 中保持 `Lilu.kext` 位于 `WhateverBT-Intel-macOS26.kext` 之前）：

- **模块 A（`be200.hpp`、`service.cpp`）**：实现 Intel TLV 版本识别、USB 控制/批量/中断管道 2 阶段 SFI/IML/DDC 固件下载、DSBR 配置及 `Bluetooth USB Host Controller` 移交。
- **模块 B（`patch/be200_tahoe.hpp`、`patch/bridge.hpp`、`patch/lilu.cpp`）**：BE200 使用标准 USB HCI 传输（`0`）与 `THIRD_PARTY_DONGLE (0)`，无需 MediaTek 的 USB SRS（`0x0b`）、BAM ID 重映射、HCI 重放或 eSCO 改写；通过 `_cs_validate_page` 挂接 **12 条页级规则**（期望掩码 `0xfff`，覆盖 11 个 4 KB 页），**零** `IOUSBHostFamily` 钩子：
  - Bit `0` `BlueToolSkipAutoUpdate`（`BlueTool`）：跳过 Broadcom 自动固件更新；
  - Bit `1` `FoundUsbDongleAllowVendor`（`bluetoothd`）：放行 `8087:0036` 等标准 USB 蓝牙控制器，保留 Apple 3.5 mm / TI 忽略过滤；
  - Bit `2` `AllowThirdPartyChipset`（`bluetoothd`）：在厂商回调注册处允许 `chipset == 0`（`THIRD_PARTY_DONGLE`）；
  - Bit `3` `FindTransportAllowExternalUsb`（`bluetoothd`）：保持标准 USB HCI（`0x00`）并绕过 NVRAM `bluetoothInternalControllerInfo` / `bluetoothExternalDongleFailed` 门控；
  - Bit `4` `FindTransportTypeUsbFallback`（`bluetoothd`）：将机型兜底传输从 PCIe（`7`）/ UART（`3`）统一改为 USB（`0`），兼容任意 SMBIOS；
  - Bit `5` `BTDeviceDestroyRestart`（`bluetoothd`）：休眠 S3 重置 XHCI 销毁活动设备时以状态 `1` 退出，由 `launchd` 干净重启 `bluetoothd`；
  - Bit `6` `FastConnectA2DPGate`（`bluetoothd`）：绕过 Intel 控制器在 W1/H1/H2 耳机上的 Fast-Connect `HCI_Read_Clock` 失败；
  - Bits `7–11`（`EnableExtendedLeEventMask`、`EnableExtendedScanning`、`EnableExtendedAdvertising`、`EnableEnhancedConnections`、`AlwaysSetExtAdvRandomAddr`）：为 BT 5.4 BE200 开启完整 BT 5.x Extended LE 事件掩码、Extended Scanning（`0x2041`/`0x2042`，消除传统 `LE_Scan STATUS 718` 无限重启循环）、Extended Advertising 广播集（消除 Broadcom `LE_InitMultipleAdvertising STATUS 152`）、Extended Create Connection（`0x2043`）以及广播使能前的 `0x2035` 随机地址下发。
- 复用公共 `bt/common/patch/{rules.hpp,page_store.hpp}`（APFS 清洁页只读保护、代码签名重校验前还原原页、`0xe9` 路由冲突检测、零 RIP 相对改写字节、仅依赖 9 个最小 Lilu 符号）。

---

## 4. 诚实验证边界

| 模块 / 能力 | 离线验证（`build.py test --vendor intel`） | 实机验证（BE200 @ Tahoe 26.x `x86_64`） |
| --- | :---: | :---: |
| **Wi-Fi 启动、扫描、WPA2 / 混合 TKIP 组播、HE80 2×2** | ✅ 11/11 并行阶段全过（ASan/UBSan、hostap RSN、AWDL 语料） | ✅ 已验证：5 GHz HE80 2×2 MCS 11（`txMbps=1200`），实测下载 786 Mbps / 上传 105–121.5 Mbps，`failures=0`、`umacErrValid=0` |
| **Wi-Fi 休眠 / 唤醒恢复** | ✅ 已通过（含 LAR MCC 唤醒回放与 2/2 变异全杀） | ✅ 已实机验证：S3 休眠/唤醒 + LAR MCC 唤醒回放（`boots=2`、`country="CN"`、ch 149 HE80 2×2、`failures=0`、`dataFailed=0`、`umacErrValid=0`，唤醒 `0.43 s` 就绪 / `2.18 s` IPv4） |
| **蓝牙固件加载器（`8087:0036`）** | ✅ Gale Peak2 + BlazarI 仿真 + 11/11 加载器变异全杀 | ✅ 已实机验证（`Stage="ready"`、`RetryCount=0`、`DownloadedBlocks=3955`、`bluetoothd_interfaces=[0, 1]`） |
| **独立蓝牙补丁器（去除 `BlueToolFixup`）** | ✅ 12/12 宿主 Tahoe 25 二进制唯一匹配、ASan/TSan、21/21 补丁变异全杀、335/335 KC+Lilu 符号闭合 | ✅ 已实机验证（`8BE088E8`，禁用 `BlueToolFixup.kext`）：`PatchAppliedMask=0xfff`（12/12）、`RouteConflicts=0`、`PatchedPages=11`，A2DP/HFP/AVRCP 蓝牙耳机、开关蓝牙与 S3 休眠唤醒 `BTDeviceDestroyRestart`（`runs=2` 干净重启恢复）全部通过 |
| **AWDL / AirDrop 对等数据（P3）** | 🟡 未关联 ROC 发现已通过；`bindPeer` 诚实拒绝 | 🧭 规划中（P3，最后阶段） |
