# macOS 26 原生蓝牙栈与 WhateverBT 技术内幕

<p><a href="BLUETOOTH.md">English</a> | <strong>简体中文</strong></p>

**WhateverBT** 让第三方 USB 蓝牙控制器在**零必填 `boot-args`** 的前提下直接接入 macOS 26 Tahoe 原生蓝牙栈，同时打通隔空投送 / 接力所需的 BLE 扩展广播以及芯片侧 **16 kHz mSBC 宽带语音通话**，且不依赖也不应混用 `BlueToolFixup`、`IntelBluetoothFirmware` 等旧补丁。

---

## 1. 两层多厂商架构（`bt/`）

```text
bt/
├── common/                 # 厂商无关公共底座（由 tools/core/layers.py 机械守边界）
│   ├── hci.hpp             # 标准 HCI 控制定义与移交校验
│   ├── usb.hpp             # IOKit IOUSBHost 控制/中断传输封装
│   └── patch/
│       ├── rules.hpp       # 页级特征匹配 + 同页见证字节校验与热补丁引擎
│       └── page_store.hpp  # APFS 零脏写页跟踪与代码签名重校验缓存
└── vendors/
    ├── mediatek/           # MT7922 固件加载、33 组 USB ID、15 条 Tahoe 规则、HCI 与 mSBC 过滤器
    │   ├── mt7922.hpp      # 79xx 分段固件解析与 WMT USB 下载状态机
    │   ├── service.cpp     # IOKit USB 匹配与交接入口
    │   └── patch/
    │       ├── mt7922_tahoe.hpp  # 单源真理表：33 组 USB ID + 15 条补丁规则
    │       ├── hci_filter.hpp    # 纯 C++ LE 随机地址与扩展广播顺序重放规划器
    │       ├── esco_msbc.hpp     # 纯 C++ 0x0428 ↔ 0x043D 芯片侧 16 kHz mSBC 桥接
    │       ├── bridge.hpp        # 内核 USB HCI/eSCO 拦截与 BAM ID 自动重映射
    │       └── lilu.cpp          # Lilu 用户态/内核态钩子接线
    ├── intel/              # BE200 Gale Peak2 SFI/DDC 加载器 + 12 条标准 USB HCI Tahoe 补丁规则
    │   ├── be200.hpp       # Intel TLV 版本识别与 2 阶段 SFI/IML/DDC USB 下载状态机
    │   ├── service.cpp     # IOKit USB 匹配与交接入口
    │   └── patch/
    │       ├── be200_tahoe.hpp   # 单源真理表：8087:0036 + 12 条页级 Tahoe 规则
    │       ├── bridge.hpp        # 精简 _cs_validate_page 适配器与 0xE9 冲突检测
    │       └── lilu.cpp          # Lilu 插件入口（仅 9 个最小符号，零 USB/HCI 钩子）
    └── realtek/.gitkeep    # 预留给后续 btrtl 后端
```

`hci_filter.hpp`、`esco_msbc.hpp`、`mt7922.hpp` 与 `bt/common/patch/rules.hpp` 均不依赖内核头文件且零堆分配，因此 `tools/vendors/mediatek/bt.py` 可在宿主机上直接对补丁核心与过滤器运行 ASan / UBSan 与 TSan，在 `25G332 x86_64` 上执行宿主二进制核验，并运行全部 **68/68 项蓝牙变异测试**（`tests/bt/vendors/mediatek/mutate.py`，编译时未开消毒器）。

---

## 2. 内核态 MT7922 固件加载（`bt/vendors/mediatek/mt7922.hpp`）

在将 USB 设备移交 macOS 原生蓝牙栈之前，`WhateverBT` 通过 USB 控制端点完成确定的 MT7922 固件初始化流程：

1. **镜像完整性校验**：校验 79xx 多段固件容器的 `ALPS`、`VERS`、`FEAT` 标识以及各段偏移和长度边界。
2. **芯片身份实测**：直接读芯片寄存器核对型号（`0x70010200 == 0x7922`）与修订版（`0x80021004` 低字节为 `0`），不盲信 OEM USB PID。
3. **WMT 分段下载**：
   - 逐段发送 WMT `op=1` 元数据查询（`flag=0`，52 字节描述符）；遇 `Busy`（`event[6] == 1`）最多重试 20 次；若固件已常驻则收 `Done`（`event[6] == 2`）直接跳过。
   - 以 250 字节为单位分块下发固件载荷（首块 `flag=1`、中间 `2`、末块 `3`）。
4. **启用与失败复位重试**：仅当实际下发过新数据块时等待 120 ms，随后发送 WMT `op=6` 启用控制器并做基础 HCI 联通校验；若首次失败且设备仍在线，执行蓝牙子系统复位（`0x70002610` / `0x74011890` → 轮询 `0x70002510 & 0x100`）后重试一次。

---

## 3. 单源 33 组 USB BAM 映射表（`mt7922_tahoe.hpp`）

macOS 26 的 `bluetoothd` 原生 BAM SRS\_7922 表仅收录了 **6 组 USB ID**（`13d3:3568`、`0e8d:7922`、`0489:e0d8`、`0489:e0f1`、`0489:e0f2`、`0489:e0f6`）：

- **两条独立运行路径（模块 A 与模块 B）**：
  - **模块 A（固件加载器，`mt7922.hpp`）**：在下载 WMT 固件前读取硬件寄存器核对真实芯片号（`0x70010200 == 0x7922`）与修订版（`0x80021004` 低字节为 `0`），加载成功后写入 `FirmwareLoaded = true`。
  - **模块 B（Lilu 补丁器，`lilu.cpp` 与 `bridge.hpp`）**：通过 USB 接口发布通知监听设备，直接按 VID/PID 名单将 **27 组非 BAM OEM ID**（AzureWave `13d3` 8 组、Foxconn `0489` 10 组、Lite-On `04ca` 3 组、MediaTek `0e8d` 5 组与 `35f5` 1 组）重映射为 `13d3:3568`，不以模块 A 先成功为前提；**6 组原生 BAM ID**（如 `0489:e0f2`）不做重映射。
  - 在 HCI 控制拦截路径上，模块 B 对 `FirmwareLoaded == true` 或命中 33 组 USB 名单的设备启用过滤与重放。重映射生效后，该设备在 IORegistry 中会显示为 `13d3:3568`。

---

## 4. 零 `boot-args` 的 `bluetoothd` 热补丁（15 条页校验规则）

`mt7922_tahoe.hpp` 中的 15 条规则通过 `PatchExpectedMask` 与 `PatchAppliedMask` 对外报告状态，可用 `python3 build.py status` 实时查看。涉及偏移跳转的规则均附带**同页见证字节序列**，由 `bt/common/patch/rules.hpp` 先验证再落笔；一旦未来 macOS 26.x 小版本指令偏移变化，规则会**安全跳过**并记录在 `missing_rules` 中，避免写坏目标代码导致崩溃。

| 分组 | 规则位 | 规则名称 | 作用 |
| --- | :---: | --- | --- |
| **ROM 与 DFU** | `0`、`5` | `BlueToolSkipAutoUpdate`、`MtkLoadRomPatch` | 跳过 BlueTool 自动 Broadcom DFU；在内核已加载完固件的前提下允许 `MtkLoadRomPatch` 无需磁盘固件即成功。 |
| **LE 兼容路径** | `1–4` | `DisableExtScans`、`DisableScanEnhancements`、`DisableEnhancedConnections`、`DisableEnhancedConnectionsV2` | 将 Tahoe SRS\_7922 切换至 MT7922 固件稳定支持的传统 LE 扫描与连接命令路径。 |
| **USB SRS 传输与恢复** | `6–8` | `FoundUsbDongleFallback`、`FindTransportUsbSrs`、`BTDeviceDestroyRestart` | 正确落入外置 USB SRS 路径而不强行按内置 Broadcom 处理，并保证设备销毁重启后正常恢复。 |
| **16 kHz mSBC 语音** | `10–13` | `SrsDisableWbsVsc`、`SrsDisableSwbLc3`、`SrsDisableUwbs`、`SrsScoAlt4` | 关闭不兼容的厂商 WBS VSC、SWB/LC3 与 UWBS/AAC-ELD，保留 **WBS/mSBC**（`0x02`）与 **CVSD**（`0x01`）；将单声道 mSBC 的 USB 等时传输由 Alt 1（9 B）切至 **Alt 4**（`mps=33`，每 15 ms 480 B），匹配 32,000 B/s 的 16 kHz 16-bit PCM；CVSD 仍留在 Alt 2。 |
| **零启动参数早期初始化** | `14`、`15` | `EarlySrsProfile`、`EarlyUsbTransport` | 替代旧方案的 `bt_pcie_srs=1` 与 `bt-transport-override=0` 启动参数，均带同页见证校验。 |

### 为什么去掉启动参数必须补齐规则 14 与 15？

我们在 `25G332` `bluetoothd` 早期启动阶段实测并反汇编确认：
- 若既没有 `bt_pcie_srs=1` 也没有 `EarlySrsProfile`，`bluetoothd` 在 USB SRS 完成识别前会先按 `chip=1` 构造早期能力对象，关闭扩展广播并把广播句柄上限压到 4 个（正常为 `chip=0x1388`、开启扩展广播、8 个句柄）。此后即便 USB SRS 正确识别出 MT7922，`LE_InitMultipleAdvertising` 仍会报 `3601`，导致隔空投送一直停在 `stack:OFF`。
- `EarlySrsProfile` 将启动参数分支直接导入系统原本的 `0x1388` 能力构造路径，不影响后续真实 USB 芯片 ID 读取。
- `EarlyUsbTransport` 在一次性初始化阶段将原生传输变量置为 `0` 并走原函数尾返回，目标写入点与函数尾均经同页见证字节严格校验。

---

## 5. HCI 控制命令重放过滤器（`hci_filter.hpp`）

MT7922 固件对两条 LE 命令顺序要求极为严格，若不修正会导致扫描或连续互通广播卡死：

1. **LE 扫描前确保存在随机地址**：若主机在 `HCI_Reset`（`0x0c03`）后未发送 `LE_Set_Random_Address`（`0x2005`）就直接下发 `LE_Set_Scan_Parameters`（`0x200b`）或 `LE_Set_Extended_Scan_Parameters`（`0x2041`），过滤器会在扫描前自动补发一条兜底 `0x2005`。
2. **修复扩展广播句柄顺序（`0x2036 → 0x2035 → 0x2039`）**：MT7922 要求必须先用 `LE_Set_Extended_Advertising_Parameters`（`0x2036`）创建句柄，固件才会接受该句柄的 `LE_Set_Advertising_Set_Random_Address`（`0x2035`）。由于 macOS 常提前下发 `0x2035`，过滤器按句柄（最多 8 路）缓存主机传入的 6 字节随机地址，并在 `LE_Set_Extended_Advertising_Enable`（`0x2039`，`enable=1`）前为随机/RPA 地址类型（`ownAddrType` 为 1 或 3）自动重放 `0x2035`。

---

## 6. 芯片侧 16 kHz mSBC 宽带语音桥接（`esco_msbc.hpp`）

HFP 1.6 宽带语音通话时，macOS 会发送 20 字节透明模式 `Setup_Synchronous_Connection`（`0x0428`，`airMode=3`），并在 USB HCI 上收发线性 **16 kHz 16-bit PCM**（32,000 B/s）：

```mermaid
sequenceDiagram
    participant BT as macOS bluetoothd
    participant F as WhateverBT EscoMsbcFilter
    participant HW as MT7922 蓝牙控制器

    BT->>F: 0x0428 Setup_Synchronous_Connection（20 B，airMode=3）
    F->>HW: 0x043D Enhanced_Setup_Synchronous_Connection（62 B：空口 60 B mSBC / HCI 32000 B/s 线性 PCM）
    HW-->>F: 0x0F Command Status（opcode 0x043D）
    F-->>BT: 0x0F Command Status（opcode 改回 0x0428）
    HW-->>F: 0x2C Synchronous Connection Complete（airMode=5）
    F-->>BT: 0x2C Synchronous Connection Complete（airMode 改回 3）
```

- **窄带 CVSD 透传**：非透明模式（如 CVSD `airMode=2`）原样放行，不做改写。
- **清晰回退边界**：若控制器返回永久拒绝码（`0x01`、`0x11`、`0x12`），过滤器锁存回退并放行原始 `0x0428`；遇到瞬态错误（如 `0x0A` Max SCO Connections）则仅记数，下次通话可再次尝试。

---

## 7. Intel BE200 蓝牙后端（`bt/vendors/intel/`）与 Realtek 扩展路径

`bt/vendors/intel/` 完整展示了第二家厂商如何在零跨厂商引用的前提下复用 `bt/common/`：

- **固件加载器（`be200.hpp`）**：通过 USB 控制/批量/中断管道完成 Gale Peak2（`8087:0036`）的 Intel TLV 识别与 2 阶段 SFI/IML/DDC 下载，经 11/11 项加载器变异验证。
- **极简 Tahoe 补丁器（`patch/be200_tahoe.hpp`、`patch/bridge.hpp`、`patch/lilu.cpp`）**：Intel BE200 走 Apple 原生标准 USB HCI 传输（`0`）与 `THIRD_PARTY_DONGLE (0)`，因此**无需**任何 `IOUSBHostFamily` 钩子、BAM ID 重映射或 HCI/eSCO 改写，通过 **12 条页级 `_cs_validate_page` 规则**（`0xfff`：7 条基础 USB/芯片/A2DP 规则 + 5 条 BT 5.x Extended LE 规则 `EnableExtendedLeEventMask`、`EnableExtendedScanning`、`EnableExtendedAdvertising`、`EnableEnhancedConnections`、`AlwaysSetExtAdvRandomAddr`）即可完成适配，全部通过 Darwin 25 宿主二进制校验、ASan/TSan 与 21/21 项补丁器变异测试（总计 32/32）。

后续 Realtek（`btrtl`）后端同样严格隔离在 `bt/vendors/realtek/` 下实现。
