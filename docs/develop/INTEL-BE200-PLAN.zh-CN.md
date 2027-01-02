# Intel Wi-Fi 7 BE200 (macOS Tahoe 26.x) 开发进度与后续规划

> 本文档作为主规划与跨会话交接文档：严格区分 **实机已验证** 与 **仅离线通过 / 待开发**，供新会话直接按阶段接力开发。
>
> **工作分支**：`feat/intel-be200`（本地基线提交 `1698635`，未推送）  
> **参考硬件**：Intel BE200 Wi-Fi (`8086:272b`, `hwRev=0x0472`, `hwRfId=0x00112200`, `skuId0=0x00061120`) + Gale Peak2 BT (`8087:0036`, `0x1c`)  
> **参考上游**：Linux `iwlwifi` (`mld/`) 与 `iwlwifi-gl-c0-fm-c0-c110.ucode`

---

## 1. 当前进度（Milestone M1 已达成）

### 实机已验证通过

| 模块 | 状态 | 实机验证边界 |
| --- | :---: | --- |
| **Bluetooth (`8087:0036`)** | ✅ 已通过（去 `BlueToolFixup` 独立运行，P4 达成） | 独立 `WhateverBT-Intel-macOS26.kext`（UUID `8BE088E8-A005-3D18-8A07-AB95896C961D`，集成 2 阶段 SFI/IML/DDC 加载器 + 12 条页级 Lilu Tahoe 规则 `0xfff`、零 `IOUSBHostFamily` 钩子、零 RIP 相对改写）在禁用 `BlueToolFixup.kext` 后实机通过：`Stage="ready"`、`bluetoothd_interfaces=[0, 1]`、`PatchAppliedMask=4095 (0xfff)`、`PatchedPages=11`、`RouteConflicts=0`、`PageOverflows=0`，A2DP/HFP/AVRCP 蓝牙耳机、开关蓝牙及 S3 休眠唤醒 `BTDeviceDestroyRestart`（`runs=2` 退出码 `1` 干净拉起）均实机验证稳定 |
| **Wi-Fi 启动与扫描** | ✅ 已通过 | Context Info v2、分片 PNVM、串行启动 HCMD（含 `BT_CONFIG`、常驻默认 `LINK 0`、`MAC_PM_POWER_TABLE`）、`MCC_CHUB_UPDATE_CMD` LAR 响应、UMAC Scan v18；实机冷启 + 开关 Wi-Fi + 27/27 扫描（62/62 分片、`expired=0`、`scanFailures=0`、`beacons=117`/`probeResponses=100`）全程零断言 |
| **Wi-Fi 关联与联网（WPA2 / 混合 TKIP 组播 / 5 GHz HE80）** | ✅ 已通过（热点 + 家用路由，P0/P1 达成） | 实机跑通 Auth → Assoc → WPA2 四次握手（含 `WPA/WPA2 (TKIP)` 混合模式单播 CCMP-128 + 软件 TKIP 组播）→ MSI-X 单向量中断（`useMsix=1`）+ 固件自治 TX BA + 8 TID RX BAID + 512 项 RX 环；家用 5 GHz Wi-Fi 6 路由实机协商 **802.11ax HE80 2×2 MCS 11（`txMbps=1200`）**，公网测速达 **下载 786 Mbps / 上传 105–121.5 Mbps**（延迟 14–19.8 ms、抖动 1.11–1.42 ms）；DEBUG UUID `F88E9C10-276D-3817-BB42-AD0879C0D898` 与 RELEASE UUID `D17FE79F-905E-3A85-8082-5B6A34905312` 均实机达成零固件断言（`failures=0`、`WAFaultStep/Result=none`、`umacErrValid=0`、`lmacErrValid=0`、`dataFailed=0`、`keyErrors=0`） |
| **休眠 / 唤醒（RELEASE `D17FE79F` / `F303F250`）** | ✅ 实机通过（P2 达成） | RELEASE 版实机完整跑通 S3 休眠→唤醒恢复与 LAR MCC 唤醒回放（`F303F250`：`boots=2, country="CN", channel=149, widthMHz=80, streams=2, failures=0, dataFailed=0, umacErrValid=0, lmacErrValid=0`；`D17FE79F`：唤醒 `0.43 s` 就绪 / `2.18 s` IPv4），同时蓝牙 `WhateverBTIntel` 经 `BTDeviceDestroyRestart` 自动拉起恢复耳机连接 |

### 实机已暴露问题（附当前遥测线索）

1. **家用路由器（`WPA/WPA2 (TKIP)` 混合模式）已实机打通 ✅**
   - 经路线 B 共享层单播 CCMP-128 + 软件组播 TKIP（[rsn_ie.rs](../../wifi/protocols/wifi/rsn_ie.rs)、[tkip.rs](../../wifi/protocols/wifi/tkip.rs)、[rsn.rs](../../wifi/protocols/wifi/rsn.rs)、[client.cpp](../../wifi/bridge/client.cpp)、[datapath.cpp](../../wifi/vendors/intel/bz/datapath.cpp)）与 Tahoe 前端能力位补齐（[identity.hpp](../../wifi/frontends/apple/tahoe/identity.hpp) 随 `wpa2Personal` 置 `capabilities[0] |= 0x02`，修复 `Apple80211Associate2` `-3903` 拒连），已在实机稳定连上自家 5 GHz Wi-Fi 6 混合路由，测速 786 Mbps 下行 / 105–121.5 Mbps 上行。

2. **实机断链与运行期固件断言记录**
   - ✅ **实机已验证修复**：`UMAC 0x20103311` 断链断言已实机验证消除（`leaves=1` 零断言）。
   - ✅ **实机已验证修复**：针对两次未关联扫描期间触发的 **`UMAC 0x20102806`**（`umacData2=64`, `lmacErrId=0x71`, `WAFaultResult=fw-sw-err`），对照上游 Linux `iwlwifi/mld/` 与 `c110.ucode` TLV 48 补齐 6 处协议偏差：
     1. 启动序列 `TX_ANT_CONFIGURATION_CMD` (`0x98`) 后、`SOC_CONFIGURATION_CMD` (`0x02/0x01`) 前串行下发 **`BT_CONFIG`** (`0x01/0x9b`, v6, 8 B: `BT_COEX_NW | MPLUT_ENABLED | HIGH_BAND_RET`)；
     2. `MAC 0` 打开后立即常驻默认非激活 **`LINK 0`**（`phy_id=0xffffffff`）并下发 **`MAC_PM_POWER_TABLE`**（`0x01/0xa9`, v3, 20 B CAM + 25 s keep-alive + 100 ms 超时），`prepare()` 直接绑定该默认链路、`bind()` 更新 `MAC_PM_POWER_TABLE`、`clear()` 拆解后立即重建默认非激活 `LINK 0`（匹配 Linux `mld/mac80211.c:707,722,1391,1456`，保证每次未关联 UMAC 扫描的 `scanStartMacOrLinkId=0` 均指向真实存在的 `LINK 0`），Private MAC 轮换与关机按 `LINK 0 → MAC 0` 顺序拆解；
     3. `UmacScanner` 常规单次扫描清除 **`NTFY_ITER_COMPLETE`** 并按 Linux `mld/scan.c:19-20,553-556` 固定下发 `IWL_SCAN_DWELL_ACTIVE = 10` / `IWL_SCAN_DWELL_PASSIVE = 110`（消除 Tahoe `dwellTime=110ms` 透传导致 `activeDwell=110 > adwellMaxBudget=100` 的非法组合）；
     4. 处理固件 LAR 异步通知 **`MCC_CHUB_UPDATE_CMD`**（`0x00/0xc9`, v2, 4 B），扫描结束后在 `Machine::progress()` 异步回发 `MCC_UPDATE_CMD` 并按 `mld/mcc.c:267` 在关联态忽略 `MCC_SOURCE_WIFI`；
     5. 修正 `AwdlController` 未关联 `BSS_STA`（`MAC 2`）过滤位为 `ACCEPT_GRP | ACCEPT_BEACON` 且 `wifiGen.heSupport = 0`（匹配 `mld/iface.c:232-275,354-362`）；
     6. `captureFwError()` 扩展读取 UMAC 完整 15-dword 断言表，将 `umacIlink2` / `umacCmdHeader` / `umacNicIsrPref` 纳入 `WABE200` v5（45 dwords）。
   - 实机复测：DEBUG（`F88E9C10-276D-3817-BB42-AD0879C0D898`）与 RELEASE（`D17FE79F-905E-3A85-8082-5B6A34905312`）均在冷启动、扫描、家用 5 GHz HE80 路由连网、Wi-Fi 开关、Private MAC 轮换与休眠/唤醒后达成 **`failures=0`、`WAFaultStep/Result=none`、`umacErrValid=0`、`lmacErrValid=0`**。

3. **开机早期 5 GHz 选网窗口待观察（低优先级）**
   - 实机冷启首次观察到开机初始 `"00"` 世界域在 macOS 下发 `SET_COUNTRY_CODE("CN")` 之前禁止 5 GHz 主动加入（`region.permits(44) == false`），同时未关联态 22 信道全量主动扫描（`activeDwell=10 ms, adwellMaxBudget=100 ms`）对 5 GHz 捕获率低于关联态分片扫描；系统切换 `"CN"` 后及休眠唤醒后均正常秒连（`joins=2/2, failures=0`）。

---

## 2. 后续开发路线图（建议每阶段开一个独立开发会话）

### P0 — 打通家用路由器 & 消除运行期偶发重启（✅ 实机验证达成）

- **目标**：连上主流家用路由器（含 5 GHz Wi-Fi 5/6 及常见 WPA2/WPA3 过渡路由），将 `scanFailures` 与 `runtime-exit` 降为 0。
- **关键任务**：
  1. ✅ **已实机验证**：家用路由器 `wpa2-personal-mixed`（`rsn=[mcast=tkip, ucast={ tkip aes_ccm }, auths={ psk }, mfp=no]` + `wpa=[...]`）通过路线 B 单播 CCMP-128 + 软件 TKIP 组播及 Tahoe `capabilities[0] |= 0x02`（`APPLE80211_CAP_TKIP`）稳定连网；
  2. ✅ **已实机验证（`UMAC 0x20103311` 与 `UMAC 0x20102806` 均已消除）**：对照 Linux `iwlmld` 补齐 5 GHz 40/80/160 MHz + VHT/HE 参数、`IEEE80211_VIF_REMOVE_AP_AFTER_DISASSOC` 断链顺序、`BT_CONFIG`、常驻默认 `LINK 0` + `MAC_PM_POWER_TABLE`、`MCC_CHUB_UPDATE_CMD` LAR 回调及未关联 `MAC 2` 过滤位；
  3. ✅ **已实机验证**：修复 `scanFailures` 与通配主动扫描静默根因，固定 Linux `activeDwell=10 / passiveDwell=110` 并清除常规单次扫描 `NTFY_ITER_COMPLETE`，实机达成 `scans=27/27, scanFailures=0, WAScanProbe=62/62, expired=0`；
  4. ✅ **已实机验证**：公共层实现 WPA2-Personal 混合模式 **Pairwise CCMP-128 + Group TKIP** 与 Tahoe `APPLE80211_CAP_TKIP`；若未来遇纯 WPA3-SAE / 强制 802.11w PMF 路由再单列规划。
- **验收状态**：家用 5 GHz Wi-Fi 6 路由冷启、扫描、关联、Wi-Fi 开关与断链重连均实机达成 `failures=0, scanFailures=0`。

### P1 — 吞吐量与延迟优化（✅ 实机验证达成：5 GHz HE80 下载 786 Mbps / 上传 105–121.5 Mbps，`rxDiscarded=0`）

- **目标**：解除当前 <30 Mbps 的三大软件/控制面限制。
- **关键任务**（可拆为 1–2 个会话）：
  1. ✅ **实机已验证 MSI-X 生效 — 修复硬件中断（MSI-X 首选 + MSI 回退）**：
     - `WhateverAirBE200::start()` 调用已对照 Tahoe `25G332` `BootKernelExtensions.kc` 验证的 `IOPCIDevice::configureInterrupts(kIOInterruptTypePCIMessagedX, 1, 1, 0)` 首选单向量 MSI-X（实机确认 `useMsix=1, irqActive=1`，硬件中断唤醒 2490 次、半数 `<100 us`；失败时自动回退 MSI）；
     - 补齐 `CSR_MSIX_AUTOMASK_ST_AD` (`0x2810`) 在启动、ALIVE、订阅与每次 `poll()` 后的 W1C 清除；
     - 修正 MSI 模式 `subscribe()` / `poll()` 时序（入口置 `CSR_INT_MASK = 0`、先清 `CSR_FH_INT_STATUS` 再清 `CSR_INT` 并包含未掩码位、排空 RX 后恢复掩码并无竞争复查 `rxRing.hasPending()`）；
     - `writeUmacPrph()` / `readUmacPrph()` 增加 MAC 睡眠唤醒保护（`gpBzMacAccessReq` / `gpMacStatus`）；
  2. ✅ **已实现（仅离线验证）— TX/RX Block Ack（A-MPDU 聚合）**：
     - 按 Linux `mld/mac80211.c:260`（`IEEE80211_HW_TX_AMPDU_SETUP_IN_HW`）将 `station_build.hpp` Station TX BA 切为 `BlockAckPolicy::Device`，消除 483 次无响应主机 ADDBA 与非 QoS 降级，让固件在 TVQM QoS 队列自治协商并经 `BA_NOTIF` (`0xc5`) 批量回收；
     - 对照 Linux `mld/agg.c` 实现 `RX_BAID_ALLOCATION_CONFIG_CMD` (`0x05/0x16`)、`Machine::hostAgreement()` 及断链前自动清理（早于 `STA_REMOVE(0)`），并处理 `BAR_FRAME_RELEASE` (`0x00/0xc2`) 与 `FRAME_RELEASE` (`0x00/0xc3`) 合成 20 字节 Compressed BAR 推进主机 `HostReorder`；
  3. ✅ **已实现（部分实机验证）— 数据路径扩容、逐帧重排排空与速率上报**：
     - 将 `Board::start()` 的 `rxEntries` 从 64 扩至 512（峰值 DMA 约 2300 块，远低于 `DarwinDma::maxBlocks = 4096`）；
     - `RxRing::poll()` 在入口与逐帧回收后均调用 `session.receiveReady()`（含 `syncCmdWaiting` 同步命令期间无短路刷新 `HostReorder`，避免 AWDL/WMM 同步命令期间仍丢弃 12.7% A-MPDU 帧），每 32 帧补写一次 RX 门铃，背压暂停时通过 `rxBlocked` 以 1 ms 复查（非背压余量 0 ms 立即续轮询），并按 Linux `pcie/rx.c:1508-1591` 干净回收多分片 RB（如 >4 KiB A-MSDU）与 `FH_RSCSR_FRAME_INVALID` 标记而非硬重启；
     - 按 Linux `mld/agg.c:280-327` 在 `decodeRxMpdu()` / `Machine::handleRx()` 丢弃硬件标记的重复/旧序号帧（`DUPLICATE` / `OLD_SN`），并同步推进 `reorder_data` 内联 `NSSN` 避免丢包空洞卡满 100 ms 重排超时；
     - 实现 `Machine::canAcceptData()`（TVQM 队列余量 ≤ 4 槽时背压限流）、在 `stopAwdlRoc()` 中按 Linux `mld/roc.c:177` 无条件执行 `TXPATH_FLUSH(AUX_STA)`；**在 P3 实现并发 AWDL 前，关联态诚实拒绝 20 MHz 独占 `ROC_CMD` 拜访（`acceptsVisit()` / `begin()` 仅放行未关联态独立发现）**，消除实机 ch 44 VHT80 主网上每分钟上千次独占 ROC（`awayRequests=5061, awayMaxUs=198ms`）导致的 4,363 帧 `rxDiscarded` 与 448 ms TX 停顿（下行 150→30 Mbps 抖动与上行卡顿根因，仅离线已验证，待实机复测）；
     - 解码 `RxMpduDescV3::phyInfo` (`IWL_RX_MPDU_PHY_AMPDU = BIT(5)`) 上报 `RxFormat::Aggregate` / `Single` 与 `ht20`（实机已达 5 GHz 热点 140–150 Mbps、`rxAmpdu=99%`、`phyMode=VHT80 2x2`、`txMbps=866`）；
     - 实现 `decodeTxRate()` 解码 BZ v3 `rate_n_flags`（CCK/OFDM/HT/VHT/HE SU 20/40/80/160 MHz、1/2 SS、GI）并在 Station `TX_RESP` / `BA_NOTIF` 回调 `session.measured()` 上报 `TxMeasurement`；`Board::faultResult` 细分 `fw-sw-err`/`fw-hw-err`/`fw-top-fatal`/`fw-fh-err` 且 `Board` 跨自动恢复保留最近一次固件 UMAC/LMAC 断言现场。
- **验收标准**：实机 `useMsix=1`（或 MSI）下 `irqEdges` 随流量增长，`txRequest=0, txExpired=0, rxBa > 0, rxRefused=0, rxAmpdu > 0`，5 GHz 测速显著提升且无丢包/断言。

### P2 — 电源管理、漫游与日常稳定性（✅ 实机验证达成）

- **目标**：满足主力机日常使用标准。
- **关键任务**：
  1. ✅ **实机已验证**：睡眠/唤醒（S3 / DarkWake）完整 teardown、DMA 排空与唤醒重建（唤醒至驱动就绪 `0.43 s`、至 IPv4 恢复 `2.18 s`，`failures=0, dataFailed=0, umacErrValid=0`）；
  2. ✅ **实机已验证（含 2/2 变异全杀）**：对照 Linux `mld/mcc.c:175-199`（`iwl_mld_apply_last_mcc`）解析 `MccUpdateRespV8Header` 持久记录固件确认的 `(mcc, source_id)`，`Board::start()` 唤醒重载时在 `ZZ/GET_CURRENT` 后、`TX_ANT_CONFIGURATION_CMD` 前通过 `BootPhase::WaitMccReplayRsp` 自动回放，且拒绝 `MCC_RESP_INVALID` 覆盖（RELEASE `F303F250` 实机 S3 唤醒 `boots=2, country="CN", ch 149 HE80 2×2, failures=0`）；
  3. 后续在日常使用中持续观察多轮休眠、多 AP 漫游与低密度环境 `"00"` 世界域 5 GHz 选网优化。

### P3 — AWDL / AirDrop / Continuity 完整支持

- **现状**：已完成 `ROC_CMD` (`0x03/0x0e`, v6) + `ROC_NOTIF` (`0x03/0xf8`) + `TXPATH_FLUSH` (`0x01/0x1e`, v2) 的发现窗口门控与 Station 共存，但 `bindPeer()` / `preparePeer()` 仍诚实返回 `Refused`。
- **关键任务**：
  1. 设计并实现 BE200 对等节点（Peer STA / 队列 / 信道切换）生命周期与单播数据收发；
  2. 验证与 Station 同信道/异信道共存，不拖慢主网吞吐；
  3. 实机验证 AirDrop 收发与其他 Apple 设备互发现。

### P4 — 蓝牙去第三方依赖 & 文档/双配置构建收尾（✅ 实机验证达成）

- **关键任务**：
  1. ✅ **实机已验证**：在 `bt/vendors/intel/patch/` 实现独立 12 规则页级 Lilu 补丁器（7 条基础 USB/芯片/A2DP 规则 + 5 条 BT 5.x Extended LE 规则 `EnableExtendedLeEventMask`、`EnableExtendedScanning`、`EnableExtendedAdvertising`、`EnableEnhancedConnections`、`AlwaysSetExtAdvRandomAddr`，掩码 `0xfff`，覆盖 11 个 4 KB 页），与 `bt/common/patch/` 复用零脏写 APFS 页跟踪和 `0xe9` 路由冲突检测；离线通过宿主 Tahoe 25 二进制 12/12 唯一匹配、ASan/TSan、32/32 变异测试与 335/335 KC+Lilu 符号审计，实机禁用 `BlueToolFixup.kext` 通过 `PatchAppliedMask == 4095 (0xfff)`、`RouteConflicts == 0`、`bluetoothd_interfaces == [0, 1]`、A2DP/HFP/AVRCP 耳机、蓝牙开关与 S3 休眠恢复；
  2. ✅ **文档与双配置/复现构建已完成**：已更新 `docs/ROADMAP.md`、`docs/develop/BLUETOOTH{,.zh-CN}.md`，新增 `docs/develop/INTEL{,.zh-CN}.md`，并通过并行 `python3 build.py test --vendor intel`（11/11 PASS）、`python3 build.py build --vendor intel --config both` 与 `python3 build.py reproduce --vendor intel`。

---

## 3. 新会话交接速查（已实机证实的 BE200 硬件约束）

开启新开发会话时请直接参考以下已证实结论，避免重复踩坑：

1. **16 位硬件 TFD 指针**（`cfg/bz.c:23`）：`HBUS_TARG_WRPTR` 必须写 `0..65535`（`& 0xffff`），不可对环容量（`128`/`256`）取模，否则第 128 条命令必触发 UMAC `0x201010a3`；仅数组下标用 `& (capacity - 1)`。
2. **48 字节 `TX_RESP` v9**（`mld/tx.c:1271`）：载荷为 `TxRespV9` (44 B) + 尾部 `uint32_t ssn` (4 B)，必须用 `ssn & 0xffff` 回收槽位；实机不会在 `rsp.status.sequence` 填队列/槽位号。
3. **Wide HCMD 规则**：`TB0 <= 20 B` 须拆至独立 64 B 对齐区；Legacy group `0x00` 在线路上必须改写为 `0x01`（否则 UMAC `0x20000038`）；启动阶段 HCMD 必须严格串行等待响应。
4. **BZ 硬件差异**：MSI 模式 `SW_ERR` 为 `BIT(5)`（`BIT(25)` 启动期可无害置位）；单 RXQ 非 split-RB 不得发 `RFH_QUEUE_CONFIG_CMD`；`PNVM_INIT_COMPLETE_NTFY` 状态可为复合值（如 `0x00050001`）；`SCAN_COMPLETE_UMAC` 成功状态码为 `1`。
5. **MLD 控制面铁律**：`LINK_CONFIG_CMD` 须 3 步绑定（`ADD` → `MODIFY` 绑定 `phyId` → `MODIFY active=1`）；关联前发 `SESSION_PROTECTION_CMD` (`0x03/0x05`) 并在 `MAC_CONFIG(isAssoc=1)` 后取消；**断链/关机拆解须遵循 Linux `IEEE80211_VIF_REMOVE_AP_AFTER_DISASSOC` 顺序**：先清 RX BAID / Session Protection / CCMP 密钥并先发 `MAC_CONFIG(MODIFY, is_assoc=0, assoc_id=0)` 等待 ACK，再 `TXPATH_FLUSH(0)` → 释放 TVQM 队列 → `STA_REMOVE(0)` → `LINK_CONFIG(active=0 / REMOVE)` → `PHY_CONTEXT(REMOVE)`（否则实机 100% 触发 UMAC `0x20103311`）；`waitCmdAck()` 以收到 HCMD ACK 为准，不假设所有命令响应首字为 `0`（实机证实 `SESSION_PROTECTION_CMD` 与 `SEC_KEY_CMD` 成功时首字均可能非 `0`，与 Linux `iwl_mld_send_cmd_pdu` 一致）。
6. **Station TX / 加密 / Block Ack**：Station `STA 0` 不设 `cmdRate`（交给固件 TLC）；CCMP 由硬件自动插入 IV 与 MIC；WMM 4-AC 数据队列按 802.11 QoS TID 严格匹配 TVQM 队列 TID；TX A-MPDU 由固件自治（`BlockAckPolicy::Device`），RX BA 由 `RX_BAID_ALLOCATION_CONFIG_CMD` (`0x05/0x16`) 分配 BAID（`< 32`）并配合 `BAR_FRAME_RELEASE` (`0x00/0xc2`) / `FRAME_RELEASE` (`0x00/0xc3`) 推进主机重排窗口。
7. **MSI-X / MSI 中断**：BE200 同时具备 MSI 与 MSI-X capability，`IOPCIDevice::configureInterrupts(kIOInterruptTypePCIMessagedX, 1, 1, 0)` 可首选单向量 MSI-X；MSI-X 每次处理中断后必须 W1C `CSR_MSIX_AUTOMASK_ST_AD` (`0x2810`) bit 0，否则后续中断边缘被硬件自动屏蔽；MSI 模式必须先关 `CSR_INT_MASK`、先清 `CSR_FH_INT_STATUS` 再清 `CSR_INT`。
8. **AWDL `AUX_STA 11` 与扫描通配位图**：`AUX_STA 11` 必须经 `ROC_CMD` (`0x03/0x0e`) 激活、等 `ROC_NOTIF` (`0x03/0xf8`) 后才允许发帧，结束时 `ROC_CMD(REMOVE)` + `TXPATH_FLUSH` (`0x01/0x1e`) 回收未发槽位；因 `ROC_CMD` 为 20 MHz 独占模式会抢占 Station 80/160 MHz 链路，P3 并发支持前关联态诚实拒绝 `ROC_CMD` 拜访、仅保留未关联态独立发现。通配主动扫描必须在 `directScan[]` 填入 `{id=0, len=0}` 并在 `channelConfig[].flags` 置位对应 SSID 位图（否则位图为 0 退化为被动扫描、不发 Probe Request）。
9. **关键文件索引**：
   - 硬件协议：`wifi/vendors/intel/bz/{boot,transport,mld,datapath,scan,awdl}.{hpp,cpp}`
   - Darwin 适配：`wifi/targets/intel/{machine,board,dma,station_build,station_service}.{hpp,cpp}`
   - 离线测试：`tests/wifi/vendors/intel/bz/{boot,transport,mld,datapath_scan,end_to_end,awdl,awdl_e2e}.cpp`
10. **环境与工作流注意点**：
   - **OneDrive 冲突**：`build.py build --vendor intel --config release` 后务必检查 `build/products/intel/release/` 是否出现 `all 2` 目录并先核对 SHA-256。
   - **严禁事项**：不执行 `sudo`、不自动改写 `/Volumes/OC` / EFI / NVRAM、不未经确认 push、不提交或输出任何私人 SSID/BSSID/MAC/原始日志。
   - **标准离线验证**：每次改动前先写失败测试（Red-before-Green），完成后必跑并行化的 `python3 build.py test --vendor intel`（已涵盖 `tools` / `layers` / `core` / `corpus` / `rsn` 及全部 Intel Wi-Fi/BT 离线测试，无需改动无关 vendor 时不跑 MediaTek 全量测试）。
