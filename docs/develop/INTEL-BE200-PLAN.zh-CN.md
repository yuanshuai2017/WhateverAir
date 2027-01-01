# Intel Wi-Fi 7 BE200 (macOS Tahoe 26.x) 开发进度与后续规划

> 本文档作为主规划与跨会话交接文档：严格区分 **实机已验证** 与 **仅离线通过 / 待开发**，供新会话直接按阶段接力开发。
>
> **工作分支**：`feat/intel-be200`（本地最新提交 `4dd9e6a`，未推送）  
> **参考硬件**：Intel BE200 Wi-Fi (`8086:272b`, `hwRev=0x0472`, `hwRfId=0x00112200`, `skuId0=0x00061120`) + Gale Peak2 BT (`8087:0036`, `0x1c`)  
> **参考上游**：Linux `iwlwifi` (`mld/`) 与 `iwlwifi-gl-c0-fm-c0-c110.ucode`

---

## 1. 当前进度（Milestone M1 已达成）

### 实机已验证通过

| 模块 | 状态 | 实机验证边界 |
| --- | :---: | --- |
| **Bluetooth (`8087:0036`)** | ✅ 可用（冻结） | `WhateverBT-Intel-macOS26.kext` 完成 2 阶段 SFI/IML/DDC 加载，配合 `BlueToolFixup.kext` 由 `bluetoothd` 接管工作；**现阶段不改动蓝牙 kext** |
| **Wi-Fi 启动与扫描** | ✅ 已通过 | Context Info v2、分片 PNVM、串行启动 HCMD、国家码更新、UMAC Scan v18 正常扫描并显示列表 |
| **Wi-Fi 关联与联网（WPA2 / 5 GHz VHT80）** | ✅ 已通过（热点，P1 达成） | 实机跑通 Auth → Assoc → WPA2 四次握手 → 硬件 CCMP → MSI-X 单向量中断（`useMsix=1, irqEdges=73,210`）+ 固件自治 TX BA + RX BAID + 512 项 RX 环；5 GHz VHT80 2x2（`txMbps=866`）中科大测速实机达 **下载 325.96 Mbps / 上传 90.23 Mbps**（延迟 25.7 ms、抖动 3.03 ms），累计 419,157 RX / 309,317 TX 实现 **`rxDiscarded=0`、`drops=0`、`dataFailed=0`、`scanFailures=0/48`、`probeResponses=48`、`boots=1/failures=0`**（DEBUG UUID `292F4A73-4A49-3F7E-A40B-0622F8D877FF`） |

### 实机已暴露问题（附当前遥测线索）

1. **自家路由器连不上（根因已实机定位：路由器为 `WPA/WPA2 (TKIP)` 混合模式）**
   - iPhone 端确认该路由器广播 `WPA/WPA2 (TKIP)`（RSN 组播加密为 TKIP 而非 CCMP-128），被共享层 [rsn_ie.rs](file:///Users/yuanshuai/Library/CloudStorage/OneDrive-个人/whateverair/wifi/protocols/wifi/rsn_ie.rs) 诚实拒绝对接（仅支持纯 WPA2-CCMP 及 WPA2/WPA3-CCMP 混合，手机热点 WPA2/WPA3-CCMP 已实机通过）。
   - 路由器侧改为 `WPA2-PSK (AES)` / `WPA2/WPA3 (AES)` 即可直连并跑满 HT/VHT/HE；若确需兼容 TKIP 组播，需作为公共层（`wifi/protocols/`、`wifi/bridge/` 与各 vendor）的独立需求评估。

2. **联网测速低于 30 Mbps**
   - 实机遥测已直接确认 4 个明确瓶颈：
     1. **中断未触发**：`irqActive=1, irqEdges=0`（`useMsix=0`），当前全靠 2–8 ms 定时轮询收发包；
     2. **未启用 Block Ack / A-MPDU 聚合**：`txBa=0, rxBa=0`（`txRequest=483, txExpired=482`；`rxRequest=3, rxRefused=3`），`Machine` 尚未实现 `RX_BAID_ALLOCATION_CONFIG_CMD` (`0x05/0x16`) 与 BA 协商，且 BE200 TX A-MPDU 为固件自治（`IEEE80211_HW_TX_AMPDU_SETUP_IN_HW`）；
     3. **RX 环深度偏小**：当前仅 64 槽位（56 可用，上限支持 512）；
     4. **频宽/制式受限**：热点测试落在 2.4 GHz 20 MHz HT（`phyMode=1, widthMHz=20`）。

---

## 2. 后续开发路线图（建议每阶段开一个独立开发会话）

### P0 — 打通家用路由器 & 消除运行期偶发重启（优先级：最高；代码已实现并离线通过，待实机验证）

- **目标**：连上主流家用路由器（含 5 GHz Wi-Fi 5/6 及常见 WPA2/WPA3 过渡路由），将 `scanFailures` 与 `runtime-exit` 降为 0。
- **关键任务**：
  1. ⏳ **实机待测**：实机连接自家路由器时采集 `WAStation` / `WABoard` / `WABE200` 变化及 `airportd` / `IO80211` 拒绝原因，先确认是否因 WPA3-only / 强制 PMF 被 `airportd` 或 RSN 拒绝；
  2. ✅ **已实现（部分实机验证）**：对照 Linux `iwlmld`（`mld/{phy,link,sta,tlc,iface,mac80211}.c`）补齐 5 GHz 40/80/160 MHz + VHT/HE 参数：`PhyContextCmd` SBB 带宽与控制信道、`LinkConfigCmd` BSS Color / `frameTimeRtsTh` / AP `basicRates` + 强制基础速率 / 2.4 GHz 短前导、`StaCfgCmd` 按 `HE_MAC_CAP2_ACK_EN` 门控 `ackEnabled` + `spLength=128` + A-MPDU 尺寸/间距 + `pktExt`（nominal padding）+ `htcFlags`、`MacConfigCmd` 未授权高优 BT Coex（`COEX_HIGH_PRIORITY_ENABLE`）、`TlcConfigCmdV6` 全发射链 `chainAb` + VHT 20 MHz 屏蔽 MCS 9 + 160 MHz 速率槽 + 能力门控 LDPC/STBC + 4-way 握手期间 20 MHz 授权后升宽（并按 Linux `iwl_mld_send_cmd_pdu` 保持 `waitCmdAck()` 不假设 `SEC_KEY_CMD` 等 MLD 控制命令首字为 `0`）；**新增修复实机断链 100% 触发的 UMAC `0x20103311`（`ADVANCED_SYSASSERT`）**：按 Linux `mld/mac80211.c:707`（`IEEE80211_VIF_REMOVE_AP_AFTER_DISASSOC`）与 `mld/sta.c:914-936` 重排 `MldController::disassociate()` / `Machine::teardownStation()` 拆解时序——先清 RX BAID / Session Protection / CCMP 密钥并先发 `MAC_CONFIG(MODIFY, is_assoc=0, assoc_id=0)` 等待 ACK，再执行 `TXPATH_FLUSH(0)`、释放 TVQM 队列、`STA_REMOVE(0)`、`LINK_CONFIG(active=0/REMOVE)`、`PHY_CONTEXT(REMOVE)`（仅离线已验证，待实机复测）；
  3. ✅ **已实现并持续实机调优**：修复 `scanFailures` 与通配主动扫描静默根因：`UmacScanner` 按 `work.cursor` 在 `WA_SCAN_SLICES` 400 ms 窗口内分片（每片最多 2 个主动信道或 1 个被动信道、分片 `adwellMaxBudget` 上限 60/80 ms，实机 `WAScanProbe` 已从 8/12 超时降至 1/27–3/38）、补齐 `ScanProbeReq` 2.4/5 GHz Supported Rates + DS Param + WFA TPC Report IE 及定向 BSSID、**按 Linux `mld/scan.c:663-674,854,455` 为通配主动扫描补齐 0 长度 `directScan` 项并置位 `channelConfig[].flags` SSID 位图（解决实机 `beacons=295 / probeResponses=2` 实际退化为被动扫描的问题）且仅单一定向 SSID 置 `USE_ALL_RX_CHAINS`、移除非必要的 `MULTI_SSID`**、关联态分片使用 WILD 120/30 ms（非分片 FRAGMENTED 44/95 ms）、异步检查 `SCAN_REQ_UMAC` 失败响应并及时清理状态、补充 `latestScanResumeUs()` 供 AWDL 仲裁；
  4. ⏳ **条件项（视实机结果决定）**：若实机确认路由器为 WPA3-only / 强制 802.11w PMF，按架构分层规划共享层 WPA3-SAE / PMF 支持（归属 `wifi/protocols/`、`wifi/bridge/`、`wifi/frontends/`，不得写进 Intel 私有层）。
- **验收标准**：家用路由器稳定关联、获取 DHCP 并联网，持续在线 10 分钟以上 `boots=1, failures=0, scanFailures=0`。

### P1 — 吞吐量与延迟优化（实机已验证达成：5 GHz VHT80 下载 325.96 Mbps / 上传 90.23 Mbps，`rxDiscarded=0`）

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

### P2 — 电源管理、漫游与日常稳定性

- **目标**：满足主力机日常使用标准。
- **关键任务**：
  1. 睡眠/唤醒（S3 / DarkWake）完整 teardown、DMA 排空与唤醒重建；
  2. 开关 Wi-Fi、切网、多 AP 漫游、信号丢失自动重连与国家码切换（`MCC_UPDATE_CMD`）压力验证；
  3. 长时间高负载稳定性回归（零内存/DMA 泄漏、零 `gate_fault`、零 UMAC/LMAC 断言）。

### P3 — AWDL / AirDrop / Continuity 完整支持

- **现状**：已完成 `ROC_CMD` (`0x03/0x0e`, v6) + `ROC_NOTIF` (`0x03/0xf8`) + `TXPATH_FLUSH` (`0x01/0x1e`, v2) 的发现窗口门控与 Station 共存，但 `bindPeer()` / `preparePeer()` 仍诚实返回 `Refused`。
- **关键任务**：
  1. 设计并实现 BE200 对等节点（Peer STA / 队列 / 信道切换）生命周期与单播数据收发；
  2. 验证与 Station 同信道/异信道共存，不拖慢主网吞吐；
  3. 实机验证 AirDrop 收发与其他 Apple 设备互发现。

### P4 — 蓝牙去第三方依赖 & 上游合入收尾

- **关键任务**：
  1. **Bluetooth**：参考 `bt/vendors/mediatek/patch/` 的页级 witness 补丁机制，评估让 `WhateverBT-Intel-macOS26.kext` 独立完成 Tahoe `bluetoothd` 接管（摆脱对 `BlueToolFixup.kext` 的依赖）；
  2. **文档与发布质量**：补齐 `docs/ROADMAP.md` 与 `docs/develop/INTEL.md` / `INTEL.zh-CN.md`，执行 `python3 build.py build --vendor intel --config both` 与 `python3 build.py reproduce --vendor intel` 可复现构建校验，清理提交历史准备 PR。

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
   - **标准离线验证**：每次改动前先写失败测试（Red-before-Green），完成后必跑 `python3 build.py test --vendor intel` 与 `python3 -B -m unittest tests/tools/test_diagnostics.py`。
