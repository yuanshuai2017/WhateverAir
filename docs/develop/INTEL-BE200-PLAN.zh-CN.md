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
| **Wi-Fi 关联与联网（WPA2）** | ✅ 已通过（热点） | 实机跑通 Auth → Assoc → WPA2 四次握手（`pair=3/group=3/keyErrors=0`）→ 硬件 CCMP 加解密 → DHCP/ARP/IPv4/IPv6；累计收发 92,000+ 加密包无固件断言（最新 Release UUID `0E4D94A2-3E80-39FC-81E4-464E89F60956`） |

### 实机已暴露问题（附当前遥测线索）

1. **自家路由器连不上，手机热点可连**
   - 遥测快照：`WAStation` 中到达驱动的 3 次连接均成功（`joins=3, connects=3, unsupported=0`），另有 `scanFailures=6`、`boots=3, failures=2`（`WABoard.lastReason=9 (PeerLeft), lastStatus=1`）。
   - 重点排查方向：
     1. 路由器安全模式是否为 **WPA3-SAE / WPA2+WPA3 混合 / 802.11w PMF 强制**（当前共享 RSN 层仅支持 WPA2-Personal）；
     2. **5 GHz 80/160 MHz + VHT/HE** 关联参数（热点实测落在 2.4 GHz ch 11 20 MHz HT）；
     3. 扫描失败（`scanFailures=6`）与运行期偶发恢复（`boots=3, failures=2`）对连接流程的干扰。

2. **联网测速低于 30 Mbps**
   - 实机遥测已直接确认 4 个明确瓶颈：
     1. **中断未触发**：`irqActive=1, irqEdges=0`（`useMsix=0`），当前全靠 2–8 ms 定时轮询收发包；
     2. **未启用 Block Ack / A-MPDU 聚合**：`txBa=0, rxBa=0`（`txRequest=483, txExpired=482`；`rxRequest=3, rxRefused=3`），`Machine` 尚未实现 `RX_BAID_ALLOCATION_CONFIG_CMD` (`0x05/0x10`) 与 BA 协商；
     3. **RX 环深度偏小**：当前仅 64 槽位（56 可用，上限支持 512）；
     4. **频宽/制式受限**：热点测试落在 2.4 GHz 20 MHz HT（`phyMode=1, widthMHz=20`）。

---

## 2. 后续开发路线图（建议每阶段开一个独立开发会话）

### P0 — 打通家用路由器 & 消除运行期偶发重启（优先级：最高）

- **目标**：连上主流家用路由器（含 5 GHz Wi-Fi 5/6 及常见 WPA2/WPA3 过渡路由），将 `scanFailures` 与 `runtime-exit` 降为 0。
- **关键任务**：
  1. 实机连接自家路由器时采集 `WAStation` / `WABoard` / `WABE200` 变化及 `airportd` / `IO80211` 拒绝原因，先确认是卡在 `airportd` 选网/安全策略，还是卡在驱动 Auth/Assoc/4-way；
  2. 核对 5 GHz 40/80/160 MHz + VHT/HE 的 `PHY_CONTEXT_CMD`、`LINK_CONFIG_CMD`（`HE_PARAMS`、`BSS_COLOR`、`QOS`）、`STA_CONFIG_CMD`、`TLC_MNG_CONFIG_CMD` v6 参数与 Linux `iwlmld` 一致性；
  3. 定位并修复 `scanFailures=6` 与 `boots=3, failures=2`（检查 `scanLinked` 关联态扫描、取消扫描及并发 AWDL ROC 时序）；
  4. 若确认路由器为 WPA3-only / 强制 PMF，按架构分层规划共享层 WPA3-SAE / 802.11w PMF 支持（归属 `wifi/protocols/`、`wifi/bridge/`、`wifi/frontends/`，不得写进 Intel 私有层）。
- **验收标准**：家用路由器稳定关联、获取 DHCP 并联网，持续在线 10 分钟以上 `boots=1, failures=0`。

### P1 — 吞吐量与延迟优化（目标：5 GHz 达到数百 Mbps 级）

- **目标**：解除当前 <30 Mbps 的三大软件/控制面限制。
- **关键任务**（可拆为 1–2 个会话）：
  1. **修复硬件中断（MSI / MSI-X）**：排查为何 `irqEdges=0`（核对 `wifi/platform/darwin/transfer.hpp` 中断源绑定、BE200 MSI/MSI-X 寄存器 `CSR_INT_MASK` / `UREG_CHICK` / IVAR 配置与 Linux `pcie/trans-gen2.c`），实现事件驱动收发；
  2. **实现 TX/RX Block Ack（A-MPDU 聚合）**：
     - 对照 Linux `mld/agg.c` 实现 `RX_BAID_ALLOCATION_CONFIG_CMD` (`0x05/0x10`) 与 `Machine::hostAgreement()`，消除 `rxRefused`；
     - 打通 TX ADDBA 协商与 `BA_NOTIF` (`0xc5`) 批量回收，消除 `txExpired`，验证 `txBa > 0`、`rxBa > 0`、`rxAmpdu > 0`；
  3. **数据路径扩容与速率上报**：将 `rxEntries` 从 64 提升至 256/512（同步确认 `DarwinDma::maxBlocks` 余量），核对 5 GHz 80/160 MHz HE/VHT 的 `RxFormat` / `TxMeasurement` 上报。
- **验收标准**：实机 `irqEdges` 随流量增长，`txBa/rxBa/rxAmpdu` 激活，5 GHz 测速显著提升且无丢包/断言。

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
5. **MLD 控制面铁律**：`LINK_CONFIG_CMD` 须 3 步绑定（`ADD` → `MODIFY` 绑定 `phyId` → `MODIFY active=1`）；关联前发 `SESSION_PROTECTION_CMD` (`0x03/0x05`) 并在 `MAC_CONFIG(isAssoc=1)` 后取消；`waitCmdAck()` 以收到 HCMD ACK 为准，不假设所有命令响应首字为 `0`。
6. **Station TX / 加密**：Station `STA 0` 不设 `cmdRate`（交给固件 TLC）；CCMP 由硬件自动插入 IV 与 MIC；WMM 4-AC 数据队列按 802.11 QoS TID 严格匹配 TVQM 队列 TID。
7. **AWDL `AUX_STA 11`**：必须经 `ROC_CMD` (`0x03/0x0e`) 激活、等 `ROC_NOTIF` (`0x03/0xf8`) 后才允许发帧，结束时 `ROC_CMD(REMOVE)` + `TXPATH_FLUSH` (`0x01/0x1e`) 回收未发槽位。
8. **关键文件索引**：
   - 硬件协议：`wifi/vendors/intel/bz/{boot,transport,mld,datapath,scan,awdl}.{hpp,cpp}`
   - Darwin 适配：`wifi/targets/intel/{machine,board,dma,station_service}.{hpp,cpp}`
   - 离线测试：`tests/wifi/vendors/intel/bz/{boot,transport,mld,datapath_scan,end_to_end,awdl,awdl_e2e}.cpp`
9. **环境与工作流注意点**：
   - **OneDrive 冲突**：`build.py build --vendor intel --config release` 后务必检查 `build/products/intel/release/` 是否出现 `all 2` 目录并先核对 SHA-256。
   - **严禁事项**：不执行 `sudo`、不自动改写 `/Volumes/OC` / EFI / NVRAM、不未经确认 push、不提交或输出任何私人 SSID/BSSID/MAC/原始日志。
   - **标准离线验证**：每次改动前先写失败测试（Red-before-Green），完成后必跑 `python3 build.py test --vendor intel` 与 `python3 -B -m unittest tests/tools/test_diagnostics.py`。
