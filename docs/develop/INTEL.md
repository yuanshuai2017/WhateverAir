# Intel BE200 Hardware Engineering & Offline Verification

<p><strong>English</strong> | <a href="INTEL.zh-CN.md">简体中文</a></p>

`wifi/vendors/intel/bz/` and `bt/vendors/intel/` implement WhateverAir's first Intel backend — aligned directly with upstream Linux **`iwlwifi` (`mld/`)** and **`btintel`** for **Intel Wi-Fi 7 BE200 (`8086:272b`)** and its companion **Gale Peak2 Bluetooth controller (`8087:0036`)** on macOS 26 Tahoe (`x86_64`).

All Intel hardware logic stays strictly inside `wifi/vendors/intel/`, `wifi/targets/intel/`, and `bt/vendors/intel/` (enforced mechanically by `tools/core/layers.py`), reusing the vendor-neutral `wifi/protocols/`, `wifi/core/`, `wifi/bridge/`, `wifi/frontends/apple/tahoe/`, and `bt/common/` layers.

---

## 1. Upstream Alignment & Pinned Inputs

- **Wi-Fi firmware (`upstream/vendors/intel/be200.json`)**: Fetches pinned `iwlwifi-gl-c0-fm-c0-c110.ucode` by commit and SHA-256; `tools/vendors/intel/ucode.py` parses TLV sections, IML, and embedded PNVM segments with integer-only kernel FFI.
- **Bluetooth firmware (`upstream/vendors/intel/be200_bt.json`)**: Fetches pinned Gale Peak2 (`ibt-0291-0291.sfi` / `.ddc`) and BlazarI reference test images (`ibt-0190-0291-*.sfi` / `.ddc`) by commit and SHA-256.
- **Linux reference (`upstream/vendors/intel/sources.json`)**: Pins upstream Linux `iwlwifi` (`mld/`, `pcie/`, `fw/api/`) files used as the behavioral oracle for register ordering, command layouts, and teardown invariants.

---

## 2. BE200 Wi-Fi Architecture (`wifi/vendors/intel/bz/`, `wifi/targets/intel/`)

### A. Context Info v2 Boot, Fragmented PNVM & Gen3 Transport (`boot.cpp`, `transport.cpp`)
- **Context Info v2 & ALIVE**: Boots BE200 (`hwRev=0x0472`) using Context Info v2 (`IML` + `DRAM` + `PNVM`), waits for the hardware ALIVE IRQ (`BIT(0)`) before the initial RX ring restock (Linux `pcie/rx.c:1199`), then stages fragmented PNVM (`PNVM_INIT_COMPLETE_NTFY`).
- **16-bit TFH TFD pointers (`cfg/bz.c:23`)**: `HBUS_TARG_WRPTR` writes the full 16-bit index (`0..65535`) rather than wrapping modulo queue capacity (`128`/`256`), preventing UMAC `0x201010a3`.
- **Wide HCMD wire rules**: Splits `TB0 <= 20 B` into 64-byte-aligned scratch buffers, rewrites legacy group `0x00` to wire group `0x01`, and serializes every boot-time HCMD (`INIT_EXTENDED_CFG` → `PHY_CONFIGURATION_CMD` → `INIT_COMPLETE` → `MCC_UPDATE_CMD` → optional LAR MCC replay → `TX_ANT_CONFIGURATION_CMD` → `BT_CONFIG` → `SOC_CONFIGURATION_CMD` → `SCAN_CFG_CMD` → `POWER_TABLE_CMD` → `MAC_CONFIG` → default `LINK 0` → `MAC_PM_POWER_TABLE`).
- **Single-vector MSI-X with MSI fallback**: `WhateverAirBE200::start()` configures single-vector MSI-X via `IOPCIDevice::configureInterrupts(kIOInterruptTypePCIMessagedX, 1, 1, 0)` with `CSR_MSIX_AUTOMASK_ST_AD` (`0x2810`) W1C re-arming, falling back cleanly to MSI when MSI-X is unavailable.

### B. MLD Control Plane, LAR MCC & Clean Teardown (`mld.cpp`, `machine.cpp`, `board.cpp`)
- **Persistent Station MAC 0 & default LINK 0**: Mirrors Linux `mld/mac80211.c` by keeping `MAC 0` and an inactive default `LINK 0` (`phy_id=0xffffffff`) open across idle/scan states so unassociated UMAC scans always reference a live link.
- **Linux `IEEE80211_VIF_REMOVE_AP_AFTER_DISASSOC` teardown**: Removes RX BAIDs, session protection, and CCMP keys, sends `MAC_CONFIG(MODIFY, is_assoc=0)` and waits for ACK **before** `TXPATH_FLUSH(0)` → TVQM queue removal → `STA_REMOVE(0)` → `LINK_CONFIG` teardown → `PHY_CONTEXT(REMOVE)` (eliminating UMAC `0x20103311`).
- **LAR `MCC_CHUB_UPDATE_CMD` & sleep/wake replay**: Latches firmware `MCC_CHUB_UPDATE_CMD` notifications during scans, sends `MCC_UPDATE_CMD` asynchronously once idle (ignoring `MCC_SOURCE_WIFI` while associated per `mld/mcc.c:267`), records firmware-confirmed `(mcc, source_id)` from `MccUpdateRespV8Header`, and replays it in `Board::start()` on sleep/wake resume immediately after `ZZ/GET_CURRENT` (`mld/mcc.c:175-199`).

### C. Wi-Fi 6 HE80 Data Path (`datapath.cpp`, `scan.cpp`)
- **TX/RX Block Ack**: Uses firmware-autonomous Station TX A-MPDU (`BlockAckPolicy::Device`, reclaimed via `TX_RESP` v9 48-byte `ssn` and `BA_NOTIF` `0xc5`) and 8-TID hardware RX BA (`RX_BAID_ALLOCATION_CONFIG_CMD` `0x05/0x16` + `BAR_FRAME_RELEASE` / `FRAME_RELEASE` synthetic 20-byte Compressed BAR advancement + duplicate/old-SN filtering).
- **RX ring & hardware offload**: 512-entry RX ring with per-MPDU `HostReorder` flushing, BZ v3 `rate_n_flags` decoding (`HE80 2×2` / `VHT80` / `HT`), hardware pairwise/group AES-CCMP offload, and shared software TKIP group decryption for `WPA/WPA2 (TKIP)` mixed-mode routers.
- **UMAC Scan v18**: Fixed Linux active/passive dwells (`10 ms` / `110 ms`), explicit wildcard SSID entry in `directScan[]`, and sliced linked scans within `WA_SCAN_SLICES`.

---

## 3. Standalone Intel BE200 Bluetooth (`bt/vendors/intel/`)

`WhateverBT-Intel-macOS26.kext` combines both the **firmware loader (Module A)** and a **standalone Lilu Tahoe patcher (Module B)** inside one kext — removing the need for `BlueToolFixup.kext` or `IntelBluetoothFirmware.kext` (only `Lilu.kext` is required before `WhateverBT-Intel-macOS26.kext`):

- **Module A (`be200.hpp`, `service.cpp`)**: Implements Intel TLV version detection, 2-stage SFI/IML/DDC firmware download over USB control/bulk/interrupt pipes, DSBR programming, and `Bluetooth USB Host Controller` handoff.
- **Module B (`patch/be200_tahoe.hpp`, `patch/bridge.hpp`, `patch/lilu.cpp`)**: Because BE200 uses standard USB HCI transport (`0`) + `THIRD_PARTY_DONGLE (0)` rather than MediaTek USB SRS (`0x0b`), it needs **12 page-scoped `_cs_validate_page` rules** (expected mask `0xfff`, spanning 11 4 KB pages) and **zero** `IOUSBHostFamily` USB/HCI/eSCO hooks:
  - Bit `0` `BlueToolSkipAutoUpdate` (`BlueTool`): skips Broadcom DFU auto-updates.
  - Bit `1` `FoundUsbDongleAllowVendor` (`bluetoothd`): accepts `8087:0036` while keeping Apple 3.5 mm / TI ignore filters intact.
  - Bit `2` `AllowThirdPartyChipset` (`bluetoothd`): allows `chipset == 0` (`THIRD_PARTY_DONGLE`) in vendor callback registration.
  - Bit `3` `FindTransportAllowExternalUsb` (`bluetoothd`): keeps standard USB HCI (`0x00`) and bypasses NVRAM `bluetoothInternalControllerInfo` / `bluetoothExternalDongleFailed` gates.
  - Bit `4` `FindTransportTypeUsbFallback` (`bluetoothd`): defaults board-id fallback from PCIe (`7`) / UART (`3`) to USB (`0`) on any SMBIOS.
  - Bit `5` `BTDeviceDestroyRestart` (`bluetoothd`): exits with status `1` if S3 resets XHCI and destroys the active device so `launchd` cleanly respawns `bluetoothd`.
  - Bit `6` `FastConnectA2DPGate` (`bluetoothd`): bypasses Apple Fast-Connect `HCI_Read_Clock` failure on Intel controllers for W1/H1/H2 audio devices.
  - Bits `7–11` (`EnableExtendedLeEventMask`, `EnableExtendedScanning`, `EnableExtendedAdvertising`, `EnableEnhancedConnections`, `AlwaysSetExtAdvRandomAddr`): enables full BT 5.x Extended LE event mask, Extended Scanning (`0x2041`/`0x2042`, avoiding legacy `STATUS 718` restart loops), Extended Advertising sets (avoiding Broadcom `LE_InitMultipleAdvertising STATUS 152`), Extended Create Connection (`0x2043`), and explicit `0x2035` random address updates before advertising enable.
- Uses the shared `bt/common/patch/{rules.hpp,page_store.hpp}` engine (clean APFS read-only page preservation, pre-revalidation restore, `0xe9` route conflict detection, zero RIP-relative patch bytes, and only 9 minimal Lilu imports).

---

## 4. Honest Verification Boundary

| Scope | Offline Verified (`build.py test --vendor intel`) | Real Hardware Verified (BE200 on Tahoe 26.x `x86_64`) |
| --- | :---: | :---: |
| **Wi-Fi Boot, Scan, WPA2 / Mixed TKIP-Group, HE80 2×2** | ✅ 11/11 parallel stages (ASan/UBSan, hostap RSN, AWDL corpus) | ✅ Verified: 5 GHz HE80 2×2 MCS 11 (`txMbps=1200`), 786 Mbps down / 105–121.5 Mbps up, `failures=0`, `umacErrValid=0` |
| **Wi-Fi Sleep / Wake Recovery** | ✅ Verified (including LAR MCC resume replay + 2/2 mutations) | ✅ Verified: S3 sleep/wake + LAR MCC resume replay (`boots=2`, `country="CN"`, ch 149 HE80 2×2, `failures=0`, `dataFailed=0`, `umacErrValid=0`, `0.43 s` ready / `2.18 s` IPv4) |
| **Bluetooth Loader (`8087:0036`)** | ✅ Gale Peak2 + BlazarI simulation + 11/11 loader mutations | ✅ Verified (`Stage="ready"`, `RetryCount=0`, `DownloadedBlocks=3955`, `bluetoothd_interfaces=[0, 1]`) |
| **Standalone Bluetooth Patcher (No `BlueToolFixup`)** | ✅ 12/12 live Tahoe 25 binary rules, ASan/TSan, 21/21 patcher mutations, 335/335 KC+Lilu symbols | ✅ Verified (`8BE088E8`, `BlueToolFixup.kext` disabled): `PatchAppliedMask=0xfff` (12/12), `RouteConflicts=0`, `PatchedPages=11`, A2DP/HFP/AVRCP headset audio, BT toggle, and S3 sleep/wake `BTDeviceDestroyRestart` (`runs=2`, exit `1` → clean respawn) |
| **AWDL / AirDrop Peer Data (P3)** | 🟡 Unassociated ROC discovery verified; `bindPeer` refused | 🧭 Planned (P3, final stage) |
