# macOS 26 Native Bluetooth Stack & WhateverBT Internals

<p><strong>English</strong> | <a href="BLUETOOTH.zh-CN.md">简体中文</a></p>

**WhateverBT** brings third-party USB Bluetooth controllers onto macOS 26 Tahoe's native Bluetooth stack with **zero required `boot-args`**, full BLE advertising for AirDrop and Handoff, and onboard **16 kHz mSBC wideband voice** for HFP calls. WhateverBT does not require `BlueToolFixup` or `IntelBluetoothFirmware` and must not be loaded alongside them.

---

## 1. Two-Layer Multi-Vendor Architecture (`bt/`)

```text
bt/
├── common/                 # Vendor-neutral infrastructure (strictly enforced by layers.py)
│   ├── hci.hpp             # Standard HCI control definitions & handoff verification
│   ├── usb.hpp             # IOKit IOUSBHost control/interrupt transfer wrapper
│   └── patch/
│       ├── rules.hpp       # Page-scoped pattern + same-page witness matcher/applier
│       └── page_store.hpp  # Zero-dirty-write APFS page tracker & CS revalidation store
└── vendors/
    ├── mediatek/           # MT7922 WMT loader, 33 USB IDs, 15 Tahoe rules, HCI & mSBC filters
    │   ├── mt7922.hpp      # 79xx section firmware parser & WMT USB download state machine
    │   ├── service.cpp     # IOKit USB personality & handoff entry
    │   └── patch/
    │       ├── mt7922_tahoe.hpp  # Single source of truth: 33 USB IDs + 15 patch rules
    │       ├── hci_filter.hpp    # Pure C++ LE random-addr & ext-adv ordering replay planner
    │       ├── esco_msbc.hpp     # Pure C++ 0x0428 ↔ 0x043D onboard 16 kHz mSBC bridge
    │       ├── bridge.hpp        # Kernel USB HCI/eSCO interception & BAM ID remapping
    │       └── lilu.cpp          # Lilu user/kernel patch hook wiring
    ├── intel/              # BE200 Gale Peak2 SFI/DDC loader + 12-rule standard USB HCI Tahoe patcher
    │   ├── be200.hpp       # Intel TLV version check & 2-stage SFI/IML/DDC USB download state machine
    │   ├── service.cpp     # IOKit USB personality & handoff entry
    │   └── patch/
    │       ├── be200_tahoe.hpp   # Single source of truth: 8087:0036 + 12 page-scoped Tahoe rules
    │       ├── bridge.hpp        # Minimal _cs_validate_page adapter & 0xE9 route-conflict guard
    │       └── lilu.cpp          # Lilu plugin entry (9 minimal imports, zero USB/HCI hooks)
    └── realtek/.gitkeep    # Reserved for future btrtl backend
```

Keeping `hci_filter.hpp`, `esco_msbc.hpp`, `mt7922.hpp`, and `bt/common/patch/rules.hpp` free of kernel headers and heap allocations lets `tools/vendors/mediatek/bt.py` run ASan/UBSan and TSan directly on the patch-core and filter tests, run host-binary verification on `25G332 x86_64`, and run all **68/68 Bluetooth mutations** (`tests/bt/vendors/mediatek/mutate.py`, compiled without sanitizers).

---

## 2. In-Kernel MT7922 Firmware Loading (`bt/vendors/mediatek/mt7922.hpp`)

Before handing the USB device to macOS's native Bluetooth stack, `WhateverBT` executes a deterministic MT7922 firmware sequence over USB control endpoints:

1. **Image validation**: Validates the 79xx multi-section firmware container (`ALPS`, `VERS`, `FEAT` signatures and per-section offset/length bounds).
2. **Silicon identity check**: Reads chip ID (`0x70010200 == 0x7922`) and revision (`0x80021004`, low byte `0`) directly from hardware registers — independent of OEM USB Product ID.
3. **Section download via WMT**:
   - Sends WMT opcode `1` metadata queries (`flag=0`, 52-byte descriptor) for each section, retrying up to 20 times on `Busy` (`event[6] == 1`) and skipping already-resident images cleanly (`Done`, `event[6] == 2`).
   - Streams payload chunks in 250-byte WMT blocks (`flag=1` first, `2` middle, `3` last).
4. **Controller enable & fallback reset**: Waits 120 ms only when fresh blocks were uploaded, enables WMT (`op=6`), and verifies basic HCI responsiveness. If the first attempt fails while USB remains live, triggers a full Bluetooth subsystem reset (`0x70002610` / `0x74011890` → poll `0x70002510 & 0x100`) and retries once cleanly.

---

## 3. Single-Source 33-ID USB BAM Mapping (`mt7922_tahoe.hpp`)

Apple's Tahoe `bluetoothd` natively recognizes a fixed Broadcom/Apple-MediaTek (BAM) SRS\_7922 table of **6 USB IDs** (`13d3:3568`, `0e8d:7922`, `0489:e0d8`, `0489:e0f1`, `0489:e0f2`, `0489:e0f6`).

- **Two independent runtime paths (Module A vs. Module B)**:
  - **Module A (Firmware Loader, `mt7922.hpp`)** validates the live silicon chip ID (`0x70010200 == 0x7922`) and revision (`0x80021004` low byte `0`) before downloading WMT firmware, and marks `FirmwareLoaded = true` upon completion.
  - **Module B (Lilu Patcher, `lilu.cpp` + `bridge.hpp`)** listens for USB interface publication and remaps any matching **27 non-BAM OEM ID** (8 AzureWave `13d3`, 10 Foxconn `0489`, 3 Lite-On `04ca`, 5 MediaTek `0e8d`, 1 `35f5`) to `13d3:3568` directly by VID/PID table match — without waiting for Module A. The **6 native BAM IDs** (such as `0489:e0f2`) are never remapped.
  - For HCI control-plane interception, Module B matches requests belonging to devices that either have `FirmwareLoaded == true` or appear in the 33-ID table. (Note: once active, remapped OEM devices present as `13d3:3568` in IORegistry.)

---

## 4. Zero-`boot-args` `bluetoothd` Patching (15 Page-Verified Rules)

All 15 rules in `mt7922_tahoe.hpp` are tracked via `PatchExpectedMask` / `PatchAppliedMask` (inspectable via `python3 build.py status`). Rules targeting instruction offsets include **same-page witness byte sequences** checked by `bt/common/patch/rules.hpp`; if a future macOS 26.x update moves code layout, the rule **safely skips** and reports itself in `missing_rules` instead of patching the wrong instructions.

| Group | Bit(s) | Rule Name(s) | Purpose |
| --- | :---: | --- | --- |
| **ROM & DFU** | `0`, `5` | `BlueToolSkipAutoUpdate`, `MtkLoadRomPatch` | Prevents BlueTool Broadcom DFU prompts and allows `MtkLoadRomPatch` to succeed without on-disk firmware once `WhateverBT` has already uploaded it in kernel space. |
| **Legacy LE Compat** | `1–4` | `DisableExtScans`, `DisableScanEnhancements`, `DisableEnhancedConnections`, `DisableEnhancedConnectionsV2` | Forces Tahoe SRS\_7922 onto legacy LE scan and connection paths compatible with MT7922 firmware. |
| **USB SRS Transport** | `6–8` | `FoundUsbDongleFallback`, `FindTransportUsbSrs`, `BTDeviceDestroyRestart` | Selects external USB SRS cleanly without forcing internal Broadcom transport and recovers cleanly across active device destroy/restart. |
| **16 kHz mSBC Voice** | `10–13` | `SrsDisableWbsVsc`, `SrsDisableSwbLc3`, `SrsDisableUwbs`, `SrsScoAlt4` | Disables incompatible vendor WBS VSC, SWB/LC3, and UWBS/AAC-ELD codecs while preserving **WBS/mSBC (`0x02`)** and **CVSD (`0x01`)**; switches mono mSBC USB isochronous transfer from Alt 1 (9 B) to **Alt 4 (`mps=33`, 480 B / 15 ms)** for 32,000 B/s 16 kHz 16-bit PCM (CVSD stays on Alt 2). |
| **Early Boot Init (Zero `boot-args`)** | `14`, `15` | `EarlySrsProfile`, `EarlyUsbTransport` | Replaces the legacy `bt_pcie_srs=1` and `bt-transport-override=0` boot arguments with witness-verified one-time init patches. |

### Why Rules 14 & 15 Are Essential for AirDrop Without `boot-args`

During early `bluetoothd` startup on macOS 26 (`25G332`), before the USB SRS controller finishes probing:
- Without `EarlySrsProfile` (equivalent to `bt_pcie_srs=1`), `bluetoothd` constructs an early capability object with `chip=1` instead of `0x1388`, disabling extended advertising and limiting advertising handles to 4 instead of 8. Even after USB SRS subsequently identifies the real MT7922, `LE_InitMultipleAdvertising` fails with error `3601`, leaving AirDrop stuck in `stack:OFF`.
- `EarlySrsProfile` routes the boot-argument check into Apple's existing `0x1388` capability constructor while leaving subsequent USB chip-ID detection untouched.
- `EarlyUsbTransport` writes initial transport `0` into the native transport variable during one-time initialization and returns through the original function epilogue, with both target and epilogue protected by same-page witness checks.

---

## 5. HCI Control Replay Filter (`hci_filter.hpp`)

Two MediaTek firmware strictness requirements would otherwise stall BLE scanning or Continuity advertising on macOS:

1. **Random address before LE scan**: If macOS issues `LE_Set_Scan_Parameters` (`0x200b`) or `LE_Set_Extended_Scan_Parameters` (`0x2041`) after `HCI_Reset` (`0x0c03`) without first calling `LE_Set_Random_Address` (`0x2005`), `HciFilter` prepends a fallback `0x2005` command before the scan starts.
2. **Advertising-set handle ordering (`0x2036 → 0x2035 → 0x2039`)**: MT7922 requires a handle to be created via `LE_Set_Extended_Advertising_Parameters` (`0x2036`) **before** `LE_Set_Advertising_Set_Random_Address` (`0x2035`) is accepted. macOS frequently sends `0x2035` earlier; `HciFilter` caches the host's 6-byte random address per handle (up to 8 handles) and automatically replays `0x2035` immediately prior to `LE_Set_Extended_Advertising_Enable` (`0x2039`, `enable=1`) for random/RPA address types (`ownAddrType` 1 or 3).

---

## 6. Onboard 16 kHz mSBC Voice Bridge (`esco_msbc.hpp`)

For wideband HFP 1.6 calls (e.g., AirPods or standard mSBC headsets), macOS sends a 20-byte transparent `Setup_Synchronous_Connection` (`0x0428`, `airMode=3`) and streams linear **16 kHz 16-bit PCM (32,000 B/s)** over USB HCI:

```mermaid
sequenceDiagram
    participant BT as macOS bluetoothd
    participant F as WhateverBT EscoMsbcFilter
    participant HW as MT7922 Controller

    BT->>F: 0x0428 Setup_Synchronous_Connection (20 B, airMode=3)
    F->>HW: 0x043D Enhanced_Setup_Synchronous_Connection (62 B: 60 B mSBC air / 32000 B/s linear PCM HCI)
    HW-->>F: 0x0F Command Status (opcode 0x043D)
    F-->>BT: 0x0F Command Status (opcode rewritten → 0x0428)
    HW-->>F: 0x2C Synchronous Connection Complete (airMode=5)
    F-->>BT: 0x2C Synchronous Connection Complete (airMode rewritten → 3)
```

- **Non-transparent modes untouched**: Narrowband CVSD (`airMode=2`) passes through unchanged.
- **Clean error handling**: Permanent controller rejections (`0x01` Unknown Command, `0x11` Unsupported Feature, `0x12` Invalid Parameters) latch permanent fallback to native `0x0428`; transient errors (e.g., `0x0A` Max SCO Connections) allow retrying on the next call.
- **Zero lock/heap overhead**: Pure stateless-event/5-second-window state machine tested directly under ASan and TSan.

---

## 7. Intel BE200 Backend (`bt/vendors/intel/`) & Realtek Path

`bt/vendors/intel/` demonstrates how a second vendor reuses `bt/common/` without touching any MediaTek code:

- **Firmware loader (`be200.hpp`)**: Runs Intel TLV identification and 2-stage SFI/IML/DDC upload over USB control/bulk/interrupt pipes for Gale Peak2 (`8087:0036`), verified by 11/11 loader mutations.
- **Minimal Tahoe patcher (`patch/be200_tahoe.hpp`, `patch/bridge.hpp`, `patch/lilu.cpp`)**: Because Intel BE200 operates on Apple's standard USB HCI transport (`0`) + `THIRD_PARTY_DONGLE (0)`, it needs **zero** `IOUSBHostFamily` hooks, zero BAM ID remapping, and zero HCI/eSCO filters — **12 page-scoped `_cs_validate_page` rules** (`0xfff`: 7 base USB/chipset/A2DP rules plus 5 BT 5.x Extended LE rules `EnableExtendedLeEventMask`, `EnableExtendedScanning`, `EnableExtendedAdvertising`, `EnableEnhancedConnections`, `AlwaysSetExtAdvRandomAddr`) verified against Darwin 25 host binaries, ASan/TSan, and 21/21 patcher mutations (32/32 total).

Future Realtek (`btrtl`) work follows the same strict isolation under `bt/vendors/realtek/`.
