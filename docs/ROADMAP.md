# Hardware Support Matrix & Roadmap

This document tracks exact chip/sub-model support status and our staged multi-vendor roadmap. We strictly separate **verified on real hardware** from **implemented in code but awaiting hardware confirmation**.

> Status Legend:
> - `✅ Verified` — Tested on real hardware running macOS 26 Tahoe (`x86_64`).
> - `🟡 Implemented (Untested)` — PCI/USB ID and code path are present and pass offline checks, awaiting real-hardware user confirmation.
> - `🧭 Planned` — Scoped for an upcoming stage; reserved vendor directories (`.gitkeep`) are already in place.

---

## Current — MediaTek MT7922 / AMD RZ616

### Wi-Fi PCI IDs (`WhateverAir-MediaTek-macOS26.kext`)

| Model / Variant | PCI Vendor:Device | Chipset Family | Status | Notes |
| --- | --- | --- | :---: | --- |
| MediaTek MT7922 / AMD RZ616 | `14c3:7922` | `mt792x` (Connac2) | ✅ Verified | Reference hardware baseline (`macOS 26.7.2` / `25G332`) |
| AMD RZ616 Variant | `14c3:0616` | `mt792x` (Connac2) | 🟡 Implemented (Untested) | Matches `Info.plist` & chip ID verification; reports welcome |
| MT7922 OEM Variant | `0b48:7922` | `mt792x` (Connac2) | 🟡 Implemented (Untested) | Matches `Info.plist` & chip ID verification; reports welcome |

### Bluetooth USB IDs (`WhateverBT-MediaTek-macOS26.kext`)

All **33** known MT7922 / RZ616 USB Bluetooth IDs are generated from one single source of truth ([bt/vendors/mediatek/patch/mt7922_tahoe.hpp](../bt/vendors/mediatek/patch/mt7922_tahoe.hpp)):

| Group | Count | USB VID:PID List | Behavior |
| --- | :---: | --- | --- |
| **Native Apple BAM IDs** | 6 | `13d3:3568`, `0e8d:7922`, `0489:e0d8`, `0489:e0f1`, `0489:e0f2`, `0489:e0f6` | In-kernel firmware load + HCI/mSBC filtering (no BAM ID remap needed) |
| **Auto-Remapped OEM IDs (AzureWave `13d3`)** | 8 | `13d3:3584`, `13d3:3585`, `13d3:3605`, `13d3:3607`, `13d3:3610`, `13d3:3614`, `13d3:3615`, `13d3:3633` | In-kernel firmware load + automatic BAM remap to `13d3:3568` + HCI/mSBC filtering |
| **Auto-Remapped OEM IDs (Foxconn `0489`)** | 10 | `0489:e0d9`, `0489:e0e2`, `0489:e0e4`, `0489:e0f5`, `0489:e102`, `0489:e11d`, `0489:e152`, `0489:e153`, `0489:e170`, `0489:e174` | Same as above |
| **Auto-Remapped OEM IDs (Lite-On `04ca`)** | 3 | `04ca:3804`, `04ca:3807`, `04ca:38e4` | Same as above |
| **Auto-Remapped OEM IDs (MediaTek `0e8d`)** | 5 | `0e8d:0616`, `0e8d:a616`, `0e8d:c616`, `0e8d:e616`, `0e8d:223c` | Same as above |
| **Auto-Remapped OEM IDs (Other `35f5`)** | 1 | `35f5:7922` | Same as above |

If you own any of the untested PCI or USB variants above, please file a **Hardware Test Report** issue so we can promote it to `✅ Verified`!

---

## Stage 0 — MediaTek Lineup Expansion & Shared Core Upgrades

Goal: Expand MediaTek coverage beyond MT7922 and elevate shared Wi-Fi / AWDL capabilities before bringing on the second vendor.

| Item | Scope | Layer | Status |
| --- | --- | --- | :---: |
| **MT7921 / MT7920** | Connac2 sibling cards (`14c3:7961`, `14c3:7920`, etc.) + companion BT USB IDs | `vendors/mediatek` | 🧭 Next Up |
| **MT7925** | Wi-Fi 7 Connac3 MediaTek cards (`14c3:7925`, `14c3:0717`, etc.) | `vendors/mediatek` | 🧭 Planned |
| **WPA3-Personal (SAE / H2E + PMF)** | Modern WPA3 security support in shared RSN layer | Shared (`wifi/protocols`, `wifi/bridge`, `frontends`) | 🧭 Planned |
| **802.11r Fast BSS Transition (FT)** | Fast roaming on 802.11r-enabled multi-AP networks | Shared (`wifi/protocols`, `wifi/core`, `wifi/bridge`) | 🧭 Planned |
| **6 GHz (Wi-Fi 6E)** | Full 6 GHz band discovery, regulatory support, and channel mapping | Shared + Vendors | 🧭 Planned |
| **Advanced Continuity & AWDL** | `llw0` low-latency interface (Continuity Camera / Sidecar / Universal Control), Instant Hotspot, multi-peer AWDL refinement | Shared (`wifi/bridge`, `frontends`) + `bt` | 🧭 Planned |

---

## Stage 1 — Intel Wi-Fi & Bluetooth Backend

Goal: Build a clean Intel backend modeled on upstream Linux **`iwlwifi`** (MVM / MLD) and **`btintel`** inside `wifi/vendors/intel/`, `wifi/targets/intel/`, and `bt/vendors/intel/`, reusing the entire shared Wi-Fi, roaming, regulatory, and AWDL stack. See [docs/develop/INTEL.md](develop/INTEL.md) ([中文](develop/INTEL.zh-CN.md)) for architecture details.

| Target Family | Example Cards / IDs | Upstream Reference | Status | Notes |
| --- | --- | --- | :---: | --- |
| Intel Wi-Fi 7 (BE200) — Station Wi-Fi 6 / HE80 | BE200 (`8086:272b`) | Linux `iwlwifi` (`mld/`) | ✅ Verified | Station Wi-Fi 6 HE80 2×2, WPA2-Personal / mixed CCMP+TKIP-group, MSI-X, TX/RX Block Ack, sleep/wake + LAR MCC resume replay verified on Tahoe 26.x (`x86_64`); P3 AWDL direct peer pending |
| Intel BE200 USB Bluetooth (Gale Peak2) | BE200 BT (`8087:0036`) | Linux `btintel` | ✅ Verified | Standalone `WhateverBT-Intel-macOS26.kext` (in-kernel SFI/DDC loader + 12-rule Lilu Tahoe patcher, zero `BlueToolFixup.kext`) verified on real hardware: `0xfff` (12/12 rules), A2DP/HFP/AVRCP headset, BT toggle, and S3 sleep/wake recovery (`BTDeviceDestroyRestart`) |
| Intel Wi-Fi 6 / 6E (AX200 / AX210 / AX211) & BE201 | AX200, AX201, AX210, AX211, BE201 | Linux `iwlwifi` (MVM / MLD) | 🧭 Planned | Future expansion reusing the Intel BZ/MLD & common layers |

---

## Stage 2 — Realtek Wi-Fi & Bluetooth Backend

Goal: Build a clean Realtek backend modeled on upstream Linux **`rtw89`** / **`rtw88`** and **`btrtl`** inside `wifi/vendors/realtek/`, `wifi/targets/realtek/`, and `bt/vendors/realtek/`.

| Target Family | Example Cards | Upstream Reference | Status |
| --- | --- | --- | :---: |
| Realtek Wi-Fi 6 / 6E / 7 | RTL8852AE, RTL8852BE, RTL8852CE, RTL8922AE | Linux `rtw89` | 🧭 Planned |
| Realtek Wi-Fi 5 (optional) | RTL8821CE, RTL8822CE | Linux `rtw88` | 🧭 Planned |
| Realtek USB Bluetooth | Companion RTL BT controllers | Linux `btrtl` | 🧭 Planned |

---

## Future — New macOS Releases & Architectures

| Milestone | Scope | Architectural Path | Status |
| --- | --- | --- | :---: |
| **macOS 27 Support** | New Apple private header set + frontend adapter | Add `sdk/<macos27>/` and `wifi/frontends/apple/<macos27>/` without modifying `wifi/core/`, `wifi/protocols/`, `wifi/bridge/`, or vendor backends | 🧭 Long-Term |
| **ARM64 Platform Support** | Native ARM64 kext builds (e.g., for UniXNU-class environments) | Extend `wifi/platform/` and cross-compile targets while keeping `wifi/core/`, `wifi/protocols/`, `wifi/bridge/`, and `wifi/vendors/` architecture-neutral | 🧭 Long-Term |
