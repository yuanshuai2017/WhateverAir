#pragma once

#include <stdint.h>

namespace wa::intel::bz {

// PCI vendor/device IDs for Intel Wi-Fi 7 BE200 (Gale Peak / BZ family).
namespace pci_id {
constexpr uint16_t vendor = 0x8086;
constexpr uint16_t be200 = 0x272b;
constexpr uint32_t be200Combined = (uint32_t(be200) << 16) | vendor;
} // namespace pci_id

// Verified CSR offsets and bitmasks from upstream Linux drivers/net/wireless/intel/iwlwifi/{iwl-csr.h,cfg/bz.c,fw/api/ctxt-info-v2.h}.
namespace csr {
constexpr uint32_t hwIfConfig = 0x000;
constexpr uint32_t ctxtInfoBootCtrl = 0x000;
constexpr uint32_t intCoalescing = 0x004;
constexpr uint32_t intStatus = 0x008;
constexpr uint32_t intMask = 0x00c;
constexpr uint32_t fhIntStatus = 0x010;
constexpr uint32_t reset = 0x020;
constexpr uint32_t gpCntrl = 0x024;
constexpr uint32_t hwRev = 0x028;
constexpr uint32_t funcScratch = 0x02c;
constexpr uint32_t macAddr0Otp = 0x030;
constexpr uint32_t macAddr1Otp = 0x034;
constexpr uint32_t macAddr0Strap = 0x038;
constexpr uint32_t macAddr1Strap = 0x03c;
constexpr uint32_t gioReg = 0x03c;
constexpr uint32_t ucodeDrvGp1Clr = 0x05c;
constexpr uint32_t mboxSet = 0x088;
constexpr uint32_t hwRfId = 0x09c;
constexpr uint32_t macShadowRegCtrl = 0x0a8;
constexpr uint32_t gioChickenBits = 0x100;
constexpr uint32_t ctxtInfoAddr = 0x118;
constexpr uint32_t imlDataAddr = 0x120;
constexpr uint32_t imlSizeAddr = 0x128;
constexpr uint32_t imlRespAddr = 0x12c;
constexpr uint32_t dbgHpetMem = 0x240;
constexpr uint32_t dbgLinkPwrMgmt = 0x250;

constexpr uint32_t msixBase = 0x2000;
constexpr uint32_t msixFhIntCausesAd = msixBase + 0x800;
constexpr uint32_t msixFhIntMaskAd = msixBase + 0x804;
constexpr uint32_t msixHwIntCausesAd = msixBase + 0x808;
constexpr uint32_t msixHwIntMaskAd = msixBase + 0x80c;
constexpr uint32_t msixAutomaskStAd = msixBase + 0x810;
constexpr uint32_t msixRxIvarAdReg = msixBase + 0x880;
constexpr uint32_t msixIvarAdReg = msixBase + 0x890;

// Interrupt masks verified against Linux iwl-csr.h (CSR_INI_SET_MASK & msix_{fh,hw}_int_causes).
constexpr uint32_t intBitAlive = 1u << 0;
constexpr uint32_t intBitSwRx = 1u << 3;
constexpr uint32_t intBitSwErrBz = 1u << 5; // BZ hardware moved SW_ERR from BIT(25) to BIT(5)
constexpr uint32_t intBitSwErr = 1u << 25;
constexpr uint32_t intBitHwErr = 1u << 29;
constexpr uint32_t intBitFhRx = 1u << 31;
constexpr uint32_t intFwLoadMask = intBitAlive | intBitFhRx;
constexpr uint32_t intInitMask = 0xba0000cfu;
constexpr uint32_t intInitMaskBz = (intInitMask & ~intBitSwErr) | intBitSwErrBz;
constexpr uint32_t fhIntRxMask = 0x40030000u;
constexpr uint32_t msixFhErrBit = 1u << 21;
constexpr uint32_t msixHwAliveBit = 1u << 0;
constexpr uint32_t msixHwTopFatalBit = 1u << 3;
constexpr uint32_t msixHwSwErrBzBit = 1u << 5;
constexpr uint32_t msixHwErrBit = 1u << 29;
constexpr uint32_t msixFhInitMask = 0x002b0001u;
constexpr uint32_t msixHwInitMask = 0x6c0001efu;
constexpr uint32_t msixNonAutoClearWord = 0x80808080u;
constexpr uint32_t hostIntTimeoutDef = 0x40u;
constexpr uint32_t funcScratchInit = 0x01010101u;
constexpr uint32_t gioL0sDisabled = 0x00000002u;
constexpr uint32_t macShadowRegEnable = 0x800fffffu;

// PRPH / GP2 constants from cfg/bz.c and iwl-prph.h.
constexpr uint32_t umacPrphOffset = 0x300000;
constexpr uint32_t gp2RegAddr = 0xd02c68;
constexpr uint32_t prphMaskBz = 0x00ffffffu;
constexpr uint32_t prphAccessSizeDword = 3u << 24;
constexpr uint32_t uregChick = 0xa05c00u;
constexpr uint32_t uregChickMsiEnable = 1u << 24;
constexpr uint32_t uregChickMsixEnable = 1u << 25;
constexpr uint32_t uregDoorbellToIsr6 = 0xa05c04u;
constexpr uint32_t doorbellPnvmBit = 1u << 20;

// HBUS registers from iwl-csr.h (HBUS_BASE = 0x400).
constexpr uint32_t hbusBase = 0x400u;
constexpr uint32_t hbusTargMemRaddr = hbusBase + 0x00cu;
constexpr uint32_t hbusTargMemRdat = hbusBase + 0x01cu;
constexpr uint32_t hbusTargPrphWaddr = hbusBase + 0x044u;
constexpr uint32_t hbusTargPrphRaddr = hbusBase + 0x048u;
constexpr uint32_t hbusTargPrphWdat = hbusBase + 0x04cu;
constexpr uint32_t hbusTargPrphRdat = hbusBase + 0x050u;
constexpr uint32_t hbusTargWrptr = hbusBase + 0x060u;
constexpr uint32_t hbusWrptrQueueShift = 16u;
constexpr uint32_t fwAddrCacheControl = 0xc0000000u;

constexpr uint32_t hbusWrptrTx(uint32_t queueId, uint32_t writePtr) {
    return (writePtr & 0xffffu) | (queueId << hbusWrptrQueueShift);
}
constexpr uint32_t hbusWrptrRxBz(uint32_t queueId, uint32_t writeActual) {
    return (writeActual & 0xffffu) | ((queueId + 512u) << hbusWrptrQueueShift);
}

// CSR_HW_IF_CONFIG_REG / CSR_CTXT_INFO_BOOT_CTRL bits.
constexpr uint32_t autoFuncBootEna = 1u << 1;
constexpr uint32_t hapWake = 0x00080000u;
constexpr uint32_t pciOwnSet = 0x00400000u;
constexpr uint32_t wakeMe = 0x08000000u;

// CSR_MBOX_SET_REG bits.
constexpr uint32_t mboxOsAlive = 1u << 5;

// CSR_UCODE_DRV_GP1_CLR bits.
constexpr uint32_t ucodeSwBitRfkill = 0x00000002u;
constexpr uint32_t ucodeCmdBlocked = 0x00000004u;

// CSR_GIO_CHICKEN_BITS & CSR_DBG_* values.
constexpr uint32_t gioL1aNoL0sRx = 0x00800000u;
constexpr uint32_t dbgHpetMemVal = 0xffff0000u;
constexpr uint32_t resetLinkPwrMgmtDisabled = 0x80000000u;

// BZ-family CSR_GP_CNTRL bits (IWL_DEVICE_FAMILY_BZ).
constexpr uint32_t gpMacInit = 1u << 6;
constexpr uint32_t gpRomStart = 1u << 7;
constexpr uint32_t gpMacStatus = 1u << 20;
constexpr uint32_t gpBzMacAccessReq = 1u << 21;
constexpr uint32_t gpHwRfKillSw = 0x08000000u;
constexpr uint32_t gpBusMasterDisableStatus = 1u << 28;
constexpr uint32_t gpBusMasterDisableReq = 1u << 29;
constexpr uint32_t gpSwReset = 1u << 31;

// Hardware revision and RF ID decoders (CSR_HW_REV_TYPE / CSR_HW_RFID_TYPE).
constexpr uint16_t macTypeGl = 0x0047;
constexpr uint16_t rfTypeFm = 0x0112;

constexpr uint16_t hwRevType(uint32_t hwRevVal) { return uint16_t((hwRevVal & 0x000fff0u) >> 4); }
constexpr uint16_t hwRfidType(uint32_t rfIdVal) { return uint16_t((rfIdVal & 0x0fff000u) >> 12); }
} // namespace csr

} // namespace wa::intel::bz
