#pragma once

#include <stddef.h>
#include <stdint.h>

namespace wa::intel::bz {

// Packed little-endian wire structures matching Linux drivers/net/wireless/intel/iwlwifi/fw/api/{ctxt-info.h,ctxt-info-v2.h,alive.h}.
constexpr unsigned maxDramEntry = 64;
constexpr unsigned numDramFseqEntries = 8;
constexpr unsigned maxPnvmChunks = 32;

namespace scratch_flags {
constexpr uint32_t rbSize4k = 1u << 16;
constexpr uint32_t mtrMode = 1u << 17;
constexpr uint32_t mtrFormat256b = 0x000c0000u;
constexpr uint32_t rbSizeExt8k = 8u << 20;
constexpr uint32_t rbSizeExt16k = 10u << 20;
} // namespace scratch_flags

struct __attribute__((packed)) PrphScratchVersion {
    uint16_t macId;
    uint16_t version;
    uint16_t sizeDws;
    uint16_t reserved;
};

struct __attribute__((packed)) PrphScratchControl {
    uint32_t controlFlags;
    uint32_t controlFlagsExt;
};

struct __attribute__((packed)) PrphScratchPnvmCfg {
    uint64_t pnvmBaseAddr;
    uint32_t pnvmSize;
    uint32_t reserved;
};

// PERIPH_SCRATCH_MEM_DESC_ADDR_ARRAY_S_VER_1 (fw/api/ctxt-info-v2.h:140-142):
// Used when IWL_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG (bit 32) is set in ucode capabilities.
struct __attribute__((packed)) PrphScratchMemDescAddrArray {
    uint64_t memDescs[maxDramEntry];
};
static_assert(sizeof(PrphScratchMemDescAddrArray) == 512,
              "PrphScratchMemDescAddrArray size mismatch");

struct __attribute__((packed)) PrphScratchHwmCfg {
    uint64_t hwmBaseAddr;
    uint32_t hwmSize;
    uint32_t debugTokenConfig;
};

struct __attribute__((packed)) PrphScratchRbdCfg {
    uint64_t freeRbdAddr;
    uint32_t reserved;
};

struct __attribute__((packed)) PrphScratchUefiCfg {
    uint64_t baseAddr;
    uint32_t size;
    uint32_t reserved;
};

struct __attribute__((packed)) PrphScratchStepCfg {
    uint32_t mbxAddr0;
    uint32_t mbxAddr1;
};

struct __attribute__((packed)) PrphScratchCtrlCfg {
    PrphScratchVersion version;
    PrphScratchControl control;
    PrphScratchPnvmCfg pnvmCfg;
    PrphScratchHwmCfg hwmCfg;
    PrphScratchRbdCfg rbdCfg;
    PrphScratchUefiCfg reducePowerCfg;
    PrphScratchStepCfg stepCfg;
    uint8_t reserved[12];
};
static_assert(sizeof(PrphScratchCtrlCfg) == 96, "PrphScratchCtrlCfg size mismatch");

struct __attribute__((packed)) ContextInfoDramNonFseq {
    uint64_t umacImg[maxDramEntry];
    uint64_t lmacImg[maxDramEntry];
    uint64_t virtualImg[maxDramEntry];
};
static_assert(sizeof(ContextInfoDramNonFseq) == 1536, "ContextInfoDramNonFseq size mismatch");

struct __attribute__((packed)) ContextInfoDramFseq {
    ContextInfoDramNonFseq common;
    uint64_t fseqImg[numDramFseqEntries];
};
static_assert(sizeof(ContextInfoDramFseq) == 1600, "ContextInfoDramFseq size mismatch");

struct __attribute__((packed)) PrphScratch {
    PrphScratchCtrlCfg ctrlCfg;
    uint32_t reserved[7];
    ContextInfoDramFseq dram;
};
static_assert(sizeof(PrphScratch) == 1724, "PrphScratch size mismatch");
static_assert(offsetof(PrphScratch, dram) + sizeof(ContextInfoDramNonFseq) == 1660,
              "PrphScratch non-FSEQ size mismatch");

struct __attribute__((packed)) PrphInfo {
    uint32_t bootStageMirror;
    uint32_t ipcStatusMirror;
    uint32_t sleepNotif;
    uint32_t reserved;
};
static_assert(sizeof(PrphInfo) == 16, "PrphInfo size mismatch");

struct __attribute__((packed)) ContextInfoV2 {
    uint16_t version;
    uint16_t size;
    uint32_t config;
    uint64_t prphInfoBaseAddr;
    uint64_t crHeadIdxArrBaseAddr;
    uint64_t trTailIdxArrBaseAddr;
    uint64_t crTailIdxArrBaseAddr;
    uint64_t trHeadIdxArrBaseAddr;
    uint16_t crIdxArrSize;
    uint16_t trIdxArrSize;
    uint64_t mtrBaseAddr;
    uint64_t mcrBaseAddr;
    uint16_t mtrSize;
    uint16_t mcrSize;
    uint16_t mtrDoorbellVec;
    uint16_t mcrDoorbellVec;
    uint16_t mtrMsiVec;
    uint16_t mcrMsiVec;
    uint8_t mtrOptHeaderSize;
    uint8_t mtrOptFooterSize;
    uint8_t mcrOptHeaderSize;
    uint8_t mcrOptFooterSize;
    uint16_t msgRingsCtrlFlags;
    uint16_t prphInfoMsiVec;
    uint64_t prphScratchBaseAddr;
    uint32_t prphScratchSize;
    uint32_t reserved;
};
static_assert(sizeof(ContextInfoV2) == 104, "ContextInfoV2 size mismatch");

// Queue ring size encodings verified against Linux pcie/ctxt-info-v2.c:334-337 & iwl-fh.h:
// TFD_QUEUE_CB_SIZE(x) = ilog2(x) - 3 (128 -> 4, 256 -> 5).
constexpr uint16_t encodeTfdCbSize(uint32_t entries) {
    if (entries < 16 || (entries & (entries - 1)) != 0) return 0;
    uint16_t shift = 0;
    while ((entries >> shift) > 1) ++shift;
    return uint16_t(shift - 3);
}

// RX_QUEUE_CB_SIZE(x) = ilog2(x) (16 -> 4, 64 -> 6, 512 -> 9).
constexpr uint16_t encodeRxCbSize(uint32_t entries) {
    if (entries < 16 || (entries & (entries - 1)) != 0) return 0;
    uint16_t shift = 0;
    while ((entries >> shift) > 1) ++shift;
    return shift;
}

// Alive notification decoding (UCODE_ALIVE_NTFY_API_S_VER_6 = 144 B, VER_8 = 152 B).
constexpr uint16_t aliveStatusOk = 0xcafe;
constexpr uint16_t aliveStatusErr = 0xdead;
constexpr uint16_t aliveFlagRfkill = 1u << 0;

struct __attribute__((packed)) LmacDebugAddrs {
    uint32_t errorEventTablePtr;
    uint32_t logEventTablePtr;
    uint32_t cpuRegisterPtr;
    uint32_t dbgmConfigPtr;
    uint32_t aliveCounterPtr;
    uint32_t scdBasePtr;
    uint32_t stFwrdAddr;
    uint32_t stFwrdSize;
};
static_assert(sizeof(LmacDebugAddrs) == 32);

struct __attribute__((packed)) LmacAlive {
    uint32_t ucodeMajor;
    uint32_t ucodeMinor;
    uint8_t verSubtype;
    uint8_t verType;
    uint8_t mac;
    uint8_t opt;
    uint32_t timestamp;
    LmacDebugAddrs dbgPtrs;
};
static_assert(sizeof(LmacAlive) == 48);

struct __attribute__((packed)) UmacAlive {
    uint32_t umacMajor;
    uint32_t umacMinor;
    uint32_t errorInfoAddr;
    uint32_t dbgPrintBuffAddr;
};
static_assert(sizeof(UmacAlive) == 16);

struct __attribute__((packed)) ImrAliveInfo {
    uint64_t baseAddr;
    uint32_t size;
    uint32_t enabled;
};
static_assert(sizeof(ImrAliveInfo) == 16);

struct __attribute__((packed)) AliveNtfV6 {
    uint16_t status;
    uint16_t flags;
    LmacAlive lmacData[2];
    UmacAlive umacData;
    uint32_t skuId[3];
    ImrAliveInfo imr;
};
static_assert(sizeof(AliveNtfV6) == 144);

struct __attribute__((packed)) AliveNtfV8 {
    AliveNtfV6 v6;
    uint64_t platformId;
};
static_assert(sizeof(AliveNtfV8) == 152);

struct AliveInfo {
    bool ok = false;
    bool rfkill = false;
    uint16_t status = 0;
    uint32_t lmacMajor = 0;
    uint32_t lmacMinor = 0;
    uint32_t umacMajor = 0;
    uint32_t umacMinor = 0;
    uint32_t lmac1ErrAddr = 0;
    uint32_t lmac2ErrAddr = 0;
    uint32_t umacErrAddr = 0;
    uint32_t skuId[3]{};
    uint64_t platformId = 0;
    bool hasPlatformId = false;
};

inline bool parseAlive(const uint8_t *bytes, unsigned len, AliveInfo &out) {
    out = {};
    if (!bytes || len < sizeof(AliveNtfV6)) return false;
    AliveNtfV6 v6{};
    __builtin_memcpy(&v6, bytes, sizeof(v6));
    out.status = v6.status;
    out.ok = (v6.status == aliveStatusOk);
    out.rfkill = (v6.flags & aliveFlagRfkill) != 0;
    out.lmacMajor = v6.lmacData[0].ucodeMajor;
    out.lmacMinor = v6.lmacData[0].ucodeMinor;
    out.umacMajor = v6.umacData.umacMajor;
    out.umacMinor = v6.umacData.umacMinor;
    out.lmac1ErrAddr = v6.lmacData[0].dbgPtrs.errorEventTablePtr & ~0xc0000000u;
    out.lmac2ErrAddr = v6.lmacData[1].dbgPtrs.errorEventTablePtr & ~0xc0000000u;
    out.umacErrAddr = v6.umacData.errorInfoAddr & ~0xc0000000u;
    out.skuId[0] = v6.skuId[0];
    out.skuId[1] = v6.skuId[1];
    out.skuId[2] = v6.skuId[2];
    if (len >= sizeof(AliveNtfV8)) {
        __builtin_memcpy(&out.platformId, bytes + sizeof(AliveNtfV6), sizeof(out.platformId));
        out.hasPlatformId = true;
    }
    return true;
}

} // namespace wa::intel::bz
