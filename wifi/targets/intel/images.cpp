// Link only the pinned Intel BE200 c110 ucode and PNVM binaries verified against upstream/vendors/intel/sources.json.
#include "images.hpp"
#include "be200_images.inc"

extern "C" const uint8_t wa_be200_ucode[];
extern "C" const uint8_t wa_be200_pnvm[];

namespace wa::intel::be200 {

bool loadEmbeddedUcode(ParsedUcodeStorage &storage, bz::BootImages &out) {
    out = {};
    if (!wa_bz_parse_ucode(wa_be200_ucode, waBe200UcodeSize, &storage.raw)) return false;
    if (storage.raw.lmacCount > bz::maxDramEntry ||
        storage.raw.umacCount > bz::maxDramEntry ||
        storage.raw.pagingCount > bz::maxDramEntry) {
        return false;
    }
    for (uint32_t i = 0; i < storage.raw.lmacCount; ++i) {
        storage.lmac[i] = {storage.raw.lmac[i].offset, storage.raw.lmac[i].data,
                           storage.raw.lmac[i].len};
    }
    for (uint32_t i = 0; i < storage.raw.umacCount; ++i) {
        storage.umac[i] = {storage.raw.umac[i].offset, storage.raw.umac[i].data,
                           storage.raw.umac[i].len};
    }
    for (uint32_t i = 0; i < storage.raw.pagingCount; ++i) {
        storage.paging[i] = {storage.raw.paging[i].offset, storage.raw.paging[i].data,
                             storage.raw.paging[i].len};
    }
    out.iml = storage.raw.iml;
    out.imlLen = storage.raw.imlLen;
    out.lmac = storage.lmac;
    out.lmacCount = storage.raw.lmacCount;
    out.umac = storage.umac;
    out.umacCount = storage.raw.umacCount;
    out.paging = storage.paging;
    out.pagingCount = storage.raw.pagingCount;
    if (storage.raw.phyConfig) out.phyConfig = storage.raw.phyConfig;
    if (storage.raw.calibFlowTrigger) out.calibFlowTrigger = storage.raw.calibFlowTrigger;
    if (storage.raw.calibEventTrigger) out.calibEventTrigger = storage.raw.calibEventTrigger;
    out.embeddedPnvm = storage.raw.embeddedPnvm;
    out.embeddedPnvmLen = storage.raw.embeddedPnvmLen;
    out.fragmentedPnvm = storage.raw.fragmentedPnvm != 0;
    out.umacErrAddr = storage.raw.umacErrAddr;
    out.lmacErrAddr = storage.raw.lmacErrAddr;
    return true;
}

bool resolveEmbeddedPnvm(const uint32_t (&skuId)[3], uint16_t macType, uint16_t rfId,
                         PnvmChunks &out) {
    WaBzPnvmPair pair{};
    bool found = false;
    // Prefer PNVM embedded inside c110.ucode (TLV 74) per Linux iwlwifi, falling back to external PNVM.
    if (out.embeddedBlob && out.embeddedBlobLen) {
        found = wa_bz_select_pnvm(out.embeddedBlob, out.embeddedBlobLen,
                                  skuId[0], skuId[1], skuId[2], macType, rfId, &pair) != 0;
    }
    if (!found) {
        found = wa_bz_select_pnvm(wa_be200_pnvm, waBe200PnvmSize,
                                  skuId[0], skuId[1], skuId[2], macType, rfId, &pair) != 0;
    }
    if (!found) return false;
    out.chunk0 = pair.chunk0;
    out.len0 = pair.len0;
    out.chunk1 = pair.chunk1;
    out.len1 = pair.len1;
    out.resolve = nullptr;
    return true;
}

} // namespace wa::intel::be200
