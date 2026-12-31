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
    return true;
}

bool resolveEmbeddedPnvm(const uint32_t (&skuId)[3], uint16_t macType, uint16_t rfId,
                         PnvmChunks &out) {
    WaBzPnvmPair pair{};
    if (!wa_bz_select_pnvm(wa_be200_pnvm, waBe200PnvmSize,
                           skuId[0], skuId[1], skuId[2], macType, rfId, &pair)) {
        return false;
    }
    out.chunk0 = pair.chunk0;
    out.len0 = pair.len0;
    out.chunk1 = pair.chunk1;
    out.len1 = pair.len1;
    out.resolve = nullptr;
    return true;
}

} // namespace wa::intel::be200
