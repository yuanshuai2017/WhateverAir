#pragma once

#include "machine.hpp"
#include <stddef.h>
#include <stdint.h>

extern "C" {

struct WaBzFwChunk {
    uint32_t offset;
    const uint8_t *data;
    uint32_t len;
};

struct WaBzUcodeTable {
    uint32_t coreRelease;
    uint32_t build;
    uint32_t phyConfig;
    uint32_t calibFlowTrigger;
    uint32_t calibEventTrigger;
    uint32_t umacErrAddr;
    uint32_t lmacErrAddr;
    const uint8_t *iml;
    uint32_t imlLen;
    const uint8_t *embeddedPnvm;
    uint32_t embeddedPnvmLen;
    uint32_t fragmentedPnvm;
    uint32_t lmacCount;
    uint32_t umacCount;
    uint32_t pagingCount;
    WaBzFwChunk lmac[wa::intel::bz::maxDramEntry];
    WaBzFwChunk umac[wa::intel::bz::maxDramEntry];
    WaBzFwChunk paging[wa::intel::bz::maxDramEntry];
};

struct WaBzPnvmPair {
    const uint8_t *chunk0;
    uint32_t len0;
    const uint8_t *chunk1;
    uint32_t len1;
    uint32_t version;
    uint32_t reducedCap;
};

int32_t wa_bz_parse_ucode(const uint8_t *data, size_t size, WaBzUcodeTable *out);
int32_t wa_bz_select_pnvm(const uint8_t *data, size_t size,
                          uint32_t sku0, uint32_t sku1, uint32_t sku2,
                          uint16_t macType, uint16_t rfId, WaBzPnvmPair *out);

} // extern "C"

namespace wa::intel::be200 {

struct ParsedUcodeStorage {
    WaBzUcodeTable raw{};
    bz::FirmwareChunk lmac[bz::maxDramEntry]{};
    bz::FirmwareChunk umac[bz::maxDramEntry]{};
    bz::FirmwareChunk paging[bz::maxDramEntry]{};
};

bool loadEmbeddedUcode(ParsedUcodeStorage &storage, bz::BootImages &out);
bool resolveEmbeddedPnvm(const uint32_t (&skuId)[3], uint16_t macType, uint16_t rfId,
                         PnvmChunks &out);

} // namespace wa::intel::be200
