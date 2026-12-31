#include "boot.hpp"

namespace wa::intel::bz {

namespace {
bool validUnicastMac(const uint8_t (&mac)[6]) {
    if (mac[0] & 1u) return false;
    uint8_t allZero = 0;
    uint8_t allFf = 0xff;
    for (uint8_t b : mac) {
        allZero |= b;
        allFf &= b;
    }
    return allZero != 0 && allFf != 0xff;
}

void unpackMac(uint32_t low, uint32_t high, uint8_t (&out)[6]) {
    out[0] = uint8_t(low & 0xffu);
    out[1] = uint8_t((low >> 8) & 0xffu);
    out[2] = uint8_t((low >> 16) & 0xffu);
    out[3] = uint8_t((low >> 24) & 0xffu);
    out[4] = uint8_t(high & 0xffu);
    out[5] = uint8_t((high >> 8) & 0xffu);
}

bool validChunks(const FirmwareChunk *chunks, unsigned count, bool required) {
    if (count > maxDramEntry) return false;
    if (required && count == 0) return false;
    if (count > 0 && !chunks) return false;
    for (unsigned i = 0; i < count; ++i) {
        if (!chunks[i].data || !chunks[i].len || chunks[i].len > 32768u) return false;
    }
    return true;
}
} // namespace

bool Boot::setBits(uint32_t reg, uint32_t mask) {
    uint32_t val = 0;
    if (!pci.read32(reg, val)) return false;
    return pci.write32(reg, val | mask);
}

bool Boot::pollBits(uint32_t reg, uint32_t mask, unsigned tries) {
    for (unsigned i = 0; i < tries; ++i) {
        uint32_t val = 0;
        if (!pci.read32(reg, val)) return false;
        if ((val & mask) == mask) return true;
        pci.sleepMs(1);
    }
    return false;
}

bool Boot::write64(uint32_t reg, uint64_t value) {
    return pci.write32(reg, uint32_t(value & 0xffffffffu)) &&
           pci.write32(reg + 4u, uint32_t(value >> 32));
}

bool Boot::prepareCardHw() {
    if (!setBits(csr::hwIfConfig, csr::pciOwnSet)) return false;
    if (pollBits(csr::hwIfConfig, csr::pciOwnSet, 5)) {
        return setBits(csr::mboxSet, csr::mboxOsAlive);
    }
    if (!setBits(csr::dbgLinkPwrMgmt, csr::resetLinkPwrMgmtDisabled)) return false;
    pci.sleepMs(1);
    for (unsigned iter = 0; iter < 5; ++iter) {
        if (!setBits(csr::hwIfConfig, csr::wakeMe)) return false;
        pci.sleepMs(1);
        if (!setBits(csr::hwIfConfig, csr::pciOwnSet)) return false;
        if (pollBits(csr::hwIfConfig, csr::pciOwnSet, 3)) {
            return setBits(csr::mboxSet, csr::mboxOsAlive);
        }
    }
    return false;
}

bool Boot::activateNic() {
    if (!setBits(csr::gpCntrl, csr::gpBzMacAccessReq | csr::gpMacInit)) return false;
    return pollBits(csr::gpCntrl, csr::gpMacStatus, 25);
}

void Boot::readPermanentMac() {
    state.macValid = false;
    uint32_t low = 0, high = 0;
    if (pci.read32(csr::macAddr0Otp, low) && pci.read32(csr::macAddr1Otp, high)) {
        unpackMac(low, high, state.macAddress);
        if (validUnicastMac(state.macAddress)) {
            state.macValid = true;
            return;
        }
    }
    if (pci.read32(csr::macAddr0Strap, low) && pci.read32(csr::macAddr1Strap, high)) {
        unpackMac(low, high, state.macAddress);
        state.macValid = validUnicastMac(state.macAddress);
    }
}

void Boot::freeTransientImages() {
    dma.free(imlBlock);
    for (unsigned i = 0; i < umacAllocated; ++i) dma.free(umacBlocks[i]);
    umacAllocated = 0;
    for (unsigned i = 0; i < lmacAllocated; ++i) dma.free(lmacBlocks[i]);
    lmacAllocated = 0;
    for (unsigned i = 0; i < pagingAllocated; ++i) dma.free(pagingBlocks[i]);
    pagingAllocated = 0;
}

void Boot::freeAllDma() {
    freeTransientImages();
    dma.free(ctxtInfo);
    dma.free(prphInfo);
    dma.free(prphScratch);
}

BootStatus Boot::fail(BootStatus err) {
    state.lastError = err;
    freeAllDma();
    if (mapped) {
        pci.unmap();
        mapped = false;
    }
    if (opened) {
        pci.close();
        opened = false;
    }
    state.kicked = false;
    state.alive = false;
    return err;
}

BootStatus Boot::start(const BootImages &images, const RingAddrs &rings) {
    if (opened || mapped || state.kicked) return BootStatus::InvalidInput;
    state = {};

    const uint16_t mtrSize = encodeRingCbSize(rings.cmdQueueEntries);
    const uint16_t mcrSize = encodeRingCbSize(rings.rxRingEntries);
    if (!images.iml || !images.imlLen ||
        !validChunks(images.lmac, images.lmacCount, true) ||
        !validChunks(images.umac, images.umacCount, true) ||
        !validChunks(images.paging, images.pagingCount, false) ||
        !rings.cmdQueueDma || !rings.freeRbdDma || !rings.usedRbdDma || !rings.rbStatusDma ||
        !mtrSize || !mcrSize) {
        return BootStatus::InvalidInput;
    }

    if (!pci.active() || !pci.powered()) return BootStatus::PciUnavailable;
    if (pci.identity() != pci_id::be200Combined) return BootStatus::WrongDevice;
    if (!pci.open()) return BootStatus::PciUnavailable;
    opened = true;

    pci.memory(true);
    if (!(pci.command() & 2u)) return fail(BootStatus::PciUnavailable);
    if (pci.mapBar0() < 0x3000u) return fail(BootStatus::BarMapFailed);
    mapped = true;

    if (!prepareCardHw()) return fail(BootStatus::OwnershipTimeout);

    if (!pci.read32(csr::hwRev, state.hwRev) || !pci.read32(csr::hwRfId, state.hwRfId)) {
        return fail(BootStatus::IoFailed);
    }
    if (csr::hwRevType(state.hwRev) != csr::macTypeGl ||
        csr::hwRfidType(state.hwRfId) != csr::rfTypeFm) {
        return fail(BootStatus::WrongHardwareId);
    }

    uint32_t gp = 0;
    if (!pci.read32(csr::gpCntrl, gp)) return fail(BootStatus::IoFailed);
    if ((gp & csr::gpHwRfKillSw) == 0) return fail(BootStatus::RfKill);

    if (!pci.write32(csr::ucodeDrvGp1Clr, csr::ucodeSwBitRfkill | csr::ucodeCmdBlocked) ||
        !pci.write32(csr::intStatus, 0xffffffffu)) {
        return fail(BootStatus::IoFailed);
    }

    if (!setBits(csr::gioChickenBits, csr::gioL1aNoL0sRx) ||
        !setBits(csr::dbgHpetMem, csr::dbgHpetMemVal) ||
        !setBits(csr::hwIfConfig, csr::hapWake)) {
        return fail(BootStatus::IoFailed);
    }

    if (!activateNic()) return fail(BootStatus::ActivateTimeout);
    readPermanentMac();

    // Allocate and populate Context Info v2 structures matching Linux iwl_pcie_ctxt_info_v2_alloc.
    prphScratch = dma.allocate(sizeof(PrphScratch), 4096);
    prphInfo = dma.allocate(4096, 4096);
    ctxtInfo = dma.allocate(sizeof(ContextInfoV2), 4096);
    imlBlock = dma.allocate(images.imlLen, 4096);
    if (!prphScratch || !prphInfo || !ctxtInfo || !imlBlock) {
        return fail(BootStatus::DmaAllocFailed);
    }

    __builtin_memset(prphScratch.cpu, 0, sizeof(PrphScratch));
    PrphScratchCtrlCfg ctrlCfg{};
    ctrlCfg.version.macId = uint16_t(state.hwRev);
    ctrlCfg.version.version = 0;
    ctrlCfg.version.sizeDws = uint16_t(sizeof(PrphScratch) / 4u);
    ctrlCfg.control.controlFlags =
        scratch_flags::rbSize4k | scratch_flags::mtrMode | scratch_flags::mtrFormat256b;
    ctrlCfg.rbdCfg.freeRbdAddr = rings.freeRbdDma;
    __builtin_memcpy(prphScratch.cpu + offsetof(PrphScratch, ctrlCfg), &ctrlCfg, sizeof(ctrlCfg));

    auto stageGroup = [&](const FirmwareChunk *src, unsigned count,
                          DmaBlock (&blocks)[maxDramEntry], unsigned &allocated,
                          size_t tableOffset) -> bool {
        for (unsigned i = 0; i < count; ++i) {
            DmaBlock blk = dma.allocate(src[i].len, 4096);
            if (!blk) return false;
            __builtin_memcpy(blk.cpu, src[i].data, src[i].len);
            blocks[allocated++] = blk;
            const uint64_t ioAddr = blk.io;
            __builtin_memcpy(prphScratch.cpu + tableOffset + i * sizeof(uint64_t),
                             &ioAddr, sizeof(ioAddr));
        }
        return true;
    };

    constexpr size_t dramBase = offsetof(PrphScratch, dram) + offsetof(ContextInfoDramFseq, common);
    if (!stageGroup(images.umac, images.umacCount, umacBlocks, umacAllocated,
                    dramBase + offsetof(ContextInfoDramNonFseq, umacImg)) ||
        !stageGroup(images.lmac, images.lmacCount, lmacBlocks, lmacAllocated,
                    dramBase + offsetof(ContextInfoDramNonFseq, lmacImg)) ||
        !stageGroup(images.paging, images.pagingCount, pagingBlocks, pagingAllocated,
                    dramBase + offsetof(ContextInfoDramNonFseq, virtualImg))) {
        return fail(BootStatus::DmaAllocFailed);
    }

    __builtin_memcpy(imlBlock.cpu, images.iml, images.imlLen);

    ContextInfoV2 ci{};
    ci.prphInfoBaseAddr = prphInfo.io;
    ci.prphScratchBaseAddr = prphScratch.io;
    ci.prphScratchSize = uint32_t(offsetof(PrphScratch, dram) + sizeof(ContextInfoDramNonFseq));
    ci.crHeadIdxArrBaseAddr = rings.rbStatusDma;
    ci.trTailIdxArrBaseAddr = prphInfo.io + 2048u;
    ci.crTailIdxArrBaseAddr = prphInfo.io + 3072u;
    ci.mtrBaseAddr = rings.cmdQueueDma;
    ci.mcrBaseAddr = rings.usedRbdDma;
    ci.mtrSize = mtrSize;
    ci.mcrSize = mcrSize;
    __builtin_memcpy(ctxtInfo.cpu, &ci, sizeof(ci));

    // Kick firmware self-load (iwl_pcie_ctxt_info_v2_kick).
    if (!write64(csr::ctxtInfoAddr, ctxtInfo.io) ||
        !write64(csr::imlDataAddr, imlBlock.io) ||
        !pci.write32(csr::imlSizeAddr, images.imlLen) ||
        !setBits(csr::ctxtInfoBootCtrl, csr::autoFuncBootEna)) {
        return fail(BootStatus::IoFailed);
    }

    state.kicked = true;
    state.lastError = BootStatus::Ok;
    return BootStatus::Ok;
}

BootStatus Boot::completeAlive(const uint8_t *payload, unsigned len) {
    if (!state.kicked || state.alive) return BootStatus::InvalidInput;
    AliveInfo parsed{};
    if (!parseAlive(payload, len, parsed)) {
        state.lastError = BootStatus::AliveInvalid;
        return BootStatus::AliveInvalid;
    }
    state.aliveInfo = parsed;
    if (!parsed.ok) {
        state.lastError = BootStatus::AliveFailed;
        return BootStatus::AliveFailed;
    }
    state.alive = true;
    state.lastError = BootStatus::Ok;
    // Free transient IML and FW image blocks; retain ContextInfoV2/PrphScratch/PrphInfo for PNVM.
    freeTransientImages();
    return BootStatus::Ok;
}

bool Boot::stop() {
    bool ok = true;
    if (mapped) {
        ok = pci.write32(csr::intMask, 0) && ok;
        ok = setBits(csr::gpCntrl, csr::gpSwReset) && ok;
        pci.sleepMs(10);
    }
    freeAllDma();
    if (mapped) {
        pci.unmap();
        mapped = false;
    }
    if (opened) {
        ok = pci.close() && ok;
        opened = false;
    }
    state.kicked = false;
    state.alive = false;
    return ok;
}

} // namespace wa::intel::bz
